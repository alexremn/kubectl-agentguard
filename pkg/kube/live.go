package kube

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/pager"
)

// LiveOptions limits what LoadLive lists.
type LiveOptions struct {
	Namespace     string // namespace for ServiceAccounts and workloads; "" = all namespaces. RBAC objects are always listed cluster-wide.
	SkipWorkloads bool
	PodSecurity   bool // also list the namespaces, for Snapshot.ForbidsHostAccess

	AppProjects dynamic.Interface // also list the projects of Argo CD if it runs, with this client; nil for no

	ProviderConfigs dynamic.Interface // also list those of the providers of Crossplane that run, with this client; nil for no

	Volumes dynamic.Interface // also list what Snapshot.Volumes needs, the snapshots with this client; nil for no
	// VeleroNamespace is the only namespace whose Velero backups count; "" for DefaultVeleroNamespace.
	VeleroNamespace string
}

const pageSize = 500

// listing is one resource to list.
type listing struct {
	resource string
	list     pager.ListPageFunc
}

// LoadLive lists the RBAC objects, ServiceAccounts and workloads of a cluster. It issues no other verb than list, besides asking
// which resources the cluster serves, for the owners of claims.
func LoadLive(ctx context.Context, client kubernetes.Interface, opts LiveOptions) (*Snapshot, error) {
	c := &collector{snap: &Snapshot{}}
	for _, l := range accessListings(client, opts.Namespace) {
		if err := c.list(ctx, l); err != nil {
			// Without these objects an audit would miss grants and still look clean.
			return nil, fmt.Errorf("cannot list %s (the audit needs \"list\" on it): %w", l.resource, err)
		}
	}
	if !opts.SkipWorkloads {
		for _, l := range workloadListings(client, opts.Namespace) {
			err := c.list(ctx, l)
			switch {
			case apierrors.IsForbidden(err) || apierrors.IsNotFound(err):
				c.snap.Warnings = append(c.snap.Warnings,
					fmt.Sprintf("cannot list %s: AG008 and workload-based detection are incomplete", l.resource))
			case err != nil:
				return nil, fmt.Errorf("cannot list %s: %w", l.resource, err)
			}
		}
	}
	if opts.PodSecurity {
		err := c.list(ctx, listing{"namespaces", page(client.CoreV1().Namespaces().List)})
		switch {
		case apierrors.IsForbidden(err):
			c.snap.Warnings = append(c.snap.Warnings, "cannot list namespaces: it is not known where Pod Security forbids privileged pods")
		case err != nil:
			return nil, fmt.Errorf("cannot list namespaces: %w", err)
		default:
			c.snap.NamespacesListed = true
		}
	}
	if opts.Volumes != nil {
		c.readsVolumes, c.data.veleroNamespace = true, opts.VeleroNamespace
		if err := c.listVolumes(ctx, client, opts.Volumes); err != nil {
			return nil, err
		}
	}
	c.finish()
	if opts.AppProjects != nil {
		if err := c.snap.listAppProjects(ctx, opts.AppProjects); err != nil {
			return nil, err
		}
	}
	if opts.ProviderConfigs != nil {
		if err := c.snap.listProviderConfigs(ctx, opts.ProviderConfigs); err != nil {
			return nil, err
		}
	}
	return c.snap, nil
}

// list adds every object of one resource, or none if any page fails.
func (c *collector) list(ctx context.Context, l listing) error {
	objects, _, err := pager.New(l.list).List(ctx, metav1.ListOptions{Limit: pageSize})
	if err != nil {
		return err
	}
	return meta.EachListItem(objects, func(item runtime.Object) error {
		obj, err := meta.Accessor(item)
		if err != nil {
			return err
		}
		c.add(obj)
		return nil
	})
}

// page adapts the List method of a typed client to the pager.
func page[L runtime.Object](list func(context.Context, metav1.ListOptions) (L, error)) pager.ListPageFunc {
	return func(ctx context.Context, opts metav1.ListOptions) (runtime.Object, error) { return list(ctx, opts) }
}

func accessListings(client kubernetes.Interface, namespace string) []listing {
	rbac, all := client.RbacV1(), metav1.NamespaceAll
	return []listing{
		{"roles.rbac.authorization.k8s.io", page(rbac.Roles(all).List)},
		{"rolebindings.rbac.authorization.k8s.io", page(rbac.RoleBindings(all).List)},
		{"clusterroles.rbac.authorization.k8s.io", page(rbac.ClusterRoles().List)},
		{"clusterrolebindings.rbac.authorization.k8s.io", page(rbac.ClusterRoleBindings().List)},
		{"serviceaccounts", page(client.CoreV1().ServiceAccounts(namespace).List)},
	}
}

func workloadListings(client kubernetes.Interface, namespace string) []listing {
	apps, batch := client.AppsV1(), client.BatchV1()
	return []listing{
		{"cronjobs.batch", page(batch.CronJobs(namespace).List)},
		{"daemonsets.apps", page(apps.DaemonSets(namespace).List)},
		{"deployments.apps", page(apps.Deployments(namespace).List)},
		{"jobs.batch", page(batch.Jobs(namespace).List)},
		{"pods", page(client.CoreV1().Pods(namespace).List)},
		{"replicasets.apps", page(apps.ReplicaSets(namespace).List)},
		{"statefulsets.apps", page(apps.StatefulSets(namespace).List)},
	}
}
