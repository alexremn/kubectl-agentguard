package kube

import (
	"fmt"
	"io"
	"maps"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// With returns what s would be with the manifests in paths applied. An object in them takes the place of the one of the
// same kind, namespace and name as a whole; nothing else goes away. The arguments are those of LoadFiles. s stays as it is.
func (s *Snapshot) With(paths []string, stdin io.Reader, defaultNamespace string) (*Snapshot, error) {
	l, err := readFiles(paths, stdin, defaultNamespace)
	if err != nil {
		return nil, err
	}
	if len(l.symlinks) > 0 { // kubectl apply reads them
		return nil, fmt.Errorf("%s is a symbolic link: symbolic links are not followed, so the change is not known in full", l.symlinks[0])
	}
	for i := range l.workloads { // a controller sets the owner; in a manifest it could only hide the workload behind another one
		l.workloads[i].owner = ObjectRef{}
	}
	l.finish()
	change := l.snap
	if l.recognised == 0 && change.ForbidsHostAccess == nil {
		return nil, nothingFound(paths)
	}
	after := &Snapshot{
		Offline:             s.Offline,
		ServiceAccounts:     replace(s.ServiceAccounts, change.ServiceAccounts),
		Roles:               replace(s.Roles, change.Roles),
		ClusterRoles:        replace(s.ClusterRoles, change.ClusterRoles),
		RoleBindings:        replace(s.RoleBindings, change.RoleBindings),
		ClusterRoleBindings: replace(s.ClusterRoleBindings, change.ClusterRoleBindings),
		Workloads:           replaceBy(func(w *Workload) ObjectRef { return w.Ref }, s.Workloads, change.Workloads),
		ForbidsHostAccess:   merge(s.ForbidsHostAccess, change.ForbidsHostAccess),
		Sources:             merge(s.Sources, change.Sources),
		Warnings:            slices.Concat(s.Warnings, change.Warnings),
	}
	if !s.Offline {
		forgetAggregated(after.ClusterRoles)
	}
	after.sort()
	return after, nil
}

// forgetAggregated removes the rules that a controller of the cluster has filled in from other ClusterRoles, which may be
// different ones now. The audit resolves them itself.
func forgetAggregated(roles []rbacv1.ClusterRole) {
	for i := range roles {
		if roles[i].AggregationRule != nil {
			roles[i].Rules = nil
		}
	}
}

func replace[T any, P interface {
	*T
	metav1.Object
}](old, changed []T) []T {
	return replaceBy(func(o *T) types.NamespacedName {
		return types.NamespacedName{Namespace: P(o).GetNamespace(), Name: P(o).GetName()}
	}, old, changed)
}

// replaceBy returns a new slice of changed and of those in old whose key no changed one has.
func replaceBy[T any, K comparable](key func(*T) K, old, changed []T) []T {
	isChanged := make(map[K]bool, len(changed))
	for i := range changed {
		isChanged[key(&changed[i])] = true
	}
	out := slices.Clone(changed)
	for i := range old {
		if !isChanged[key(&old[i])] {
			out = append(out, old[i])
		}
	}
	return out
}

// merge keeps nil, which says that nothing was read, when both are.
func merge[K comparable, V any](old, changed map[K]V) map[K]V {
	if old == nil {
		return changed
	}
	out := maps.Clone(old)
	maps.Copy(out, changed)
	return out
}
