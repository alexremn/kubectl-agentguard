package kube

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/pager"
	kjson "sigs.k8s.io/json"
)

// The kinds of ProviderConfig. One with a namespace is only for the objects of that namespace.
const (
	ProviderConfigKind        = "ProviderConfig"
	ClusterProviderConfigKind = "ClusterProviderConfig"
)

// ProviderConfig is one of the providers of Crossplane for Kubernetes and Helm: the login that the provider uses for an object
// that names it. What it does not tell for sure counts as the provider's own.
type ProviderConfig struct {
	Kind            string
	Namespace, Name string // Namespace only where the kind has one
	IsOwn           bool   // the provider logs in to this cluster as its own ServiceAccount
	SecretNamespace string // where the Secret with its kubeconfig is, if it has one: whoever writes that chooses the login
}

// providerConfigGroup is an API group with ProviderConfigs.
type providerConfigGroup struct {
	provider     string
	version      string
	hasNamespace bool // its objects and ProviderConfigs have one, and it has ClusterProviderConfigs too
}

// providerConfigGroups are those of the two providers, as of provider-kubernetes 1.5.0 and provider-helm 1.6.0.
var providerConfigGroups = map[string]providerConfigGroup{
	"kubernetes.crossplane.io":   {CrossplaneKubernetes, "v1alpha1", false},
	"kubernetes.m.crossplane.io": {CrossplaneKubernetes, "v1alpha1", true},
	"helm.crossplane.io":         {CrossplaneHelm, "v1beta1", false},
	"helm.m.crossplane.io":       {CrossplaneHelm, "v1beta1", true},
}

// kubeconfigSources are the sources of credentials that are a kubeconfig, or nothing. InjectedIdentity is the other one.
var kubeconfigSources = []string{secretSource, "Environment", "Filesystem", "None"}

// newProviderConfig reads one of a group as the API server does: with the case of the names.
func newProviderConfig(group *providerConfigGroup, kind string, raw []byte) ProviderConfig {
	var fields struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			Credentials struct {
				Source    string `json:"source"`
				SecretRef struct {
					Namespace string `json:"namespace"`
				} `json:"secretRef"`
			} `json:"credentials"`
			Identity struct { // a login of a cloud, in place of the provider's own token
				Type string `json:"type"`
			} `json:"identity"`
		} `json:"spec"`
	}
	err := kjson.UnmarshalCaseSensitivePreserveInts(raw, &fields)
	c := ProviderConfig{
		Kind: kind, Namespace: fields.Metadata.Namespace, Name: fields.Metadata.Name,
		IsOwn: err != nil || fields.Spec.Identity.Type == "" && !slices.Contains(kubeconfigSources, fields.Spec.Credentials.Source),
	}
	if fields.Spec.Credentials.Source == secretSource {
		c.SecretNamespace = fields.Spec.Credentials.SecretRef.Namespace
		// The provider for Helm reads the Secret of a ProviderConfig with a namespace next to it, whatever namespace that names.
		if group.provider == CrossplaneHelm && group.hasNamespace && kind == ProviderConfigKind {
			c.SecretNamespace = secretNextToIt
		}
	}
	return c
}

const (
	secretSource   = "Secret"
	secretNextToIt = "\x00" // until the namespace of the ProviderConfig is known, which files may leave out
)

// placeSecret is for after the namespace of c is known.
func (c *ProviderConfig) placeSecret() {
	if c.SecretNamespace == secretNextToIt {
		c.SecretNamespace = c.Namespace
	}
}

// providerConfigOf returns the group and the kind if gk is a ProviderConfig of one of the two providers.
func providerConfigOf(gk schema.GroupKind) (group *providerConfigGroup, ok bool) {
	g, ok := providerConfigGroups[gk.Group]
	if !ok || gk.Kind != ProviderConfigKind && (gk.Kind != ClusterProviderConfigKind || !g.hasNamespace) {
		return nil, false
	}
	return &g, true
}

// addProviderConfig is for files. Whoever gives one ProviderConfig of a provider is taken to give all of that provider.
func (l *loader) addProviderConfig(gk schema.GroupKind, group *providerConfigGroup, raw []byte) error {
	c := newProviderConfig(group, gk.Kind, raw)
	if c.Name == "" {
		return fmt.Errorf("%s has no metadata.name", gk.Kind)
	}
	switch {
	case !group.hasNamespace || gk.Kind != ProviderConfigKind:
		c.Namespace = ""
	case c.Namespace == "":
		c.Namespace = cmp.Or(l.defaultNamespace, corev1.NamespaceDefault)
		if l.defaultNamespace == "" {
			l.unnamespaced++
		}
	}
	c.placeSecret()
	if l.snap.ProviderConfigs == nil {
		l.snap.ProviderConfigs = map[string][]ProviderConfig{}
	}
	for name, other := range providerConfigGroups {
		if other.provider == group.provider && l.snap.ProviderConfigs[name] == nil {
			l.snap.ProviderConfigs[name] = []ProviderConfig{}
		}
	}
	l.snap.ProviderConfigs[gk.Group] = append(l.snap.ProviderConfigs[gk.Group], c)
	return nil
}

// listProviderConfigs reads those of the providers that run in the cluster, so nobody else needs the permission. A group stays
// out of ProviderConfigs if its ones cannot be read.
func (s *Snapshot) listProviderConfigs(ctx context.Context, client dynamic.Interface) error {
	var forbidden []string
	for _, name := range slices.Sorted(maps.Keys(providerConfigGroups)) {
		group := providerConfigGroups[name]
		runs := func(w Workload) bool {
			return !w.Finished && slices.ContainsFunc(w.Crossplane, func(p CrossplanePart) bool { return p.Is == group.provider })
		}
		if !slices.ContainsFunc(s.Workloads, runs) {
			continue
		}
		kinds := map[string]string{"providerconfigs": ProviderConfigKind}
		if group.hasNamespace {
			kinds["clusterproviderconfigs"] = ClusterProviderConfigKind
		}
		found, isKnown := []ProviderConfig{}, true
		for _, resource := range slices.Sorted(maps.Keys(kinds)) {
			gvr := schema.GroupVersionResource{Group: name, Version: group.version, Resource: resource}
			objects, _, err := pager.New(page(client.Resource(gvr).List)).List(ctx, metav1.ListOptions{Limit: pageSize})
			switch {
			case apierrors.IsNotFound(err): // an older provider, or another version: its ones are not known
				isKnown = false
				continue
			case apierrors.IsForbidden(err):
				forbidden, isKnown = append(forbidden, resource+"."+name), false
				continue
			case err != nil:
				return fmt.Errorf("cannot list %s.%s: %w", resource, name, err)
			}
			err = meta.EachListItem(objects, func(item runtime.Object) error {
				o, ok := item.(*unstructured.Unstructured)
				if !ok {
					return fmt.Errorf("cannot read %s.%s: %T", resource, name, item)
				}
				raw, err := o.MarshalJSON()
				if err != nil {
					return fmt.Errorf("cannot read %s.%s: %w", resource, name, err)
				}
				c := newProviderConfig(&group, kinds[resource], raw)
				c.placeSecret()
				found = append(found, c)
				return nil
			})
			if err != nil {
				return err
			}
		}
		if isKnown {
			if s.ProviderConfigs == nil {
				s.ProviderConfigs = map[string][]ProviderConfig{}
			}
			s.ProviderConfigs[name] = found
		}
	}
	if len(forbidden) > 0 {
		s.Warnings = append(s.Warnings, "cannot list "+strings.Join(forbidden, ", ")+": what the ProviderConfigs of Crossplane say is not known")
	}
	return nil
}

// providerConfigsWith returns the ProviderConfigs after a change, and the old and the new ones together. Where those of a group
// are not known, the change does not say them instead.
func (s *Snapshot) providerConfigsWith(change map[string][]ProviderConfig) (after, both map[string][]ProviderConfig) {
	after, both = map[string][]ProviderConfig{}, map[string][]ProviderConfig{}
	// Within a group, only the kind that has a namespace has one, so the kind adds nothing.
	key := func(c *ProviderConfig) ObjectRef { return ObjectRef{Namespace: c.Namespace, Name: c.Name} }
	for group, old := range s.ProviderConfigs {
		after[group], both[group] = replaceBy(key, old, change[group]), slices.Concat(old, change[group])
		sortProviderConfigs(after[group])
		sortProviderConfigs(both[group])
	}
	return after, both
}

func sortProviderConfigs(configs []ProviderConfig) {
	slices.SortStableFunc(configs, func(a, b ProviderConfig) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
}
