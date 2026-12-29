package kube

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/kubernetes/scheme"
)

// Owner is an object that a claim names as its owner. When it goes, the garbage collector deletes the claim. So does an
// owner that does not exist, which whoever can change the claim can name.
type Owner struct {
	Group, Resource string // as an RBAC rule names them
	Kind, Name      string
	IsClusterScoped bool
	IsCustom        bool // of a CustomResourceDefinition, which takes its objects along when it is deleted
}

// ownerKind is what an RBAC rule calls a kind. An owner reference has only the kind. Without a resource it is not known: two
// sources disagree about it.
type ownerKind struct {
	resource        string
	isClusterScoped bool
}

const (
	crdGroup = "apiextensions.k8s.io"
	// maxOwnerWarnings bounds what is said about the kinds that stay unknown.
	maxOwnerWarnings = 5
)

// isBuiltInGroup reports whether the kinds of an API group are those of Kubernetes itself, which no CustomResourceDefinition
// defines.
func isBuiltInGroup(group string) bool {
	return scheme.Scheme.IsGroupRegistered(group) || group == crdGroup || group == "apiregistration.k8s.io"
}

// addOwnerKind keeps what a CustomResourceDefinition in a file says about its kind. One cannot say what a built-in kind is.
func (d *volumeCollector) addOwnerKind(raw []byte) error {
	var crd struct {
		Spec struct {
			Group string `json:"group"`
			Scope string `json:"scope"`
			Names struct {
				Kind   string `json:"kind"`
				Plural string `json:"plural"`
			} `json:"names"`
		} `json:"spec"`
	}
	if err := utiljson.Unmarshal(raw, &crd); err != nil {
		return err
	}
	if !isBuiltInGroup(crd.Spec.Group) {
		d.setOwnerKind(schema.GroupKind{Group: crd.Spec.Group, Kind: crd.Spec.Names.Kind}, ownerKind{crd.Spec.Names.Plural, crd.Spec.Scope == "Cluster"})
	}
	return nil
}

// setOwnerKind keeps what a kind is. If it was said before and differently, the kind is not known.
func (d *volumeCollector) setOwnerKind(gk schema.GroupKind, kind ownerKind) {
	if d.kinds == nil {
		d.kinds = map[schema.GroupKind]ownerKind{}
	}
	if old, isSaid := d.kinds[gk]; isSaid && old != kind {
		kind = ownerKind{}
	}
	d.kinds[gk] = kind
}

// askOwnerKinds asks the cluster which resources the kinds are that own a claim. Every user may ask that. Whoever may write
// claims chooses their owner references, so only the API versions that the cluster serves are asked about: an invented one
// costs no request. A kind that the cluster does not tell stays unknown, and resolve warns about it.
func (d *volumeCollector) askOwnerKinds(client discovery.DiscoveryInterface) {
	wanted := map[string]bool{}
	for i := range d.claims {
		if refs := addOwners(nil, &d.claims[i]); len(refs) == 1 { // of several owners none alone decides
			wanted[refs[0].APIVersion] = true
		}
	}
	if len(wanted) == 0 {
		return
	}
	groups, err := client.ServerGroups()
	if err != nil {
		return
	}
	for i := range groups.Groups {
		for _, version := range groups.Groups[i].Versions {
			if !wanted[version.GroupVersion] {
				continue
			}
			list, err := client.ServerResourcesForGroupVersion(version.GroupVersion)
			if err != nil {
				continue
			}
			for j := range list.APIResources {
				if r := &list.APIResources[j]; !strings.Contains(r.Name, "/") {
					d.setOwnerKind(schema.GroupKind{Group: groups.Groups[i].Name, Kind: r.Kind}, ownerKind{r.Name, !r.Namespaced})
				}
			}
		}
	}
}

func ownerGroupKind(ref *metav1.OwnerReference) schema.GroupKind {
	gv, _ := schema.ParseGroupVersion(ref.APIVersion) // one that does not parse is of no group that is known
	return schema.GroupKind{Group: gv.Group, Kind: ref.Kind}
}

// sameOwner reports whether two references name the same object. The version of its API does not matter.
func sameOwner(a, b *metav1.OwnerReference) bool {
	return ownerGroupKind(a) == ownerGroupKind(b) && a.Name == b.Name
}

// addOwners adds the owners that a claim names to those that are known of it, up to two: that is enough to know that there
// are several, and keeps a claim with very many from costing more.
func addOwners(known []metav1.OwnerReference, c *corev1.PersistentVolumeClaim) []metav1.OwnerReference {
	for i := range c.OwnerReferences {
		ref := &c.OwnerReferences[i]
		if len(known) > 1 {
			break
		}
		if ref.Name != "" && ref.Kind != "" && !slices.ContainsFunc(known, func(o metav1.OwnerReference) bool { return sameOwner(&o, ref) }) {
			known = append(known, *ref)
		}
	}
	return known
}

// ownerOf returns the owner that ref names, if its resource is known, and else notes its kind in unknown.
func (d *volumeCollector) ownerOf(ref *metav1.OwnerReference, unknown map[schema.GroupKind]bool) []Owner {
	gk := ownerGroupKind(ref)
	kind, isKnown := d.kinds[gk]
	isKnown = isKnown && kind.resource != ""
	if gv, err := schema.ParseGroupVersion(ref.APIVersion); !isKnown && err == nil && scheme.Scheme.Recognizes(gv.WithKind(ref.Kind)) {
		// ponytail: a built-in kind that no cluster placed counts as one with a namespace; a table of the few without, if a claim ever has such an owner
		plural, _ := meta.UnsafeGuessKindToResource(gv.WithKind(ref.Kind))
		kind, isKnown = ownerKind{resource: plural.Resource}, true
	}
	if !isKnown {
		unknown[gk] = true
		return nil
	}
	return []Owner{{
		Group: gk.Group, Resource: kind.resource, Kind: ref.Kind, Name: ref.Name, IsClusterScoped: kind.isClusterScoped, IsCustom: !isBuiltInGroup(gk.Group),
	}}
}

// ownerWarnings says which kinds own a claim and could not be placed, and how many claims have more than one owner.
func ownerWarnings(unknown map[schema.GroupKind]bool, several int) []string {
	kinds := slices.SortedFunc(maps.Keys(unknown), func(a, b schema.GroupKind) int {
		return cmp.Or(cmp.Compare(a.Group, b.Group), cmp.Compare(a.Kind, b.Kind))
	})
	const consequence = "who can delete or change such an owner is not looked at"
	var warnings []string
	for i, gk := range kinds {
		if i == maxOwnerWarnings {
			warnings = append(warnings, fmt.Sprintf("the same holds for %d more kinds that own a PersistentVolumeClaim: %s", len(kinds)-i, consequence))
			break
		}
		warnings = append(warnings, fmt.Sprintf("the resource of the kind %s (API group %s), which owns a PersistentVolumeClaim, is not known: %s", gk.Kind, gk.Group, consequence))
	}
	switch {
	case several == 1:
		warnings = append(warnings, "1 PersistentVolumeClaim with more than one owner: it goes only when all of them are gone, and who can bring that about is not looked at")
	case several > 1:
		warnings = append(warnings, fmt.Sprintf("%d PersistentVolumeClaims with more than one owner: such a claim goes only when all of them are gone, and who can bring that about is not looked at", several))
	}
	return warnings
}
