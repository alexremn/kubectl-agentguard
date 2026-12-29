package kube

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
)

// accessKinds and workloadKinds are the kinds an audit reads. The version of an object is ignored: the fields
// the audit uses are the same in every version these kinds ever had.
var (
	accessKinds = map[schema.GroupKind]func() metav1.Object{
		{Group: "", Kind: "ServiceAccount"}:                   func() metav1.Object { return &corev1.ServiceAccount{} },
		{Group: rbacv1.GroupName, Kind: "Role"}:               func() metav1.Object { return &rbacv1.Role{} },
		{Group: rbacv1.GroupName, Kind: "ClusterRole"}:        func() metav1.Object { return &rbacv1.ClusterRole{} },
		{Group: rbacv1.GroupName, Kind: "RoleBinding"}:        func() metav1.Object { return &rbacv1.RoleBinding{} },
		{Group: rbacv1.GroupName, Kind: "ClusterRoleBinding"}: func() metav1.Object { return &rbacv1.ClusterRoleBinding{} },
	}
	workloadKinds = map[schema.GroupKind]func() metav1.Object{
		{Group: "", Kind: "Pod"}:                  func() metav1.Object { return &corev1.Pod{} },
		{Group: "apps", Kind: "Deployment"}:       func() metav1.Object { return &appsv1.Deployment{} },
		{Group: "apps", Kind: "StatefulSet"}:      func() metav1.Object { return &appsv1.StatefulSet{} },
		{Group: "apps", Kind: "DaemonSet"}:        func() metav1.Object { return &appsv1.DaemonSet{} },
		{Group: "apps", Kind: "ReplicaSet"}:       func() metav1.Object { return &appsv1.ReplicaSet{} },
		{Group: "extensions", Kind: "Deployment"}: func() metav1.Object { return &appsv1.Deployment{} },
		{Group: "extensions", Kind: "DaemonSet"}:  func() metav1.Object { return &appsv1.DaemonSet{} },
		{Group: "extensions", Kind: "ReplicaSet"}: func() metav1.Object { return &appsv1.ReplicaSet{} },
		{Group: "batch", Kind: "Job"}:             func() metav1.Object { return &batchv1.Job{} },
		{Group: "batch", Kind: "CronJob"}:         func() metav1.Object { return &batchv1.CronJob{} },
	}
)

func groupKind(apiVersion, kind string) schema.GroupKind {
	return schema.FromAPIVersionAndKind(apiVersion, kind).GroupKind()
}

// loadObject adds the object in raw to the snapshot, or the items of a list. Anything that is not an object
// of a kind the audit reads is ignored. inherited is the type of list items that state none themselves, and depth
// the number of lists around the object.
func (l *loader) loadObject(raw []byte, inherited metav1.TypeMeta, depth int, source Source) error {
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	apiVersion := cmp.Or(stringField(fields["apiVersion"]), inherited.APIVersion)
	kind := cmp.Or(stringField(fields["kind"]), inherited.Kind)
	if kind == "" || apiVersion == "" && fields["metadata"] == nil && fields["items"] == nil { // for kubectl the kind is enough
		return nil
	}
	itemKind, isList := strings.CutSuffix(kind, "List")
	if items := bytes.TrimSpace(fields["items"]); isList && items != nil || bytes.HasPrefix(items, []byte("[")) { // kubectl goes by the items, not by the kind
		if depth == maxListDepth {
			return fmt.Errorf("lists are nested more than %d deep", maxListDepth)
		}
		itemType := metav1.TypeMeta{APIVersion: apiVersion, Kind: itemKind}
		if itemKind == "" { // a plain List mixes kinds
			itemType = metav1.TypeMeta{}
		}
		if err := l.loadItems(kind, items, itemType, depth+1, source); err != nil || isList {
			return err
		}
	}
	gk := groupKind(apiVersion, kind)
	if gk == (schema.GroupKind{Kind: "Namespace"}) {
		l.snap.addNamespaceManifest(raw)
		return nil
	}
	if gk == (schema.GroupKind{Kind: "ConfigMap"}) || gk == (schema.GroupKind{Kind: "Secret"}) {
		l.addOtherOfVelero(gk.Kind, fields["metadata"])
	}
	if gk == (schema.GroupKind{Kind: "ConfigMap"}) {
		l.addConfigMap(fields["metadata"], fields["data"], source)
		return nil
	}
	if gk == (schema.GroupKind{Group: appProjects.Group, Kind: "AppProject"}) {
		l.addAppProject(raw)
		return nil
	}
	if group, ok := providerConfigOf(gk); ok {
		return l.addProviderConfig(gk, group, raw)
	}
	if l.addVolumeManifest(gk, raw, source) {
		return nil
	}
	newObject, isWorkload := workloadKinds[gk]
	if !isWorkload {
		newObject = accessKinds[gk]
	}
	if newObject == nil {
		return nil
	}
	obj := newObject()
	if err := utiljson.Unmarshal(raw, obj); err != nil {
		return fmt.Errorf("%s: %w", kind, err)
	}
	if isWorkload && obj.GetName() == "" {
		obj.SetName(obj.GetGenerateName()) // nothing refers to a workload by name, unlike the other kinds
	}
	return l.addObject(kind, obj, source)
}

// addConfigMap adds aws-auth and ignores all others. It does not count as an object that an audit reads, so nothing that is
// wrong with it is an error. What should be a text and is not stays as JSON, for the reader of aws-auth to judge.
func (l *loader) addConfigMap(metadata, data json.RawMessage, source Source) {
	var meta, values map[string]json.RawMessage
	_ = json.Unmarshal(metadata, &meta) // without a name it is another ConfigMap
	// Without a namespace, it is still the one that counts: there is no use for another ConfigMap of that name.
	if stringField(meta["name"]) != "aws-auth" || !slices.Contains([]string{"", metav1.NamespaceSystem}, stringField(meta["namespace"])) {
		return
	}
	if err := json.Unmarshal(data, &values); err != nil && len(data) > 0 {
		values = map[string]json.RawMessage{"mapRoles": data}
	}
	o := corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "aws-auth", Namespace: metav1.NamespaceSystem}, Data: map[string]string{}}
	for key, value := range values {
		text := string(value)
		_ = json.Unmarshal(value, &text) // else it stays JSON
		o.Data[key] = text
	}
	l.snap.AWSAuth = append(l.snap.AWSAuth, o)
	if ref := (ObjectRef{Kind: "ConfigMap", Namespace: o.Namespace, Name: o.Name}); l.snap.Sources[ref] == (Source{}) {
		l.snap.Sources[ref] = source
	}
}

func (l *loader) loadItems(kind string, raw json.RawMessage, itemType metav1.TypeMeta, depth int, source Source) error {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return fmt.Errorf("items of %s: %w", kind, err)
	}
	for i, item := range items {
		if err := l.loadObject(item, itemType, depth, source); err != nil {
			return fmt.Errorf("items[%d]: %w", i, err)
		}
	}
	return nil
}

// stringField returns "" for a missing field and for one that is not a string.
func stringField(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func (l *loader) addObject(kind string, obj metav1.Object, source Source) error {
	if obj.GetName() == "" {
		return fmt.Errorf("%s has no metadata.name", kind)
	}
	l.recognised++
	switch obj.(type) {
	case *rbacv1.ClusterRole, *rbacv1.ClusterRoleBinding:
		obj.SetNamespace("")
	default:
		if obj.GetNamespace() == "" {
			obj.SetNamespace(cmp.Or(l.defaultNamespace, corev1.NamespaceDefault))
			if l.defaultNamespace == "" {
				l.unnamespaced++
			}
		}
	}
	l.add(obj)
	ref := ObjectRef{Kind: kind, Namespace: obj.GetNamespace(), Name: obj.GetName()}
	if _, ok := l.snap.Sources[ref]; !ok {
		l.snap.Sources[ref] = source
	}
	return nil
}

// collector fills a snapshot. Both loaders use it.
type collector struct {
	snap         *Snapshot
	data         volumeCollector
	readsVolumes bool            // of a cluster; files are always read for them
	workloads    []ownedWorkload // not in the snapshot before finish: an owner may come after what it owns
}

func (c *collector) add(obj metav1.Object) {
	s := c.snap
	switch o := obj.(type) {
	case *corev1.Namespace:
		s.addNamespace(o.Name, o.Labels)
	case *corev1.ServiceAccount:
		s.ServiceAccounts = append(s.ServiceAccounts, *o)
	case *rbacv1.Role:
		s.Roles = append(s.Roles, *o)
	case *rbacv1.ClusterRole:
		s.ClusterRoles = append(s.ClusterRoles, *o)
	case *rbacv1.RoleBinding:
		s.RoleBindings = append(s.RoleBindings, *o)
	case *rbacv1.ClusterRoleBinding:
		s.ClusterRoleBindings = append(s.ClusterRoleBindings, *o)
	case *corev1.PersistentVolumeClaim:
		c.data.claims = append(c.data.claims, *o)
	case *corev1.PersistentVolume:
		c.data.volumes = append(c.data.volumes, *o)
	case *unstructured.Unstructured:
		if o.GroupVersionKind().Group == veleroGroup {
			c.addVelero(o)
		} else {
			c.addSnapshotContent(o)
		}
	default:
		if set, ok := obj.(*appsv1.StatefulSet); ok && s.Offline {
			c.addClaimsOf(set)
		}
		w := newWorkload(obj)
		w.Finished = !s.Offline && hasFinished(obj)
		c.workloads = append(c.workloads, ownedWorkload{w, controllerOf(obj)})
	}
}

// finish completes the snapshot after the last add.
func (c *collector) finish() {
	s := c.snap
	kept, dropped := collapse(c.workloads)
	s.Workloads = kept
	for _, ref := range dropped {
		delete(s.Sources, ref)
	}
	if s.Offline || c.readsVolumes {
		s.Volumes = c.data.resolve(s.Offline)
	}
	s.sort()
}

func (s *Snapshot) sort() {
	sortObjects(s.ServiceAccounts)
	sortObjects(s.Roles)
	sortObjects(s.ClusterRoles)
	sortObjects(s.RoleBindings)
	sortObjects(s.ClusterRoleBindings)
	slices.SortStableFunc(s.AppProjects, func(a, b AppProject) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	for _, configs := range s.ProviderConfigs {
		sortProviderConfigs(configs)
	}
	slices.SortStableFunc(s.Workloads, func(a, b Workload) int {
		return cmp.Or(
			cmp.Compare(a.Ref.Namespace, b.Ref.Namespace),
			cmp.Compare(a.Ref.Name, b.Ref.Name),
			cmp.Compare(a.Ref.Kind, b.Ref.Kind))
	})
}

func sortObjects[T any, P interface {
	*T
	metav1.Object
}](objects []T) {
	slices.SortStableFunc(objects, func(a, b T) int {
		return cmp.Or(
			cmp.Compare(P(&a).GetNamespace(), P(&b).GetNamespace()),
			cmp.Compare(P(&a).GetName(), P(&b).GetName()))
	})
}
