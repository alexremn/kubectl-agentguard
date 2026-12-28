package kube

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestLoadFiles_SaysWhyAPodHasAccessToItsNode(t *testing.T) {
	const (
		privileged = `containers: [{name: c, securityContext: {privileged: true}}]`
		mounts     = `containers: [{name: c, volumeMounts: [{name: v, mountPath: /host}]}]`
	)
	hostPath := func(path string) string { return mounts + "\n  volumes: [{name: v, hostPath: {path: " + path + "}}]" }
	for name, tt := range map[string]struct{ spec, want string }{
		"nothing":                          {`containers: [{name: c}]`, ""},
		"privileged":                       {privileged, "container c is privileged"},
		"privileged is false":              {`containers: [{name: c, securityContext: {privileged: false}}]`, ""},
		"an init container that is over":   {`initContainers: [{name: i, securityContext: {privileged: true}}]`, ""},
		"an init container that keeps on":  {`initContainers: [{name: i, restartPolicy: Always, securityContext: {privileged: true}}]`, "container i is privileged"},
		"the root of the node":             {hostPath("/"), "container c mounts / of the node"},
		"with a detour":                    {hostPath("/var/../var/lib/"), "container c mounts /var/lib of the node"},
		"the directory of the kubelet":     {hostPath("/var/lib/kubelet"), "container c mounts /var/lib/kubelet of the node"},
		"a socket of the container engine": {hostPath("/run/containerd/containerd.sock"), "container c mounts /run/containerd/containerd.sock of the node"},
		"the directory of that socket":     {hostPath("/var/run"), "container c mounts /var/run of the node"},
		"the logs of the node":             {hostPath("/var/log"), ""},
		"a name that only starts the same": {hostPath("/var/lib/kube"), ""},
		"a volume that nobody mounts":      {"containers: [{name: c}]\n  volumes: [{name: v, hostPath: {path: /}}]", ""},
		"as another user in root's group":  {"securityContext: {runAsUser: 1000, runAsNonRoot: true}\n  " + hostPath("/"), "container c mounts / of the node"},
		"as another user and group":        {"securityContext: {runAsUser: 65534, runAsGroup: 65534}\n  " + hostPath("/"), ""},
		"with root's group as a second":    {"securityContext: {runAsUser: 1000, runAsGroup: 1000, supplementalGroups: [0]}\n  " + hostPath("/"), "container c mounts / of the node"},
		"a harmless part of the root":      {"containers: [{name: c, volumeMounts: [{name: v, mountPath: /h, subPath: etc/ssl}]}]\n  volumes: [{name: v, hostPath: {path: /}}]", ""},
		"a part shows no volumes below it": {"containers: [{name: c, volumeMounts: [{name: v, mountPath: /h, subPath: lib/kubelet}]}]\n  volumes: [{name: v, hostPath: {path: /var}}]", ""},
		"a part that the pod computes":     {"containers: [{name: c, volumeMounts: [{name: v, mountPath: /h, subPathExpr: $(X)}]}]\n  volumes: [{name: v, hostPath: {path: /run}}]", ""},
		"the socket of Docker":             {hostPath("/run/docker.sock"), "container c mounts /run/docker.sock of the node"},
		"which has a group of its own":     {"securityContext: {runAsUser: 1000}\n  " + hostPath("/run/docker.sock"), ""},
		"but it shows a socket":            {"containers: [{name: c, volumeMounts: [{name: v, mountPath: /h, subPath: containerd}]}]\n  volumes: [{name: v, hostPath: {path: /run}}]", "container c mounts /run/containerd of the node"},
		"privileged but not root":          {"securityContext: {runAsUser: 1000}\n  " + privileged, ""},
		"the processes as files":           {hostPath("/proc"), "container c mounts /proc of the node"},
		"the processes as another user":    {"securityContext: {runAsUser: 1000}\n  " + hostPath("/proc"), ""},
		"the container says root again":    {"securityContext: {runAsNonRoot: true}\n  containers: [{name: c, securityContext: {runAsNonRoot: false, runAsUser: 0}, volumeMounts: [{name: v, mountPath: /h}]}]\n  volumes: [{name: v, hostPath: {path: /}}]", "container c mounts / of the node"},
		"the processes of the node":        {"hostPID: true\n  containers: [{name: c}]", "container c sees the processes of the node as root"},
		"as somebody else":                 {"hostPID: true\n  securityContext: {runAsUser: 1000}\n  containers: [{name: c}]", ""},
		"without capabilities":             {"hostPID: true\n  containers: [{name: c, securityContext: {capabilities: {drop: [ALL]}}}]", ""},
		"but the one to trace them":        {"hostPID: true\n  containers: [{name: c, securityContext: {capabilities: {drop: [ALL], add: [SYS_PTRACE]}}}]", "container c sees the processes of the node as root"},
		"the capability without them":      {"containers: [{name: c, securityContext: {capabilities: {add: [SYS_PTRACE]}}}]", ""},
	} {
		t.Run(name, func(t *testing.T) {
			snap := mustLoad(t, "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  "+tt.spec+"\n")
			if got := snap.Workloads[0].HostAccess; got != tt.want {
				t.Errorf("HostAccess = %q, want %q", got, tt.want)
			}
		})
	}
}

func mustLoad(t *testing.T, manifest string) *Snapshot {
	t.Helper()
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestCollapse_KeepsTheHostAccessOfADroppedPodOnItsOwner(t *testing.T) {
	const owner = `
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: ds, namespace: a}
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: a, ownerReferences: [{apiVersion: apps/v1, kind: DaemonSet, name: ds, uid: u, controller: true}]}
spec: {containers: [{name: injected, securityContext: {privileged: true}}]}
`
	snap := mustLoad(t, owner)
	if len(snap.Workloads) != 1 || snap.Workloads[0].HostAccess != "container injected is privileged" {
		t.Errorf("Workloads = %+v, want the DaemonSet with the access of its pod", snap.Workloads)
	}
}

func TestLoadFiles_ReadsWhatPodSecurityForbids(t *testing.T) {
	const pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"
	namespace := func(name, labels string) string {
		return "---\napiVersion: v1\nkind: Namespace\nmetadata: {name: " + name + ", labels: {" + labels + "}}\n"
	}
	const enforce = "pod-security.kubernetes.io/enforce: "
	manifest := pod + namespace("none", "") + namespace("open", enforce+"privileged") + namespace("base", enforce+"baseline") +
		namespace("strict", enforce+"restricted") + namespace("typo", enforce+"basline") + namespace("warns", "pod-security.kubernetes.io/warn: baseline") +
		namespace("twice", enforce+"baseline") + namespace("twice", "") + namespace("odd", enforce+"true") +
		namespace("blank", enforce+`""`) + "---\napiVersion: v1\nkind: Namespace\nmetadata: {name: case, Labels: {" + enforce + "baseline}}\n" +
		"---\napiVersion: v1\nkind: Namespace\nmetadata: {generateName: x-}\n"

	snap := mustLoad(t, manifest)

	want := map[string]bool{"none": false, "open": false, "base": true, "strict": true, "typo": true, "warns": false, "twice": false, "blank": true, "case": false}
	if !maps.Equal(snap.ForbidsHostAccess, want) { // what does not decode is not known
		t.Errorf("ForbidsHostAccess = %v, want %v", snap.ForbidsHostAccess, want)
	}
	if len(snap.Warnings) != 1 || len(snap.Sources) != 1 {
		t.Errorf("Warnings = %q, Sources = %v; want those of the pod alone", snap.Warnings, snap.Sources)
	}
}

func TestLoadFiles_ANamespaceAloneIsNothingToAudit(t *testing.T) {
	_, err := LoadFiles([]string{"-"}, strings.NewReader("apiVersion: v1\nkind: Namespace\nmetadata: {name: a}\n"), "")
	wantError(t, err, "no RBAC or workload objects found")
}

func TestLoadLive_ReadsPodSecurityOnlyWhenAsked(t *testing.T) {
	client := func() *fake.Clientset {
		return fake.NewClientset(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "open"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "base", Labels: map[string]string{"pod-security.kubernetes.io/enforce": "baseline"}}})
	}

	snap, err := LoadLive(context.Background(), client(), LiveOptions{PodSecurity: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"open": false, "base": true}; !maps.Equal(snap.ForbidsHostAccess, want) || !snap.NamespacesListed {
		t.Errorf("ForbidsHostAccess = %v, listed %t, want %v, listed", snap.ForbidsHostAccess, snap.NamespacesListed, want)
	}

	after, both, err := snap.With([]string{"-"}, strings.NewReader("{apiVersion: v1, kind: Namespace, metadata: {name: new}}"), "")
	if err != nil || !after.NamespacesListed || !both.NamespacesListed {
		t.Errorf("with a change: listed %t and %t, error = %v", after.NamespacesListed, both.NamespacesListed, err)
	}

	c := client()
	fail(c, "namespaces", errors.New("namespaces must not be listed"))
	if snap, err = LoadLive(context.Background(), c, LiveOptions{}); err != nil || snap.ForbidsHostAccess != nil {
		t.Errorf("ForbidsHostAccess = %v, error = %v; want neither", snap.ForbidsHostAccess, err)
	}
}

func TestLoadLive_WarnsWhenNamespacesAreForbidden(t *testing.T) {
	client := cluster()
	fail(client, "namespaces", status(metav1.StatusReasonForbidden))

	snap, err := LoadLive(context.Background(), client, LiveOptions{PodSecurity: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"cannot list namespaces: it is not known where Pod Security forbids privileged pods"}
	if !slices.Equal(snap.Warnings, want) || snap.ForbidsHostAccess != nil {
		t.Errorf("Warnings = %q, ForbidsHostAccess = %v; want %q and nil", snap.Warnings, snap.ForbidsHostAccess, want)
	}
	// A change says nothing about the other namespaces.
	after, both, err := snap.With([]string{"-"}, strings.NewReader("{apiVersion: v1, kind: Namespace, metadata: {name: new}}"), "")
	if err != nil || after.NamespacesListed || both.NamespacesListed {
		t.Errorf("with a namespace of a change: listed %t and %t, error = %v", after.NamespacesListed, both.NamespacesListed, err)
	}
}
