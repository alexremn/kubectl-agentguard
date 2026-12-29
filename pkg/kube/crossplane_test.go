package kube

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The Helm chart gives no command. Its init containers and the RBAC manager run the same image with other arguments.
func TestLoadFiles_KnowsThePartsOfCrossplane(t *testing.T) {
	const image = "name: crossplane, image: \"xpkg.crossplane.io/crossplane/crossplane:v2.5.0\""
	const ofPod = "env: [{name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}]"
	core := []CrossplanePart{{Is: CrossplaneCore, Packages: "xp"}}
	in := func(namespace string) []CrossplanePart {
		return []CrossplanePart{{Is: CrossplaneCore, Packages: namespace}}
	}
	withOperations := []CrossplanePart{{Is: CrossplaneCore, Packages: "xp", RunsOperations: true}}
	rbac, kubernetes, helm := []CrossplanePart{{Is: CrossplaneRBACManager}}, []CrossplanePart{{Is: CrossplaneKubernetes}}, []CrossplanePart{{Is: CrossplaneHelm}}
	const provider = "name: package-runtime, image: "
	for container, want := range map[string][]CrossplanePart{
		image + ", args: [core, start], " + ofPod:                                                  core, // the chart
		image + ", args: [core, init, --provider, core]":                                           nil,
		image + ", args: [rbac, start, --provider-clusterrole=a]":                                  rbac,
		image + ", args: [rbac, init]":                                                             nil,
		image:                                                                                      nil, // it does nothing without arguments
		"name: c, image: registry.example/xp, args: [core, start]":                                 core,
		"name: c, image: a, command: [crossplane], args: [core, start]":                            core,
		"name: c, image: a, command: [/usr/local/bin/crossplane, core, start]":                     core,
		"name: c, image: a, command: [sh, -c, \"exec crossplane core start --leader-election\"]":   core,
		"name: c, image: a, command: [echo, crossplane], args: [is, core, start]":                  nil,
		"name: c, image: a, command: [kubectl, get, core, start]":                                  nil,
		image + ", args: [--debug, core, start]":                                                   core,
		"name: c, image: a, command: [crossplane, -d], args: [core, start]":                        core,
		image + ", args: [--profile, \"localhost:6060\", core, start]":                             nil, // a flag with a value of its own
		image + ", args: [core, start, --enable-operations]":                                       withOperations,
		image + ", args: [core, start, --enable-operations=true]":                                  withOperations,
		image + ", args: [core, start, --enable-operations=false]":                                 core,
		image + ", args: [core, start, --namespace=runs]":                                          in("runs"),
		image + ", args: [core, start, --namespace, runs], " + ofPod:                               in("runs"),
		image + ", args: [core, start, -n, runs]":                                                  in("runs"),
		image + ", args: [core, start], env: [{name: POD_NAMESPACE, value: runs}]":                 in("runs"),
		image + ", args: [core, start, --namespace=$(A)]":                                          core, // which one is not known
		image + ", args: [core, start, --package-runtime=External]":                                in(""),
		image + ", args: [core, start], env: [{name: PACKAGE_RUNTIME, value: External}]":           in(""),
		image + ", args: [core, start, --package-runtime=Deployment]":                              core,
		image + ", args: [core, start, --package-runtime=External=Provider;Deployment=Function]":   core,
		provider + "\"xpkg.crossplane.io/crossplane-contrib/provider-kubernetes:v1.5.0\"":          kubernetes,
		provider + "\"localhost:5000/provider-helm@sha256:abc\"":                                   helm,
		provider + "\"xpkg.crossplane.io/crossplane-contrib/function-patch-and-transform:v0.9.0\"": nil,
		provider + "\"xpkg.upbound.io/upbound/provider-aws-s3:v2.0.0\"":                            nil,
	} {
		manifest := fmt.Sprintf("{apiVersion: apps/v1, kind: Deployment, metadata: {name: a, namespace: xp}, spec: {template: {spec: {containers: [{%s}]}}}}", container)
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Workloads) != 1 || !slices.Equal(snap.Workloads[0].Crossplane, want) {
			t.Errorf("{%s}: workloads = %+v, want %+v", container, snap.Workloads, want)
		}
	}
}

// A mirror can give the image another name. Crossplane puts the name of the Provider on its pods.
func TestLoadFiles_KnowsAProviderOfCrossplaneByItsLabel(t *testing.T) {
	for label, want := range map[string][]CrossplanePart{
		"pkg.crossplane.io/provider: provider-kubernetes":                    {{Is: CrossplaneKubernetes}},
		"pkg.crossplane.io/provider: crossplane-contrib-provider-helm":       {{Is: CrossplaneHelm}}, // as a dependency
		"pkg.crossplane.io/provider: provider-aws":                           nil,
		"app: provider-kubernetes":                                           nil,
		"pkg.crossplane.io/provider: provider-kubernetes, sidecar: \"true\"": {{Is: CrossplaneKubernetes}}, // once, also with a second container
	} {
		extra := ""
		if strings.Contains(label, "sidecar") {
			extra = ", {name: proxy, image: registry.example/proxy}"
		}
		manifest := fmt.Sprintf("{apiVersion: apps/v1, kind: Deployment, metadata: {name: a, namespace: xp}, spec: {template: {metadata: {labels: {%s}}, spec: {containers: [{name: package-runtime, image: registry.example/mirror/a}%s]}}}}", label, extra)
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Workloads) != 1 || !slices.Equal(snap.Workloads[0].Crossplane, want) {
			t.Errorf("{%s}: workloads = %+v, want %+v", label, snap.Workloads, want)
		}
	}
}

// A pod from before a change of the settings does what it did before.
func TestCollapse_KeepsThePartsOfCrossplaneOfRunningPods(t *testing.T) {
	set := ObjectRef{Kind: "StatefulSet", Namespace: "xp", Name: "xp"}
	usual, operating, finished := CrossplanePart{Is: CrossplaneCore, Packages: "xp"}, CrossplanePart{Is: CrossplaneCore, Packages: "xp", RunsOperations: true}, CrossplanePart{Is: CrossplaneCore, Packages: "old"}
	pod := func(name string, isFinished bool, p CrossplanePart) ownedWorkload {
		return ownedWorkload{Workload: Workload{Ref: ObjectRef{Kind: "Pod", Namespace: "xp", Name: name}, Finished: isFinished, Crossplane: []CrossplanePart{p}}, owner: set}
	}
	got, _ := collapse([]ownedWorkload{
		{Workload: Workload{Ref: set, Crossplane: []CrossplanePart{usual}}},
		pod("xp-0", false, usual), pod("xp-1", false, operating), pod("xp-2", false, operating), pod("xp-3", true, finished),
	})
	if len(got) != 1 || !slices.Equal(got[0].Crossplane, []CrossplanePart{usual, operating}) {
		t.Errorf("workloads = %+v, want one with those of the running pods, each once", got)
	}
}

// The label is on every container of the pod, so only the one that Crossplane names counts.
func TestLoadFiles_KnowsNoProviderOfCrossplaneInAnotherContainer(t *testing.T) {
	const manifest = "{apiVersion: apps/v1, kind: Deployment, metadata: {name: a, namespace: xp}, spec: {template: {metadata: {labels: {pkg.crossplane.io/provider: provider-kubernetes}}, spec: {containers: [{name: proxy, image: registry.example/proxy}]}}}}"
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Workloads) != 1 || len(snap.Workloads[0].Crossplane) != 0 {
		t.Errorf("workloads = %+v, want one without a part of Crossplane", snap.Workloads)
	}
}
