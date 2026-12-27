package kube

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The installer gives no command, only arguments, and takes the namespace from the pod.
func TestLoadFiles_KnowsTheControllerOfCertManager(t *testing.T) {
	const (
		image   = "name: c, image: \"quay.io/jetstack/cert-manager-controller:v1.22.0\""
		ownName = ", env: [{name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}]"
	)
	own, system := CertManager{ClusterNamespace: "certs"}, CertManager{ClusterNamespace: "kube-system"}
	for container, want := range map[string][]CertManager{
		image + ", args: [--v=2, --cluster-resource-namespace=$(POD_NAMESPACE)]" + ownName: {own}, // the installer
		image: {system}, // what cert-manager takes by default
		image + ", args: [--cluster-resource-namespace=vault]":                                                                     {{ClusterNamespace: "vault"}},
		image + ", args: [--cluster-resource-namespace, vault]":                                                                    {{ClusterNamespace: "vault"}},
		image + ", args: [--cluster-resource-namespace=a, --cluster-resource-namespace=vault]":                                     {{ClusterNamespace: "vault"}},
		image + ", args: [--cluster-resource-namespace=$(TARGET)], env: [{name: TARGET, value: vault}]":                            {{ClusterNamespace: "vault"}},
		image + ", args: [--namespace=$(A)], env: [{name: A, value: a}, {name: A, value: shop}]":                                   {{ClusterNamespace: "kube-system", Namespace: "shop"}}, // the last one counts
		image + ", args: [--cluster-resource-namespace=$(TARGET)]":                                                                 {own},                                                  // which one is not known
		image + ", args: [--cluster-resource-namespace=$(A)], env: [{name: A, valueFrom: {fieldRef: {fieldPath: metadata.name}}}]": {own},
		image + ", args: [--namespace=shop]":                                                                                       {{ClusterNamespace: "kube-system", Namespace: "shop"}},
		image + ", args: [--namespace=$(POD_NAMESPACE)]" + ownName:                                                                 {{ClusterNamespace: "kube-system", Namespace: "certs"}},
		image + ", args: [--namespace=$(TARGET)]":                                                                                  {system},
		image + ", args: [--namespace=$(A)], env: [{name: A, valueFrom: {fieldRef: {fieldPath: metadata.name}}}]":                  {system},
		image + ", args: [\"--acme-http01-solver-image=a --namespace=shop\"]":                                                      {system}, // one argument, whatever is in it
		image + ", args: [--namespace=]":                                                                                           {system},
		image + ", args: [--leader-election-namespace=shop]":                                                                       {system},
		"name: c, image: \"localhost:5000/cert-manager-controller@sha256:abc\"":                                                    {system},
		"name: cert-manager-controller, image: registry.example/jetstack-cert-manager-rhel9":                                       {system}, // a copy with another name
		"name: cert-manager-webhook, image: \"quay.io/jetstack/cert-manager-webhook:v1.22.0\"":                                     nil,
		"name: cert-manager-cainjector, image: \"quay.io/jetstack/cert-manager-cainjector:v1.22.0\"":                               nil,
		"name: c, image: a, command: [kubectl, rollout, restart, deployment, cert-manager-controller]":                             nil,
	} {
		manifest := fmt.Sprintf("{apiVersion: apps/v1, kind: Deployment, metadata: {name: a, namespace: certs}, spec: {template: {spec: {containers: [{%s}]}}}}", container)
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Workloads) != 1 || !slices.Equal(snap.Workloads[0].CertManagers, want) {
			t.Errorf("{%s}: workloads = %+v, want %+v", container, snap.Workloads, want)
		}
	}
}

// A pod from before a change of the settings takes objects as it did before.
func TestCollapse_KeepsTheCertManagersOfRunningPods(t *testing.T) {
	set := ObjectRef{Kind: "StatefulSet", Namespace: "certs", Name: "cm"}
	limited, everywhere, finished := CertManager{Namespace: "shop"}, CertManager{ClusterNamespace: "certs"}, CertManager{ClusterNamespace: "old"}
	pod := func(name string, isFinished bool, c CertManager) ownedWorkload {
		return ownedWorkload{Workload: Workload{Ref: ObjectRef{Kind: "Pod", Namespace: "certs", Name: name}, Finished: isFinished, CertManagers: []CertManager{c}}, owner: set}
	}
	got, _ := collapse([]ownedWorkload{
		{Workload: Workload{Ref: set, CertManagers: []CertManager{limited}}},
		pod("cm-0", false, limited), pod("cm-1", false, everywhere), pod("cm-2", false, everywhere), pod("cm-3", true, finished),
	})
	if len(got) != 1 || !slices.Equal(got[0].CertManagers, []CertManager{limited, everywhere}) {
		t.Errorf("workloads = %+v, want one with those of the running pods, each once", got)
	}
}
