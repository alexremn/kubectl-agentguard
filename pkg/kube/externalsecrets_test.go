package kube

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The Helm chart gives no command. The webhook and the cert-controller run the same image with their name as the first argument.
func TestLoadFiles_KnowsTheControllerOfExternalSecrets(t *testing.T) {
	const image = "name: c, image: \"ghcr.io/external-secrets/external-secrets:v3.0.0\""
	usual := []ExternalSecrets{{}}
	for container, want := range map[string][]ExternalSecrets{
		"name: external-secrets, image: \"ghcr.io/external-secrets/external-secrets:v3.0.0\", args: [--concurrent=1, --metrics-addr=:8080]": usual, // the chart
		image: usual,
		"name: c, image: \"localhost:5000/external-secrets@sha256:abc\"":                                                               usual,
		"name: external-secrets, image: registry.example/eso-rhel9":                                                                    usual, // a copy with another name
		"name: external-secrets, image: registry.example/eso, command: [/bin/external-secrets], args: [--concurrent=1]":                usual,
		"name: webhook, image: \"ghcr.io/external-secrets/external-secrets:v3.0.0\", args: [webhook, --port=10250]":                    nil,
		"name: cert-controller, image: \"ghcr.io/external-secrets/external-secrets:v3.0.0\", args: [certcontroller, --service-name=a]": nil,
		"name: external-secrets, image: registry.example/eso, command: [/bin/external-secrets, webhook]":                               nil,
		"name: external-secrets, image: registry.example/eso, command: [/bin/external-secrets], args: [certcontroller]":                nil,
		"name: kubernetes-external-secrets, image: \"ghcr.io/external-secrets/kubernetes-external-secrets:8.5.5\"":                     nil, // an older project
		"name: c, image: a, command: [kubectl, rollout, restart, deployment, external-secrets]":                                        nil,
		image + ", args: [--namespace=shop]":  {{Namespace: "shop"}},
		image + ", args: [--namespace, shop]": {{Namespace: "shop"}},
		image + ", args: [--namespace=$(A)], env: [{name: A, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}]": {{Namespace: "eso"}},
		image + ", args: [--namespace=$(A)]":                                                                usual, // which one is not known
		image + ", args: [--enable-cluster-store-reconciler=false]":                                         {{IgnoresClusterStores: true}},
		image + ", args: [--enable-cluster-store-reconciler=true]":                                          usual,
		image + ", args: [--enable-cluster-store-reconciler]":                                               usual,
		image + ", args: [--enable-cluster-store-reconciler=false, --enable-cluster-store-reconciler=true]": usual, // the last one counts
		image + ", args: [--enable-cluster-store-reconciler=maybe]":                                         usual,
		image + ", args: [--enable-secret-store-reconciler=false]":                                          {{SkipsStoreChecks: true}},
		image + ", args: [--enable-secret-store-reconciler=f, --namespace=shop]":                            {{SkipsStoreChecks: true, Namespace: "shop"}},
		image + ", args: [--, --namespace=shop, --enable-cluster-store-reconciler=false]":                   usual,
		image + ", args: [--enable-push-secret-reconciler=false, --controller-class=webhook]":               usual,
	} {
		manifest := fmt.Sprintf("{apiVersion: apps/v1, kind: Deployment, metadata: {name: a, namespace: eso}, spec: {template: {spec: {containers: [{%s}]}}}}", container)
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Workloads) != 1 || !slices.Equal(snap.Workloads[0].ExternalSecrets, want) {
			t.Errorf("{%s}: workloads = %+v, want %+v", container, snap.Workloads, want)
		}
	}
}

// A pod from before a change of the settings takes objects as it did before.
func TestCollapse_KeepsTheExternalSecretsOfRunningPods(t *testing.T) {
	set := ObjectRef{Kind: "StatefulSet", Namespace: "eso", Name: "eso"}
	limited, everywhere, finished := ExternalSecrets{Namespace: "shop"}, ExternalSecrets{}, ExternalSecrets{Namespace: "old"}
	pod := func(name string, isFinished bool, c ExternalSecrets) ownedWorkload {
		return ownedWorkload{Workload: Workload{Ref: ObjectRef{Kind: "Pod", Namespace: "eso", Name: name}, Finished: isFinished, ExternalSecrets: []ExternalSecrets{c}}, owner: set}
	}
	got, _ := collapse([]ownedWorkload{
		{Workload: Workload{Ref: set, ExternalSecrets: []ExternalSecrets{limited}}},
		pod("eso-0", false, limited), pod("eso-1", false, everywhere), pod("eso-2", false, everywhere), pod("eso-3", true, finished),
	})
	if len(got) != 1 || !slices.Equal(got[0].ExternalSecrets, []ExternalSecrets{limited, everywhere}) {
		t.Errorf("workloads = %+v, want one with those of the running pods, each once", got)
	}
}
