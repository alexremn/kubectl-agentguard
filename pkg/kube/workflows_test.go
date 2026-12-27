package kube

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestLoadFiles_KnowsTheControllersThatRunWorkflows(t *testing.T) {
	argo, argoOwn, argoOther := WorkflowRunner{System: ArgoWorkflows}, WorkflowRunner{System: ArgoWorkflows, Namespace: "runners"}, WorkflowRunner{System: ArgoWorkflows, Namespace: "data"}
	tekton, tektonOther := WorkflowRunner{System: Tekton}, WorkflowRunner{System: Tekton, Namespace: "ci"}
	const (
		argoImage   = "name: c, image: quay.io/argoproj/workflow-controller:v4.1.8"
		tektonImage = "name: c, image: \"ghcr.io/tektoncd/pipeline/controller-10a3e32792f33651396d02b6855a6e36:v1.20.0@sha256:abc\""
	)
	for container, want := range map[string][]WorkflowRunner{
		argoImage + ", command: [workflow-controller], args: []": {argo}, // the installer
		argoImage: {argo},
		"name: c, image: a, command: [/bin/workflow-controller]":                                                      {argo},
		"name: c, image: a, command: [sh, -c, \"exec workflow-controller --namespaced\"]":                             {argoOwn},
		argoImage + ", args: [--configmap, a, --namespaced]":                                                          {argoOwn},
		argoImage + ", args: [--namespaced=true]":                                                                     {argoOwn},
		argoImage + ", args: [--namespaced=false, --managed-namespace, data]":                                         {argo},
		argoImage + ", args: [--namespaced, --managed-namespace, data]":                                               {argoOther},
		argoImage + ", args: [--managed-namespace=data, --namespaced]":                                                {argoOther},
		argoImage + ", args: [--managed-namespace, data]":                                                             {argo}, // Argo ignores it without the other one
		argoImage + ", args: [--namespaced, --managed-namespace=$(TARGET)]":                                           {argo}, // which one is not known
		argoImage + ", args: [--namespaced, --managed-namespace=a, --managed-namespace=data]":                         {argoOther},
		argoImage + ", args: [--namespaced, --managed-namespace=]":                                                    {argoOwn},
		"name: c, image: a, command: [sh, -c, \"exec workflow-controller --namespaced --managed-namespace=$TARGET\"]": {argo},
		argoImage + ", args: [--namespaced, '--managed-namespace=\"data\"']":                                          {argo},
		argoImage + ", args: [--namespaced, --managed-namespace, '*']":                                                {argo},
		"name: argo-server, image: quay.io/argoproj/argocli:v4.1.8, args: [server]":                                   nil,
		"name: c, image: a, command: [kubectl, rollout, restart, deployment, workflow-controller]":                    nil,
		tektonImage + ", args: [-entrypoint-image, a, -nop-image, b]":                                                 {tekton}, // the installer
		tektonImage + ", args: [-namespace, ci]":                                                                      {tektonOther},
		tektonImage + ", args: [--namespace=ci]":                                                                      {tektonOther},
		tektonImage + ", args: [-namespace=]":                                                                         {tekton},
		tektonImage + ", args: [-namespace=$(TARGET)]":                                                                {tekton},
		tektonImage + ", args: ['-namespace=${NS};']":                                                                 {tekton},
		"name: c, image: \"gcr.io/tekton-releases/github.com/tektoncd/pipeline/cmd/controller:v0.50.0\"":              {tekton}, // older ones
		"name: tekton-pipelines-controller, image: registry.example/pipelines-controller-rhel9":                       {tekton}, // a copy with another name
		"name: c, image: \"ghcr.io/tektoncd/pipeline/events-a9042f7efb0cbade2a868a1ee5ddd52c:v1.20.0\"":               nil,
		"name: c, image: \"ghcr.io/tektoncd/triggers/controller-f656ca31de179ab913fa76abc255c315:v0.36.0\"":           nil,
		"name: tekton-triggers-controller, image: a":                                                                  nil,
	} {
		manifest := fmt.Sprintf("{apiVersion: apps/v1, kind: Deployment, metadata: {name: a, namespace: runners}, spec: {template: {spec: {containers: [{%s}]}}}}", container)
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Workloads) != 1 || !slices.Equal(snap.Workloads[0].Workflows, want) {
			t.Errorf("{%s}: workloads = %+v, want %+v", container, snap.Workloads, want)
		}
	}
}

// A pod from before a change of the settings takes objects as it did before.
func TestCollapse_KeepsTheWorkflowRunnersOfRunningPods(t *testing.T) {
	set := ObjectRef{Kind: "StatefulSet", Namespace: "argo", Name: "argo"}
	own, everywhere, finished := WorkflowRunner{System: ArgoWorkflows, Namespace: "argo"}, WorkflowRunner{System: ArgoWorkflows}, WorkflowRunner{System: Tekton}
	pod := func(name string, isFinished bool, runner WorkflowRunner) ownedWorkload {
		return ownedWorkload{Workload: Workload{Ref: ObjectRef{Kind: "Pod", Namespace: "argo", Name: name}, Finished: isFinished, Workflows: []WorkflowRunner{runner}}, owner: set}
	}
	got, _ := collapse([]ownedWorkload{
		{Workload: Workload{Ref: set, Workflows: []WorkflowRunner{own}}},
		pod("argo-0", false, own), pod("argo-1", false, everywhere), pod("argo-2", false, everywhere), pod("argo-3", true, finished),
	})
	if len(got) != 1 || !slices.Equal(got[0].Workflows, []WorkflowRunner{own, everywhere}) {
		t.Errorf("workloads = %+v, want one with those of the running pods, each once", got)
	}
}
