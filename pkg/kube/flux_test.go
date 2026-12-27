package kube

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The installer gives no command, only arguments, so the name of the image has to do.
func TestLoadFiles_KnowsTheControllersOfFlux(t *testing.T) {
	helm, kustomize := FluxController{Resource: "helmreleases"}, FluxController{Resource: "kustomizations"}
	locked, own := FluxController{Resource: "helmreleases", IsLockedDown: true}, FluxController{Resource: "helmreleases", OwnNamespaceOnly: true}
	const image = "image: ghcr.io/fluxcd/helm-controller:v1.7.3"
	for container, want := range map[string][]FluxController{
		image + ", args: [--watch-all-namespaces, --log-level=info]":                              {helm}, // the installer
		"image: ghcr.io/fluxcd/kustomize-controller:v1.10.3, args: [--watch-all-namespaces]":      {kustomize},
		"image: \"localhost:5000/helm-controller@sha256:abc\"":                                    {helm},
		"image: a, command: [helm-controller]":                                                    {helm},
		"image: a, command: [/sbin/tini, --, kustomize-controller]":                               {kustomize},
		"image: a, command: [sh, -c, \"exec helm-controller --default-service-account=default\"]": {locked},
		"image: a, command: [/bin/sh, -c], args: [\"helm-controller --log-level=info\"]":          {helm},
		"image: a, command: [kubectl, exec, deploy/a, -c, helm-controller]":                       nil,
		image + ", args: [--default-service-account=default]":                                     {locked},
		image + ", args: [--default-service-account, default]":                                    {locked},
		image + ", args: [--default-service-account=]":                                            {helm},
		image + ", args: [--default-service-account=a, --default-service-account=]":               {helm}, // the last one counts
		image + ", args: [--watch-all-namespaces=false]":                                          {own},
		image + ", args: [--watch-all-namespaces=0]":                                              {own},
		image + ", args: [--watch-all-namespaces=true]":                                           {helm},
		image + ", args: [--watch-all-namespaces, \"false\"]":                                     {helm}, // no value for a flag of this kind
		image + ", command: [sleep]":                                                              nil,
		"image: ghcr.io/fluxcd/source-controller:v1.10.3":                                         nil, // deploys nothing
		"image: rancher/helm-controller:v0.16.0, command: [helm-controller]":                      nil, // that of k3s, for its HelmCharts
		"image: docker.io/rancher/helm-controller:v0.16.0":                                        nil,
		"image: a, command: [kubectl, rollout, restart, deployment, helm-controller]":             nil,
		"image: a, command: [kubectl, exec, deployment/helm-controller, --, ls]":                  nil,
	} {
		manifest := fmt.Sprintf("{apiVersion: apps/v1, kind: Deployment, metadata: {name: a, namespace: flux-system}, spec: {template: {spec: {containers: [{name: c, %s}]}}}}", container)
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Workloads) != 1 || !slices.Equal(snap.Workloads[0].Flux, want) {
			t.Errorf("{%s}: workloads = %+v, want %+v", container, snap.Workloads, want)
		}
	}
}

// While a pod from before the lockdown runs, Flux is not locked down yet.
func TestLoadFiles_KnowsTheControllersOfFluxByTheirPods(t *testing.T) {
	const manifests = `{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: helm, namespace: flux-system}, spec: {template: {spec: {containers: [{name: c, image: fluxcd/helm-controller, args: [--default-service-account=default]}]}}}}
---
{apiVersion: v1, kind: Pod, metadata: {name: helm-0, namespace: flux-system, ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: helm, uid: a, controller: true}]}, spec: {containers: [{name: c, image: fluxcd/helm-controller}]}}
---
{apiVersion: v1, kind: Pod, metadata: {name: helm-1, namespace: flux-system, ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: helm, uid: a, controller: true}]}, spec: {containers: [{name: c, image: fluxcd/helm-controller}]}}`
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifests), "")
	if err != nil {
		t.Fatal(err)
	}
	want := []FluxController{{Resource: "helmreleases", IsLockedDown: true}, {Resource: "helmreleases"}}
	if len(snap.Workloads) != 1 || !slices.Equal(snap.Workloads[0].Flux, want) {
		t.Errorf("workloads = %+v, want one with %+v", snap.Workloads, want)
	}
}

func TestCollapse_LeavesOutTheFluxOfFinishedPods(t *testing.T) {
	cron := ObjectRef{Kind: "CronJob", Namespace: "flux-system", Name: "flux"}
	stopped, running := FluxController{Resource: "helmreleases"}, FluxController{Resource: "kustomizations"}
	got, _ := collapse([]ownedWorkload{
		{Workload: Workload{Ref: cron}},
		{Workload: Workload{Ref: ObjectRef{Kind: "Pod", Namespace: "flux-system", Name: "flux-1"}, Finished: true, Flux: []FluxController{stopped}}, owner: cron},
		{Workload: Workload{Ref: ObjectRef{Kind: "Pod", Namespace: "flux-system", Name: "flux-2"}, Flux: []FluxController{running}}, owner: cron},
	})
	if len(got) != 1 || !slices.Equal(got[0].Flux, []FluxController{running}) {
		t.Errorf("workloads = %+v, want one with the controller of the running pod", got)
	}
}
