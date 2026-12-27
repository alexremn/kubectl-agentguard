package kube

import (
	"fmt"
	"strings"
	"testing"
)

// The installer, the Helm chart and the operator start the application controller with the same command.
func TestLoadFiles_KnowsTheControllerOfArgoCDByItsCommand(t *testing.T) {
	for container, want := range map[string]bool{
		"args: [/usr/local/bin/argocd-application-controller]":                                     true, // the installer
		"args: [/usr/local/bin/argocd-application-controller, --metrics-port=8082]":                true, // the Helm chart
		"command: [argocd-application-controller, --operation-processors, \"10\"]":                 true, // the operator
		"command: [sh, -c, \"exec /usr/local/bin/argocd-application-controller --redis x\"]":       true, // somebody's own
		"command: [sh, -c, \"sleep 1; /usr/local/bin/argocd-application-controller\"]":             true,
		"command: [tini, --, argocd-application-controller]":                                       true,
		"command: [sh, -c, \"exec argocd-application-controller\"]":                                true,
		"command: [kubectl, exec, statefulset/argocd-application-controller, --, argocd, version]": false,
		"args: [/usr/local/bin/argocd-applicationset-controller]":                                  false, // makes only Applications
		"args: [/usr/local/bin/argocd-server]":                                                     false,
		"command: [kubectl, rollout, restart, statefulset, argocd-application-controller]":         false,
		"image: quay.io/argoproj/argocd:v3.6.7":                                                    false,
	} {
		manifest := fmt.Sprintf("{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: a, namespace: argocd}, spec: {template: {spec: {containers: [{name: c, %s}]}}}}", container)
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Workloads) != 1 || snap.Workloads[0].IsArgoCD != want {
			t.Errorf("{%s}: workloads = %+v, want IsArgoCD %t", container, snap.Workloads, want)
		}
	}
}

// A pod can still run as the controller when its StatefulSet no longer says so.
func TestLoadFiles_KnowsTheControllerOfArgoCDByItsPod(t *testing.T) {
	const manifests = `{apiVersion: apps/v1, kind: StatefulSet, metadata: {name: argocd, namespace: argocd}, spec: {template: {spec: {containers: [{name: c, command: [sleep]}]}}}}
---
{apiVersion: v1, kind: Pod, metadata: {name: argocd-0, namespace: argocd, ownerReferences: [{apiVersion: apps/v1, kind: StatefulSet, name: argocd, uid: a, controller: true}]}, spec: {containers: [{name: c, args: [/usr/local/bin/argocd-application-controller]}]}}`
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifests), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Workloads) != 1 || !snap.Workloads[0].IsArgoCD {
		t.Errorf("workloads = %+v", snap.Workloads)
	}
}
