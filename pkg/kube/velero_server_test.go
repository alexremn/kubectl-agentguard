package kube

import (
	"fmt"
	"strings"
	"testing"
)

// Every way to install Velero starts the server with the same command. Only the server runs hooks, not the node agent.
func TestLoadFiles_KnowsAVeleroServerByItsCommand(t *testing.T) {
	for container, want := range map[string]bool{
		"command: [/velero], args: [server, --uploader-type=kopia]":                 true,
		"command: [/velero, server]":                                                true,
		"command: [/usr/local/bin/velero], args: [server]":                          true,
		"command: [/velero, backup, create, nightly, --include-namespaces, server]": false,
		"command: [kubectl, rollout, status, deployment/velero, -n, server]":        false,
		"command: [sh, -c, \"ls /velero; exec /velero server\"]":                    true,
		"command: [/velero], args: [--log-level=debug, server]":                     true,
		"command: [/velero], args: [--log-level, debug, server]":                    true,
		"command: [sh, -c, \"exec /velero server --features=EnableCSI\"]":           true,
		"args: [server], image: \"example.com:5000/mirror/velero:v1@sha256:00\"":    true, // an image with an entry point of its own
		"args: [server], image: \"example.com/mirror/other:v1\"":                    false,
		"command: [/velero], args: [node-agent, server]":                            false,
		"command: [/velero]":                 false,
		"command: [/argocd], args: [server]": false,
		"command: [/velero-ui], args: [server], image: example.com/velero-ui": false,
	} {
		manifest := fmt.Sprintf(`{apiVersion: apps/v1, kind: Deployment, metadata: {name: a, namespace: velero}, spec: {template: {spec: {containers: [{name: sidecar, image: b}, {name: c, %s}]}}}}`, container)
		snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Workloads) != 1 || snap.Workloads[0].IsVelero != want {
			t.Errorf("{%s}: workloads = %+v, want IsVelero = %t", container, snap.Workloads, want)
		}
	}
}

// A pod can still run as the server when its Deployment no longer says so.
func TestLoadFiles_KnowsAVeleroServerByItsPod(t *testing.T) {
	const manifests = `{apiVersion: apps/v1, kind: Deployment, metadata: {name: velero, namespace: velero}, spec: {template: {spec: {containers: [{name: c, command: [sleep]}]}}}}
---
{apiVersion: v1, kind: Pod, metadata: {name: velero-1, namespace: velero, ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: velero, uid: a, controller: true}]}, spec: {containers: [{name: c, command: [/velero, server]}]}}`
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifests), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Workloads) != 1 || !snap.Workloads[0].IsVelero {
		t.Errorf("workloads = %+v", snap.Workloads)
	}
}
