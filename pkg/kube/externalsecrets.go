package kube

import (
	"path"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// externalSecretsName is what the releases of External Secrets call the image, and the container of the controller, also where the
// image is a copy with another name.
const externalSecretsName = "external-secrets"

// ExternalSecrets is a controller of External Secrets, which logs in to the servers that its stores name.
type ExternalSecrets struct {
	Namespace            string // the only one that it takes SecretStores from; "" for every one, or if that is not known
	IgnoresClusterStores bool   // it takes no ClusterSecretStores
	SkipsStoreChecks     bool   // it logs in for a SecretStore only when something uses that
}

// externalSecrets finds them among the containers of a workload in this namespace.
func externalSecrets(containers []corev1.Container, namespace string) []ExternalSecrets {
	var found []ExternalSecrets
	for i := range containers {
		c := &containers[i]
		if c.Name != externalSecretsName && path.Base(imageName(c.Image)) != externalSecretsName {
			continue
		}
		args := slices.Concat(c.Command, c.Args)
		if len(c.Command) > 0 {
			args = args[1:]
		}
		if end := slices.Index(args, "--"); end >= 0 {
			args = args[:end] // what comes after it is no flag
		}
		if len(args) > 0 && (args[0] == "webhook" || args[0] == "certcontroller") {
			continue // other parts of it, from the same image
		}
		only, _ := flagValue(args, "namespace")
		found = append(found, ExternalSecrets{
			Namespace:            known(expand(only, c, namespace)),
			IgnoresClusterStores: isOff(args, "--enable-cluster-store-reconciler"),
			SkipsStoreChecks:     isOff(args, "--enable-secret-store-reconciler"),
		})
	}
	return found
}

// isOff reports whether args set a flag to false. The last one of several counts.
func isOff(args []string, flag string) bool {
	off := false
	for _, arg := range args {
		if name, value, _ := strings.Cut(arg, "="); name == flag {
			isOn, err := strconv.ParseBool(value)
			off = err == nil && !isOn
		}
	}
	return off
}

// addExternalSecrets adds those of its pods. One from before a change of the settings can still run with the old ones.
func (w *Workload) addExternalSecrets(ofPods []ExternalSecrets) {
	for _, c := range ofPods {
		if !slices.Contains(w.ExternalSecrets, c) {
			w.ExternalSecrets = append(w.ExternalSecrets, c)
		}
	}
}
