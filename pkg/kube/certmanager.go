package kube

import (
	"cmp"
	"path"
	"slices"

	corev1 "k8s.io/api/core/v1"
)

// certManagerName is what the releases of cert-manager call the image of the controller, and its container, also where the image
// is a copy with another name. There is no command.
const certManagerName = "cert-manager-controller"

// CertManager is a controller of cert-manager, which uses the Secrets that an Issuer or a ClusterIssuer names.
type CertManager struct {
	ClusterNamespace string // the namespace of the Secrets that a ClusterIssuer names
	Namespace        string // the only one that it takes Issuers from, and then no ClusterIssuers; "" for every one, or if that is not known
}

// certManagers finds them among the containers of a workload in this namespace.
func certManagers(containers []corev1.Container, namespace string) []CertManager {
	var found []CertManager
	for i := range containers {
		c := &containers[i]
		if c.Name != certManagerName && path.Base(imageName(c.Image)) != certManagerName {
			continue
		}
		args, clusterNamespace := slices.Concat(c.Command, c.Args), "kube-system"
		if value, isSet := flagValue(args, "cluster-resource-namespace"); isSet { // if it is not known, its own is the usual one
			clusterNamespace = cmp.Or(known(expand(value, c, namespace)), namespace)
		}
		only, _ := flagValue(args, "namespace")
		found = append(found, CertManager{ClusterNamespace: clusterNamespace, Namespace: known(expand(only, c, namespace))})
	}
	return found
}

// expand fills in a value that is a variable of the container, $(NAME), if it is a text or the namespace of the pod.
func expand(value string, c *corev1.Container, namespace string) string {
	for _, env := range slices.Backward(c.Env) { // the last one of a name counts
		if value != "$("+env.Name+")" {
			continue
		}
		if from := env.ValueFrom; from != nil && from.FieldRef != nil && from.FieldRef.FieldPath == "metadata.namespace" {
			return namespace
		}
		return env.Value
	}
	return value
}

// addCertManagers adds those of its pods. One from before a change of the settings can still run with the old ones.
func (w *Workload) addCertManagers(ofPods []CertManager) {
	for _, c := range ofPods {
		if !slices.Contains(w.CertManagers, c) {
			w.CertManagers = append(w.CertManagers, c)
		}
	}
}
