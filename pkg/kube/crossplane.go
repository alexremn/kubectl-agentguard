package kube

import (
	"path"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// The parts of Crossplane that act for whoever writes its objects.
const (
	CrossplaneCore        = "core"         // it applies Compositions, and runs packages
	CrossplaneRBACManager = "RBAC manager" // it gives permissions to the packages
	CrossplaneKubernetes  = "provider-kubernetes"
	CrossplaneHelm        = "provider-helm"
)

// The labels that Crossplane puts on the pods of a package.
const (
	CrossplaneProviderLabel = "pkg.crossplane.io/provider"
	CrossplaneFunctionLabel = "pkg.crossplane.io/function"
	CrossplaneRevisionLabel = "pkg.crossplane.io/revision"
)

// CrossplanePart is a part of Crossplane that runs.
type CrossplanePart struct {
	Is             string // one of the parts above
	Packages       string // where the core runs packages; "" if somebody else has to run them
	RunsOperations bool   // the core takes Operations, which is off by default
}

// crossplaneParts finds them among the containers of a workload with these labels in this namespace.
func crossplaneParts(containers []corev1.Container, labels map[string]string, namespace string) []CrossplanePart {
	var found []CrossplanePart
	for i := range containers {
		c := &containers[i]
		switch {
		case startsCrossplane(c, "core"):
			found = append(found, crossplaneCore(c, namespace))
		case startsCrossplane(c, "rbac"):
			found = append(found, CrossplanePart{Is: CrossplaneRBACManager})
		default:
			for _, provider := range []string{CrossplaneKubernetes, CrossplaneHelm} {
				// The name of a Provider that came as a dependency starts with the one of its organisation.
				isNamed := c.Name == "package-runtime" && strings.HasSuffix("-"+labels[CrossplaneProviderLabel], "-"+provider)
				if isNamed || path.Base(imageName(c.Image)) == provider {
					found = append(found, CrossplanePart{Is: provider})
				}
			}
		}
	}
	return found
}

// startsCrossplane reports whether a container starts this part. The image has a command of its own, so the chart gives only the
// arguments. Flags can come before the part, but not one with a value of its own.
func startsCrossplane(c *corev1.Container, part string) bool {
	words := strings.Fields(strings.Join(slices.Concat(c.Command, c.Args), " "))
	before := "crossplane" // the last word that is no flag
	for i := range len(words) - 1 {
		if words[i] == part && words[i+1] == "start" && path.Base(before) == "crossplane" {
			return true
		}
		if !strings.HasPrefix(words[i], "-") {
			before = words[i]
		}
	}
	return false
}

func crossplaneCore(c *corev1.Container, namespace string) CrossplanePart {
	args := slices.Concat(c.Command, c.Args)
	setting := func(variable string, flags ...string) string {
		value := "$(" + variable + ")"
		for _, flag := range flags {
			if v, isSet := flagValue(args, flag); isSet {
				value = v
			}
		}
		return expand(value, c, namespace)
	}
	_, isOperating := flagValue(args, "enable-operations")
	core := CrossplanePart{Is: CrossplaneCore, Packages: namespace, RunsOperations: isOperating && !isOff(args, "--enable-operations")}
	if other := known(setting("POD_NAMESPACE", "n", "namespace")); other != "" {
		core.Packages = other
	}
	if setting("PACKAGE_RUNTIME", "package-runtime") == "External" {
		core.Packages = ""
	}
	return core
}

// addCrossplane adds those of its pods. One from before a change of the settings can still run with the old ones.
func (w *Workload) addCrossplane(ofPods []CrossplanePart) {
	for _, p := range ofPods {
		if !slices.Contains(w.Crossplane, p) {
			w.Crossplane = append(w.Crossplane, p)
		}
	}
}
