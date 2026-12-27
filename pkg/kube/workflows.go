package kube

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

// The systems that start the pods that an object describes.
const (
	ArgoWorkflows = "Argo Workflows"
	Tekton        = "Tekton"
)

// WorkflowRunner is a controller that does so.
type WorkflowRunner struct {
	System    string // ArgoWorkflows or Tekton
	Namespace string // the only one that it takes objects from; "" for every one, or if that is not known
}

// tektonImage is what the releases of Tekton call the image of the controller that starts pods: newer ones add a hash. There is no
// command.
var tektonImage = regexp.MustCompile(`(^|/)tektoncd/pipeline/(cmd/)?controller(-[0-9a-f]+)?$`)

// tektonContainer is the name of its container, also where the image is a copy with another name.
const tektonContainer = "tekton-pipelines-controller"

// workflowRunners finds them among the containers of a workload in this namespace.
func workflowRunners(containers []corev1.Container, namespace string) []WorkflowRunner {
	var found []WorkflowRunner
	for i := range containers {
		c := &containers[i]
		words := commandWords(c)
		if at := indexOfCommand(words, "workflow-controller"); at >= 0 {
			found = append(found, WorkflowRunner{System: ArgoWorkflows, Namespace: argoNamespace(words[at+1:], namespace)})
		}
		if c.Name == tektonContainer || tektonImage.MatchString(imageName(c.Image)) {
			only, _ := flagValue(words, "namespace")
			found = append(found, WorkflowRunner{System: Tekton, Namespace: known(only)})
		}
	}
	return found
}

// argoNamespace is the one that Argo Workflows is limited to. It ignores --managed-namespace without --namespaced.
func argoNamespace(args []string, own string) string {
	isLimited := false
	for _, arg := range args {
		if name, value, hasValue := strings.Cut(arg, "="); name == "--namespaced" {
			isTrue, err := strconv.ParseBool(value)
			isLimited = !hasValue || err == nil && isTrue
		}
	}
	managed, isSet := flagValue(args, "managed-namespace")
	switch {
	case !isLimited:
		return ""
	case !isSet || managed == "":
		return own
	}
	return known(managed)
}

// flagValue returns the value of a flag, the last one of several.
func flagValue(args []string, name string) (value string, isSet bool) {
	for i, arg := range args {
		flag, v, hasValue := strings.Cut(arg, "=")
		if flag != "-"+name && flag != "--"+name {
			continue
		}
		if !hasValue && i+1 < len(args) {
			v = args[i+1]
		}
		value, isSet = v, true
	}
	return value, isSet
}

// known leaves out what is no name of a namespace, such as a variable, which only the cluster can fill in.
func known(value string) string {
	if len(validation.IsDNS1123Label(value)) > 0 {
		return ""
	}
	return value
}

// addWorkflows adds those of its pods. One from before a change of the settings can still run with the old ones.
func (w *Workload) addWorkflows(ofPods []WorkflowRunner) {
	for _, r := range ofPods {
		if !slices.Contains(w.Workflows, r) {
			w.Workflows = append(w.Workflows, r)
		}
	}
}
