package kube

import (
	"path"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// FluxController is a controller of Flux that deploys what its objects name.
type FluxController struct {
	Resource string // the type of its objects: helmreleases or kustomizations

	// IsLockedDown says that it deploys only as a ServiceAccount from the namespace of the object, and never as itself.
	IsLockedDown bool

	OwnNamespaceOnly bool // it takes no objects from other namespaces
}

// fluxControllers finds them by their command, or by the name of the image: the installer of Flux gives only arguments.
func fluxControllers(containers []corev1.Container) []FluxController {
	var found []FluxController
	for i := range containers {
		image, words := imageName(containers[i].Image), commandWords(&containers[i])
		if strings.HasSuffix("/"+image, "/rancher/helm-controller") {
			continue // that of k3s, which has the same name and takes other objects
		}
		if at := indexOfCommand(words, "helm-controller"); at >= 0 {
			found = append(found, newFluxController("helmreleases", words[at+1:]))
		}
		if at := indexOfCommand(words, "kustomize-controller"); at >= 0 {
			found = append(found, newFluxController("kustomizations", words[at+1:]))
		}
	}
	return found
}

func newFluxController(resource string, args []string) FluxController {
	c := FluxController{Resource: resource}
	for i, arg := range args { // the last one of several counts
		name, value, hasValue := strings.Cut(arg, "=")
		switch name {
		case "--default-service-account":
			if !hasValue && i+1 < len(args) {
				value = args[i+1]
			}
			c.IsLockedDown = value != ""
		case "--watch-all-namespaces":
			isAll, err := strconv.ParseBool(value)
			c.OwnNamespaceOnly = err == nil && !isAll
		}
	}
	return c
}

// addFlux adds those of its pods. One from before a change of the settings can still run with the old ones.
func (w *Workload) addFlux(ofPods []FluxController) {
	for _, c := range ofPods {
		if !slices.Contains(w.Flux, c) {
			w.Flux = append(w.Flux, c)
		}
	}
}

// imageName is an image without its tag and digest.
func imageName(image string) string {
	image, _, _ = strings.Cut(image, "@")
	name, _, _ := strings.Cut(path.Base(image), ":")
	return path.Join(path.Dir(image), name)
}

// commandWords are the words of the command and its arguments. Without a command it is the one of the image, which is taken to
// have the same name.
func commandWords(c *corev1.Container) []string {
	command := c.Command
	if len(command) == 0 {
		command = []string{path.Base(imageName(c.Image))}
	}
	return strings.Fields(strings.Join(slices.Concat(command, c.Args), " "))
}

// indexOfCommand returns where words run the program name, and not only mention it, or -1.
func indexOfCommand(words []string, name string) int {
	for i, word := range words {
		isCommand := i == 0 || words[i-1] == "--" || words[i-1] == "exec" ||
			words[i-1] == "-c" && i > 1 && strings.HasSuffix(words[i-2], "sh") // for others, -c is the name of a container
		if isCommand && word == name || path.IsAbs(word) && path.Base(word) == name {
			return i
		}
	}
	return -1
}
