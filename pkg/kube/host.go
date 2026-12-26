package kube

import (
	"path"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utiljson "k8s.io/apimachinery/pkg/util/json"
)

const enforceLabel = "pod-security.kubernetes.io/enforce"

// addNamespace notes whether Pod Security refuses pods with access to their node in a namespace. The levels baseline and
// restricted do, and the API server takes one that it does not know for restricted. If the files define a namespace
// twice, one definition that lets them in is enough.
func (s *Snapshot) addNamespace(name string, labels map[string]string) {
	if s.ForbidsHostAccess == nil {
		s.ForbidsHostAccess = map[string]bool{}
	}
	level, isSet := labels[enforceLabel]
	forbids, isKnown := s.ForbidsHostAccess[name]
	s.ForbidsHostAccess[name] = isSet && level != "privileged" && (forbids || !isKnown)
}

// addNamespaceManifest is for files. One that does not decode is not an error: the namespace is then not known, and only
// the paths need it.
func (s *Snapshot) addNamespaceManifest(raw []byte) {
	var namespace metav1.PartialObjectMetadata
	if utiljson.Unmarshal(raw, &namespace) == nil && namespace.Name != "" {
		s.addNamespace(namespace.Name, namespace.Labels)
	}
}

// podVolumes has the tokens of the pods of a node. Each is a mount of its own.
const podVolumes = "/var/lib/kubelet/pods"

// engineSockets start and enter containers. The group of root can use them, except those of Docker.
var engineSockets = []string{
	"/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock", "/run/k3s/containerd/containerd.sock",
	"/run/crio/crio.sock", "/var/run/crio/crio.sock",
	"/run/docker.sock", "/var/run/docker.sock",
}

// hostAccess says why a pod can read the tokens of the other pods on its node, or returns "". It knows the usual ways, not
// every one: a hostPath volume can also be a way in by what is written there. A user namespace (hostUsers: false) is no
// obstacle, because the volumes are mapped into it.
func hostAccess(spec *corev1.PodSpec) string {
	hostPaths := map[string]string{} // by volume
	for i := range spec.Volumes {
		if v := &spec.Volumes[i]; v.HostPath != nil {
			hostPaths[v.Name] = v.HostPath.Path
		}
	}
	running := runningContainers(spec)
	for i := range running {
		c := &running[i]
		isRoot := mayBeRoot(spec, c)
		if isRoot && c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
			return "container " + c.Name + " is privileged"
		}
		for _, mount := range c.VolumeMounts {
			hostPath, isHostPath := hostPaths[mount.Name]
			if !isHostPath || mount.SubPathExpr != "" { // which part that is shows only when it runs
				continue
			}
			hostPath = path.Join("/", hostPath, mount.SubPath)
			hasSocket := slices.ContainsFunc(engineSockets, func(socket string) bool {
				return isWithin(socket, hostPath) && (isRoot || !strings.HasSuffix(socket, "/docker.sock"))
			})
			hasTokens := isWithin(podVolumes, hostPath) && mount.SubPath == "" // a subPath comes without the mounts below it
			if (hasSocket || hasTokens) && (isRoot || mayBeInRootGroup(spec, c)) || hostPath == "/proc" && isRoot && canTrace(c) {
				return "container " + c.Name + " mounts " + hostPath + " of the node"
			}
		}
		if spec.HostPID && isRoot && canTrace(c) {
			return "container " + c.Name + " sees the processes of the node as root"
		}
	}
	return ""
}

// runningContainers returns the containers of a pod that has started. The other init containers are over by then.
func runningContainers(spec *corev1.PodSpec) []corev1.Container {
	running := slices.Clone(spec.Containers)
	for i := range spec.InitContainers {
		if isSidecar(&spec.InitContainers[i]) {
			running = append(running, spec.InitContainers[i])
		}
	}
	return running
}

// isSidecar reports whether an init container goes on while the others run.
func isSidecar(c *corev1.Container) bool {
	return c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways
}

func isWithin(file, dir string) bool {
	return file == dir || strings.HasPrefix(file, strings.TrimSuffix(dir, "/")+"/")
}

// mayBeRoot reports whether nothing says that the container runs as another user. What its image says is not known.
func mayBeRoot(spec *corev1.PodSpec, c *corev1.Container) bool {
	var user *int64
	var nonRoot *bool
	if s := spec.SecurityContext; s != nil {
		user, nonRoot = s.RunAsUser, s.RunAsNonRoot
	}
	if s := c.SecurityContext; s != nil {
		if s.RunAsUser != nil {
			user = s.RunAsUser
		}
		if s.RunAsNonRoot != nil {
			nonRoot = s.RunAsNonRoot
		}
	}
	return (user == nil || *user == 0) && (nonRoot == nil || !*nonRoot)
}

// mayBeInRootGroup is mayBeRoot for the group, which is enough to read the tokens and to write to the sockets. It is what a
// container gets if neither the pod nor the image names another one, also with runAsUser and runAsNonRoot.
func mayBeInRootGroup(spec *corev1.PodSpec, c *corev1.Container) bool {
	var group *int64
	if s := spec.SecurityContext; s != nil {
		if slices.Contains(s.SupplementalGroups, 0) || s.FSGroup != nil && *s.FSGroup == 0 {
			return true
		}
		group = s.RunAsGroup
	}
	if s := c.SecurityContext; s != nil && s.RunAsGroup != nil {
		group = s.RunAsGroup
	}
	return group == nil || *group == 0
}

// canTrace reports whether root in the container gets at the files of other processes that it sees. For those with no more
// capabilities than its own, which is what most containers have, the default ones are enough.
func canTrace(c *corev1.Container) bool {
	if c.SecurityContext == nil || c.SecurityContext.Capabilities == nil {
		return true
	}
	isOneOf := func(names ...string) func(corev1.Capability) bool {
		return func(c corev1.Capability) bool { return slices.Contains(names, strings.ToUpper(string(c))) }
	}
	capabilities := c.SecurityContext.Capabilities
	return !slices.ContainsFunc(capabilities.Drop, isOneOf("ALL")) || slices.ContainsFunc(capabilities.Add, isOneOf("ALL", "SYS_ADMIN", "SYS_PTRACE"))
}
