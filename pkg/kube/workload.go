package kube

import (
	"cmp"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// newWorkload reduces an object of one of the workloadKinds.
func newWorkload(obj metav1.Object) Workload {
	kind, template := podTemplate(obj)
	labels := map[string]string{}
	maps.Copy(labels, obj.GetLabels())
	maps.Copy(labels, template.Labels)
	w := Workload{
		Ref:            ObjectRef{Kind: kind, Namespace: obj.GetNamespace(), Name: obj.GetName()},
		ServiceAccount: cmp.Or(template.Spec.ServiceAccountName, template.Spec.DeprecatedServiceAccount, "default"), //nolint:staticcheck // manifests may still use it
		Automount:      mountsToken(&template.Spec),
		ProjectsToken:  slices.ContainsFunc(template.Spec.Volumes, func(v corev1.Volume) bool { return hasToken(&v) }),
		Labels:         labels,
		SecretNames:    secretNames(&template.Spec),
		HostAccess:     hostAccess(&template.Spec),
		IsVelero:       slices.ContainsFunc(template.Spec.Containers, isVeleroServer),
		IsArgoCD:       runsCommand(template.Spec.Containers, "argocd-application-controller"),
		IsArgoCDServer: runsCommand(template.Spec.Containers, "argocd-server"),
		Flux:           fluxControllers(template.Spec.Containers),
		Workflows:      workflowRunners(template.Spec.Containers, obj.GetNamespace()),
		CertManagers:   certManagers(template.Spec.Containers, obj.GetNamespace()),

		ExternalSecrets: externalSecrets(template.Spec.Containers, obj.GetNamespace()),
		Crossplane:      crossplaneParts(template.Spec.Containers, labels, obj.GetNamespace()),
	}
	var claimTemplates []corev1.PersistentVolumeClaim
	if set, ok := obj.(*appsv1.StatefulSet); ok {
		claimTemplates = set.Spec.VolumeClaimTemplates
		if policy := set.Spec.PersistentVolumeClaimRetentionPolicy; policy != nil {
			w.DeletesClaims = policy.WhenDeleted == appsv1.DeletePersistentVolumeClaimRetentionPolicyType
			w.DeletesClaimsWhenScaled = policy.WhenScaled == appsv1.DeletePersistentVolumeClaimRetentionPolicyType
		}
	}
	w.Claims, w.ClaimTemplates = claimMounts(&template.Spec, claimTemplates)
	return w
}

// isVeleroServer goes by the command that the installer, the Helm chart and the operator of Velero start the server with, also
// inside a command for a shell. Without a command, the image starts one of its own, and only its name is known.
func isVeleroServer(c corev1.Container) bool {
	words := commandWords(&c)
	for i, word := range words {
		if (word == "velero" || path.IsAbs(word) && path.Base(word) == "velero") && firstArgument(words[i+1:]) == "server" {
			return true
		}
	}
	return false
}

// firstArgument leaves out flags. A word after a flag without "=" can be its value, so it counts only if it is "server".
func firstArgument(words []string) string {
	for i, word := range words {
		isValue := i > 0 && strings.HasPrefix(words[i-1], "-") && !strings.Contains(words[i-1], "=")
		if word == "server" || !strings.HasPrefix(word, "-") && !isValue {
			return word
		}
	}
	return ""
}

// runsCommand finds a part of Argo CD by the command that the installer, the Helm chart and the operator start it with, also
// behind another one that starts it. As any other argument it is mostly a name.
func runsCommand(containers []corev1.Container, name string) bool {
	return slices.ContainsFunc(containers, func(c corev1.Container) bool {
		return indexOfCommand(strings.Fields(strings.Join(slices.Concat(c.Command, c.Args), " ")), name) >= 0
	})
}

// podTemplate returns the kind of a workload and the pods it runs. Live objects carry no kind of their own.
func podTemplate(obj metav1.Object) (string, corev1.PodTemplateSpec) {
	switch o := obj.(type) {
	case *corev1.Pod:
		return "Pod", corev1.PodTemplateSpec{Spec: o.Spec}
	case *appsv1.Deployment:
		return "Deployment", o.Spec.Template
	case *appsv1.StatefulSet:
		return "StatefulSet", o.Spec.Template
	case *appsv1.DaemonSet:
		return "DaemonSet", o.Spec.Template
	case *appsv1.ReplicaSet:
		return "ReplicaSet", o.Spec.Template
	case *batchv1.Job:
		return "Job", o.Spec.Template
	case *batchv1.CronJob:
		return "CronJob", o.Spec.JobTemplate.Spec.Template
	}
	panic(fmt.Sprintf("kube: %T is not a workload", obj)) // unreachable: both loaders only build the kinds above
}

// hasFinished reports whether the cluster says that the pods of a workload have ended and stay so.
func hasFinished(obj metav1.Object) bool {
	switch o := obj.(type) {
	case *corev1.Pod:
		return o.Status.Phase == corev1.PodSucceeded || o.Status.Phase == corev1.PodFailed
	case *batchv1.Job:
		return slices.ContainsFunc(o.Status.Conditions, func(c batchv1.JobCondition) bool {
			return (c.Type == batchv1.JobComplete || c.Type == batchv1.JobFailed) && c.Status == corev1.ConditionTrue
		})
	}
	return false
}

// defaultAudience is the usual audience of the API server. kubeadm and k3s add the domain of the cluster to it.
const defaultAudience = "https://kubernetes.default.svc"

// isForAPIServer reports whether the API server accepts a token for the audience, unless it is configured with one of its
// own. k3s and RKE2 also go by their names.
func isForAPIServer(audience string) bool {
	return slices.Contains([]string{"", defaultAudience, "k3s", "rke2"}, audience) || strings.HasPrefix(audience, defaultAudience+".")
}

// mountsToken is the pod's own choice about its ServiceAccount token, nil when it makes none. A token volume counts as
// yes, unless it looks like the one that the API server adds by itself to live pods that make no choice: such a pod must
// still compare equal to its Deployment.
func mountsToken(spec *corev1.PodSpec) *bool {
	isOwn := func(v *corev1.Volume) bool {
		return spec.AutomountServiceAccountToken != nil || !strings.HasPrefix(v.Name, "kube-api-access-")
	}
	for i := range spec.Volumes {
		if v := &spec.Volumes[i]; hasToken(v) && isOwn(v) {
			mounted := true
			return &mounted
		}
	}
	return spec.AutomountServiceAccountToken
}

// hasToken reports whether the volume projects a ServiceAccount token that the API server accepts.
func hasToken(v *corev1.Volume) bool {
	return v.Projected != nil && slices.ContainsFunc(v.Projected.Sources, func(p corev1.VolumeProjection) bool {
		token := p.ServiceAccountToken
		return token != nil && isForAPIServer(token.Audience)
	})
}

// secretNames returns the Secrets a pod reads through its volumes and the environment of its containers.
func secretNames(spec *corev1.PodSpec) []string {
	var names []string
	for i := range spec.Volumes {
		volume := &spec.Volumes[i]
		if volume.Secret != nil {
			names = append(names, volume.Secret.SecretName)
		}
		if volume.Projected == nil {
			continue
		}
		for _, projection := range volume.Projected.Sources {
			if projection.Secret != nil {
				names = append(names, projection.Secret.Name)
			}
		}
	}
	containers := slices.Concat(spec.InitContainers, spec.Containers)
	for i := range containers {
		for _, env := range containers[i].Env {
			if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil {
				names = append(names, env.ValueFrom.SecretKeyRef.Name)
			}
		}
		for _, from := range containers[i].EnvFrom {
			if from.SecretRef != nil {
				names = append(names, from.SecretRef.Name)
			}
		}
	}
	names = slices.DeleteFunc(names, func(name string) bool { return name == "" })
	slices.Sort(names)
	return slices.Compact(names)
}

// ownedWorkload is a workload with the workload that controls it; the zero ObjectRef if there is none.
type ownedWorkload struct {
	Workload
	owner ObjectRef
}

func controllerOf(obj metav1.Object) ObjectRef {
	owner := metav1.GetControllerOf(obj)
	if owner == nil || workloadKinds[groupKind(owner.APIVersion, owner.Kind)] == nil {
		return ObjectRef{}
	}
	return ObjectRef{Kind: owner.Kind, Namespace: obj.GetNamespace(), Name: owner.Name}
}

// identity is what collapse compares. Automount is kept as text because a pointer would compare by address.
type identity struct {
	ref            ObjectRef
	serviceAccount string
	automount      string // "true", "false" or "unset"
}

// collapse drops every workload that a kept one controls, directly or through others: the Pods and ReplicaSets
// of a Deployment are the Deployment. A manifest can claim any owner, so a workload stays when no owner that runs
// like it was loaded, or when the claims only lead back to itself. dropped lists the objects of which nothing was
// kept.
//
// "Runs like it" means the same ServiceAccount and Automount: the only workload fields the verdict of a rule
// (AG008) depends on. Labels and SecretNames are left out on purpose. The labels of a genuine child are a superset
// of its template's (pod-template-hash), so comparing them would stop real children from collapsing, and both
// fields only feed subject selection and the scoping of secrets. ProjectsToken cannot be compared either, as the API
// server adds a token volume to live pods: the kept workload takes it over from what it stands for. So it does with the
// HostAccess, the claims, the IsVelero, the IsArgoCD, the Flux, the Workflows, the CertManagers, the ExternalSecrets and the Crossplane of pods, which an admission webhook can add, or a rollout has not
// taken away yet. An old ReplicaSet may have no pods, so its own does not count.
// IsArgoCDServer is not taken over: without it there is only one more warning.
// A Job with a pod that still runs has not finished, whatever its status says.
func collapse(workloads []ownedWorkload) (kept []Workload, dropped []ObjectRef) {
	loaded := make(map[identity]bool, len(workloads))
	for i := range workloads {
		loaded[workloads[i].identity()] = true
	}
	owned := map[identity][]identity{}
	var queue []identity // starts with the roots: workloads without a loaded owner
	for i := range workloads {
		self, owner := workloads[i].identity(), workloads[i].ownerIdentity()
		if loaded[owner] {
			owned[owner] = append(owned[owner], self)
		} else {
			queue = append(queue, self)
		}
	}
	rootOf := map[identity]identity{}
	for _, root := range queue {
		rootOf[root] = root
	}
	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		for _, child := range owned[next] {
			if _, seen := rootOf[child]; !seen {
				rootOf[child] = rootOf[next]
				queue = append(queue, child)
			}
		}
	}
	projectsToken, hostAccess, isRunning := map[identity]bool{}, map[identity]string{}, map[identity]bool{} // by root
	isVelero, isArgoCD := map[identity]bool{}, map[identity]bool{}
	flux, workflows, issuing := map[identity][]FluxController{}, map[identity][]WorkflowRunner{}, map[identity][]CertManager{}
	syncing, crossplane := map[identity][]ExternalSecrets{}, map[identity][]CrossplanePart{}
	claims := map[identity]map[string]Mount{}
	for i := range workloads {
		if root, isDropped := rootOf[workloads[i].ownerIdentity()]; isDropped {
			projectsToken[root] = projectsToken[root] || workloads[i].ProjectsToken
			if workloads[i].Ref.Kind == "Pod" {
				hostAccess[root] = cmp.Or(hostAccess[root], workloads[i].HostAccess)
				isRunning[root] = isRunning[root] || !workloads[i].Finished
				isVelero[root] = isVelero[root] || workloads[i].IsVelero && !workloads[i].Finished
				isArgoCD[root] = isArgoCD[root] || workloads[i].IsArgoCD && !workloads[i].Finished
				if !workloads[i].Finished {
					flux[root] = append(flux[root], workloads[i].Flux...)
					workflows[root] = append(workflows[root], workloads[i].Workflows...)
					issuing[root] = append(issuing[root], workloads[i].CertManagers...)
					syncing[root] = append(syncing[root], workloads[i].ExternalSecrets...)
					crossplane[root] = append(crossplane[root], workloads[i].Crossplane...)
				}
				if !workloads[i].Finished && len(workloads[i].Claims) > 0 {
					if claims[root] == nil {
						claims[root] = map[string]Mount{}
					}
					for name, mount := range workloads[i].Claims {
						if other, isKnown := claims[root][name]; isKnown {
							mount = mount.or(other)
						}
						claims[root][name] = mount
					}
				}
			}
		}
	}
	isKept := map[ObjectRef]bool{}
	for i := range workloads {
		w := workloads[i]
		if _, isDropped := rootOf[w.ownerIdentity()]; !isDropped {
			w.ProjectsToken = w.ProjectsToken || projectsToken[w.identity()]
			w.HostAccess = cmp.Or(w.HostAccess, hostAccess[w.identity()])
			w.Finished = w.Finished && !isRunning[w.identity()]
			w.IsVelero = w.IsVelero || isVelero[w.identity()]
			w.IsArgoCD = w.IsArgoCD || isArgoCD[w.identity()]
			w.addFlux(flux[w.identity()])
			w.addWorkflows(workflows[w.identity()])
			w.addCertManagers(issuing[w.identity()])
			w.addExternalSecrets(syncing[w.identity()])
			w.addCrossplane(crossplane[w.identity()])
			if ofPods := claims[w.identity()]; ofPods != nil {
				w.addClaims(ofPods)
			}
			kept = append(kept, w.Workload)
			isKept[w.Ref] = true
		}
	}
	for i := range workloads {
		if ref := workloads[i].Ref; !isKept[ref] {
			dropped = append(dropped, ref)
		}
	}
	return kept, dropped
}

func (w *ownedWorkload) identity() identity { return w.identityOf(w.Ref) }

// ownerIdentity is what the owner must be to stand for w.
func (w *ownedWorkload) ownerIdentity() identity { return w.identityOf(w.owner) }

func (w *ownedWorkload) identityOf(ref ObjectRef) identity {
	automount := "unset"
	if w.Automount != nil {
		automount = strconv.FormatBool(*w.Automount)
	}
	return identity{ref, w.ServiceAccount, automount}
}
