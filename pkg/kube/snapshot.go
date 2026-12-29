// Package kube reads the Kubernetes objects an audit needs, from manifests or from a live cluster.
package kube

import (
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

// Source is where an object was defined. Offline only; live objects have none.
type Source struct {
	File string `json:"file"` // slash-separated; relative to the working directory when the file is under it, else absolute; "<stdin>" for stdin
	Line int    `json:"line"` // 1-based line of the document's first content line
}

// ObjectRef names a Kubernetes object.
type ObjectRef struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// String returns "Kind/namespace/name", or "Kind/name" when Namespace is empty.
func (r ObjectRef) String() string {
	if r.Namespace == "" {
		return r.Kind + "/" + r.Name
	}
	return r.Kind + "/" + r.Namespace + "/" + r.Name
}

// Workload is a pod-running object reduced to what the audit needs.
type Workload struct {
	Ref            ObjectRef         // Kind is Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job or CronJob
	ServiceAccount string            // spec.serviceAccountName, else deprecated spec.serviceAccount, else "default"
	Automount      *bool             // pod spec automountServiceAccountToken, true when the pod adds a token volume itself; nil when unset
	ProjectsToken  bool              // a projected volume has a token for the API server, whoever added it
	Labels         map[string]string // object labels overlaid with pod-template labels

	// SecretNames is sorted and unique: volumes[].secret.secretName, volumes[].projected.sources[].secret.name,
	// (init)containers[].env[].valueFrom.secretKeyRef.name, (init)containers[].envFrom[].secretRef.name.
	SecretNames []string

	// Finished says that its pods have ended and stay so: they have no token on a node, and no command runs in them. Only a
	// cluster can tell. The status in a manifest is not believed, because nobody applies it.
	Finished bool

	Claims         map[string]Mount // the PersistentVolumeClaims that its pods name
	ClaimTemplates map[string]Mount // of a StatefulSet, by the name of the template: see MountOf

	// The controller of a StatefulSet deletes its claims when somebody deletes it, or when it has fewer replicas.
	DeletesClaims, DeletesClaimsWhenScaled bool

	IsVelero       bool // it is the server of Velero, which runs the hooks of its Backups and Restores
	IsArgoCD       bool // it is the application controller of Argo CD, which deploys its Applications
	IsArgoCDServer bool // it is the API server of Argo CD, whose installer lets it create Argo Workflows

	Flux      []FluxController // the controllers of Flux in it
	Workflows []WorkflowRunner // the controllers of Argo Workflows and Tekton in it

	CertManagers []CertManager // the controllers of cert-manager in it

	ExternalSecrets []ExternalSecrets // the controllers of External Secrets in it

	Crossplane []CrossplanePart // the parts of Crossplane in it, with its providers for Kubernetes and Helm

	HostAccess string // why its pods can read the files of their node, and so the tokens of the pods there; "" when nothing says so
}

// Snapshot is everything one audit reads, from files or from a cluster.
type Snapshot struct {
	Offline             bool
	ServiceAccounts     []corev1.ServiceAccount
	Roles               []rbacv1.Role
	ClusterRoles        []rbacv1.ClusterRole
	RoleBindings        []rbacv1.RoleBinding
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
	Workloads           []Workload
	AWSAuth             []corev1.ConfigMap // offline only: kube-system/aws-auth, which lets IAM principals into an EKS cluster
	ForbidsHostAccess   map[string]bool    // by namespace: its labels make Pod Security refuse pods with HostAccess; nil when not read
	NamespacesListed    bool               // live only: the cluster has no namespaces but those in ForbidsHostAccess
	Volumes             *Volumes           // nil when not read
	AppProjects         []AppProject       // of Argo CD; live, nil when not read
	// ProviderConfigs are those of the providers of Crossplane for Kubernetes and Helm, by API group. A group is missing when its
	// ones are not known.
	ProviderConfigs map[string][]ProviderConfig
	Sources         map[ObjectRef]Source // offline only; the first definition of an object wins
	Warnings        []string
}
