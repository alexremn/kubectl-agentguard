//go:build integration

package integration

// The groups that the CLI runs as. listers has what SECURITY.md and the README ask for: list on what the tool reads,
// and no other verb. Any other request of the tool would be refused, so a passing test proves that it makes none.
const (
	listers       = "agentguard-listers"
	withoutRBAC   = "agentguard-without-clusterrolebindings"
	withoutPods   = "agentguard-without-workloads"
	withoutAccess = "agentguard-without-anything"
)

const auditors = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agentguard-listers}
rules:
- apiGroups: [rbac.authorization.k8s.io]
  resources: [roles, rolebindings, clusterroles, clusterrolebindings]
  verbs: [list]
- {apiGroups: [""], resources: [serviceaccounts, pods, namespaces], verbs: [list]}
- {apiGroups: [apps], resources: [deployments, statefulsets, daemonsets, replicasets], verbs: [list]}
- {apiGroups: [batch], resources: [jobs, cronjobs], verbs: [list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: agentguard-listers}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: agentguard-listers}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: agentguard-listers}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agentguard-without-clusterrolebindings}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [roles, rolebindings, clusterroles], verbs: [list]}
- {apiGroups: [""], resources: [serviceaccounts, pods], verbs: [list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: agentguard-without-clusterrolebindings}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: agentguard-without-clusterrolebindings}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: agentguard-without-clusterrolebindings}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agentguard-without-workloads}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [roles, rolebindings, clusterroles, clusterrolebindings], verbs: [list]}
- {apiGroups: [""], resources: [serviceaccounts], verbs: [list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: agentguard-without-workloads}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: agentguard-without-workloads}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: agentguard-without-workloads}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agentguard-volume-listers}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [roles, rolebindings, clusterroles, clusterrolebindings], verbs: [list]}
- {apiGroups: [""], resources: [serviceaccounts, pods, namespaces], verbs: [list]}
- {apiGroups: [apps], resources: [deployments, statefulsets, daemonsets, replicasets], verbs: [list]}
- {apiGroups: [batch], resources: [jobs, cronjobs], verbs: [list]}
- {apiGroups: [""], resources: [persistentvolumeclaims, persistentvolumes], verbs: [list]}
- {apiGroups: [snapshot.storage.k8s.io], resources: [volumesnapshotcontents], verbs: [list]}
- {apiGroups: [velero.io], resources: [backups, backupstoragelocations, podvolumebackups, datauploads], verbs: [list]}
- {apiGroups: [argoproj.io], resources: [appprojects], verbs: [list]}
- {apiGroups: [kubernetes.crossplane.io, kubernetes.m.crossplane.io, helm.crossplane.io, helm.m.crossplane.io], resources: [providerconfigs, clusterproviderconfigs], verbs: [list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: agentguard-without-velero}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [roles, rolebindings, clusterroles, clusterrolebindings], verbs: [list]}
- {apiGroups: [""], resources: [serviceaccounts, pods, namespaces], verbs: [list]}
- {apiGroups: [apps], resources: [deployments, statefulsets, daemonsets, replicasets], verbs: [list]}
- {apiGroups: [batch], resources: [jobs, cronjobs], verbs: [list]}
- {apiGroups: [""], resources: [persistentvolumeclaims, persistentvolumes], verbs: [list]}
- {apiGroups: [snapshot.storage.k8s.io], resources: [volumesnapshotcontents], verbs: [list]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: agentguard-without-velero}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: agentguard-without-velero}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: agentguard-without-velero}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: agentguard-volume-listers}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: agentguard-volume-listers}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: agentguard-volume-listers}]
`

// podCreators are roles with different power over pods and the namespace. The pod that is worth reaching runs elsewhere.
const podCreators = `
apiVersion: v1
kind: Namespace
metadata: {name: node-target}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: strong, namespace: node-target}
---
apiVersion: v1
kind: Pod
metadata: {name: strong, namespace: node-target}
spec: {serviceAccountName: strong, containers: [{name: c, image: example.com/c}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: node-creator}
rules: [{apiGroups: [""], resources: [pods], verbs: [create]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: node-labeller}
rules: [{apiGroups: [""], resources: [pods], verbs: [create]}, {apiGroups: [""], resources: [namespaces], verbs: [patch]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: node-owner}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: node-reader}
rules: [{apiGroups: [""], resources: [pods, namespaces], verbs: [get, list]}]
`

// podCreator takes a namespace, what Pod Security enforces there, and one of these roles.
const podCreator = `
apiVersion: v1
kind: Namespace
metadata: {name: %[1]s, labels: {pod-security.kubernetes.io/enforce: %[2]s}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: agent, namespace: %[1]s}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: agent, namespace: %[1]s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %[3]s}
subjects: [{kind: ServiceAccount, name: agent, namespace: %[1]s}]
`

// secretReader has one HIGH finding, AG005.
const secretReader = `
apiVersion: v1
kind: Namespace
metadata: {name: other}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: other-agent, namespace: other}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: secrets, namespace: other}
rules: [{apiGroups: [""], resources: [secrets], verbs: [list]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: secrets, namespace: other}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: secrets}
subjects: [{kind: ServiceAccount, name: other-agent, namespace: other}]
`

const editor = `
apiVersion: v1
kind: Namespace
metadata: {name: edited}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: edit-agent, namespace: edited}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: edit, namespace: edited}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
subjects: [{kind: ServiceAccount, name: edit-agent, namespace: edited}]
`

// powerful holds edit in its namespace, cluster-admin, and some rules of its own everywhere; it reads one Secret.
const powerful = `
apiVersion: v1
kind: Namespace
metadata: {name: rebound}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: worker-agent, namespace: rebound}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: old-edit, namespace: rebound}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
subjects: [{kind: ServiceAccount, name: worker-agent, namespace: rebound}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: old-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: worker-agent, namespace: rebound}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: old-mixed}
rules:
- {apiGroups: ["", apps], resources: [secrets, pods/exec, statefulsets, nodes], verbs: [get, delete, create]}
- {nonResourceURLs: [/metrics], verbs: [get]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: old-mixed}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: old-mixed}
subjects: [{kind: ServiceAccount, name: worker-agent, namespace: rebound}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: worker, namespace: rebound}
spec:
  selector: {matchLabels: {app: worker}}
  template:
    metadata: {labels: {app: worker}}
    spec:
      serviceAccountName: worker-agent
      containers:
      - name: worker
        image: registry.example.com/worker:1
        envFrom: [{secretRef: {name: llm-key}}]
`

const impersonators = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: imp-users}
rules: [{apiGroups: [""], resources: [users], verbs: [impersonate]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: imp-users}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: imp-users}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: imp-users}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: imp-accounts}
rules: [{apiGroups: [""], resources: [serviceaccounts], verbs: [impersonate]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: imp-accounts}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: imp-accounts}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: imp-accounts}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: imp-groups}
rules: [{apiGroups: [""], resources: [groups], verbs: [impersonate]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: imp-groups}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: imp-groups}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: imp-groups}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: imp-users-groups}
rules: [{apiGroups: [""], resources: [users, groups], verbs: [impersonate]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: imp-users-groups}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: imp-users-groups}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: imp-users-groups}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: imp-accounts-groups}
rules: [{apiGroups: [""], resources: [serviceaccounts, groups], verbs: [impersonate]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: imp-accounts-groups}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: imp-accounts-groups}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: imp-accounts-groups}]
`
