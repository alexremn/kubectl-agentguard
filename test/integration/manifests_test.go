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
- {apiGroups: [""], resources: [serviceaccounts, pods], verbs: [list]}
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
