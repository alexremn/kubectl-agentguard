package audit

import "slices"

// eksIdentities has the users and groups that EKS makes for its own components, with their bindings and the roles of these,
// as of a cluster of version 1.37. It is an exact list, because anybody can call a group "eks:developers".
var eksIdentities = map[Subject][]string{
	{Kind: KindUser, Name: "eks:addon-manager"}: {
		"ClusterRoleBinding/eks:addon-cluster-admin to ClusterRole/cluster-admin",
		"ClusterRoleBinding/eks:addon-manager to ClusterRole/eks:addon-manager",
		"RoleBinding/kube-system/eks:addon-manager to Role/kube-system/eks:addon-manager",
	},
	{Kind: KindUser, Name: "eks:authenticator"}: {
		"RoleBinding/kube-system/eks:authenticator to Role/kube-system/eks:authenticator",
	},
	{Kind: KindUser, Name: "eks:az-poller"}: {
		"ClusterRoleBinding/eks:az-poller to ClusterRole/eks:az-poller",
		"RoleBinding/kube-system/eks:az-poller to Role/kube-system/eks:az-poller",
	},
	{Kind: KindUser, Name: "eks:cluster-event-watcher"}: {
		"ClusterRoleBinding/eks:cluster-event-watcher to ClusterRole/eks:cluster-event-watcher",
	},
	{Kind: KindUser, Name: "eks:coredns-autoscaler"}: {
		"ClusterRoleBinding/eks:coredns-autoscaler to ClusterRole/eks:coredns-autoscaler",
		"RoleBinding/kube-system/eks:coredns-autoscaler to Role/kube-system/eks:coredns-autoscaler",
	},
	{Kind: KindUser, Name: "eks:fargate-manager"}: {
		"ClusterRoleBinding/eks:fargate-manager to ClusterRole/eks:fargate-manager",
		"RoleBinding/kube-system/eks:fargate-manager to Role/kube-system/eks:fargate-manager",
	},
	{Kind: KindUser, Name: "eks:fargate-scheduler"}: {
		"ClusterRoleBinding/eks:fargate-scheduler to ClusterRole/eks:fargate-scheduler",
	},
	{Kind: KindUser, Name: "eks:kms-storage-migrator"}: {
		"ClusterRoleBinding/eks:kms-storage-migrator to ClusterRole/eks:kms-storage-migrator",
	},
	{Kind: KindUser, Name: "eks:network-policy-controller"}: {
		"ClusterRoleBinding/eks:network-policy-controller to ClusterRole/eks:network-policy-controller",
		"RoleBinding/kube-system/eks:network-policy-controller to Role/kube-system/eks:network-policy-controller",
	},
	{Kind: KindUser, Name: "eks:network-webhooks"}: {
		"ClusterRoleBinding/eks:network-webhooks to ClusterRole/eks:network-webhooks",
	},
	{Kind: KindUser, Name: "eks:node-manager"}: {
		"ClusterRoleBinding/eks:node-manager to ClusterRole/eks:node-manager",
		"RoleBinding/kube-system/eks:node-manager to Role/kube-system/eks:node-manager",
	},
	{Kind: KindUser, Name: "eks:nodewatcher"}: {
		"ClusterRoleBinding/eks:nodewatcher to ClusterRole/eks:nodewatcher",
	},
	{Kind: KindUser, Name: "eks:pod-identity-mutating-webhook"}: {
		"ClusterRoleBinding/eks:pod-identity-mutating-webhook to ClusterRole/eks:pod-identity-mutating-webhook",
	},
	{Kind: KindUser, Name: "eks:telemetry-server"}: {
		"ClusterRoleBinding/eks:telemetry-server:system:auth-delegator to ClusterRole/system:auth-delegator",
		"RoleBinding/kube-system/eks:telemetry-server:extension-apiserver-authentication-reader to Role/kube-system/extension-apiserver-authentication-reader",
	},
	{Kind: KindUser, Name: "eks:vpc-resource-controller"}: {
		"ClusterRoleBinding/vpc-resource-controller-rolebinding to ClusterRole/vpc-resource-controller-role",
		"RoleBinding/kube-system/eks-vpc-resource-controller-rolebinding to Role/kube-system/eks-vpc-resource-controller-role",
	},
	{Kind: KindGroup, Name: "eks:kube-proxy-windows"}: {
		"ClusterRoleBinding/eks:kube-proxy-windows to ClusterRole/system:node-proxier",
	},
	{Kind: KindGroup, Name: "eks:service-operations"}: {
		"ClusterRoleBinding/eks:service-operations to ClusterRole/eks:service-operations",
		"RoleBinding/kube-system/eks:service-operations to Role/kube-system/eks:service-operations-configmaps",
	},
}

// isEKSIdentity recognizes the identities of EKS itself, as long as they hold only the roles that EKS gave them. EKS puts no
// label on its objects, so whoever can change these roles can still give one of them more.
func (r *resolver) isEKSIdentity(s Subject) bool {
	grants, isListed := eksIdentities[s]
	return isListed && !r.offline && !slices.ContainsFunc(r.bindings[s], func(b *binding) bool {
		return !slices.Contains(grants, b.ref.String()+" to "+b.role.String())
	})
}
