package audit

import (
	"slices"

	corev1 "k8s.io/api/core/v1"

	"github.com/alexremn/kubectl-agentguard/pkg/eks"
	"github.com/alexremn/kubectl-agentguard/pkg/kube"
)

// Whoever changes who gets into an EKS cluster can let itself in as its administrator: in Kubernetes by the ConfigMap
// aws-auth, in AWS by an access entry.

const (
	editAWSAuthStep = "edit-aws-auth"
	grantAccessStep = "grant-access"
	iamPolicyStep   = "iam-policy" // the role is an administrator of AWS by its own policy

	awsAuthName = "aws-auth"
	awsAuthNote = "if the cluster still reads aws-auth"
)

var (
	changeConfigMap  = probe{resource: "configmaps", verbs: []string{"patch", "update"}}
	removeConfigMaps = probe{resource: "configmaps", verbs: []string{"delete", "deletecollection"}}
	createConfigMap  = probe{resource: "configmaps", verbs: []string{"create"}}
)

// isEKS reports whether the input shows that the cluster is one of EKS. A warning about access to a cluster shows it too.
func isEKS(snap *kube.Snapshot, iam *eks.Inventory) bool {
	if len(snap.AWSAuth) > 0 || iam != nil && len(iam.Access)+len(iam.AccessWarnings)+len(iam.Associations) > 0 {
		return true
	}
	return slices.ContainsFunc(snap.ServiceAccounts, func(sa corev1.ServiceAccount) bool {
		return sa.Namespace == systemNamespace && sa.Name == "aws-node" || sa.Annotations[eks.RoleARNAnnotation] != ""
	})
}

// awsAuthWrite returns a hit that lets its holder change aws-auth, or nil. Creating it is not enough: a cluster that reads
// it has one.
func awsAuthWrite(grants []grant) *hit {
	first := func(p probe) *hit {
		for i := range grants {
			g := &grants[i]
			names := g.rule.ResourceNames
			if g.scope() != clusterScope && g.scope() != systemNamespace || len(names) > 0 && !slices.Contains(names, awsAuthName) && !slices.Contains(names, "") {
				continue
			}
			if h, ok := p.match(g); ok {
				h.grant = i
				return &h
			}
		}
		return nil
	}
	if h := first(changeConfigMap); h != nil {
		return h
	}
	if first(createConfigMap) == nil {
		return nil
	}
	return first(removeConfigMaps)
}

// addAdminRoles adds the steps from the IAM roles that administer AWS to that goal and to the cluster, and those roles to
// principals. It returns the roles that were not there yet.
func (r *resolver) addAdminRoles(iam *eks.Inventory, principals map[Subject]bool) []Subject {
	if iam == nil {
		return nil
	}
	var added []Subject
	for _, role := range iam.Roles {
		violations := r.adminRoles[role]
		if len(violations) == 0 {
			continue
		}
		evidence := adminEvidence(&sortViolations(violations)[0])
		for _, s := range r.access.roles(role) {
			e := &step{kind: grantAccessStep, from: s, shown: &evidence}
			own := &step{kind: iamPolicyStep, from: s, shown: &evidence}
			r.access.steps[s] = append(r.access.steps[s], namedStep{e, append(fullControl(clusterScope), anyAccount)}, namedStep{own, []string{GoalAWSAdmin}})
			if !principals[s] {
				principals[s] = true
				added = append(added, s)
			}
		}
	}
	return added
}

// dropUnreached removes from principals what neither a pod nor one of listed gets: all administrators of an AWS account
// would hide the paths that begin in the cluster.
func (c *clusterAccess) dropUnreached(principals map[Subject]bool, listed []Subject) {
	members := map[string][]Subject{}
	for s := range principals {
		for _, key := range c.sets[s] {
			members[key] = append(members[key], s)
		}
	}
	type set struct {
		key      string
		isTagged bool
	}
	isReached, isDone := map[place]bool{}, map[set]bool{}
	var queue []place
	reach := func(at place) {
		if !isReached[at] {
			isReached[at] = true
			queue = append(queue, at)
		}
	}
	for _, s := range listed {
		reach(c.start(s))
	}
	for _, roles := range c.podRoles {
		for s, e := range roles {
			reach(place{subject: s, isTagged: e.isTagged})
			reach(c.start(s)) // it is listed itself, and others may get it without the tags
		}
	}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		for _, named := range c.steps[at.subject] {
			if named.step.kind != assumeRoleStep {
				continue
			}
			for _, key := range named.keys {
				if isDone[set{key, at.isTagged}] {
					continue
				}
				isDone[set{key, at.isTagged}] = true
				for _, s := range members[key] {
					if !at.isTagged || c.tags[s].isAdmitted {
						reach(place{subject: s, isTagged: at.isTagged})
					}
				}
			}
		}
	}
	for s := range principals {
		if !isReached[place{subject: s}] && !isReached[place{subject: s, isTagged: true}] {
			delete(principals, s)
		}
	}
}
