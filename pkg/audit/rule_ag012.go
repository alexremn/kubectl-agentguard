package audit

import "slices"

const certificatesGroup = "certificates.k8s.io"

var (
	approvalProbes = []probe{{group: certificatesGroup, resource: "certificatesigningrequests/approval", verbs: []string{"patch", "update"}, clusterScoped: true}}
	signerProbes   = []probe{{group: certificatesGroup, resource: "signers", verbs: []string{"approve"}, clusterScoped: true}}

	// clientSigners are the names under which the API server checks approve for a signer whose certificates it accepts from
	// clients: the name of the signer, and its domain with "/*". RBAC compares them literally.
	clientSigners = []string{"kubernetes.io/kube-apiserver-client", "kubernetes.io/kube-apiserver-client-kubelet", "kubernetes.io/*"}
)

// otherSigners are the names that are not among clientSigners.
func otherSigners(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return slices.Contains(clientSigners, name) })
}

// checkCertificates takes both permissions, because the API server asks for both. sign is left out: whoever has it still
// needs the key of the CA.
func checkCertificates(grants []grant) (string, []item) {
	approvals := scan(grants, approvalProbes)
	signers := slices.DeleteFunc(scan(grants, signerProbes), func(h hit) bool {
		names := grants[h.grant].rule.ResourceNames
		return len(names) > 0 && len(otherSigners(names)) == len(names)
	})
	if len(approvals) == 0 || len(signers) == 0 {
		return "", nil
	}
	items := itemsOf(grants, append(signers, approvals...))
	return message("can approve client certificates for the API server", items), items
}
