//go:build integration

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"slices"
	"testing"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/alexremn/kubectl-agentguard/pkg/audit"
)

// The API server is the judge: AG012 reports exactly the subjects whose approval of a client certificate it accepts.
func TestAG012_AgreesWithTheAPIServer(t *testing.T) {
	request := certificateRequest(t)
	approval := func(verb string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"certificatesigningrequests/approval"}, Verbs: []string{verb}}
	}
	approve := func(signers ...string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{APIGroups: []string{"certificates.k8s.io"}, Resources: []string{"signers"}, Verbs: []string{"approve"}, ResourceNames: signers}
	}
	for _, tt := range []struct {
		name  string
		rules []rbacv1.PolicyRule
		patch bool
		want  bool
	}{
		{"any-signer", []rbacv1.PolicyRule{approval("update"), approve()}, false, true},
		{"any-signer-patch", []rbacv1.PolicyRule{approval("patch"), approve()}, true, true},
		{"client-signer", []rbacv1.PolicyRule{approval("update"), approve("kubernetes.io/kube-apiserver-client")}, false, true},
		{"kubernetes-signers", []rbacv1.PolicyRule{approval("update"), approve("kubernetes.io/*")}, false, true},
		{"star-is-no-name", []rbacv1.PolicyRule{approval("update"), approve("*")}, false, false},
		{"own-signer", []rbacv1.PolicyRule{approval("update"), approve("example.com/*")}, false, false},
		{"no-signer", []rbacv1.PolicyRule{approval("update")}, false, false},
		{"no-approval", []rbacv1.PolicyRule{approve()}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			group := "approvers-" + tt.name
			csr := &certificatesv1.CertificateSigningRequest{
				ObjectMeta: metav1.ObjectMeta{Name: group},
				Spec: certificatesv1.CertificateSigningRequestSpec{
					Request: request, SignerName: certificatesv1.KubeAPIServerClientSignerName, Usages: []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
				},
			}
			for _, object := range []client.Object{
				&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: group}, Rules: tt.rules},
				&rbacv1.ClusterRoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: group},
					RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: group},
					Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: group}},
				},
				csr,
			} {
				if err := admin.Create(t.Context(), object); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { // the other tests audit every binding of the cluster
					if err := admin.Delete(context.Background(), object); err != nil {
						t.Error(err)
					}
				})
			}

			err := approveAs(t, group, csr, tt.patch)
			if err != nil && !apierrors.IsForbidden(err) {
				t.Fatal(err)
			}
			if allowed := err == nil; allowed != tt.want {
				t.Errorf("the API server accepts the approval: %v (%v), want %v", allowed, err, tt.want)
			}
			out := decode[auditOutput](t, runAs(t, listers, "audit", "--subject", "group:"+group, "-o", "json"))
			if reported := slices.ContainsFunc(out.Findings, func(f audit.Finding) bool { return f.RuleID == "AG012" }); reported != tt.want {
				t.Errorf("AG012 is reported: %v, want %v", reported, tt.want)
			}
		})
	}
}

func approveAs(t *testing.T, group string, csr *certificatesv1.CertificateSigningRequest, patch bool) error {
	t.Helper()
	config, err := clientcmd.BuildConfigFromFlags("", kubeconfigOf(t, group))
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(config, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	before := csr.DeepCopy()
	csr.Status.Conditions = []certificatesv1.CertificateSigningRequestCondition{{Type: certificatesv1.CertificateApproved, Status: corev1.ConditionTrue, Reason: "Test"}}
	if patch {
		return c.SubResource("approval").Patch(t.Context(), csr, client.MergeFrom(before))
	}
	return c.SubResource("approval").Update(t.Context(), csr)
}

func certificateRequest(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agentguard-test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}
