package eks

import "testing"

func TestManagedPolicies_AreAllReadCompletely(t *testing.T) {
	for name := range managedPolicies() {
		document := managedPolicy("arn:aws:iam::aws:policy/"+name, Source{})
		if document == nil || document.Incomplete || len(document.Statements) != len(managedPolicies()[name]) {
			t.Errorf("%s was not read completely: %+v", name, document)
		}
	}
}
