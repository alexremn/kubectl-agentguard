package eks

import "testing"

func TestWithoutRoleReferences_KeepsOtherTextAfterAnUnknownValue(t *testing.T) {
	for in, want := range map[string]string{
		Unknown + "<aws_iam_role.a>/x": Unknown + "/x",
		Unknown + "<team>/x":           Unknown + "<team>/x",
	} {
		if got := withoutRoleReferences(in); got != want {
			t.Errorf("withoutRoleReferences(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWithoutRoleReferences_AlwaysKeepsTheSameOneOfCollidingKeys(t *testing.T) {
	for range 100 {
		got, _ := withoutRoleReferences(map[string]any{Unknown + "<aws_iam_role.a>": "a", Unknown + "<aws_iam_role.b>": "b"}).(map[string]any)
		if len(got) != 1 || got[Unknown] != "b" {
			t.Fatalf("got %q", got)
		}
	}
}
