package action_test

import (
	"slices"
	"strings"
	"testing"
)

// An expression inside run: is pasted into the script before bash parses it,
// so an input such as a path or a branch name could become code.
func TestActionYML_HasNoExpressionInsideRun(t *testing.T) {
	for _, step := range loadAction(t).Runs.Steps {
		if step.Run == "" {
			t.Errorf("step %q has no run: to check", step.ID)
		}
		if strings.Contains(step.Run, "${{") {
			t.Errorf("step %q has an expression inside run: %s", step.ID, step.Run)
		}
	}
}

func TestActionYML_PassesEveryInputThroughEnv(t *testing.T) {
	action := loadAction(t)
	var passed []string
	for _, step := range action.Runs.Steps {
		for _, value := range step.Env {
			passed = append(passed, value)
		}
	}
	if len(action.Inputs) == 0 {
		t.Fatal("action.yml declares no inputs")
	}
	for name := range action.Inputs {
		if !slices.Contains(passed, "${{ inputs."+name+" }}") {
			t.Errorf("input %q is not passed to the script through env:", name)
		}
	}
}

func TestActionYML_TakesItsOutputsFromTheAuditStep(t *testing.T) {
	action := loadAction(t)
	for _, name := range []string{"exit-code", "sarif-file"} {
		want := "${{ steps." + action.Runs.Steps[0].ID + ".outputs." + name + " }}"
		if got := action.Outputs[name].Value; got != want {
			t.Errorf("output %q = %q, want %q", name, got, want)
		}
	}
}

// What GitHub Marketplace asks of an Action that it lists.
func TestActionYML_FitsGitHubMarketplace(t *testing.T) {
	const maxDescription = 125
	action := loadAction(t)
	if action.Name == "" || action.Description == "" || len(action.Description) >= maxDescription {
		t.Errorf("name = %q, description of %d characters, want both and less than %d", action.Name, len(action.Description), maxDescription)
	}
	if action.Branding.Icon == "" || action.Branding.Color == "" {
		t.Errorf("branding = %+v, want an icon and a color", action.Branding)
	}
}
