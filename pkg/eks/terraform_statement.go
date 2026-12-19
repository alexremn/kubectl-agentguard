package eks

import (
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// rawStatement translates a statement block of aws_iam_policy_document to the IAM JSON element names, as the
// provider does. It also returns the dynamic blocks in it; each leaves an Unknown entry behind, so that the
// statement does not look as if it had no principals or no conditions.
func rawStatement(body *hclsyntax.Body) (statement map[string]any, unresolved []string) {
	statement = map[string]any{}
	for element, attribute := range map[string]string{
		"Action": "actions", "NotAction": "not_actions", "Resource": "resources", "NotResource": "not_resources",
	} {
		if values := policyStrings(body, attribute); values != nil {
			statement[element] = values
		}
	}
	for element, attribute := range map[string]string{"Sid": "sid", "Effect": "effect"} {
		if values := policyStrings(body, attribute); len(values) == 1 {
			statement[element] = values[0]
		}
	}
	if statement["Effect"] == nil {
		statement["Effect"] = "Allow"
	}
	for _, b := range body.Blocks {
		blockType := b.Type
		if blockType == "dynamic" {
			blockType = dynamicLabel(b)
			unresolved = append(unresolved, dynamicName(blockType))
		}
		// A dynamic block has none of the attributes read here: they come back as Unknown.
		switch blockType {
		case "principals":
			addValues(statement, "Principal", []string{policyString(b.Body, "type")}, policyStrings(b.Body, "identifiers"))
		case "not_principals":
			addValues(statement, "NotPrincipal", []string{policyString(b.Body, "type")}, policyStrings(b.Body, "identifiers"))
		case "condition":
			addValues(statement, "Condition", []string{policyString(b.Body, "test"), policyString(b.Body, "variable")}, policyStrings(b.Body, "values"))
		}
	}
	return statement, unresolved
}

// addValues appends values to the list at object[element][path...]. Like the provider, it merges blocks that
// have the same principal type, or the same condition operator and key.
func addValues(object map[string]any, element string, path, values []string) {
	for _, next := range path {
		child, ok := object[element].(map[string]any)
		if !ok {
			child = map[string]any{}
			object[element] = child
		}
		object, element = child, next
	}
	object[element] = append(stringList(object[element]), values...)
}

// policyStrings returns an attribute of a policy document block as strings; nil when it is absent. "&{" is how
// aws_iam_policy_document writes the "${" of an AWS policy variable.
func policyStrings(body *hclsyntax.Body, attribute string) []string {
	attr, ok := body.Attributes[attribute]
	if !ok {
		return nil
	}
	values := stringList(evaluateWithRoles(attr.Expr))
	for i := range values {
		values[i] = strings.ReplaceAll(values[i], "&{", "${")
	}
	return values
}

// policyString is policyStrings for an attribute that holds one string; Unknown when it is absent.
func policyString(body *hclsyntax.Body, attribute string) string {
	if values := policyStrings(body, attribute); len(values) == 1 {
		return values[0]
	}
	return Unknown
}

// dynamicLabel returns the type of the blocks that a dynamic block generates; "" when the label is missing.
func dynamicLabel(b *hclsyntax.Block) string {
	if len(b.Labels) == 0 {
		return ""
	}
	return b.Labels[0]
}

func dynamicName(label string) string { return `dynamic "` + label + `"` }
