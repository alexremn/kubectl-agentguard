package eks

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// evaluate returns the static value of a Terraform expression in the shape encoding/json decodes to. Whatever
// Terraform would compute (references, function calls, conditionals, operators, iterations) becomes Unknown
// without being computed, so the cost stays linear in the size of the file: nested for expressions alone could
// take forever. A template keeps its literal text around the Unknown parts, because that text can matter by
// itself: "${local.oidc}:sub", "arn:aws:iam::${var.account}:role/$${aws:PrincipalTag/kubernetes-namespace}".
func evaluate(expr hclsyntax.Expression) any { return withoutRoleReferences(evaluateWithRoles(expr)) }

// roleReference follows the Unknown of a reference to an IAM role, for evaluateWithRoles only.
var roleReference = regexp.MustCompile(Unknown + `<(aws_iam_role\.[^<>]*)>`)

// withoutRoleReferences returns v as if the references to roles were like any other.
func withoutRoleReferences(v any) any {
	switch v := v.(type) {
	case string:
		return roleReference.ReplaceAllString(v, Unknown)
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			out = append(out, roleReference.ReplaceAllString(item, Unknown))
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, withoutRoleReferences(item))
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) { // two keys can become one
			out[roleReference.ReplaceAllString(key, Unknown)] = withoutRoleReferences(v[key])
		}
		return out
	default:
		return v
	}
}

// evaluateWithRoles is evaluate, but says which role a reference is to.
func evaluateWithRoles(expr hclsyntax.Expression) any {
	switch e := expr.(type) {
	case *hclsyntax.ParenthesesExpr:
		return evaluateWithRoles(e.Expression)
	case *hclsyntax.TemplateWrapExpr:
		return evaluateWithRoles(e.Wrapped)
	case *hclsyntax.TemplateExpr:
		var text strings.Builder
		for _, part := range e.Parts {
			text.WriteString(scalar(evaluateWithRoles(part)))
		}
		return text.String()
	case *hclsyntax.TupleConsExpr:
		list := make([]any, 0, len(e.Exprs))
		for _, item := range e.Exprs {
			list = append(list, evaluateWithRoles(item))
		}
		return list
	case *hclsyntax.ObjectConsExpr:
		object := make(map[string]any, len(e.Items))
		for _, item := range e.Items {
			object[objectKey(item.KeyExpr)] = evaluateWithRoles(item.ValueExpr)
		}
		return object
	case *hclsyntax.LiteralValueExpr:
		return literal(e.Val)
	default:
		if address := resourceReference(expr, "aws_iam_role"); address != "" {
			return Unknown + "<" + address + ">"
		}
		return Unknown
	}
}

func objectKey(expr hclsyntax.Expression) string {
	if key, ok := expr.(*hclsyntax.ObjectConsKeyExpr); ok {
		if name := hcl.ExprAsKeyword(key.Wrapped); name != "" && !key.ForceNonLiteral {
			return name
		}
		expr = key.Wrapped
	}
	return scalar(evaluateWithRoles(expr))
}

func literal(value cty.Value) any {
	switch {
	case value.IsNull():
		return nil
	case value.Type() == cty.String:
		return value.AsString()
	case value.Type() == cty.Bool:
		return value.True()
	case value.Type() == cty.Number:
		number, _ := value.AsBigFloat().Float64()
		return number
	default:
		return Unknown
	}
}

// unwrap removes parentheses and the legacy "${ }" around a whole expression.
func unwrap(expr hclsyntax.Expression) hclsyntax.Expression {
	for {
		switch e := expr.(type) {
		case *hclsyntax.ParenthesesExpr:
			expr = e.Expression
		case *hclsyntax.TemplateWrapExpr:
			expr = e.Wrapped
		default:
			return expr
		}
	}
}

// reference returns the names of a reference without its instance keys: aws_iam_role.agent[0].arn gives
// [aws_iam_role agent arn]. It returns nil for any other expression.
func reference(expr hclsyntax.Expression) []string {
	switch e := unwrap(expr).(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return append([]string{e.Traversal.RootName()}, attributeNames(e.Traversal)...)
	case *hclsyntax.RelativeTraversalExpr:
		if source := reference(e.Source); source != nil {
			return append(source, attributeNames(e.Traversal)...)
		}
	case *hclsyntax.IndexExpr:
		return reference(e.Collection)
	}
	return nil
}

func attributeNames(traversal hcl.Traversal) []string {
	var names []string
	for _, step := range traversal {
		if attribute, ok := step.(hcl.TraverseAttr); ok {
			names = append(names, attribute.Name)
		}
	}
	return names
}

// resourceReference returns the address of the resource of the given type that expr refers to by one of its
// attributes, or "".
func resourceReference(expr hclsyntax.Expression, resourceType string) string {
	const parts = 3 // type, name, attribute
	if ref := reference(expr); len(ref) == parts && ref[0] == resourceType {
		return ref[0] + "." + ref[1]
	}
	return ""
}
