package eks

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

const (
	dataPolicyDocument = "data.aws_iam_policy_document"
	trustAttribute     = "assume_role_policy"
)

// terraformBlock is a resource or data source with all its definitions in the directory. There is more than one
// when an override.tf file changes it, or when the configuration is invalid.
type terraformBlock struct {
	kind        string // "aws_iam_role", "data.aws_iam_policy_document"
	address     string // kind.name
	source      Source // of the first definition
	definitions []definition
}

// definition is one block. Terraform merges an override into the first definition attribute by attribute.
type definition struct {
	source Source
	body   *hclsyntax.Body
}

// terraform links the IAM blocks of one directory by their addresses.
type terraform struct {
	*scope
	documents map[string]policyDocument
	roles     map[string]*Role
	policies  map[string]*Document // nil when the policy is not resolvable
	used      map[string]bool      // addresses of documents and policies that another block refers to
	trusted   map[string]bool      // addresses of documents that are a trust policy
	names     map[string]string    // of EKS clusters and IAM users, by address; "" when not statically known
}

func (s *scope) loadTerraform(files []string) error {
	blocks, err := s.terraformBlocks(files)
	if err != nil {
		return err
	}
	t := &terraform{
		scope:     s,
		documents: map[string]policyDocument{},
		roles:     map[string]*Role{},
		policies:  map[string]*Document{},
		used:      map[string]bool{},
		trusted:   map[string]bool{},
		names:     map[string]string{},
	}
	// In this order every block finds what it refers to.
	for _, step := range []struct {
		kind string
		add  func(terraformBlock)
	}{
		{dataPolicyDocument, t.addDocument},
		{"aws_iam_role", t.addRole},
		{"aws_iam_policy", t.addPolicy},
		{"aws_iam_role", t.addManagedPolicies},
		{"aws_iam_role_policy", t.addRolePolicy},
		{"aws_iam_user_policy", t.addOtherPolicy},
		{"aws_iam_group_policy", t.addOtherPolicy},
		{"aws_iam_role_policy_attachment", t.addAttachment},
		{"aws_iam_policy_attachment", t.addAttachment},
		{"aws_iam_role_policy_attachments_exclusive", t.addAttachment},
		// After those of the roles.
		{"aws_iam_user_policy_attachment", t.addOtherAttachment},
		{"aws_iam_group_policy_attachment", t.addOtherAttachment},
		{"aws_iam_policy_attachment", t.addOtherAttachment},
		{"aws_eks_cluster", t.addNames},
		{"aws_eks_pod_identity_association", t.addAssociation},
		{"aws_iam_user", t.addNames},
		{"aws_eks_access_entry", t.addAccessEntry},
		{"aws_eks_access_policy_association", t.addAccessPolicy},
	} {
		for _, b := range blocks {
			if b.kind == step.kind {
				step.add(b)
			}
		}
	}
	for _, b := range blocks {
		if document, ok := t.documents[b.address]; ok {
			t.warnAll(b, document.warnings(t.trusted[b.address]))
		}
		if slices.Contains(unsupportedKinds, b.kind) {
			t.warn(b, unsupported, b.kind)
		}
		if slices.Contains(awsAuthKinds, b.kind) {
			t.warnAWSAuth(b)
		}
	}
	t.addUnattached(blocks)
	return nil
}

// terraformBlocks returns the resource and data blocks of the directory, one for each address.
func (s *scope) terraformBlocks(files []string) ([]terraformBlock, error) {
	files = slices.DeleteFunc(slices.Clone(files), func(path string) bool { return !isTerraform(path) })
	// Like Terraform: the override files last, in lexical order.
	slices.SortStableFunc(files, func(a, b string) int { return cmp.Compare(overrideRank(a), overrideRank(b)) })
	var blocks []terraformBlock
	indexOf := map[string]int{}
	for _, path := range files {
		found, err := s.parseTerraform(path)
		if err != nil {
			return nil, err
		}
		for _, b := range found {
			if i, ok := indexOf[b.address]; ok {
				blocks[i].definitions = append(blocks[i].definitions, b.definitions...)
				continue
			}
			indexOf[b.address] = len(blocks)
			blocks = append(blocks, b)
		}
	}
	return blocks, nil
}

// overrideRank is 1 for override.tf and *_override.tf, else 0.
func overrideRank(path string) int {
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	if name == "override" || strings.HasSuffix(name, "_override") {
		return 1
	}
	return 0
}

// parseTerraform returns the resource and data blocks of one file.
func (s *scope) parseTerraform(path string) ([]terraformBlock, error) {
	content, err := readFile(path)
	if err != nil {
		return nil, err
	}
	name := displayPath(path)
	if err := checkDepth(content, name); err != nil {
		return nil, err
	}
	file, diags := hclsyntax.ParseConfig(content, name, hcl.InitialPos)
	for _, diag := range diags {
		if diag.Severity != hcl.DiagError {
			continue
		}
		line := 1
		if diag.Subject != nil {
			line = diag.Subject.Start.Line
		}
		return nil, fmt.Errorf("%s:%d: %s: %s", name, line, diag.Summary, diag.Detail)
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, fmt.Errorf("%s: unexpected HCL body %T", name, file.Body)
	}
	var blocks []terraformBlock
	for _, b := range body.Blocks {
		source := Source{File: name, Line: b.TypeRange.Start.Line}
		switch {
		case b.Type == "module" && len(b.Labels) == 1:
			s.inv.warnf("%s:%d: module.%s: modules are not resolved; IAM objects it creates from outside the given directory are not audited",
				name, source.Line, b.Labels[0])
		case (b.Type == "resource" || b.Type == "data") && len(b.Labels) == 2:
			kind := b.Labels[0]
			if b.Type == "data" {
				kind = "data." + kind
			}
			blocks = append(blocks, terraformBlock{kind: kind, address: kind + "." + b.Labels[1], source: source,
				definitions: []definition{{source: source, body: b.Body}}})
		}
	}
	return blocks, nil
}

const (
	maxNesting    = 1000   // open brackets and templates
	maxOperators  = 100000 // in one file
	maxDirectives = 5000   // %{if} and %{for} in one file; the parser takes quadratic time for unclosed ones
)

// closerOf maps the tokens that open a bracket or a template to the ones that close them.
var closerOf = map[hclsyntax.TokenType]hclsyntax.TokenType{
	hclsyntax.TokenOBrack:          hclsyntax.TokenCBrack,
	hclsyntax.TokenOBrace:          hclsyntax.TokenCBrace,
	hclsyntax.TokenOParen:          hclsyntax.TokenCParen,
	hclsyntax.TokenOQuote:          hclsyntax.TokenCQuote,
	hclsyntax.TokenOHeredoc:        hclsyntax.TokenCHeredoc,
	hclsyntax.TokenTemplateInterp:  hclsyntax.TokenTemplateSeqEnd,
	hclsyntax.TokenTemplateControl: hclsyntax.TokenTemplateSeqEnd,
}

// checkDepth rejects a file that nests so deeply that the recursive HCL parser and evaluator would overflow
// the stack, which ends the process and cannot be recovered from. Brackets nest until they are closed; a file
// that closes one it did not open is invalid, and the parser would lose count in it, so it is rejected too.
// Operators, index brackets and template directives can also nest one into the next without an end in sight,
// so their number is limited as a whole, far above that of any real file.
func checkDepth(content []byte, name string) error {
	tokens, _ := hclsyntax.LexConfig(content, name, hcl.InitialPos) // ParseConfig reports the diagnostics
	var open []hclsyntax.TokenType                                  // the closers that are due
	operators, directives := 0, 0
	for i := range tokens {
		tokenType, line := tokens[i].Type, tokens[i].Range.Start.Line
		if closer, ok := closerOf[tokenType]; ok {
			open = append(open, closer)
		}
		switch tokenType {
		case hclsyntax.TokenCBrack, hclsyntax.TokenCBrace, hclsyntax.TokenCParen, hclsyntax.TokenCQuote, hclsyntax.TokenCHeredoc,
			hclsyntax.TokenTemplateSeqEnd:
			if len(open) == 0 || open[len(open)-1] != tokenType {
				return fmt.Errorf("%s:%d: unbalanced %q", name, line, tokens[i].Bytes)
			}
			open = open[:len(open)-1]
		case hclsyntax.TokenTemplateControl:
			directives++
		case hclsyntax.TokenOBrack, hclsyntax.TokenBang, hclsyntax.TokenMinus, hclsyntax.TokenPlus, hclsyntax.TokenStar, hclsyntax.TokenSlash,
			hclsyntax.TokenPercent, hclsyntax.TokenQuestion, hclsyntax.TokenAnd, hclsyntax.TokenOr, hclsyntax.TokenEqualOp,
			hclsyntax.TokenNotEqual, hclsyntax.TokenLessThan, hclsyntax.TokenLessThanEq, hclsyntax.TokenGreaterThan,
			hclsyntax.TokenGreaterThanEq:
			operators++
		}
		if len(open) > maxNesting || operators > maxOperators || directives > maxDirectives {
			return fmt.Errorf("%s:%d: nested too deeply", name, line)
		}
	}
	return nil
}

func (t *terraform) warn(b terraformBlock, format string, args ...any) {
	t.inv.warnf("%s:%d: %s: %s", b.source.File, b.source.Line, b.address, fmt.Sprintf(format, args...))
}

func (t *terraform) warnAll(b terraformBlock, warnings []string) {
	for _, warning := range warnings {
		t.warn(b, "%s", warning)
	}
}

// isRedefined reports whether the block has several definitions. Its policies are then audited together, which
// finds what any of them allows. A Deny in one of them proves nothing, as it may not be in force.
func (b terraformBlock) isRedefined() bool { return len(b.definitions) > 1 }

// redefinitions returns a warning for every definition but the first.
func (b terraformBlock) redefinitions(consequence string) []string {
	warnings := make([]string, 0, len(b.definitions)-1)
	for _, d := range b.definitions[1:] {
		warnings = append(warnings, fmt.Sprintf("defined again at %s:%d; %s", d.source.File, d.source.Line, consequence))
	}
	return warnings
}

const (
	auditedTogether = "all definitions are audited together, without their Deny statements"
	lastValueUsed   = "the last value of every attribute is used"
)

// expression returns the expression of an attribute, from the last definition that has it; nil when none has.
func (b terraformBlock) expression(attribute string) hclsyntax.Expression {
	for _, d := range slices.Backward(b.definitions) {
		if attr, ok := d.body.Attributes[attribute]; ok {
			return attr.Expr
		}
	}
	return nil
}

// elements returns the expressions in a list attribute. A list that Terraform computes has one nil element.
func (b terraformBlock) elements(attribute string) []hclsyntax.Expression {
	expr := b.expression(attribute)
	if expr == nil || evaluate(expr) == nil {
		return nil
	}
	if list, ok := unwrap(expr).(*hclsyntax.TupleConsExpr); ok {
		return list.Exprs
	}
	return []hclsyntax.Expression{nil}
}

// forEachValues returns what expr is in each instance of the block, when it is each.key or each.value and for_each is a
// literal set or map; else nil.
func (b terraformBlock) forEachValues(expr hclsyntax.Expression) []hclsyntax.Expression {
	ref := strings.Join(reference(expr), ".")
	if ref != "each.key" && ref != "each.value" {
		return nil
	}
	forEach := unwrap(b.expression("for_each"))
	if call, ok := forEach.(*hclsyntax.FunctionCallExpr); ok && call.Name == "toset" && len(call.Args) == 1 {
		if list, ok := unwrap(call.Args[0]).(*hclsyntax.TupleConsExpr); ok {
			return list.Exprs
		}
	}
	object, ok := forEach.(*hclsyntax.ObjectConsExpr)
	if !ok {
		return nil
	}
	var values []hclsyntax.Expression
	for _, item := range object.Items {
		value := item.ValueExpr
		if key, ok := item.KeyExpr.(*hclsyntax.ObjectConsKeyExpr); ok && ref == "each.key" {
			value = key.Wrapped
		}
		values = append(values, value)
	}
	return values
}

// text returns the value of an attribute when it is a statically known string, else "".
func (b terraformBlock) text(attribute string) string { return staticText(b.expression(attribute)) }

func staticText(expr hclsyntax.Expression) string {
	if text := partialText(expr); isKnown(text) {
		return text
	}
	return ""
}

// partialText returns the value of a string expression, with Unknown for its unknown parts.
func partialText(expr hclsyntax.Expression) string {
	text, _ := evaluate(expr).(string)
	return text
}

func (t *terraform) addRole(b terraformBlock) {
	role := &Role{Name: b.text("name"), Path: "/", Address: b.address, Source: b.source}
	if name := b.expression("name"); name != nil {
		role.namePattern = strings.ReplaceAll(partialText(name), Unknown, "*")
	} else if prefix := b.expression("name_prefix"); prefix != nil {
		role.namePattern = strings.ReplaceAll(partialText(prefix), Unknown, "*") + "*"
	}
	if path := b.expression("path"); path != nil {
		role.Path = b.text("path")
	}
	role.Trust = t.policyOf(b, b.definitions, trustAttribute)
	if role.Trust == nil {
		role.Trust = &Document{Name: b.address, Source: b.source, Incomplete: true}
	}
	role.Trust.Incomplete = role.Trust.Incomplete || b.isRedefined()
	t.warnAll(b, b.redefinitions(auditedTogether+notPinned))
	for _, d := range b.definitions {
		for _, inline := range d.body.Blocks {
			if inline.Type == "dynamic" && slices.Equal(inline.Labels, []string{"inline_policy"}) {
				t.warn(b, "dynamic \"inline_policy\" is not statically resolvable; not audited")
			}
			if inline.Type != "inline_policy" {
				continue
			}
			if document := t.policyOf(b, []definition{{source: d.source, body: inline.Body}}, "policy"); document != nil {
				role.Policies = append(role.Policies, document)
			}
		}
	}
	t.roles[b.address] = role
	t.scope.roles = append(t.scope.roles, role)
}

func (t *terraform) addPolicy(b terraformBlock) {
	t.warnAll(b, b.redefinitions(auditedTogether))
	t.policies[b.address] = t.policyOf(b, b.definitions, "policy")
}

func (t *terraform) addRolePolicy(b terraformBlock) {
	t.warnAll(b, b.redefinitions(auditedTogether))
	if document := t.policyOf(b, b.definitions, "policy"); document != nil {
		t.attach(b, document, b.expression("role"))
	}
}

// addOtherPolicy keeps the policy of a user or group, which no role has.
func (t *terraform) addOtherPolicy(b terraformBlock) {
	t.warnAll(b, b.redefinitions(auditedTogether))
	if document := t.policyOf(b, b.definitions, "policy"); document != nil {
		document.ForPeople = true
		t.inv.Unattached = append(t.inv.Unattached, document)
	}
}

// addOtherAttachment marks the policy of users or groups, unless a role may have it too.
func (t *terraform) addOtherAttachment(b terraformBlock) {
	address := resourceReference(b.expression("policy_arn"), "aws_iam_policy")
	if document := t.policies[address]; document != nil && !t.used[address] {
		document.ForPeople = true
	}
}

// addManagedPolicies links the managed policies that the role names itself.
func (t *terraform) addManagedPolicies(b terraformBlock) {
	for _, arn := range b.elements("managed_policy_arns") {
		if document := t.policyNamed(b, "managed_policy_arns", arn); document != nil {
			t.link(t.roles[b.address], document)
		}
	}
}

func (t *terraform) addAttachment(b terraformBlock) {
	t.warnAll(b, b.redefinitions(lastValueUsed))
	attribute := "policy_arn"
	roles, arns := []hclsyntax.Expression{b.expression("role")}, []hclsyntax.Expression{b.expression(attribute)}
	switch b.kind {
	case "aws_iam_policy_attachment": // without roles it is for users and groups
		roles = b.elements("roles")
	case "aws_iam_role_policy_attachments_exclusive":
		attribute = "policy_arns"
		roles, arns = []hclsyntax.Expression{b.expression("role_name")}, b.elements(attribute)
	}
	if len(roles) == 0 {
		return
	}
	if len(arns) == 1 {
		if literal := b.forEachValues(arns[0]); literal != nil {
			arns = literal
		}
	}
	for _, arn := range arns {
		document := t.policyNamed(b, attribute, arn)
		if document == nil {
			continue
		}
		for _, role := range roles {
			t.attach(b, document, role)
		}
	}
}

// policyNamed returns the managed policy that an expression refers to, or nil with a warning.
func (t *terraform) policyNamed(b terraformBlock, attribute string, expr hclsyntax.Expression) *Document {
	address := resourceReference(expr, "aws_iam_policy")
	if document, ok := t.policies[address]; ok {
		t.used[address] = true
		return document // addPolicy has warned about a nil one
	}
	if document := managedPolicy(partialText(expr), b.source); document != nil {
		return document
	}
	arn := ""
	if text := staticText(expr); text != "" {
		arn = " (" + text + ")"
	}
	t.warn(b, "%s%s does not name a policy of this directory; not audited", attribute, arn)
	return nil
}

// attach links the policy to the roles that expr names, by reference or by name; without one it is unattached,
// even when another attachment links it to a role.
func (t *terraform) attach(b terraformBlock, document *Document, expr hclsyntax.Expression) {
	roles := rolesNamed(t.scope.roles, staticText(expr))
	if role := t.roles[resourceReference(expr, "aws_iam_role")]; role != nil {
		roles = []*Role{role}
	}
	if len(roles) == 0 {
		t.warn(b, "role is not statically resolvable to a role of this directory; its policy is audited as unattached")
		t.link(nil, document)
	}
	for _, role := range roles {
		t.link(role, document)
	}
}

func (t *terraform) addAssociation(b terraformBlock) {
	t.warnAll(b, b.redefinitions(lastValueUsed))
	association := namedAssociation{
		Association: Association{
			ClusterName:    t.clusterName(b),
			Namespace:      b.text("namespace"),
			ServiceAccount: b.text("service_account"),
			Source:         b.source,
		},
		roleName: roleNameOf(partialText(b.expression("role_arn"))),
		tags:     hasTags,
		label:    t.label(b),
	}
	if role := t.roles[resourceReference(b.expression("role_arn"), "aws_iam_role")]; role != nil {
		association.Role = role
	}
	if expr := b.expression("disable_session_tags"); expr != nil {
		association.tags = tagsUnless(evaluate(expr))
	}
	if expr := b.expression("target_role_arn"); expr != nil && evaluate(expr) != nil {
		association.target = &roleTarget{text: partialText(expr), address: resourceReference(expr, "aws_iam_role"), source: b.source}
	}
	t.associations = append(t.associations, association)
}

// addUnattached keeps the identity policies that no role of this directory uses. A document that only a module
// or another resource uses is among them; a resource policy (one with principals) is not an identity policy.
func (t *terraform) addUnattached(blocks []terraformBlock) {
	for _, b := range blocks {
		if t.used[b.address] {
			continue
		}
		if document := t.policies[b.address]; document != nil {
			t.inv.Unattached = append(t.inv.Unattached, document)
		}
		if document, ok := t.documents[b.address]; ok && !document.hasPrincipal {
			t.inv.Unattached = append(t.inv.Unattached, document.document(b.address, b.source))
		}
	}
}

// policyOf returns the statements of the policy expressions that an attribute has in the definitions. It warns
// about what it cannot resolve, and returns nil when nothing is left.
func (t *terraform) policyOf(b terraformBlock, definitions []definition, attribute string) *Document {
	isTrust, suffix := attribute == trustAttribute, ""
	if isTrust {
		suffix = notPinned
	}
	isDefined := false
	var policy *Document
	merged := map[string]bool{} // references; a document counts once, however often the definitions repeat it
	for _, d := range definitions {
		attr, ok := d.body.Attributes[attribute]
		if !ok {
			continue
		}
		isDefined = true
		if ref := strings.Join(reference(attr.Expr), "."); ref != "" {
			if merged[ref] {
				continue
			}
			merged[ref] = true
		}
		document, err := t.resolvePolicy(b, attr.Expr, Source{File: d.source.File, Line: attr.NameRange.Start.Line}, isTrust)
		if err != nil {
			t.warn(b, "policy is not statically resolvable (%v); not audited%s", err, suffix)
			continue
		}
		if policy == nil {
			document.Statements = slices.Clip(document.Statements) // shared with the document it comes from
			policy = document
			continue
		}
		policy.Incomplete = policy.Incomplete || document.Incomplete
		policy.Statements = append(policy.Statements, document.Statements...)
	}
	if !isDefined {
		t.warn(b, "policy is not statically resolvable (no %s attribute); not audited%s", attribute, suffix)
	}
	if policy != nil && b.isRedefined() {
		policy.Statements = withoutDeny(policy.Statements)
	}
	return policy
}

func withoutDeny(statements []Statement) []Statement {
	return slices.DeleteFunc(slices.Clone(statements), func(s Statement) bool { return s.Effect == "Deny" })
}

func (t *terraform) resolvePolicy(b terraformBlock, expr hclsyntax.Expression, source Source, isTrust bool) (*Document, error) {
	if ref := reference(expr); len(ref) == 4 && ref[0]+"."+ref[1] == dataPolicyDocument && (ref[3] == "json" || ref[3] == "minified_json") {
		address := dataPolicyDocument + "." + ref[2]
		document, ok := t.documents[address]
		if !ok {
			return nil, fmt.Errorf("%s is not defined in this directory", address)
		}
		t.used[address] = true
		t.trusted[address] = t.trusted[address] || isTrust
		return document.document(b.address, source), nil
	}
	raw, err := embeddedPolicy(expr)
	if err != nil {
		return nil, err
	}
	policy := decodePolicy(raw, source)
	t.warnAll(b, policy.warnings(isTrust))
	return policy.document(b.address, source), nil
}

// embeddedPolicy returns the policy document in a jsonencode call or in a string that holds JSON.
func embeddedPolicy(expr hclsyntax.Expression) (map[string]any, error) {
	expr = unwrap(expr)
	if call, ok := expr.(*hclsyntax.FunctionCallExpr); ok {
		if call.Name != "jsonencode" || len(call.Args) != 1 || call.ExpandFinal {
			return nil, fmt.Errorf("function %s is not evaluated", call.Name)
		}
		if raw, ok := asPolicy(evaluateWithRoles(call.Args[0])); ok {
			return raw, nil
		}
		return nil, errors.New("the argument of jsonencode is not a statically known policy document")
	}
	text, ok := evaluateWithRoles(expr).(string)
	if !ok || withoutRoleReferences(text) == Unknown {
		return nil, errors.New("value is only known at plan time")
	}
	// Interpolated values stay in the text as Unknown, which JSON needs escaped.
	text = strings.ReplaceAll(text, Unknown, `\u0000`+strings.TrimPrefix(Unknown, "\x00"))
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		return nil, fmt.Errorf("not valid JSON without its interpolated values: %w", err)
	}
	if raw, ok := asPolicy(value); ok {
		return raw, nil
	}
	return nil, errors.New("not a policy document")
}

// addDocument reads the literal parts of an aws_iam_policy_document and names the others in one warning.
func (t *terraform) addDocument(b terraformBlock) {
	document := policyDocument{lost: b.redefinitions(auditedTogether)}
	unresolved := make([]string, 0, len(b.definitions))
	for _, d := range b.definitions {
		unresolved = append(unresolved, document.addDefinition(d)...)
	}
	if len(unresolved) > 0 {
		slices.Sort(unresolved)
		document.lost = append(document.lost,
			fmt.Sprintf("not statically resolvable: %s; only the literal parts are audited", strings.Join(slices.Compact(unresolved), ", ")))
	}
	if b.isRedefined() {
		document.statements = withoutDeny(document.statements)
	}
	t.documents[b.address] = document
}

// addDefinition adds the literal statements of a definition and returns the parts that are not literal.
func (p *policyDocument) addDefinition(d definition) (unresolved []string) {
	for _, name := range []string{"source_policy_documents", "override_policy_documents", "source_json", "override_json"} {
		if _, ok := d.body.Attributes[name]; ok {
			unresolved = append(unresolved, name)
		}
	}
	for _, sub := range d.body.Blocks {
		switch sub.Type {
		case "statement":
			statement, dynamic := rawStatement(sub.Body)
			unresolved = append(unresolved, dynamic...)
			p.add(statement, Source{File: d.source.File, Line: sub.TypeRange.Start.Line})
		case "dynamic":
			unresolved = append(unresolved, dynamicName(dynamicLabel(sub)))
		}
	}
	return unresolved
}
