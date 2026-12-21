package eks

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// maxFileSize is far above any real Terraform or JSON file and keeps a hostile one from exhausting memory.
const maxFileSize = 20 << 20

// Load reads the IAM roles, policies and Pod Identity associations defined in the *.tf, *.tofu and *.json files
// under dir. Nothing is executed and nothing outside dir is read; what cannot be resolved statically is named in
// Inventory.Warnings. Every directory is a scope of its own: names and addresses resolve only within it.
func Load(dir string) (*Inventory, error) {
	inv := &Inventory{Managed: map[string][]*Document{}, tags: map[*Document]sessionTags{}}
	scopes, err := findFiles(dir, inv)
	if err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		return nil, fmt.Errorf("no *.tf, *.tofu or *.json files found in %s", dir)
	}
	for _, files := range scopes {
		s := &scope{inv: inv, links: map[link]bool{}, policyARNs: map[string][]*Document{}, peoplesARNs: map[string]bool{}}
		if err := s.load(files); err != nil {
			return nil, err
		}
		inv.Roles = append(inv.Roles, s.roles...)
	}
	inv.warnUnfollowed()
	slices.Sort(inv.Warnings)
	inv.Warnings = slices.Compact(inv.Warnings)
	return inv, nil
}

// findFiles returns the files to read, grouped by directory, in lexical order.
func findFiles(dir string, inv *Inventory) ([][]string, error) {
	if dir != "" { // Clean would make it the working directory
		dir = filepath.Clean(dir) // Lstat follows a link that is written with a trailing slash
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("reading IAM files: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory (symlinks are not followed)", dir)
	}
	byDir := map[string][]string{}
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir():
			// .git has no configuration, and .terraform is a cache: the providers and modules that "terraform init"
			// downloads. Any other hidden directory may hold policies and is read.
			if path != dir && (entry.Name() == ".git" || entry.Name() == ".terraform") {
				return filepath.SkipDir
			}
		case entry.Type()&fs.ModeSymlink != 0:
			inv.warnf("%s: symlinks are not followed; not audited", displayPath(path))
		case entry.Type().IsRegular() && (isTerraform(path) || isJSON(path)):
			byDir[filepath.Dir(path)] = append(byDir[filepath.Dir(path)], path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading IAM files: %w", err)
	}
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	scopes := make([][]string, 0, len(dirs))
	for _, d := range dirs {
		scopes = append(scopes, byDir[d])
	}
	return scopes, nil
}

func isTerraform(path string) bool {
	return strings.HasSuffix(path, ".tf") || strings.HasSuffix(path, ".tofu")
}

func isJSON(path string) bool { return strings.HasSuffix(path, ".json") }

func readFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("reading IAM files: %w", err)
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("%s: file is larger than %d MiB", displayPath(path), maxFileSize>>20)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading IAM files: %w", err)
	}
	return content, nil
}

// displayPath is path relative to the working directory when it is under it, else absolute; slash-separated.
func displayPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	if wd, err := os.Getwd(); err == nil {
		if rel, err := filepath.Rel(wd, abs); err == nil && filepath.IsLocal(rel) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(abs)
}

func (inv *Inventory) warnf(format string, args ...any) {
	inv.Warnings = append(inv.Warnings, fmt.Sprintf(format, args...))
}

// scope is one directory while it is read.
type scope struct {
	inv          *Inventory
	roles        []*Role
	associations []namedAssociation
	links        map[link]bool
	attachments  []attachment           // in JSON files, of policies that may be anywhere in the directory
	policyARNs   map[string][]*Document // the managed policies in JSON files
	peoplesARNs  map[string]bool        // the managed policies that users and groups have in JSON files
}

// attachment is a managed policy of a role, by its ARN.
type attachment struct {
	file, role, arn string
}

// namedAssociation is an association whose role may be known only by name until the whole directory is read.
type namedAssociation struct {
	Association
	roleName string
	// target_role_arn, when it is set: EKS assumes it from the role, so the trust policy of the target leads there
	hasTarget  bool
	targetName string
	targetRole *Role
	tags       sessionTags
	label      string // for warnings
}

func (s *scope) load(files []string) error {
	if err := s.loadTerraform(files); err != nil {
		return err
	}
	for _, path := range files {
		if !isJSON(path) {
			continue
		}
		if err := s.loadJSON(path); err != nil {
			return err
		}
	}
	for _, a := range s.attachments {
		if _, found := s.policyARNs[a.arn]; !found {
			s.inv.warnf("%s: role %q: policy_arn (%s) does not name a policy of this directory; not audited", a.file, a.role, a.arn)
		}
	}
	s.mergeRoles()
	s.linkCustomerPolicies()
	s.linkAssociations()
	return nil
}

// mergeRoles gives a trust policy to the roles that were read without one: "aws iam" prints the trust policy and
// the role policies with separate commands. Two trust policies of one name, however, are two roles (say, of two
// accounts), and it is not known which of them such a part belongs to, so it is audited under each.
func (s *scope) mergeRoles() {
	var whole, parts []*Role
	for _, role := range s.roles {
		if role.Trust != nil || role.Name == "" {
			whole = append(whole, role)
		} else {
			parts = append(parts, role)
		}
	}
	s.roles = slices.Clone(whole)
	for _, part := range parts {
		candidates := rolesNamed(whole, part.Name)
		if len(candidates) == 0 {
			s.roles = append(s.roles, part)
			continue
		}
		if len(part.Policies) == 0 {
			continue
		}
		if len(candidates) > 1 {
			s.inv.warnf("%s: role %q is ambiguous: %d roles of this directory have that name; its policies are audited under each of them",
				part.Source.File, part.Name, len(candidates))
		}
		for _, role := range candidates {
			s.roles = append(s.roles, &Role{
				Name: role.Name, Path: role.Path, Account: role.Account, namePattern: role.namePattern, Address: role.Address, Trust: role.Trust, Policies: part.Policies, Source: part.Source,
			})
		}
	}
}

func (s *scope) linkAssociations() {
	for i := range s.associations {
		a := &s.associations[i]
		roles := rolesNamed(s.roles, a.roleName)
		if a.Role != nil {
			roles = []*Role{a.Role}
		}
		s.inv.noteTags(a.tags, roles)
		if a.Role == nil && a.roleName == "" && a.tags != hasTags {
			s.inv.noteTags(a.tags, s.roles) // it could be of any
		}
		if a.Namespace == "" || a.ServiceAccount == "" {
			s.inv.warnf("%s: namespace or service_account is not statically resolvable; association ignored", a.label)
			continue
		}
		if len(roles) == 0 {
			s.inv.warnf("%s: role_arn does not name a role of this directory; association ignored", a.label)
		}
		isOwn := func(target *Role) bool { return slices.Contains(roles, target) } // the same name in another account
		if a.hasTarget && a.targetRole == nil && len(slices.DeleteFunc(rolesNamed(s.roles, a.targetName), isOwn)) == 0 {
			s.inv.warnf("%s: target_role_arn is not statically known or not a role of this directory; the target role is not assessed", a.label)
		}
		for _, role := range roles {
			association := a.Association
			association.Role = role
			s.inv.Associations = append(s.inv.Associations, association)
		}
	}
}

// roleNameOf returns the role name of an IAM role ARN of which the part before the role may be unknown:
// "arn:aws:iam::${local.account}:role/team/agent". It returns "" when the name or its path is not known.
func roleNameOf(arn string) string {
	if isKnown(arn) {
		return RoleNameFromARN(arn)
	}
	const marker = ":role/"
	i := strings.LastIndex(arn, marker)
	if i < 0 || !isKnown(arn[i:]) {
		return ""
	}
	return arn[strings.LastIndex(arn, "/")+1:]
}

func rolesNamed(roles []*Role, name string) []*Role {
	var named []*Role
	for _, role := range roles {
		if name != "" && role.Name == name {
			named = append(named, role)
		}
	}
	return named
}
