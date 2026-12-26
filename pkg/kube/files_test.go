package kube

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func mustLoadFiles(t *testing.T, defaultNamespace string, paths ...string) *Snapshot {
	t.Helper()
	snap, err := LoadFiles(paths, strings.NewReader(""), defaultNamespace)
	if err != nil {
		t.Fatalf("LoadFiles(%q): %v", paths, err)
	}
	return snap
}

func mustLoadStdin(t *testing.T, manifest string) *Snapshot {
	t.Helper()
	snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
	if err != nil {
		t.Fatalf("LoadFiles(stdin): %v", err)
	}
	return snap
}

// writeFile creates a file in a new temporary directory and returns its path.
func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func wantError(t *testing.T, err error, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want one containing %q", parts)
	}
	for _, part := range parts {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not contain %q", err, part)
		}
	}
}

// refs lists every object of the snapshot as "Kind/namespace/name", in the snapshot's order.
func refs(snap *Snapshot) []string {
	workloads := make([]string, 0, len(snap.Workloads))
	for i := range snap.Workloads {
		workloads = append(workloads, snap.Workloads[i].Ref.String())
	}
	return slices.Concat(
		refsOf("ServiceAccount", snap.ServiceAccounts),
		refsOf("Role", snap.Roles),
		refsOf("ClusterRole", snap.ClusterRoles),
		refsOf("RoleBinding", snap.RoleBindings),
		refsOf("ClusterRoleBinding", snap.ClusterRoleBindings),
		workloads)
}

func refsOf[T any, P interface {
	*T
	metav1.Object
}](kind string, objects []T) []string {
	out := make([]string, 0, len(objects))
	for i := range objects {
		obj := P(&objects[i])
		out = append(out, ObjectRef{kind, obj.GetNamespace(), obj.GetName()}.String())
	}
	return out
}

func wantRefs(t *testing.T, snap *Snapshot, want ...string) {
	t.Helper()
	if got := refs(snap); !slices.Equal(got, want) {
		t.Errorf("objects = %q\nwant      %q", got, want)
	}
}

func role(name string) string {
	return "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: " + name + ", namespace: agents}\n"
}

// multiSources is where testdata/multi.yaml defines its objects.
func multiSources(file string) map[ObjectRef]Source {
	return map[ObjectRef]Source{
		{"ServiceAccount", "agents", "first"}: {file, 3},
		{"Role", "agents", "second"}:          {file, 9},
		{"ClusterRole", "", "inline"}:         {file, 22},
		{"ClusterRoleBinding", "", "last"}:    {file, 23},
	}
}

func TestLoadFiles_SplitsDocumentsAndRecordsTheirFirstContentLine(t *testing.T) {
	snap := mustLoadFiles(t, "", "testdata/multi.yaml")

	wantRefs(t, snap, "ServiceAccount/agents/first", "Role/agents/second", "ClusterRole/inline", "ClusterRoleBinding/last")
	if want := multiSources("testdata/multi.yaml"); !reflect.DeepEqual(snap.Sources, want) {
		t.Errorf("Sources = %v\nwant      %v", snap.Sources, want)
	}
	if !snap.Offline {
		t.Error("Offline = false, want true")
	}
	if len(snap.Warnings) != 0 {
		t.Errorf("Warnings = %q, want none", snap.Warnings)
	}
	if got := snap.Roles[0].Rules; len(got) != 1 || !slices.Equal(got[0].Verbs, []string{"get"}) {
		t.Errorf("rules of the second document = %v, want one rule with verb get", got)
	}
	if got := snap.ClusterRoleBindings[0].RoleRef.Name; got != "inline" {
		t.Errorf("roleRef of the last document = %q, want inline", got)
	}
}

func TestLoadFiles_BOMAndLineEndingsDoNotShiftLines(t *testing.T) {
	content, err := os.ReadFile("testdata/multi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const bom = "\uFEFF"
	lf := string(content)
	variants := map[string]string{
		"BOM":          bom + lf,
		"CRLF":         strings.ReplaceAll(lf, "\n", "\r\n"),
		"BOM and CRLF": bom + strings.ReplaceAll(lf, "\n", "\r\n"),
		"CR only":      strings.ReplaceAll(lf, "\n", "\r"),
	}
	for name, manifest := range variants {
		t.Run(name, func(t *testing.T) {
			snap := mustLoadStdin(t, manifest)
			if want := multiSources("<stdin>"); !reflect.DeepEqual(snap.Sources, want) {
				t.Errorf("Sources = %v\nwant      %v", snap.Sources, want)
			}
		})
	}
}

func TestLoadFiles_SkipsYAMLDirectives(t *testing.T) {
	snap := mustLoadStdin(t, "%YAML 1.2\n---\n"+role("reader"))
	wantRefs(t, snap, "Role/agents/reader")
}

func TestLoadFiles_ReadsAnIndentedDocument(t *testing.T) {
	snap := mustLoadStdin(t, "---\n  apiVersion: v1\n  kind: ServiceAccount\n  metadata: {name: a, namespace: agents}\n")
	wantRefs(t, snap, "ServiceAccount/agents/a")
}

func TestLoadFiles_ReadsJSONFiles(t *testing.T) {
	snap := mustLoadFiles(t, "", "testdata/role.json")

	wantRefs(t, snap, "Role/agents/from-json")
	if got, want := snap.Sources[ObjectRef{"Role", "agents", "from-json"}], (Source{"testdata/role.json", 2}); got != want {
		t.Errorf("source = %v, want %v", got, want)
	}
}

func TestLoadFiles_RejectsAJSONFileWithMoreThanOneValue(t *testing.T) {
	path := writeFile(t, "two.json", "{\"kind\": \"A\"}\n{\"kind\": \"B\"}\n")
	_, err := LoadFiles([]string{path}, nil, "")
	wantError(t, err, "two.json:1: ", "line 2")
}

func TestLoadFiles_FlattensLists(t *testing.T) {
	snap := mustLoadFiles(t, "", "testdata/list.yaml")

	wantRefs(t, snap, "ServiceAccount/agents/listed", "ClusterRole/nested", "RoleBinding/agents/typed")
	want := map[ObjectRef]Source{
		{"ServiceAccount", "agents", "listed"}: {"testdata/list.yaml", 1},
		{"ClusterRole", "", "nested"}:          {"testdata/list.yaml", 1},
		{"RoleBinding", "agents", "typed"}:     {"testdata/list.yaml", 18},
	}
	if !reflect.DeepEqual(snap.Sources, want) {
		t.Errorf("Sources = %v\nwant      %v", snap.Sources, want)
	}
}

// nestedLists returns a Role inside depth List objects.
// kubectl takes every object with items for a list.
func TestLoadFiles_ReadsTheItemsOfAnObjectOfAnyKind(t *testing.T) {
	const items = "items:\n- {apiVersion: rbac.authorization.k8s.io/v1, kind: Role, metadata: {name: hidden, namespace: agents}}\n"
	wantRefs(t, mustLoadStdin(t, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"+items), "Role/agents/hidden")
	wantRefs(t, mustLoadStdin(t, role("outer")+items), "Role/agents/hidden", "Role/agents/outer")
	for _, value := range []string{"null", "[]", "{a: b}", "[a, 1]"} {
		wantRefs(t, mustLoadStdin(t, role("outer")+"items: "+value+"\n"), "Role/agents/outer")
	}
}

// kubectl looks for the kind in the core group then.
func TestLoadFiles_ReadsAnObjectWithoutAnAPIVersion(t *testing.T) {
	const pod = "kind: Pod\nmetadata: {name: a, namespace: agents}\n"
	wantRefs(t, mustLoadStdin(t, pod), "Pod/agents/a")
	wantRefs(t, mustLoadStdin(t, "kind: List\nitems:\n- {kind: Pod, metadata: {name: a, namespace: agents}}\n"), "Pod/agents/a")
}

func nestedLists(depth int) string {
	return strings.Repeat(`{"apiVersion": "v1", "kind": "List", "items": [`, depth) +
		`{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "deep", "namespace": "agents"}}` +
		strings.Repeat("]}", depth)
}

func TestLoadFiles_LimitsTheNestingOfLists(t *testing.T) {
	wantRefs(t, mustLoadStdin(t, nestedLists(8)), "Role/agents/deep")

	for _, depth := range []int{9, 4900} {
		path := writeFile(t, "deep.json", nestedLists(depth))
		start := time.Now()
		_, err := LoadFiles([]string{path}, nil, "")
		wantError(t, err, "deep.json:1: ", "nested more than 8 deep")
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("rejecting %d nested lists took %s", depth, elapsed)
		}
	}
}

func TestLoadFiles_RejectsAListWhoseItemsAreNotAnArray(t *testing.T) {
	_, err := LoadFiles([]string{"-"}, strings.NewReader("apiVersion: v1\nkind: List\nitems: {a: b}\n"), "")
	wantError(t, err, "<stdin>:1: ", "List", "items")
}

func TestLoadFiles_WalksDirectoriesIncludingHiddenOnesAndIgnoresForeignFiles(t *testing.T) {
	snap := mustLoadFiles(t, "", "testdata/tree")

	wantRefs(t, snap, "ServiceAccount/agents/agent", "Role/agents/hidden", "Role/agents/reader")
	if got, want := snap.Sources[ObjectRef{"Role", "agents", "reader"}].File, "testdata/tree/rbac/nested/role.yaml"; got != want {
		t.Errorf("file = %q, want %q", got, want)
	}
	if len(snap.Warnings) != 0 {
		t.Errorf("Warnings = %q, want none", snap.Warnings)
	}
}

func TestLoadFiles_SkipsGitDirectories(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"real.yaml", ".git/top.yaml", "sub/.git/nested.yaml"} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(role(strings.TrimSuffix(filepath.Base(name), ".yaml"))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wantRefs(t, mustLoadFiles(t, "", dir), "Role/agents/real")
}

func TestLoadFiles_RefusesAPathThatIsASymlink(t *testing.T) {
	target := writeFile(t, "role.yaml", role("real"))
	dir := t.TempDir()
	fileLink, dirLink := filepath.Join(dir, "link.yaml"), filepath.Join(dir, "link")
	for link, target := range map[string]string{fileLink: target, dirLink: filepath.Dir(target)} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{fileLink, dirLink, dirLink + "/", dirLink + "/."} {
		_, err := LoadFiles([]string{path}, nil, "")
		wantError(t, err, strings.TrimRight(path, "/."), "symbolic links are not followed")
	}

	wantRefs(t, mustLoadFiles(t, "", filepath.Join(dirLink, "role.yaml")), "Role/agents/real")
}

func TestLoadFiles_FailsOnADanglingSymlink(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link.yaml")
	if err := os.Symlink("nowhere", link); err != nil {
		t.Fatal(err)
	}
	_, err := LoadFiles([]string{link}, nil, "")
	wantError(t, err, link, "no such file")
}

// An unset variable in a script must not silently mean the working directory.
func TestLoadFiles_FailsOnAnEmptyPath(t *testing.T) {
	_, err := LoadFiles([]string{""}, nil, "")
	wantError(t, err, "no such file")
}

func TestLoadFiles_NeverFollowsSymlinksInDirectoriesAndWarnsWhenOneCouldHideAManifest(t *testing.T) {
	outside := writeFile(t, "outside.yaml", role("outside"))
	tests := []struct {
		name, link, target string
		warned             bool
	}{
		{"a manifest outside", "link.yaml", outside, true},
		{"a manifest in the directory", "link.yml", "real.yaml", true},
		{"a dangling manifest", "link.json", "nowhere", true},
		{"a directory outside", "link", filepath.Dir(outside), true},
		{"a directory in the directory", "link", ".", true},
		{"a manifest under another name", "link.txt", outside, false},
		{"a file that is no manifest", "CLAUDE.md", "AGENTS.md", false},
		{"a dangling link that is no manifest", "link", "nowhere", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range map[string]string{"real.yaml": role("real"), "AGENTS.md": "# notes"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			link := filepath.Join(dir, tt.link)
			if err := os.Symlink(tt.target, link); err != nil {
				t.Fatal(err)
			}

			snap := mustLoadFiles(t, "", dir, dir)

			wantRefs(t, snap, "Role/agents/real")
			var want []string
			if tt.warned {
				want = []string{"1 symbolic link was not followed (first: " + filepath.ToSlash(link) + ")"}
			}
			if !slices.Equal(snap.Warnings, want) {
				t.Errorf("Warnings = %q\nwant       %q", snap.Warnings, want)
			}
		})
	}
}

func TestLoadFiles_CountsTheSymlinksItDidNotFollow(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real.yaml"), []byte(role("real")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"b.yaml", "a.yaml"} {
		if err := os.Symlink("real.yaml", filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"2 symbolic links were not followed (first: " + filepath.ToSlash(filepath.Join(dir, "a.yaml")) + ")"}
	if got := mustLoadFiles(t, "", dir).Warnings; !slices.Equal(got, want) {
		t.Errorf("Warnings = %q\nwant       %q", got, want)
	}
}

func TestLoadFiles_ReadsAFileOnceWhenPathsOverlap(t *testing.T) {
	snap := mustLoadFiles(t, "", "testdata/tree", "testdata/tree/rbac/sa.yml", "./testdata/tree/rbac")
	wantRefs(t, snap, "ServiceAccount/agents/agent", "Role/agents/hidden", "Role/agents/reader")
}

func TestLoadFiles_FileIsRelativeUnderTheWorkingDirectoryElseAbsolute(t *testing.T) {
	inside, err := filepath.Abs("testdata/tree/rbac/sa.yml")
	if err != nil {
		t.Fatal(err)
	}
	outside := writeFile(t, "role.yaml", role("outside"))

	snap := mustLoadFiles(t, "", inside, outside)

	if got, want := snap.Sources[ObjectRef{"ServiceAccount", "agents", "agent"}].File, "testdata/tree/rbac/sa.yml"; got != want {
		t.Errorf("file under the working directory = %q, want %q", got, want)
	}
	if got, want := snap.Sources[ObjectRef{"Role", "agents", "outside"}].File, filepath.ToSlash(outside); got != want {
		t.Errorf("file elsewhere = %q, want %q", got, want)
	}
}

func TestLoadFiles_ReadsStdinOnce(t *testing.T) {
	snap := mustLoadStdin(t, "\n"+role("reader"))
	if got, want := snap.Sources[ObjectRef{"Role", "agents", "reader"}], (Source{"<stdin>", 2}); got != want {
		t.Errorf("source = %v, want %v", got, want)
	}

	_, err := LoadFiles([]string{"-", "-"}, strings.NewReader(role("reader")), "")
	wantError(t, err, "stdin", "once")
}

func TestLoadFiles_HintsAtUnrenderedHelmTemplates(t *testing.T) {
	_, err := LoadFiles([]string{"testdata/chart"}, nil, "")
	wantError(t, err, "testdata/chart/templates/role.yaml:1: ",
		`(this looks like an unrendered Helm template: render it first with "helm template")`)
}

func TestLoadFiles_ReportsSyntaxErrorsWithFileLines(t *testing.T) {
	_, err := LoadFiles([]string{"-"}, strings.NewReader(role("ok")+"---\n# note\na: 1\nb: [\n"), "")
	wantError(t, err, "<stdin>:6: ", "line 7")
	if strings.Contains(err.Error(), "Helm") {
		t.Errorf("error %q blames Helm for a file without templates", err)
	}
}

func TestLoadFiles_RejectsDuplicateKeys(t *testing.T) {
	t.Run("YAML", func(t *testing.T) {
		_, err := LoadFiles([]string{"-"}, strings.NewReader(role("a")+"---\n"+role("b")+"rules: []\nrules: []\n"), "")
		wantError(t, err, "<stdin>:5: ", "line 9", `"rules" already set`)
	})
	t.Run("JSON", func(t *testing.T) {
		path := writeFile(t, "dup.json", `{"kind": "Role", "rules": [{"verbs": ["*"], "verbs": ["get"]}]}`)
		_, err := LoadFiles([]string{path}, nil, "")
		wantError(t, err, "dup.json:1: ", `"verbs" already set`)
	})
}

// The API server matches field names case-sensitively, so "Rules" is an unknown field there and must not replace "rules" here.
func TestLoadFiles_FieldNamesAreCaseSensitive(t *testing.T) {
	snap := mustLoadStdin(t, role("a")+"rules: [{apiGroups: [''], resources: [secrets], verbs: [list]}]\nRules: []\nunknownField: 1\n")
	if got := snap.Roles[0].Rules; len(got) != 1 || got[0].Resources[0] != "secrets" {
		t.Errorf("rules = %v, want the secrets rule", got)
	}
}

func TestLoadFiles_RejectsObjectsWithoutAName(t *testing.T) {
	manifests := map[string]string{
		"Pod":            "apiVersion: v1\nkind: Pod\nmetadata: {namespace: agents}\n",
		"ServiceAccount": "apiVersion: v1\nkind: ServiceAccount\nmetadata: {generateName: agent-}\n",
		"Role":           "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {generateName: reader-}\n",
	}
	for kind, manifest := range manifests {
		t.Run(kind, func(t *testing.T) {
			_, err := LoadFiles([]string{"-"}, strings.NewReader("---\n"+manifest), "")
			wantError(t, err, "<stdin>:2: ", kind+" has no metadata.name")
		})
	}
}

func TestLoadFiles_RejectsObjectsThatDoNotDecode(t *testing.T) {
	_, err := LoadFiles([]string{"-"}, strings.NewReader(role("a")+"rules: everything\n"), "")
	wantError(t, err, "<stdin>:1: ", "Role")
}

func TestLoadFiles_DefaultsMissingNamespaces(t *testing.T) {
	const manifest = `
apiVersion: v1
kind: ServiceAccount
metadata: {name: a}
---
apiVersion: v1
kind: Pod
metadata: {name: b}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: c, namespace: set}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: d, namespace: cluster-scoped-objects-have-none}
`
	tests := []struct {
		defaultNamespace, namespace string
		warnings                    []string
	}{
		{"", "default", []string{`2 namespaced objects have no metadata.namespace: assumed "default" (set -n to choose)`}},
		{"agents", "agents", nil}, // the caller chose: nothing is assumed
	}
	for _, tt := range tests {
		t.Run(tt.namespace, func(t *testing.T) {
			snap, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), tt.defaultNamespace)
			if err != nil {
				t.Fatal(err)
			}
			wantRefs(t, snap, "ServiceAccount/"+tt.namespace+"/a", "ServiceAccount/set/c", "ClusterRole/d", "Pod/"+tt.namespace+"/b")
			if !slices.Equal(snap.Warnings, tt.warnings) {
				t.Errorf("Warnings = %q, want %q", snap.Warnings, tt.warnings)
			}
			if _, ok := snap.Sources[ObjectRef{"Pod", tt.namespace, "b"}]; !ok {
				t.Errorf("Sources = %v, want the pod under its assumed namespace", snap.Sources)
			}
		})
	}
}

func TestLoadFiles_WarnsInTheSingularAboutOneObject(t *testing.T) {
	snap := mustLoadStdin(t, "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: a}\n")
	want := []string{`1 namespaced object has no metadata.namespace: assumed "default" (set -n to choose)`}
	if !slices.Equal(snap.Warnings, want) {
		t.Errorf("Warnings = %q, want %q", snap.Warnings, want)
	}
}

func TestLoadFiles_FailsWhenNothingIsRecognised(t *testing.T) {
	empty := t.TempDir()
	_, err := LoadFiles([]string{"testdata/tree/values.yaml", empty}, nil, "")
	wantError(t, err, "no RBAC or workload objects found in testdata/tree/values.yaml, "+empty)
}

func TestLoadFiles_FailsOnAMissingPath(t *testing.T) {
	_, err := LoadFiles([]string{"testdata/tree", "testdata/nowhere"}, nil, "")
	wantError(t, err, "testdata/nowhere", "no such file")
}

func TestLoadFiles_IgnoresObjectsThatAreNotOurs(t *testing.T) {
	ignored := map[string]string{
		"a Role of another API group": "apiVersion: iam.example.com/v1\nkind: Role\nmetadata: {name: x}\n",
		"a Deployment without group":  "apiVersion: v1\nkind: Deployment\nmetadata: {name: x}\n",
		"a document without version":  "kind: Pod\n",
		"a kind that is not a string": "apiVersion: v1\nkind: {a: b}\n",
		"a scalar":                    "hello\n",
		"null":                        "~\n",
	}
	for name, manifest := range ignored {
		t.Run(name, func(t *testing.T) {
			wantRefs(t, mustLoadStdin(t, manifest+"---\n"+role("reader")), "Role/agents/reader")
		})
	}
}

func TestLoadFiles_AcceptsOldAPIVersions(t *testing.T) {
	snap := mustLoadFiles(t, "", "testdata/old-versions.yaml")

	wantRefs(t, snap, "ClusterRole/old", "CronJob/agents/nightly", "Deployment/agents/web")
	for _, w := range snap.Workloads {
		if w.ServiceAccount != "old-sa" {
			t.Errorf("%s runs as %q, want old-sa", w.Ref, w.ServiceAccount)
		}
	}
	if got := snap.ClusterRoles[0].Rules; len(got) != 1 {
		t.Errorf("rules = %v, want one", got)
	}
}

func TestLoadFiles_RejectsOversizedInput(t *testing.T) {
	path := writeFile(t, "big.yaml", "")
	if err := os.Truncate(path, 20<<20+1); err != nil {
		t.Fatal(err)
	}
	_, err := LoadFiles([]string{path}, nil, "")
	wantError(t, err, "big.yaml", "20 MiB")

	_, err = LoadFiles([]string{"-"}, bytes.NewReader(bytes.Repeat([]byte("#"), 20<<20+1)), "")
	wantError(t, err, "<stdin>", "20 MiB")
}

// The YAML parser returns the first document of its input and says nothing about the rest. It also ends lines at
// three characters that other tools treat as text.
func TestLoadFiles_NeverDropsContentSilently(t *testing.T) {
	const account = "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: a, namespace: agents}"
	const jsonRole = `{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "r", "namespace": "agents"}}`
	rejected := map[string]string{
		"JSON objects without a separator": jsonRole + "\n" + jsonRole + "\n",
		"YAML after a JSON object":         jsonRole + "\n" + role("r"),
	}
	for name, lineBreak := range map[string]string{"U+0085": "\u0085", "U+2028": "\u2028", "U+2029": "\u2029"} {
		rejected["document after "+name] = account + lineBreak + "---\n" + role("hidden")
		rejected["separator followed by "+name] = account + "\n---" + lineBreak + role("hidden")

		t.Run("comment ended by "+name, func(t *testing.T) {
			hidden := "# note" + lineBreak + strings.ReplaceAll(role("hidden"), "\n", lineBreak)
			for _, separator := range []string{"---\n", "--- "} {
				snap := mustLoadStdin(t, account+"\n"+separator+hidden)
				wantRefs(t, snap, "ServiceAccount/agents/a", "Role/agents/hidden")
			}
		})
		t.Run("text with "+name, func(t *testing.T) {
			wantRefs(t, mustLoadStdin(t, role("r")+"# one"+lineBreak+"# two\n"), "Role/agents/r")
		})
	}
	for name, manifest := range rejected {
		t.Run(name, func(t *testing.T) {
			_, err := LoadFiles([]string{"-"}, strings.NewReader(manifest), "")
			wantError(t, err, "<stdin>:1: ", "more content after the end of the document", "U+2028")
		})
	}
}

// A parser without a depth limit would exhaust the stack, which Go cannot recover from.
func TestLoadFiles_RejectsExcessiveNesting(t *testing.T) {
	nested := strings.Repeat("[", 1<<20)
	for _, name := range []string{"deep.yaml", "deep.json"} {
		_, err := LoadFiles([]string{writeFile(t, name, nested)}, nil, "")
		wantError(t, err, name+":1: ", "depth")
	}
}

// Split as bytes, UTF-16 would reach the YAML parser as one document and lose all but the first.
func TestLoadFiles_RejectsTextThatIsNotUTF8(t *testing.T) {
	_, err := LoadFiles([]string{writeFile(t, "utf16.yaml", "\xff\xfek\x00")}, nil, "")
	wantError(t, err, "utf16.yaml", "UTF-8")
}

func TestLoadFiles_OutputDoesNotDependOnDocumentOrder(t *testing.T) {
	types := []string{
		"v1 ServiceAccount", "v1 Pod", "apps/v1 Deployment", "rbac.authorization.k8s.io/v1 Role",
		"rbac.authorization.k8s.io/v1 ClusterRole", "rbac.authorization.k8s.io/v1 RoleBinding",
		"rbac.authorization.k8s.io/v1 ClusterRoleBinding",
	}
	names := []string{"{name: n3, namespace: b}", "{name: n2, namespace: a}", "{name: n1, namespace: a}"}
	docs := make([]string, 0, len(types)*len(names))
	for _, objectType := range types {
		version, kind, _ := strings.Cut(objectType, " ")
		for _, name := range names {
			docs = append(docs, "apiVersion: "+version+"\nkind: "+kind+"\nmetadata: "+name+"\n")
		}
	}
	forward := mustLoadStdin(t, strings.Join(docs, "---\n"))
	slices.Reverse(docs)
	backward := mustLoadStdin(t, strings.Join(docs, "---\n"))

	wantRefs(t, forward,
		"ServiceAccount/a/n1", "ServiceAccount/a/n2", "ServiceAccount/b/n3",
		"Role/a/n1", "Role/a/n2", "Role/b/n3",
		"ClusterRole/n1", "ClusterRole/n2", "ClusterRole/n3",
		"RoleBinding/a/n1", "RoleBinding/a/n2", "RoleBinding/b/n3",
		"ClusterRoleBinding/n1", "ClusterRoleBinding/n2", "ClusterRoleBinding/n3",
		"Deployment/a/n1", "Pod/a/n1", "Deployment/a/n2", "Pod/a/n2", "Deployment/b/n3", "Pod/b/n3")
	wantRefs(t, backward, refs(forward)...)
}

func TestLoadFiles_KeepsEveryDefinitionAndTheFirstSource(t *testing.T) {
	snap := mustLoadStdin(t, role("twice")+"---\n"+role("twice"))

	wantRefs(t, snap, "Role/agents/twice", "Role/agents/twice")
	if got, want := snap.Sources[ObjectRef{"Role", "agents", "twice"}], (Source{"<stdin>", 1}); got != want {
		t.Errorf("source = %v, want %v", got, want)
	}
}

func TestLoadFiles_ReducesWorkloadsOfEveryKind(t *testing.T) {
	snap := mustLoadFiles(t, "", "testdata/workloads.yaml")

	yes, no := true, false
	none := map[string]string{}
	want := []Workload{
		{Ref: ObjectRef{"CronJob", "agents", "cronjob"}, ServiceAccount: "sa-cronjob", Labels: map[string]string{"app": "cron", "role": "agent"}},
		{Ref: ObjectRef{"DaemonSet", "agents", "daemonset"}, ServiceAccount: "default", Labels: none},
		{
			Ref: ObjectRef{"Deployment", "agents", "deployment"}, ServiceAccount: "sa-deployment", Automount: &yes,
			Labels: map[string]string{"app": "template", "team": "ml", "role": "agent"},
		},
		{Ref: ObjectRef{"Job", "agents", "job"}, ServiceAccount: "sa-job", Labels: none},
		{Ref: ObjectRef{"Pod", "agents", "owned-by-custom-resource"}, ServiceAccount: "default", Labels: none},
		{Ref: ObjectRef{"Pod", "agents", "owned-without-controller"}, ServiceAccount: "default", Labels: none},
		{Ref: ObjectRef{"Pod", "agents", "pod"}, ServiceAccount: "sa-pod", Automount: &no, Labels: map[string]string{"app": "pod"}},
		{Ref: ObjectRef{"ReplicaSet", "agents", "replicaset"}, ServiceAccount: "sa-replicaset", Labels: none},
		{Ref: ObjectRef{"StatefulSet", "agents", "statefulset"}, ServiceAccount: "sa-deprecated-field", Labels: none},
	}
	if !reflect.DeepEqual(snap.Workloads, want) {
		t.Errorf("Workloads = %+v\nwant        %+v", snap.Workloads, want)
	}
	if _, ok := snap.Sources[ObjectRef{"Pod", "agents", "owned-by-replicaset"}]; ok {
		t.Error("the skipped pod has a source")
	}
}

// workload returns a manifest of a workload in namespace agents; owner is "apiVersion Kind name", or "" for none.
func workload(apiVersion, kind, name, owner string) string {
	manifest := "apiVersion: " + apiVersion + "\nkind: " + kind + "\nmetadata:\n  name: " + name + "\n  namespace: agents\n"
	if owner == "" {
		return manifest
	}
	ref := strings.Fields(owner)
	return manifest + "  ownerReferences: [{apiVersion: " + ref[0] + ", kind: " + ref[1] + ", name: " + ref[2] + ", uid: u, controller: true}]\n"
}

// runAs sets the ServiceAccount of a manifest made by workload.
func runAs(serviceAccount, manifest string) string {
	return withPodSpec("{serviceAccountName: "+serviceAccount+"}", manifest)
}

// automount sets automountServiceAccountToken in a manifest made by workload.
func automount(value, manifest string) string {
	return withPodSpec("{automountServiceAccountToken: "+value+"}", manifest)
}

func withPodSpec(spec, manifest string) string {
	if strings.Contains(manifest, "kind: Pod\n") {
		return manifest + "spec: " + spec + "\n"
	}
	return manifest + "spec: {template: {spec: " + spec + "}}\n"
}

func TestLoadFiles_DropsAWorkloadOnlyWhenItsControllerIsLoaded(t *testing.T) {
	deployment := workload("apps/v1", "Deployment", "web", "")
	replicaSet := workload("apps/v1", "ReplicaSet", "web-1", "apps/v1 Deployment web")
	pod := workload("v1", "Pod", "web-1-a", "apps/v1 ReplicaSet web-1")
	tests := []struct {
		name string
		docs []string
		want []string
	}{
		{"an absent owner hides nothing", []string{pod}, []string{"Pod/agents/web-1-a"}},
		{"a loaded owner stands for its pod", []string{workload("apps/v1", "ReplicaSet", "web-1", ""), pod}, []string{"ReplicaSet/agents/web-1"}},
		{"a chain collapses to its root", []string{deployment, replicaSet, pod}, []string{"Deployment/agents/web"}},
		{"a chain collapses to the first owner that is loaded", []string{replicaSet, pod}, []string{"ReplicaSet/agents/web-1"}},
		{
			"an owner of the same name in another namespace is not the owner",
			[]string{strings.Replace(deployment, "namespace: agents", "namespace: other", 1), workload("v1", "Pod", "p", "apps/v1 Deployment web")},
			[]string{"Pod/agents/p", "Deployment/other/web"},
		},
		{
			"a pod that runs as the ServiceAccount of its owner is dropped",
			[]string{runAs("agent", replicaSet), runAs("agent", pod)},
			[]string{"ReplicaSet/agents/web-1"},
		},
		{
			"a pod that runs as another ServiceAccount than its owner is kept",
			[]string{replicaSet, runAs("admin", pod)},
			[]string{"ReplicaSet/agents/web-1", "Pod/agents/web-1-a"},
		},
		{
			"an unset ServiceAccount is the default one",
			[]string{replicaSet, runAs("default", pod)},
			[]string{"ReplicaSet/agents/web-1"},
		},
		{
			"a chain that agrees on the ServiceAccount collapses to its root",
			[]string{runAs("agent", deployment), runAs("agent", replicaSet), runAs("agent", pod)},
			[]string{"Deployment/agents/web"},
		},
		{
			"a chain keeps the pod that alone runs as another ServiceAccount",
			[]string{runAs("agent", deployment), runAs("agent", replicaSet), runAs("admin", pod)},
			[]string{"Deployment/agents/web", "Pod/agents/web-1-a"},
		},
		{
			"a pod that automounts its token under an owner that does not is kept",
			[]string{automount("false", replicaSet), automount("true", pod)},
			[]string{"ReplicaSet/agents/web-1", "Pod/agents/web-1-a"},
		},
		{
			"a pod that sets automount under an owner that does not set it is kept",
			[]string{replicaSet, automount("true", pod)},
			[]string{"ReplicaSet/agents/web-1", "Pod/agents/web-1-a"},
		},
		{
			"a pod that leaves automount unset under an owner that sets it is kept",
			[]string{automount("false", replicaSet), pod},
			[]string{"ReplicaSet/agents/web-1", "Pod/agents/web-1-a"},
		},
		{
			"a pod with the automount setting of its owner is dropped",
			[]string{automount("false", replicaSet), automount("false", pod)},
			[]string{"ReplicaSet/agents/web-1"},
		},
		{"a pod cannot hide behind itself", []string{workload("v1", "Pod", "p", "v1 Pod p")}, []string{"Pod/agents/p"}},
		{
			"workloads cannot hide behind each other",
			[]string{workload("v1", "Pod", "a", "v1 Pod b"), workload("v1", "Pod", "b", "v1 Pod a")},
			[]string{"Pod/agents/a", "Pod/agents/b"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 2 {
				snap := mustLoadStdin(t, strings.Join(tt.docs, "---\n"))
				wantRefs(t, snap, tt.want...)
				if len(snap.Sources) != len(tt.want) {
					t.Errorf("Sources = %v, want those of %q only", snap.Sources, tt.want)
				}
				slices.Reverse(tt.docs)
			}
		})
	}
}

func TestLoadFiles_NamesAWorkloadByItsGenerateName(t *testing.T) {
	snap := mustLoadStdin(t, "apiVersion: batch/v1\nkind: Job\nmetadata: {generateName: migrate-, namespace: agents}\n")

	wantRefs(t, snap, "Job/agents/migrate-")
	if got, want := snap.Sources[ObjectRef{"Job", "agents", "migrate-"}], (Source{"<stdin>", 1}); got != want {
		t.Errorf("source = %v, want %v", got, want)
	}
}

func TestLoadFiles_CollectsSecretNamesFromVolumesAndEnvironment(t *testing.T) {
	snap := mustLoadFiles(t, "", "testdata/secrets.yaml")

	want := []string{"env", "env-from", "init-env", "init-env-from", "projected", "volume"}
	if got := snap.Workloads[0].SecretNames; !slices.Equal(got, want) {
		t.Errorf("SecretNames = %q, want %q", got, want)
	}
}

// Nobody applies a status, so it could only hide the pod.
func TestLoadFiles_DoesNotBelieveThatAPodHasFinished(t *testing.T) {
	snap := mustLoadStdin(t, "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: ci}\nstatus: {phase: Succeeded}\n---\n"+
		"apiVersion: batch/v1\nkind: Job\nmetadata: {name: b, namespace: ci}\nstatus: {conditions: [{type: Complete, status: 'True'}]}\n")
	wantRefs(t, snap, "Pod/ci/a", "Job/ci/b")
	for _, w := range snap.Workloads {
		if w.Finished {
			t.Errorf("%s has finished, says its manifest", w.Ref)
		}
	}
}
