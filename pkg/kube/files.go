package kube

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	maxFileSize  = 20 << 20
	maxListDepth = 8 // kubectl nests List objects one deep; every level decodes what it contains again
	stdinPath    = "-"
	stdinName    = "<stdin>"
)

// LoadFiles reads the RBAC objects, ServiceAccounts and workloads defined in paths: manifest files,
// directories, or "-" for stdin. Namespaced objects without a namespace get defaultNamespace.
func LoadFiles(paths []string, stdin io.Reader, defaultNamespace string) (*Snapshot, error) {
	l, err := readFiles(paths, stdin, defaultNamespace)
	if err != nil {
		return nil, err
	}
	if l.recognised == 0 {
		return nil, nothingFound(paths)
	}
	l.finish()
	return l.snap, nil
}

// readFiles returns a loader that has read paths and is not finished.
func readFiles(paths []string, stdin io.Reader, defaultNamespace string) (*loader, error) {
	workingDir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	l := &loader{
		collector:        collector{snap: &Snapshot{Offline: true, Sources: map[ObjectRef]Source{}}},
		workingDir:       workingDir,
		defaultNamespace: defaultNamespace,
		read:             map[string]bool{},
	}
	for _, path := range paths {
		if path == stdinPath {
			err = l.loadStdin(stdin)
		} else {
			err = l.loadPath(path)
		}
		if err != nil {
			return nil, err
		}
	}
	l.snap.Warnings = l.warnings()
	return l, nil
}

func nothingFound(paths []string) error {
	return fmt.Errorf("no RBAC or workload objects found in %s", strings.Join(paths, ", "))
}

type loader struct {
	collector
	workingDir       string
	defaultNamespace string
	read             map[string]bool // inputs already read: overlapping paths must not double the objects

	recognised   int      // objects of a kind the audit reads
	unnamespaced int      // namespaced ones without a namespace, when the caller chose no default
	symlinks     []string // not followed, though a manifest could be behind them
}

func (l *loader) warnings() []string {
	var warnings []string
	if l.unnamespaced > 0 {
		warnings = append(warnings, fmt.Sprintf("%s no metadata.namespace: assumed %q (set -n to choose)",
			count(l.unnamespaced, "namespaced object has", "namespaced objects have"), metav1.NamespaceDefault))
	}
	if len(l.symlinks) > 0 {
		warnings = append(warnings, fmt.Sprintf("%s not followed (first: %s)",
			count(len(l.symlinks), "symbolic link was", "symbolic links were"), l.symlinks[0]))
	}
	return warnings
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func (l *loader) loadStdin(stdin io.Reader) error {
	if l.read[stdinName] {
		return errors.New(`stdin ("-") can be read only once`)
	}
	l.read[stdinName] = true
	return l.loadFile(stdinName, false, stdin)
}

// loadPath loads a path the user named. In CI the user fixes the name but a pull request decides what is there, so a
// symbolic link to a file or directory is refused: it could lead anywhere on the machine. A link to anything else is
// read: the shell's <(command) is a link to a pipe on Linux. Links among the parent directories are fine.
func (l *loader) loadPath(path string) error {
	if path != "" { // Clean would turn it into the working directory
		path = filepath.Clean(path) // Lstat follows a link that is written with a trailing slash
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		if info, err = os.Stat(path); err != nil {
			return err
		}
		if info.IsDir() || info.Mode().IsRegular() {
			return fmt.Errorf("%s is a symbolic link: symbolic links are not followed, pass its target instead", path)
		}
	}
	if info.IsDir() {
		return l.loadDir(path)
	}
	return l.openFile(path, func() (*os.File, error) { return os.Open(path) })
}

// loadDir loads the manifests below dir. os.Root keeps every open inside dir, even if a link appears during the walk.
func (l *loader) loadDir(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		path := filepath.Join(dir, filepath.FromSlash(name))
		switch {
		case err != nil:
			return fmt.Errorf("%s: %w", path, err)
		case entry.IsDir():
			// Git's own store: git refuses to track anything in it, so a pull request cannot put manifests there.
			// Other hidden directories are read, as "kubectl apply -R" does.
			if name != "." && entry.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		case entry.Type()&fs.ModeSymlink != 0:
			if link := l.displayName(path); couldHideManifest(path) && !slices.Contains(l.symlinks, link) {
				l.symlinks = append(l.symlinks, link)
			}
			return nil
		case !entry.Type().IsRegular() || !isManifestName(name):
			return nil
		}
		return l.openFile(path, func() (*os.File, error) { return root.Open(filepath.FromSlash(name)) })
	})
}

func isManifestName(name string) bool {
	return slices.Contains([]string{".yaml", ".yml", ".json"}, filepath.Ext(name))
}

// couldHideManifest reports whether the walk would have read something at link, had it not been a symbolic link.
// It looks at what kind of thing the link leads to, never at the content.
func couldHideManifest(link string) bool {
	if isManifestName(link) {
		return true
	}
	info, err := os.Stat(link)
	return err == nil && info.IsDir()
}

func (l *loader) openFile(path string, open func() (*os.File, error)) error {
	name := l.displayName(path)
	if l.read[name] {
		return nil
	}
	l.read[name] = true
	f, err := open()
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	defer f.Close()
	return l.loadFile(name, filepath.Ext(path) == ".json", f)
}

// displayName is the Source.File of a path.
func (l *loader) displayName(path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(l.workingDir, path)
	}
	path = filepath.Clean(path)
	if rel, err := filepath.Rel(l.workingDir, path); err == nil && filepath.IsLocal(rel) {
		path = rel
	}
	return filepath.ToSlash(path)
}

func (l *loader) loadFile(name string, isJSON bool, r io.Reader) error {
	data, err := readText(r)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	docs, toJSON := splitDocuments(data), yamlToJSON
	if isJSON {
		docs, toJSON = jsonDocument(data), checkJSON
	}
	for _, doc := range docs {
		raw, err := toJSON(doc)
		if err != nil {
			hint := ""
			if bytes.Contains(data, []byte("{{")) {
				hint = helmHint
			}
			return fmt.Errorf("%s:%d: %w%s", name, doc.line, err, hint)
		}
		if err := l.loadObject(raw, metav1.TypeMeta{}, 0, Source{File: name, Line: doc.line}); err != nil {
			return fmt.Errorf("%s:%d: %w", name, doc.line, err)
		}
	}
	return nil
}
