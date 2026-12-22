package kube

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"sigs.k8s.io/yaml"
	yamlparser "sigs.k8s.io/yaml/goyaml.v2"
)

const helmHint = ` (this looks like an unrendered Helm template: render it first with "helm template")`

// unicodeBreaks end a line, and so a comment or a document, for the YAML parser but not for splitDocuments.
const unicodeBreaks = "\u0085\u2028\u2029"

var errMoreContent = errors.New(`more content after the end of the document: separate documents with a "---" line ` +
	"(note that YAML also ends a line at U+0085, U+2028 and U+2029)")

// document is one YAML document of a file, from its first content line on.
type document struct {
	text []byte
	line int // 1-based line of the file that text starts on
}

// splitDocuments splits YAML with "\n" line endings at its document markers and drops empty documents.
// Blank lines, comments and directives before the content of a document are not part of it.
func splitDocuments(data []byte) []document {
	var docs []document
	var current document // line 0: no content seen yet
	start := 0           // offset of current.text
	flush := func(end int) {
		if current.line > 0 {
			current.text = data[start:end]
			docs = append(docs, current)
		}
		current = document{}
	}

	offset, number := 0, 0
	for line := range bytes.Lines(data) {
		number++
		next := offset + len(line)
		if rest, ok := cutMarker(line); ok {
			flush(offset)
			line = rest
		}
		if current.line == 0 && isContent(line) {
			current.line, start = number, next-len(line)
		}
		offset = next
	}
	flush(len(data))
	return docs
}

// cutMarker reports whether line separates documents, and returns what follows the marker on the same line.
func cutMarker(line []byte) (rest []byte, ok bool) {
	if rest, ok := bytes.CutPrefix(line, []byte("---")); ok && (len(rest) == 0 || isSpace(rest[0])) {
		return bytes.TrimLeft(rest, " \t"), true
	}
	if rest, ok := bytes.CutPrefix(line, []byte("...")); ok && len(bytes.TrimSpace(rest)) == 0 {
		return nil, true
	}
	return nil, false
}

func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' }

// isContent reports whether a line outside a document starts one: it is not blank, a comment or a directive.
// A line that the parser would break up can hold more than its start shows, so the parser gets to see it.
func isContent(line []byte) bool {
	if bytes.ContainsAny(line, unicodeBreaks) {
		return true
	}
	trimmed := bytes.TrimSpace(line)
	return len(trimmed) > 0 && trimmed[0] != '#' && line[0] != '%'
}

// YAMLToJSON converts a file that must hold one document, without duplicate keys.
func YAMLToJSON(content []byte) ([]byte, error) { return yamlToJSON(document{text: content, line: 1}) }

// yamlToJSON converts one document. Duplicate keys are an error. Line numbers in errors are those of the file.
func yamlToJSON(doc document) ([]byte, error) {
	raw, err := yaml.YAMLToJSONStrict(doc.text)
	if err == nil {
		return raw, checkSingleDocument(doc.text)
	}
	// The parser counts lines from the start of its input: parse again at the document's place in the file.
	padded := append(bytes.Repeat([]byte("\n"), doc.line-1), doc.text...)
	if _, paddedErr := yaml.YAMLToJSONStrict(padded); paddedErr != nil {
		err = paddedErr
	}
	return nil, err
}

// checkSingleDocument returns an error if text holds more than the one document that YAMLToJSONStrict reads: the rest
// would be dropped without a word. text is known to start with a valid document. The package goyaml.v2 is the very
// parser behind YAMLToJSONStrict; any other could see the end of the document elsewhere.
func checkSingleDocument(text []byte) error {
	dec := yamlparser.NewDecoder(bytes.NewReader(text))
	if err := dec.Decode(&discard{}); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if err := dec.Decode(&discard{}); !errors.Is(err, io.EOF) {
		return errMoreContent
	}
	return nil
}

// discard accepts any YAML value and keeps nothing.
type discard struct{}

// UnmarshalYAML implements the Unmarshaler interface of the YAML parser.
func (*discard) UnmarshalYAML(func(any) error) error { return nil }

// jsonDocument returns the content of a JSON file as one document, or none if the file is blank.
func jsonDocument(data []byte) []document {
	text := bytes.TrimLeft(data, " \t\n")
	if len(text) == 0 {
		return nil
	}
	return []document{{text: text, line: 1 + bytes.Count(data[:len(data)-len(text)], []byte("\n"))}}
}

// checkJSON returns the document unchanged if it is one JSON value without duplicate keys.
func checkJSON(doc document) ([]byte, error) {
	var value json.RawMessage
	err := json.Unmarshal(doc.text, &value)
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		before := doc.text[:max(syntaxErr.Offset-1, 0)] // Offset counts the offending byte
		return nil, fmt.Errorf("line %d: %w", doc.line+bytes.Count(before, []byte("\n")), err)
	}
	if err != nil {
		return nil, err
	}
	return doc.text, checkDuplicateKeys(json.NewDecoder(bytes.NewReader(doc.text)))
}

// checkDuplicateKeys reads one value, already known to be valid JSON of limited depth.
func checkDuplicateKeys(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[json.Token]bool{}
	for dec.More() {
		if delim == '{' {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if seen[key] {
				return fmt.Errorf("key %q already set in map", key)
			}
			seen[key] = true
		}
		if err := checkDuplicateKeys(dec); err != nil {
			return err
		}
	}
	_, err = dec.Token() // the closing delimiter
	return err
}

// readText reads a whole input as UTF-8 text with "\n" line endings and without a byte order mark.
func readText(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("larger than %d MiB", maxFileSize>>20)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("not UTF-8 text")
	}
	data = bytes.TrimPrefix(data, []byte("\uFEFF"))
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(data, []byte("\r"), []byte("\n")), nil
}
