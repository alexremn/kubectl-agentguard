package kube

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// ReadList reads a YAML file for this tool: one document with nothing but a list under key.
func ReadList(content []byte, key string) ([]any, error) {
	raw, err := yamlToJSON(document{text: content, line: 1})
	if err != nil {
		return nil, fmt.Errorf("it must be one document of YAML: %w", err)
	}
	var file map[string]any // not a struct: its decoder ignores case and turns numbers into text
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("it has no list %q: %w", key, err)
	}
	for _, other := range slices.Sorted(maps.Keys(file)) {
		if other != key {
			return nil, fmt.Errorf("unknown field %q", other)
		}
	}
	list, ok := file[key].([]any)
	if !ok {
		return nil, fmt.Errorf("it has no list %q", key)
	}
	return list, nil
}

// ReadFields reads one entry of such a list. Each field of it must be in text, and hold text, or in others, which gets
// the value as it is.
func ReadFields(entry any, text map[string]*string, others map[string]*any) error {
	fields, ok := entry.(map[string]any)
	if !ok {
		return errors.New("it has no fields")
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if other, ok := others[key]; ok {
			*other = fields[key]
			continue
		}
		field, ok := text[key]
		if !ok {
			return fmt.Errorf("unknown field %q", key)
		}
		value, _ := fields[key].(string)
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s must be text: put it in quotes, or leave the field out if it is optional", key)
		}
		*field = value
	}
	return nil
}
