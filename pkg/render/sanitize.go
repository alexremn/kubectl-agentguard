package render

import (
	"strings"
	"unicode"
)

// Sanitize replaces with "?" every character that a reader cannot see or cannot tell from an ordinary space,
// so that names taken from manifests cannot drive a terminal, pass for another name or break out of a YAML
// comment.
// It also breaks up "##[", which starts a workflow command of a GitHub runner anywhere in a line.
func Sanitize(s string) string {
	s = strings.ReplaceAll(s, "##[", "#?[")
	return strings.Map(func(r rune) rune {
		if isUnsafe(r) {
			return '?'
		}
		return r
	}, s)
}

// isUnsafe is the one definition of such a character, for Sanitize and for the JSON and SARIF output.
func isUnsafe(r rune) bool {
	if unicode.Is(unicode.Zs, r) {
		return r != ' '
	}
	return unicode.In(r,
		unicode.Cc,             // control characters
		unicode.Cf,             // bidi controls, zero-width and tag characters
		unicode.Zl, unicode.Zp, // line and paragraph separator
		unicode.Co, unicode.Cs, // private use, surrogates
		unicode.Variation_Selector,                 // change the look of the character before them
		unicode.Other_Default_Ignorable_Code_Point, // fillers and other characters that show as nothing
	)
}
