package render_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/alexremn/kubectl-agentguard/pkg/render"
)

const ordinaryText = "агент-智能-é-ñ-😀 end"

// invisible holds at least one character of every class that a reader cannot see or tell from another one.
var invisible = map[string]string{
	"C1 control":                   "\u009b",
	"soft hyphen":                  "\u00ad",
	"Arabic letter mark":           "\u061c",
	"combining grapheme joiner":    "\u034f",
	"Hangul fillers":               "\u115f\u1160\u3164\uffa0",
	"Mongolian vowel separator":    "\u180e",
	"zero-width space":             "\u200b",
	"line and paragraph separator": "\u2028\u2029",
	"bidi override and isolate":    "\u202e\u2066",
	"word joiner, invisible math":  "\u2060\u2064",
	"deprecated format characters": "\u206a\u206f",
	"unassigned default ignorable": "\u2065",
	"byte order mark":              "\ufeff",
	"interlinear annotation":       "\ufff9\ufffb",
	"tag characters":               "\U000e0001\U000e0020\U000e007f",
	"variation selectors":          "\ufe00\ufe0f\U000e0100\U000e01ef",
	"private use":                  "\ue000\uf8ff\U000f0000\U0010fffd",
	"spaces that are not U+0020":   "\u00a0\u1680\u2000\u200a\u202f\u205f\u3000",
}

func TestSanitize_ReplacesEveryClassOfInvisibleCharacter(t *testing.T) {
	for class, text := range invisible {
		if got, want := render.Sanitize("a"+text+"b"), "a"+strings.Repeat("?", utf8.RuneCountInString(text))+"b"; got != want {
			t.Errorf("%s: got %q, want %q", class, got, want)
		}
	}
}

func TestSanitize_ReplacesOnlyCharactersThatDriveATerminalOrBreakALine(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"plain text stays":                {"ServiceAccount/agents/ai-agent", "ServiceAccount/agents/ai-agent"},
		"printable unicode stays":         {ordinaryText, ordinaryText},
		"newline, carriage return, tab":   {"a\nb\rc\td", "a?b?c?d"},
		"escape sequence":                 {"\x1b[31mred\x1b[0m", "?[31mred?[0m"},
		"delete and C1 control":           {"a\x7fb\u009bc\u0085d", "a?b?c?d"},
		"line and paragraph separator":    {"a\u2028b\u2029c", "a?b?c"},
		"bidi embeddings and overrides":   {"\u202a\u202b\u202c\u202d\u202e", "?????"},
		"bidi isolates":                   {"\u2066\u2067\u2068\u2069", "????"},
		"zero-width and bidi marks":       {"\u200b\u200c\u200d\u200e\u200f\u061c\ufeff", "???????"},
		"visible neighbors stay":          {"\u2010\u2027\u2030", "\u2010\u2027\u2030"},
		"raw C1 byte is not passed along": {"a\x9bb", "a\uFFFDb"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := render.Sanitize(tc.in); got != tc.want {
				t.Errorf("Sanitize(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSanitize_BreaksUpCommandsOfAGitHubRunner(t *testing.T) {
	if got := render.Sanitize("User/##[error]forged"); got != "User/#?[error]forged" {
		t.Errorf("got %q", got)
	}
}
