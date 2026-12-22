package identifier

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// FuzzValid compares the ASCII fast path with the original Unicode contract.
func FuzzValid(f *testing.F) {
	for _, s := range []string{
		"", "42", "article:edit", "north west", " a", "a ", "a\tb", "a\x7fb", "a\x00b", "a\xffb",
		"rédacteur", "組織", "\u00a0a", "a\u3000", "x\u0085y", "x\u2003y", "a\ufffd", "aé\nz",
		strings.Repeat("a", 256), strings.Repeat("é", 128), strings.Repeat("a", 257), strings.Repeat("é", 129),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want := len(s) > 0 && len(s) <= 256 && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
		if Valid(s) != want {
			t.Fatalf("unexpected validity for %q, want %v", s, want)
		}
	})
}
