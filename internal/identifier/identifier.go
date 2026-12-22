// Package identifier keeps catalog, database and cache keys on the same validation rules.
package identifier

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxBytes fits one key in the narrowest supported database column.
const MaxBytes = 256

// MaxKeys bounds role and permission sets in catalogs and cache entries.
const MaxKeys = 16384

// Valid rejects keys that would change identity during storage or display.
// Most requests use ASCII identifiers. Check those in a single pass and
// leave Unicode whitespace and control classification to the standard library.
func Valid(s string) bool {
	if len(s) == 0 || len(s) > MaxBytes || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
		}
		if s[i] < ' ' || s[i] == 0x7f {
			return false
		}
	}
	return true
}
