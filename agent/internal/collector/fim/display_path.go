package fim

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// fimMaxDisplayPathBytes bounds the path text a FIM or webshell event carries in
// Entities["file"], TraceKey and Message. Every other consumer keeps the raw
// path. The bound is set by the Center's storage, not by taste:
//
//   - TraceKey is indexed by the events B-tree ix_events_trace, whose tuples
//     reject an incompressible key of about 2.7 KB with SQLSTATE 54000. That
//     is a deterministic insert failure, which the Worker keeps redelivering
//     without ever storing the event, so a long path under a monitored root
//     would erase both the FIM and the webshell event for it.
//   - The evidence views read at most 4096 bytes, and the finding list fails
//     the whole page on an entity value above 8192 bytes.
//
// 2048 bytes stays under all three with margin and leaves realistic paths
// untouched. Keep this constant and fimDisplayPath in sync with the copies in
// the honeypot, process and network collectors (same reserved-IP precedent:
// packages copy rather than import), so correlation by path keeps matching.
const fimMaxDisplayPathBytes = 2048

// fimDisplayEllipsis marks a path that was cut to fimMaxDisplayPathBytes.
const fimDisplayEllipsis = "…"

// fimDisplayPath returns the evidence form of an absolute, clean path. A path
// that is valid UTF-8, has no Unicode control character and fits the budget is
// returned unchanged. Otherwise every invalid byte and every control rune is
// replaced by U+FFFD — never removed, so the result cannot alias a sibling file
// name — and a result over budget is cut on a rune boundary and marked with an
// ellipsis. Neither step introduces a "/" or a "." or ".." component, so the
// result stays absolute and clean. Baseline keys, sensitivity matching, webshell
// reads and response identities must keep using the raw path.
func fimDisplayPath(path string) string {
	if len(path) <= fimMaxDisplayPathBytes && utf8.ValidString(path) &&
		!strings.ContainsFunc(path, unicode.IsControl) {
		return path
	}
	var b strings.Builder
	for _, r := range path {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > fimMaxDisplayPathBytes {
			return fimCutDisplayPath(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// fimCutDisplayPath trims whole runes from a valid UTF-8 prefix until the
// ellipsis fits inside fimMaxDisplayPathBytes.
func fimCutDisplayPath(prefix string) string {
	limit := fimMaxDisplayPathBytes - len(fimDisplayEllipsis)
	for len(prefix) > limit {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return prefix + fimDisplayEllipsis
}
