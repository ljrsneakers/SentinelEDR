package siteguard

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// sgMaxDisplayPathBytes bounds the path text a siteguard event carries in
// Entities["file"], Data["target"] and TraceKey; discovery, the audits and the
// de-dup key keep the raw path. A tenant who can write its own document root
// chooses the names of the symlinks a cross_site_symlink finding reports (a
// control character, invalid UTF-8 that grows to three bytes per byte as
// U+FFFD), and a vhost may declare a document root of any length. The Center
// rejects control characters in evidence paths, lists findings only while every
// entity value stays within 8192 bytes, and the events B-tree ix_events_trace
// fails an incompressible trace key of about 2.7 KB with SQLSTATE 54000, which
// the Worker redelivers forever without storing the event. Keep this constant
// and sgDisplayPath in sync with fimDisplayPath and its collector copies
// (packages copy rather than import, like the reserved-IP classifier).
const sgMaxDisplayPathBytes = 2048

// sgDisplayEllipsis marks a path that was cut to sgMaxDisplayPathBytes.
const sgDisplayEllipsis = "…"

// sgDisplayPath returns the evidence form of an absolute, clean path. A path
// that is valid UTF-8, has no Unicode control character and fits the budget is
// returned unchanged. Otherwise every invalid byte and every control rune is
// replaced by U+FFFD (never removed, so the result cannot alias a sibling file
// name), and a result over budget is cut on a rune boundary and marked with an
// ellipsis. Neither step introduces a "/" or a "." or ".." component.
func sgDisplayPath(path string) string {
	if len(path) <= sgMaxDisplayPathBytes && utf8.ValidString(path) &&
		!strings.ContainsFunc(path, unicode.IsControl) {
		return path
	}
	var b strings.Builder
	for _, r := range path {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > sgMaxDisplayPathBytes {
			return sgCutDisplayPath(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// sgCutDisplayPath trims whole runes from a valid UTF-8 prefix until the
// ellipsis fits inside sgMaxDisplayPathBytes.
func sgCutDisplayPath(prefix string) string {
	limit := sgMaxDisplayPathBytes - len(sgDisplayEllipsis)
	for len(prefix) > limit {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return prefix + sgDisplayEllipsis
}
