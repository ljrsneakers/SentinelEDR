package persist

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// persistMaxDisplayPathBytes bounds the artifact path a persist event carries in
// Entities["file"], the path part of Data["target"] and TraceKey; the checkers
// and the de-dup key keep the raw path. Cron, systemd and profile.d entries are
// enumerated by name, so a planted file name may hold a control character or
// invalid UTF-8; the Center evidence view rejects control characters in paths,
// the findings list fails on an entity value above 8192 bytes, and the events
// B-tree ix_events_trace fails an incompressible trace key of about 2.7 KB with
// SQLSTATE 54000. Keep this constant and persistDisplayPath in sync with
// fimDisplayPath and its collector copies (packages copy rather than import,
// like the reserved-IP classifier).
const persistMaxDisplayPathBytes = 2048

// persistDisplayEllipsis marks a path that was cut to persistMaxDisplayPathBytes.
const persistDisplayEllipsis = "…"

// persistDisplayPath returns the evidence form of an absolute, clean path. A
// path that is valid UTF-8, has no Unicode control character and fits the budget
// is returned unchanged. Otherwise every invalid byte and every control rune is
// replaced by U+FFFD (never removed, so the result cannot alias a sibling file
// name), and a result over budget is cut on a rune boundary and marked with an
// ellipsis. Neither step introduces a "/" or a "." or ".." component.
func persistDisplayPath(path string) string {
	if len(path) <= persistMaxDisplayPathBytes && utf8.ValidString(path) &&
		!strings.ContainsFunc(path, unicode.IsControl) {
		return path
	}
	var b strings.Builder
	for _, r := range path {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > persistMaxDisplayPathBytes {
			return persistCutDisplayPath(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// persistCutDisplayPath trims whole runes from a valid UTF-8 prefix until the
// ellipsis fits inside persistMaxDisplayPathBytes.
func persistCutDisplayPath(prefix string) string {
	limit := persistMaxDisplayPathBytes - len(persistDisplayEllipsis)
	for len(prefix) > limit {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return prefix + persistDisplayEllipsis
}

// persistShownTarget rewrites the raw file path at the start of target to its
// evidence form, keeping a "#L<n>" line suffix byte-for-byte so the Center can
// still split target into file and line. An "account:<name>" target, which
// does not start with the file path, is returned as is.
func persistShownTarget(target, file, shownFile string) string {
	if file == "" || !strings.HasPrefix(target, file) {
		return target
	}
	return shownFile + target[len(file):]
}
