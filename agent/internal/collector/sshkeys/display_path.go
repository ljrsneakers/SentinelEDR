package sshkeys

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// akMaxDisplayPathBytes bounds the key-file or PAM path an sshkeys event carries
// in Entities["file"], the path part of Data["target"] and TraceKey; the scan,
// root/%u checks and the de-dup key keep the raw path. Key-file paths derive
// from /etc/passwd home fields and AuthorizedKeysFile, and the rooted reader
// walks one component at a time, so a deep home is not bounded by PATH_MAX. The
// Center rejects control characters in evidence paths, lists findings only
// while every entity value stays within 8192 bytes, and the events B-tree
// ix_events_trace fails an incompressible trace key of about 2.7 KB with
// SQLSTATE 54000, which the Worker redelivers forever without storing the
// event. Keep this constant and akDisplayPath in sync with fimDisplayPath and
// its collector copies (packages copy rather than import, like the reserved-IP
// classifier).
const akMaxDisplayPathBytes = 2048

// akDisplayEllipsis marks a path that was cut to akMaxDisplayPathBytes.
const akDisplayEllipsis = "…"

// akDisplayPath returns the evidence form of an absolute, clean path. A path
// that is valid UTF-8, has no Unicode control character and fits the budget is
// returned unchanged. Otherwise every invalid byte and every control rune is
// replaced by U+FFFD (never removed, so the result cannot alias a sibling file
// name), and a result over budget is cut on a rune boundary and marked with an
// ellipsis. Neither step introduces a "/" or a "." or ".." component.
func akDisplayPath(path string) string {
	if len(path) <= akMaxDisplayPathBytes && utf8.ValidString(path) &&
		!strings.ContainsFunc(path, unicode.IsControl) {
		return path
	}
	var b strings.Builder
	for _, r := range path {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > akMaxDisplayPathBytes {
			return akCutDisplayPath(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// akCutDisplayPath trims whole runes from a valid UTF-8 prefix until the
// ellipsis fits inside akMaxDisplayPathBytes.
func akCutDisplayPath(prefix string) string {
	limit := akMaxDisplayPathBytes - len(akDisplayEllipsis)
	for len(prefix) > limit {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return prefix + akDisplayEllipsis
}

// akShownTarget rewrites the raw file path at the start of target to its
// evidence form, keeping any "#…" suffix (a key fingerprint or a PAM directive
// tag) byte-for-byte so the Center can still split target into file and
// suffix. A target that does not start with the file path is returned as is.
func akShownTarget(target, file, shownFile string) string {
	if file == "" || !strings.HasPrefix(target, file) {
		return target
	}
	return shownFile + target[len(file):]
}
