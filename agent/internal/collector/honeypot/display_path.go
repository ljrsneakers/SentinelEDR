package honeypot

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// hpMaxDisplayPathBytes bounds the decoy or intruder path a honeypot event
// carries in Entities["file"], TraceKey ("honeypot:" + path) and Message. The
// Center indexes TraceKey in the events B-tree ix_events_trace, which rejects an
// incompressible key of about 2.7 KB with SQLSTATE 54000 (a deterministic insert
// failure the Worker redelivers forever), the evidence view reads at most 4096
// bytes and the finding list fails the whole page on an entity value above 8192
// bytes. Intruders are expected to have write access to a decoy directory, so
// the path text is attacker-chosen. Keep this constant and hpDisplayPath in sync
// with fimDisplayPath and the process/network copies.
const hpMaxDisplayPathBytes = 2048

// hpDisplayEllipsis marks a path that was cut to hpMaxDisplayPathBytes.
const hpDisplayEllipsis = "…"

// hpDisplayPath returns the evidence form of an absolute, clean path. A path
// that is valid UTF-8, has no Unicode control character and fits the budget is
// returned unchanged. Otherwise every invalid byte and every control rune is
// replaced by U+FFFD — never removed, so the result cannot alias another decoy —
// and a result over budget is cut on a rune boundary and marked with an
// ellipsis. The result stays absolute and clean. Finding.Target, the baseline and
// the de-duplication key keep the raw path.
func hpDisplayPath(path string) string {
	if len(path) <= hpMaxDisplayPathBytes && utf8.ValidString(path) &&
		!strings.ContainsFunc(path, unicode.IsControl) {
		return path
	}
	var b strings.Builder
	for _, r := range path {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > hpMaxDisplayPathBytes {
			return hpCutDisplayPath(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// hpCutDisplayPath trims whole runes from a valid UTF-8 prefix until the
// ellipsis fits inside hpMaxDisplayPathBytes.
func hpCutDisplayPath(prefix string) string {
	limit := hpMaxDisplayPathBytes - len(hpDisplayEllipsis)
	for len(prefix) > limit {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return prefix + hpDisplayEllipsis
}
