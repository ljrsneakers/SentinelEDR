package privesc

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// peMaxDisplayPathBytes bounds the path text a privesc event carries in
// Entities["file"], Data["target"] and TraceKey; discovery, classification,
// path_reason and the de-dup key keep the raw path. Any local account can plant
// a self-owned setuid file under /tmp twelve directories deep, so the path is
// attacker-chosen up to ~3.3 KB. The Center needs the bound three times over:
// the events B-tree ix_events_trace rejects an incompressible trace key of
// about 2.7 KB with SQLSTATE 54000 (a deterministic insert failure the Worker
// redelivers forever, losing the event and its finding), the findings list
// fails the whole page on an entity value above 8192 bytes (an invalid byte
// grows to three bytes as U+FFFD), and the evidence view rejects control
// characters. Keep this constant and peDisplayPath in sync with fimDisplayPath
// and its collector copies (packages copy rather than import, like the
// reserved-IP classifier), so every collector renders one raw path identically.
const peMaxDisplayPathBytes = 2048

// peDisplayEllipsis marks a path that was cut to peMaxDisplayPathBytes.
const peDisplayEllipsis = "…"

// peDisplayPath returns the evidence form of an absolute, clean path. A path
// that is valid UTF-8, has no Unicode control character and fits the budget is
// returned unchanged. Otherwise every invalid byte and every control rune is
// replaced by U+FFFD (never removed, so the result cannot alias a sibling file
// name), and a result over budget is cut on a rune boundary and marked with an
// ellipsis. Neither step introduces a "/" or a "." or ".." component, so the
// result stays absolute and clean.
func peDisplayPath(path string) string {
	if len(path) <= peMaxDisplayPathBytes && utf8.ValidString(path) &&
		!strings.ContainsFunc(path, unicode.IsControl) {
		return path
	}
	var b strings.Builder
	for _, r := range path {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > peMaxDisplayPathBytes {
			return peCutDisplayPath(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// peCutDisplayPath trims whole runes from a valid UTF-8 prefix until the
// ellipsis fits inside peMaxDisplayPathBytes.
func peCutDisplayPath(prefix string) string {
	limit := peMaxDisplayPathBytes - len(peDisplayEllipsis)
	for len(prefix) > limit {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return prefix + peDisplayEllipsis
}
