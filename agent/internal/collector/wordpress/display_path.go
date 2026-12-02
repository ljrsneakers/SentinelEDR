package wordpress

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// wpMaxDisplayPathBytes bounds the path text a WordPress event carries in
// Entities, TraceKey ("wordpress:" + path) and Data["target"]/["site"]. Every
// site-tree path below a web root is attacker-chosen in the scenario this
// collector defends (an upload or plugin bug), and the Center's storage sets
// the bound:
//
//   - TraceKey is indexed by the events B-tree ix_events_trace, which rejects an
//     incompressible key of about 2.7 KB with SQLSTATE 54000 — a deterministic
//     insert failure the Worker redelivers forever, so the event, its finding
//     and its alert were all lost for a deep uploads/ path.
//   - The finding list fails the whole page on an entity value above 8192 bytes,
//     and an invalid byte expands to a 3-byte U+FFFD once JSON-encoded, so a
//     4 KiB path of invalid bytes overflowed it.
//   - The evidence views read at most 4096 bytes and reject control characters.
//
// 2048 bytes stays under all three with margin and leaves realistic paths
// untouched. Keep this constant and wpDisplayPath in sync with the FIM,
// honeypot, process, network and EyouCMS copies (reserved-IP precedent:
// packages copy rather than import) so correlation by path keeps matching.
const wpMaxDisplayPathBytes = 2048

// wpDisplayEllipsis marks a path that was cut to wpMaxDisplayPathBytes.
const wpDisplayEllipsis = "…"

// wpDisplayPath returns the evidence form of a path. A path that is valid UTF-8,
// has no Unicode control character and fits the budget is returned unchanged.
// Otherwise every invalid byte and every control rune is replaced by U+FFFD —
// never removed, so the result cannot alias a sibling file name — and a result
// over budget is cut on a rune boundary and marked with an ellipsis. Neither
// step introduces a "/" or a "." or ".." component, so an absolute clean path
// stays absolute and clean. Detection, de-duplication (Finding.Target) and the
// core-checksum merge keep using the raw path.
func wpDisplayPath(path string) string {
	if len(path) <= wpMaxDisplayPathBytes && utf8.ValidString(path) &&
		!strings.ContainsFunc(path, unicode.IsControl) {
		return path
	}
	var b strings.Builder
	for _, r := range path {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > wpMaxDisplayPathBytes {
			return wpCutDisplayPath(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// wpCutDisplayPath trims whole runes from a valid UTF-8 prefix until the
// ellipsis fits inside wpMaxDisplayPathBytes.
func wpCutDisplayPath(prefix string) string {
	limit := wpMaxDisplayPathBytes - len(wpDisplayEllipsis)
	for len(prefix) > limit {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return prefix + wpDisplayEllipsis
}
