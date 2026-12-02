package weblog

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// wlMaxDisplayTextBytes bounds a logged peer that is not an IP address, which
// the event carries as both TraceKey and Entities["ip"]. Such a value comes from
// the log, not the socket: a unix-socket listener's "unix:", a resolved
// hostname, or, with a log format that writes a forwarding header first, text
// the client chose. Once the log is written unescaped, 1024 runes of
// incompressible multi-byte text reach about 3 KB, and the events B-tree
// ix_events_trace fails an incompressible trace key of about 2.7 KB with
// SQLSTATE 54000, which the Worker redelivers forever without storing the
// event. Keep this constant and wlDisplayText in sync with fimDisplayPath and
// its collector copies (packages copy rather than import, like the reserved-IP
// classifier); the algorithm is the same one, applied to a log field.
const wlMaxDisplayTextBytes = 2048

// wlDisplayEllipsis marks a value that was cut to wlMaxDisplayTextBytes.
const wlDisplayEllipsis = "…"

// wlDisplayText returns the evidence form of a log field. A value that is valid
// UTF-8, has no Unicode control character and fits the budget is returned
// unchanged. Otherwise every invalid byte and every control rune is replaced by
// U+FFFD (never removed), and a result over budget is cut on a rune boundary and
// marked with an ellipsis.
func wlDisplayText(value string) string {
	if len(value) <= wlMaxDisplayTextBytes && utf8.ValidString(value) &&
		!strings.ContainsFunc(value, unicode.IsControl) {
		return value
	}
	var b strings.Builder
	for _, r := range value {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > wlMaxDisplayTextBytes {
			return wlCutDisplayText(b.String())
		}
		b.WriteRune(r)
	}
	return b.String()
}

// wlCutDisplayText trims whole runes from a valid UTF-8 prefix until the
// ellipsis fits inside wlMaxDisplayTextBytes.
func wlCutDisplayText(prefix string) string {
	limit := wlMaxDisplayTextBytes - len(wlDisplayEllipsis)
	for len(prefix) > limit {
		_, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
	}
	return prefix + wlDisplayEllipsis
}
