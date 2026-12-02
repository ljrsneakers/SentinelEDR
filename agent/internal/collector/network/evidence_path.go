package network

import (
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// networkMaxEvidencePathBytes bounds the owning executable path a network event
// carries in Data["exe"], Entities["file"] and TraceKey. The Center indexes
// TraceKey in the events B-tree ix_events_trace, which rejects an
// incompressible key of about 2.7 KB with SQLSTATE 54000: a deterministic insert
// failure the Worker keeps redelivering without ever storing the event, so a
// beacon from a binary at a long attacker-built path would erase the detection.
// The evidence view reads at most 4096 bytes and the finding list fails the
// whole page on an entity value above 8192 bytes. Keep this constant and the
// sanitising steps of networkEvidencePath in sync with the FIM, honeypot and
// process copies so the beacon still correlates with the same binary by path.
const networkMaxEvidencePathBytes = 2048

// networkEvidenceEllipsis marks a path that was cut to the budget.
const networkEvidenceEllipsis = "…"

// networkEvidencePath returns the executable path in the form the evidence
// contract accepts, or "" when no faithful form exists. A path that is valid
// UTF-8, has no Unicode control character and fits the budget is returned
// unchanged. Otherwise every invalid byte and every control rune is replaced by
// U+FFFD — never removed, which could name a different, existing file — and a
// result over budget is cut on a rune boundary and marked with an ellipsis. The
// executable must still be an absolute, clean path without edge whitespace;
// anything else (for example a memfd name containing "/../") is omitted together
// with its "file" entity.
func networkEvidencePath(exe string) string {
	display := exe
	if len(exe) > networkMaxEvidencePathBytes || !utf8.ValidString(exe) ||
		strings.ContainsFunc(exe, unicode.IsControl) {
		display = networkSanitizePath(exe)
	}
	if display == "" || !path.IsAbs(display) || path.Clean(display) != display ||
		strings.TrimSpace(display) != display {
		return ""
	}
	return display
}

func networkSanitizePath(value string) string {
	var b strings.Builder
	for _, r := range value {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > networkMaxEvidencePathBytes {
			prefix := b.String()
			limit := networkMaxEvidencePathBytes - len(networkEvidenceEllipsis)
			for len(prefix) > limit {
				_, size := utf8.DecodeLastRuneInString(prefix)
				prefix = prefix[:len(prefix)-size]
			}
			return prefix + networkEvidenceEllipsis
		}
		b.WriteRune(r)
	}
	return b.String()
}
