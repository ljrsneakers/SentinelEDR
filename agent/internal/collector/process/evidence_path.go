package process

import (
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// processMaxEvidencePathBytes bounds the executable path a process event carries
// in Data["exe"], Entities["file"] and TraceKey. The Center indexes TraceKey in
// the events B-tree ix_events_trace, which rejects an incompressible key of
// about 2.7 KB with SQLSTATE 54000: a deterministic insert failure the Worker
// keeps redelivering without ever storing the event, so running a binary from a
// long attacker-built path would erase the detection. The evidence view reads at
// most 4096 bytes and the finding list fails the whole page on an entity value
// above 8192 bytes. Keep this constant and the sanitising steps of
// processEvidencePath in sync with fimDisplayPath and the honeypot/network copies
// so a dropped binary still correlates with its FIM event by path.
const processMaxEvidencePathBytes = 2048

// processEvidenceEllipsis marks a path that was cut to the budget.
const processEvidenceEllipsis = "…"

// processEvidencePath returns the executable path in the form the evidence
// contract accepts, or "" when no faithful form exists. A path that is valid
// UTF-8, has no Unicode control character and fits the budget is returned
// unchanged. Otherwise every invalid byte and every control rune is replaced by
// U+FFFD — never removed, which could name a different, existing file — and a
// result over budget is cut on a rune boundary and marked with an ellipsis. The
// executable must still be an absolute, clean path without edge whitespace;
// anything else (for example a memfd name containing "/../") is omitted, so the
// event falls back to its pid trace instead of naming a path that does not
// exist. Detection always uses the raw ProcInfo.Exe.
func processEvidencePath(exe string) string {
	display := exe
	if len(exe) > processMaxEvidencePathBytes || !utf8.ValidString(exe) ||
		strings.ContainsFunc(exe, unicode.IsControl) {
		display = processSanitizePath(exe)
	}
	if display == "" || !path.IsAbs(display) || path.Clean(display) != display ||
		strings.TrimSpace(display) != display {
		return ""
	}
	return display
}

func processSanitizePath(value string) string {
	var b strings.Builder
	for _, r := range value {
		// Ranging over a string yields utf8.RuneError for each invalid byte.
		if unicode.IsControl(r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > processMaxEvidencePathBytes {
			prefix := b.String()
			limit := processMaxEvidencePathBytes - len(processEvidenceEllipsis)
			for len(prefix) > limit {
				_, size := utf8.DecodeLastRuneInString(prefix)
				prefix = prefix[:len(prefix)-size]
			}
			return prefix + processEvidenceEllipsis
		}
		b.WriteRune(r)
	}
	return b.String()
}
