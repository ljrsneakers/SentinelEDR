//go:build !linux

package firewall

// SentinelEDR firewall backends are Linux-only. Cross-platform builds remain
// available for gate coverage, but real privileged command execution fails
// closed when Linux ownership and mode semantics are unavailable.
func validateTrustedExecutable(string) (string, bool) {
	return "", false
}
