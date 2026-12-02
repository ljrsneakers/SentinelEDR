package storage

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

func ValidateAgentRelease(release AgentRelease) error {
	if release.ID == "" || len(release.ID) > 64 || !safeUpgradeText(release.ID) ||
		!validUpgradeVersion(release.Version) ||
		(release.Architecture != "amd64" && release.Architecture != "arm64") ||
		len(release.SHA256) != 64 || release.SHA256 != strings.ToLower(release.SHA256) ||
		release.Size <= 0 || release.Size > MaxAgentReleaseBytes {
		return ErrInvalidAgentRelease
	}
	if _, err := hex.DecodeString(release.SHA256); err != nil {
		return ErrInvalidAgentRelease
	}
	sig, err := base64.RawStdEncoding.DecodeString(release.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidAgentRelease
	}
	return nil
}

func validUpgradeVersion(value string) bool {
	if value == "" || len(value) > 64 || !safeUpgradeText(value) {
		return false
	}
	for i, c := range []byte(value) {
		if i == 0 && !asciiAlphaNumeric(c) {
			return false
		}
		if asciiAlphaNumeric(c) || strings.ContainsRune("._+-", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func safeUpgradeText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsAny(value, "\x00\r\n")
}

func asciiAlphaNumeric(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}
