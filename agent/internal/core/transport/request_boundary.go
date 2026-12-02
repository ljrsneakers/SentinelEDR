package transport

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxEnrollTokenBytes      = 4 << 10
	maxHostnameBytes         = 255
	maxVersionBytes          = 128
	maxHeartbeatAcks         = 32
	maxCommandAckIDBytes     = 36
	maxCommandAckDetailBytes = 256
	maxCSRPEMBytes           = 16 << 10
	maxEnrollRequestBytes    = 64 << 10
	maxHeartbeatRequestBytes = 64 << 10
)

// ValidEnrollToken reports whether an optional enrollment token is safe to
// retain and serialize. Empty is allowed because a cached certificate does not
// need a token; enroll itself still requires a non-empty value.
func ValidEnrollToken(value string) bool {
	return value == "" || validRequestText(value, maxEnrollTokenBytes, false)
}

func validClientMetadata(cfg Config) bool {
	return ValidEnrollToken(cfg.EnrollToken) &&
		validRequestText(cfg.Hostname, maxHostnameBytes, true) &&
		validRequestText(cfg.Version, maxVersionBytes, true)
}

func validRequestText(value string, maxBytes int, allowEmpty bool) bool {
	if (!allowEmpty && value == "") || len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func marshalEnrollRequest(cfg Config, csrPEM []byte) (body []byte, valid bool) {
	if cfg.EnrollToken == "" || !validClientMetadata(cfg) || len(csrPEM) == 0 || len(csrPEM) > maxCSRPEMBytes {
		return nil, false
	}
	defer func() {
		if recover() != nil {
			body = nil
			valid = false
		}
	}()
	var err error
	body, err = json.Marshal(enrollRequest{
		Token:    cfg.EnrollToken,
		Hostname: cfg.Hostname,
		Version:  cfg.Version,
		CSRPEM:   string(csrPEM),
	})
	if err != nil || len(body) > maxEnrollRequestBytes {
		return nil, false
	}
	return body, true
}

func marshalHeartbeatRequest(cfg Config, acks []CommandAck) (body []byte, valid bool) {
	return marshalHeartbeatUpgradeRequest(cfg, acks, nil)
}

func marshalHeartbeatUpgradeRequest(cfg Config, acks []CommandAck, upgradeAcks []UpgradeAck) (body []byte, valid bool) {
	return marshalHeartbeatControlRequest(cfg, acks, upgradeAcks, nil)
}

func marshalHeartbeatControlRequest(cfg Config, acks []CommandAck, upgradeAcks []UpgradeAck,
	configAcks []ConfigAck) (body []byte, valid bool) {
	return marshalHeartbeatHostResponseRequest(cfg, acks, upgradeAcks, configAcks, nil)
}

func marshalHeartbeatHostResponseRequest(cfg Config, acks []CommandAck, upgradeAcks []UpgradeAck,
	configAcks []ConfigAck, hostResponseAcks []HostResponseAck) (body []byte, valid bool) {
	return marshalHeartbeatAllRequest(cfg, acks, upgradeAcks, configAcks, nil, hostResponseAcks)
}

func marshalHeartbeatAllRequest(cfg Config, acks []CommandAck, upgradeAcks []UpgradeAck,
	configAcks []ConfigAck, maintenanceAcks []MaintenanceUpgradeAck,
	hostResponseAcks []HostResponseAck) (body []byte, valid bool) {
	if !validClientMetadata(cfg) || len(acks) > maxHeartbeatAcks || len(upgradeAcks) > 1 ||
		len(configAcks) > 1 || len(maintenanceAcks) > 1 || len(hostResponseAcks) > 1 ||
		boolCount(len(upgradeAcks) > 0, len(configAcks) > 0, len(maintenanceAcks) > 0) > 1 {
		return nil, false
	}
	for _, ack := range upgradeAcks {
		if !validCommandAckID(ack.JobID) || ack.ClaimEpoch <= 0 || !validUpgradeDigest(ack.SHA256) ||
			(ack.Status != "staged" && ack.Status != "succeeded" &&
				ack.Status != "failed" && ack.Status != "rolled_back") {
			return nil, false
		}
	}
	for _, ack := range configAcks {
		if !validCommandAckID(ack.JobID) || ack.ClaimEpoch <= 0 || !validUpgradeDigest(ack.SHA256) ||
			(ack.Status != "staged" && ack.Status != "succeeded" &&
				ack.Status != "failed" && ack.Status != "rolled_back") {
			return nil, false
		}
	}
	for _, ack := range maintenanceAcks {
		if !validCommandAckID(ack.JobID) {
			return nil, false
		}
		switch ack.Status {
		case "staged", "activated", "succeeded", "failed", "rolled_back", "execution_unknown":
		default:
			return nil, false
		}
	}
	for _, ack := range hostResponseAcks {
		if !validCanonicalHostUUID(ack.RequestID) {
			return nil, false
		}
		switch ack.Status {
		case "executing", "succeeded", "failed", "stale", "execution_unknown":
		default:
			return nil, false
		}
	}
	seen := make(map[string]struct{}, len(acks))
	for _, ack := range acks {
		if !validCommandAckID(ack.ID) ||
			(ack.Status != "acked" && ack.Status != "failed") ||
			!validRequestText(ack.Detail, maxCommandAckDetailBytes, true) {
			return nil, false
		}
		identity := strings.ToLower(ack.ID)
		if _, duplicate := seen[identity]; duplicate {
			return nil, false
		}
		seen[identity] = struct{}{}
	}
	defer func() {
		if recover() != nil {
			body = nil
			valid = false
		}
	}()
	var err error
	body, err = json.Marshal(heartbeatRequest{
		Hostname:         cfg.Hostname,
		Version:          cfg.Version,
		Acks:             acks,
		UpgradeAcks:      upgradeAcks,
		MaintenanceAcks:  maintenanceAcks,
		ConfigAcks:       configAcks,
		HostResponseAcks: hostResponseAcks,
	})
	if err != nil || len(body) > maxHeartbeatRequestBytes {
		return nil, false
	}
	return body, true
}

func boolCount(values ...bool) int {
	count := 0
	for _, value := range values {
		if value {
			count++
		}
	}
	return count
}

func ValidMaintenanceUpgradeCommand(command MaintenanceUpgradeCommand) bool {
	if !validCommandAckID(command.JobID) || !validRequestText(command.ReleaseID, 64, false) ||
		!validUpgradeVersion(command.TargetVersion) ||
		(command.Architecture != "amd64" && command.Architecture != "arm64") ||
		len(command.SHA256) != 64 || command.SHA256 != strings.ToLower(command.SHA256) ||
		command.Size <= 0 || command.Size > 128<<20 {
		return false
	}
	if _, err := hex.DecodeString(command.SHA256); err != nil {
		return false
	}
	signature, err := base64.RawStdEncoding.DecodeString(command.Signature)
	return err == nil && len(signature) == ed25519.SignatureSize
}

func ValidUpgradeCommand(command UpgradeCommand) bool {
	return validCommandAckID(command.JobID) && command.ClaimEpoch > 0 &&
		validRequestText(command.ReleaseID, 64, false) && validUpgradeVersion(command.TargetVersion) &&
		(command.Architecture == "amd64" || command.Architecture == "arm64") &&
		validUpgradeDigest(command.SHA256) && command.Size > 0 && command.Size <= 128<<20 &&
		validUpgradeSignature(command.Signature)
}

func ValidConfigCommand(command ConfigCommand) bool {
	return validCommandAckID(command.JobID) && command.ClaimEpoch > 0 &&
		validRequestText(command.ConfigID, 64, false) && command.Revision > 0 &&
		command.Revision <= 9007199254740991 && validUpgradeDigest(command.SHA256) &&
		command.Size > 0 && command.Size <= 256<<10 && validUpgradeSignature(command.Signature)
}

func validUpgradeDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validUpgradeSignature(value string) bool {
	signature, err := base64.RawStdEncoding.DecodeString(value)
	return err == nil && len(signature) == ed25519.SignatureSize
}

func validUpgradeVersion(value string) bool {
	if !validRequestText(value, 64, false) {
		return false
	}
	for i, char := range []byte(value) {
		alphaNumeric := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
		if i == 0 && !alphaNumeric {
			return false
		}
		if !alphaNumeric && !strings.ContainsRune("._+-", rune(char)) {
			return false
		}
	}
	return true
}

func validCanonicalHostUUID(value string) bool {
	return value == strings.ToLower(value) && validCommandAckID(value)
}

// ValidHostResponseCommand validates the frozen, path-bounded wire identity.
// It grants no local execution authority; the Agent coordinator and executor
// must still apply the startup-only policy and re-prove the live object.
func ValidHostResponseCommand(command HostResponseCommand) bool {
	if !validCanonicalHostUUID(command.RequestID) {
		return false
	}
	switch command.Action {
	case "quarantine_file":
		return validCanonicalHostUUID(command.SourceEventID) && command.QuarantineRequestID == "" &&
			validHostRootID(command.RootID) && validHostRelativePath(command.RelativePath) &&
			command.ExpectedDevice > 0 && command.ExpectedInode > 0 && command.ExpectedNlink == 1 &&
			command.ExpectedSize >= 0 && command.ExpectedSize <= 128<<20 &&
			validHostDigest(command.ExpectedSHA256) && command.BootID == "" && command.PID == 0 &&
			command.ExpectedStartTicks == 0 && command.ExpectedExecutableDevice == 0 &&
			command.ExpectedExecutableInode == 0 && command.ExpectedUID == 0 && !command.Escalate
	case "restore_file":
		return command.SourceEventID == "" && validCanonicalHostUUID(command.QuarantineRequestID) &&
			command.QuarantineRequestID != command.RequestID && validHostRootID(command.RootID) &&
			command.RelativePath == "" && command.ExpectedDevice == 0 && command.ExpectedInode == 0 &&
			command.ExpectedNlink == 0 && command.ExpectedSize == 0 && command.ExpectedSHA256 == "" &&
			command.BootID == "" && command.PID == 0 && command.ExpectedStartTicks == 0 &&
			command.ExpectedExecutableDevice == 0 && command.ExpectedExecutableInode == 0 &&
			command.ExpectedUID == 0 && !command.Escalate
	case "terminate_process":
		return validCanonicalHostUUID(command.SourceEventID) && command.QuarantineRequestID == "" &&
			command.RootID == "" && command.RelativePath == "" && command.ExpectedDevice == 0 &&
			command.ExpectedInode == 0 && command.ExpectedNlink == 0 && command.ExpectedSize == 0 &&
			command.ExpectedSHA256 == "" && validCanonicalHostUUID(command.BootID) &&
			command.PID > 1 && int64(command.PID) <= 2147483647 && command.ExpectedStartTicks > 0 &&
			command.ExpectedExecutableDevice > 0 && command.ExpectedExecutableInode > 0
	default:
		return false
	}
}

func validHostRootID(value string) bool {
	if len(value) != 36 || !strings.HasPrefix(value, "fim-") {
		return false
	}
	return validLowerHostHex(strings.TrimPrefix(value, "fim-"), 32)
}

func validHostRelativePath(value string) bool {
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) || strings.Contains(value, "\\") ||
		strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") {
		return false
	}
	parts := strings.Split(value, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, r := range part {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return strings.Join(parts, "/") == value
}

func validHostDigest(value string) bool {
	return validLowerHostHex(value, 64)
}

func validLowerHostHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for i := range value {
		if (value[i] < '0' || value[i] > '9') && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}
	return true
}

func validCommandAckID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, c := range []byte(value) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}
