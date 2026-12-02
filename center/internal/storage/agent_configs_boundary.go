package storage

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

func ValidateAgentConfig(bundle AgentConfigBundle) error {
	if bundle.ID == "" || len(bundle.ID) > 64 || !safeUpgradeText(bundle.ID) ||
		bundle.Revision <= 0 || bundle.Revision > MaxAgentConfigRevision ||
		len(bundle.SHA256) != 64 || bundle.SHA256 != strings.ToLower(bundle.SHA256) ||
		bundle.Size <= 0 || bundle.Size > MaxAgentConfigBytes {
		return ErrInvalidAgentConfig
	}
	if _, err := hex.DecodeString(bundle.SHA256); err != nil {
		return ErrInvalidAgentConfig
	}
	signature, err := base64.RawStdEncoding.DecodeString(bundle.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ErrInvalidAgentConfig
	}
	return nil
}

func validAgentConfigJob(job AgentConfigJob) bool {
	if !ValidLoginUUID(job.ID) || !ValidLoginUUID(job.AgentID) || ValidateAgentConfig(job.Bundle) != nil ||
		job.FromRevision < 0 || job.FromRevision >= job.Bundle.Revision || job.CreatedAt.IsZero() ||
		job.ClaimEpoch < 0 || job.Status == "pending" && job.ClaimEpoch != 0 ||
		job.Status != "pending" && job.ClaimEpoch <= 0 {
		return false
	}
	switch job.Status {
	case "pending", "delivered", "staged", "succeeded", "failed", "rolled_back":
		return true
	default:
		return false
	}
}

func ValidateAgentConfigJob(job AgentConfigJob) error {
	if !validAgentConfigJob(job) {
		return ErrInvalidAgentConfig
	}
	return nil
}
