package storage

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

func ValidateMaintenanceRelease(release MaintenanceRelease) error {
	if release.ID == "" || len(release.ID) > 64 || !safeUpgradeText(release.ID) ||
		!validUpgradeVersion(release.Version) || release.Tool != MaintenanceToolQuarantineKeyctl ||
		(release.Architecture != "amd64" && release.Architecture != "arm64") ||
		len(release.SHA256) != 64 || release.SHA256 != strings.ToLower(release.SHA256) ||
		release.Size <= 0 || release.Size > MaxMaintenanceReleaseBytes {
		return ErrInvalidMaintenanceRelease
	}
	if _, err := hex.DecodeString(release.SHA256); err != nil {
		return ErrInvalidMaintenanceRelease
	}
	signature, err := base64.RawStdEncoding.DecodeString(release.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ErrInvalidMaintenanceRelease
	}
	return nil
}

func ValidateMaintenanceUpgradeJob(job MaintenanceUpgradeJob) error {
	if !ValidLoginUUID(job.ID) || !ValidLoginUUID(job.AgentID) ||
		ValidateMaintenanceRelease(job.Release) != nil || job.FromVersion == "" ||
		len(job.FromVersion) > 128 || !safeUpgradeText(job.FromVersion) || job.CreatedAt.IsZero() {
		return ErrInvalidMaintenanceRelease
	}
	switch job.Status {
	case "pending", "delivered", "staged", "activated", "succeeded", "failed", "rolled_back", "execution_unknown":
		return nil
	default:
		return ErrInvalidMaintenanceRelease
	}
}

func validMaintenanceAckStatus(status string) bool {
	switch status {
	case "staged", "activated", "succeeded", "failed", "rolled_back", "execution_unknown":
		return true
	default:
		return false
	}
}
