package storage

import (
	"errors"
	"strings"
)

var ErrInvalidInventorySnapshotEventEvidence = errors.New("invalid inventory snapshot event evidence")

var inventorySnapshotCMSEcosystems = map[string]int{
	"SentinelEDR CMS:wordpress-core":   256,
	"SentinelEDR CMS:wordpress-plugin": 4096,
	"SentinelEDR CMS:wordpress-theme":  4096,
	"SentinelEDR CMS:eyoucms-core":     256,
	"SentinelEDR CMS:eyoucms-weapp":    4096,
}

func ValidateInventorySnapshotEventEvidence(item InventorySnapshotEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		!validInventorySnapshotEcosystem(item.Ecosystem) || item.ItemCount < 0 {
		return ErrInvalidInventorySnapshotEventEvidence
	}
	switch item.Kind {
	case InventorySnapshotKindPackage:
		if item.ItemCount > 10_000 || !validPackageInventoryEcosystem(item.Ecosystem) {
			return ErrInvalidInventorySnapshotEventEvidence
		}
	case InventorySnapshotKindCMS:
		limit, ok := inventorySnapshotCMSEcosystems[item.Ecosystem]
		if !ok || item.ItemCount > limit {
			return ErrInvalidInventorySnapshotEventEvidence
		}
	default:
		return ErrInvalidInventorySnapshotEventEvidence
	}
	return nil
}

func validInventorySnapshotEcosystem(value string) bool {
	if value == "" || len(value) > 128 || value != strings.TrimSpace(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == '\u0085' || r == '\u00a0' || r == '\u200b' || r == '\u202e' {
			return false
		}
	}
	return true
}

func validPackageInventoryEcosystem(value string) bool {
	switch {
	case strings.HasPrefix(value, "Debian:"):
		return validInventoryVersionSuffix(strings.TrimPrefix(value, "Debian:"), false)
	case strings.HasPrefix(value, "Ubuntu:"):
		suffix := strings.TrimPrefix(value, "Ubuntu:")
		suffix = strings.TrimSuffix(suffix, ":LTS")
		return validInventoryVersionSuffix(suffix, false)
	case strings.HasPrefix(value, "AlmaLinux:"):
		return validInventoryVersionSuffix(strings.TrimPrefix(value, "AlmaLinux:"), true)
	case strings.HasPrefix(value, "Rocky Linux:"):
		return validInventoryVersionSuffix(strings.TrimPrefix(value, "Rocky Linux:"), true)
	case strings.HasPrefix(value, "Red Hat:"):
		return validInventoryToken(strings.TrimPrefix(value, "Red Hat:"), 96, ".:_-+")
	case strings.HasPrefix(value, "SentinelEDR RPM:centos:"):
		return validInventoryVersionSuffix(strings.TrimPrefix(value, "SentinelEDR RPM:centos:"), true)
	case strings.HasPrefix(value, "SentinelEDR RPM:centos_stream:"):
		return validInventoryVersionSuffix(strings.TrimPrefix(value, "SentinelEDR RPM:centos_stream:"), true)
	default:
		return false
	}
}

func validInventoryVersionSuffix(value string, integerOnly bool) bool {
	if value == "" || len(value) > 32 {
		return false
	}
	hasDigit := false
	for _, r := range value {
		if r >= '0' && r <= '9' {
			hasDigit = true
			continue
		}
		if !integerOnly && (r == '.' || r == '-' || r == '_') {
			continue
		}
		return false
	}
	return hasDigit
}

func validInventoryToken(value string, max int, extra string) bool {
	if value == "" || len(value) > max {
		return false
	}
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(extra, r) {
			continue
		}
		return false
	}
	return true
}
