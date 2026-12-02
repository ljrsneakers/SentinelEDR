package storage

import (
	"errors"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrInvalidCMSDBAuditEventEvidence = errors.New("invalid cms database audit event evidence")

func ValidateCMSDBAuditEventEvidence(item CMSDBAuditEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		!validFIMPath(item.SiteRoot) ||
		(item.CMS != CMSDBAuditCMSWordPress && item.CMS != CMSDBAuditCMSEyouCMS) ||
		(item.Classification != CMSDBAuditObserved && item.Classification != CMSDBAuditUnexpected) {
		return ErrInvalidCMSDBAuditEventEvidence
	}
	switch item.Kind {
	case CMSDBAuditKindAccount:
		if !validCMSDBAuditAccount(item.Account) || !validCMSDBAuditRole(item.Role) ||
			item.Enabled == nil || item.Plugin != "" {
			return ErrInvalidCMSDBAuditEventEvidence
		}
		if item.CMS == CMSDBAuditCMSWordPress && (item.Role != "administrator" || !*item.Enabled) {
			return ErrInvalidCMSDBAuditEventEvidence
		}
		if item.CMS == CMSDBAuditCMSEyouCMS && item.Role == "administrator" {
			return ErrInvalidCMSDBAuditEventEvidence
		}
		if item.Classification == CMSDBAuditUnexpected {
			if item.AttackType != "rogue_account" || !*item.Enabled || item.MatchesExpectedSet {
				return ErrInvalidCMSDBAuditEventEvidence
			}
		} else if item.AttackType != "cms_db_account_inventory" {
			return ErrInvalidCMSDBAuditEventEvidence
		}
	case CMSDBAuditKindActivePlugin:
		if item.CMS != CMSDBAuditCMSWordPress || item.AttackType != "cms_active_plugin_inventory" ||
			!validCMSDBAuditPlugin(item.Plugin) || item.Account != "" || item.Role != "" || item.Enabled != nil ||
			(item.Classification == CMSDBAuditUnexpected && item.MatchesExpectedSet) {
			return ErrInvalidCMSDBAuditEventEvidence
		}
	default:
		return ErrInvalidCMSDBAuditEventEvidence
	}
	return nil
}

func validCMSDBAuditAccount(value string) bool {
	if value == "" || len(value) > 256 || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func validCMSDBAuditRole(value string) bool {
	if value == "administrator" || value == "super_admin" {
		return true
	}
	if !strings.HasPrefix(value, "role:") {
		return false
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(value, "role:"), 10, 32)
	return err == nil && n >= 0
}

func validCMSDBAuditPlugin(value string) bool {
	if value == "" || len(value) > 512 || !utf8.ValidString(value) || strings.TrimSpace(value) != value ||
		strings.Contains(value, "\\") || path.IsAbs(value) || path.Clean(value) != value {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}
