package storage

import "errors"

var ErrInvalidCMSCoreIntegrityEventEvidence = errors.New("invalid cms core integrity event evidence")

type cmsCoreIntegrityRuleIdentity struct {
	product string
	issue   string
}

var cmsCoreIntegrityRuleIdentities = map[string]cmsCoreIntegrityRuleIdentity{
	"core_checksum_missing":        {CMSCoreIntegrityProductWordPress, "missing"},
	"core_checksum_modified":       {CMSCoreIntegrityProductWordPress, "modified"},
	"core_checksum_unexpected":     {CMSCoreIntegrityProductWordPress, "unexpected"},
	"core_checksum_non_regular":    {CMSCoreIntegrityProductWordPress, "non_regular"},
	"ey_core_checksum_missing":     {CMSCoreIntegrityProductEyouCMS, "missing"},
	"ey_core_checksum_modified":    {CMSCoreIntegrityProductEyouCMS, "modified"},
	"ey_core_checksum_unexpected":  {CMSCoreIntegrityProductEyouCMS, "unexpected"},
	"ey_core_checksum_non_regular": {CMSCoreIntegrityProductEyouCMS, "non_regular"},
}

func ValidateCMSCoreIntegrityEventEvidence(item CMSCoreIntegrityEventEvidence) error {
	if !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) || !validFIMPath(item.FilePath) ||
		item.Category != CMSCoreIntegrityCategory || item.AttackType != CMSCoreIntegrityAttackType ||
		item.ChecksumSchema != CMSCoreIntegritySchema || !validCMSCoreVersion(item.Version) {
		return ErrInvalidCMSCoreIntegrityEventEvidence
	}
	identity, ok := cmsCoreIntegrityRuleIdentities[item.Rule]
	if !ok || item.Product != identity.product || item.Issue != identity.issue {
		return ErrInvalidCMSCoreIntegrityEventEvidence
	}
	return nil
}

func validCMSCoreVersion(value string) bool {
	if value == "" || value == "." || value == ".." || len(value) > 64 {
		return false
	}
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' ||
			char == '.' || char == '_' || char == '+' || char == '-' {
			continue
		}
		return false
	}
	return true
}
