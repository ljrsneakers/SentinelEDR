package storage

import (
	"errors"
	"strconv"
)

var ErrInvalidSiteIsolationEventEvidence = errors.New("invalid site isolation event evidence")

type siteIsolationRuleIdentity struct {
	category   string
	attackType string
}

var siteIsolationRuleIdentities = map[string]siteIsolationRuleIdentity{
	"shared_docroot":         {SiteIsolationCategoryIsolation, "shared_docroot"},
	"nested_docroot":         {SiteIsolationCategoryIsolation, "nested_docroot"},
	"world_writable_docroot": {SiteIsolationCategoryPermission, "world_writable_docroot"},
	"docroot_owner_root":     {SiteIsolationCategoryOwnership, "docroot_owner_drift"},
	"no_user_separation":     {SiteIsolationCategoryOwnership, "docroot_owner_drift"},
	"cross_site_symlink":     {SiteIsolationCategoryIsolation, "cross_site_symlink"},
}

func ValidateSiteIsolationEventEvidence(item SiteIsolationEventEvidence) error {
	identity, ok := siteIsolationRuleIdentities[item.Rule]
	if !ok || !ValidEventAssetID(item.EventID) || !validFindingTime(item.CreatedAt) ||
		item.Category != identity.category || item.AttackType != identity.attackType {
		return ErrInvalidSiteIsolationEventEvidence
	}
	pathOK := item.TargetPath == "" || validSiteDocRoot(item.TargetPath)
	if item.Rule == "cross_site_symlink" {
		// 跨站符号链接的目标是租户可命名的链接文件路径，不是清册里已裁边的 docroot；
		// 与 View valid_path 同口径（绝对、规范、无控制字符），首尾空白/NBSP 合法（M4.509a）。
		pathOK = item.TargetPath == "" || validFIMPath(item.TargetPath)
	}
	domainOK := item.SiteDomain == "" || validSiteText(item.SiteDomain, MaxSiteDomainBytes, false)
	peerOK := item.PeerSite == "" || validSiteText(item.PeerSite, MaxSiteDomainBytes, false)
	userOK := item.SystemUser == "" || validSiteText(item.SystemUser, MaxSiteSystemUserBytes, false)
	if !pathOK || !domainOK || !peerOK || !userOK {
		return ErrInvalidSiteIsolationEventEvidence
	}
	valid := false
	switch item.Rule {
	case "shared_docroot":
		valid = item.TargetPath != "" && item.SiteDomain == "" && item.PeerSite == "" &&
			item.SystemUser == "" && item.Mode == "" && item.AffectedSiteCount >= 2 &&
			item.AffectedSiteCount <= MaxSiteCensusRecords
	case "nested_docroot", "cross_site_symlink":
		valid = item.TargetPath != "" && item.SiteDomain != "" && item.PeerSite != "" &&
			item.SiteDomain != item.PeerSite && item.SystemUser == "" && item.Mode == "" &&
			item.AffectedSiteCount == 0
	case "world_writable_docroot":
		valid = item.TargetPath != "" && item.SiteDomain != "" && item.PeerSite == "" &&
			item.SystemUser != "" && validSiteIsolationWorldWritableMode(item.Mode) &&
			item.AffectedSiteCount == 0
	case "docroot_owner_root":
		valid = item.TargetPath != "" && item.SiteDomain != "" && item.PeerSite == "" &&
			item.SystemUser == "root" && item.Mode == "" && item.AffectedSiteCount == 0
	case "no_user_separation":
		valid = item.TargetPath == "" && item.SiteDomain == "" && item.PeerSite == "" &&
			item.SystemUser != "" && item.SystemUser != "root" && item.Mode == "" &&
			item.AffectedSiteCount >= 2 && item.AffectedSiteCount <= MaxSiteCensusRecords
	}
	if !valid {
		return ErrInvalidSiteIsolationEventEvidence
	}
	return nil
}

func validSiteIsolationWorldWritableMode(value string) bool {
	if len(value) != 4 {
		return false
	}
	parsed, err := strconv.ParseUint(value, 8, 16)
	return err == nil && parsed <= 0o777 && parsed&0o002 != 0
}
