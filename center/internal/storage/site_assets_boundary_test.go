package storage

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	siteAssetTestOrg    = "10000000-0000-4000-8000-000000000001"
	siteAssetTestServer = "20000000-0000-4000-8000-000000000001"
	siteAssetTestID     = "30000000-0000-4000-8000-000000000001"
)

func sampleSiteAsset() SiteAsset {
	return SiteAsset{
		ID: siteAssetTestID, ServerID: siteAssetTestServer, Hostname: "web-01",
		Domain: "www.example.com", DocRoot: "/www/wwwroot/example", SystemUser: "www",
		CMS: "wordpress", PHPVersion: "8.3", CreatedAt: time.Date(2026, 8, 22, 8, 0, 0, 0, time.UTC),
	}
}

func TestValidateSiteAssetPagination(t *testing.T) {
	valid := SiteAssetQuery{OrgID: siteAssetTestOrg, ServerID: siteAssetTestServer}
	if err := ValidateSiteAssetPagination(valid); err != nil {
		t.Fatalf("valid pagination: %v", err)
	}
	for _, query := range []SiteAssetQuery{
		{},
		{OrgID: siteAssetTestOrg, ServerID: "not-a-uuid"},
		{OrgID: siteAssetTestOrg, Before: time.Now().UTC()},
		{OrgID: siteAssetTestOrg, BeforeID: siteAssetTestID},
		{OrgID: siteAssetTestOrg, Before: time.Now().UTC(), BeforeID: siteAssetTestID, Offset: 1},
	} {
		if !errors.Is(ValidateSiteAssetPagination(query), ErrInvalidSiteAssetResult) {
			t.Fatalf("query %+v should be rejected", query)
		}
	}
}

func TestValidateSiteAssetRejectsUnboundedOrUnorderedResults(t *testing.T) {
	valid := sampleSiteAsset()
	if err := ValidateSiteAsset(valid); err != nil {
		t.Fatalf("valid site: %v", err)
	}
	bad := valid
	bad.DocRoot = "relative/path"
	if !errors.Is(ValidateSiteAsset(bad), ErrInvalidSiteAssetResult) {
		t.Fatal("relative doc root accepted")
	}
	bad = valid
	bad.Domain = strings.Repeat("x", MaxSiteDomainBytes+1)
	if !errors.Is(ValidateSiteAsset(bad), ErrInvalidSiteAssetResult) {
		t.Fatal("oversized domain accepted")
	}
	duplicate := []SiteAsset{valid, valid}
	if !errors.Is(ValidateSiteAssetList(duplicate, 2), ErrInvalidSiteAssetResult) {
		t.Fatal("duplicate site accepted")
	}
	newer := valid
	newer.ID = "40000000-0000-4000-8000-000000000001"
	newer.CreatedAt = valid.CreatedAt.Add(time.Minute)
	if !errors.Is(ValidateSiteAssetList([]SiteAsset{valid, newer}, 2), ErrInvalidSiteAssetResult) {
		t.Fatal("ascending result accepted")
	}
}
