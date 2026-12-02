package storage

import (
	"errors"
	"testing"
	"time"
)

func sampleSiteIsolationEventEvidence() SiteIsolationEventEvidence {
	return SiteIsolationEventEvidence{
		EventID: "42", CreatedAt: time.Date(2026, 8, 24, 7, 0, 0, 0, time.UTC),
		Category: SiteIsolationCategoryIsolation, Rule: "nested_docroot", AttackType: "nested_docroot",
		TargetPath: "/srv/www/a/public", SiteDomain: "a.example.com", PeerSite: "b.example.com",
	}
}

func TestValidateSiteIsolationEventEvidenceAcceptsProducerUnion(t *testing.T) {
	base := sampleSiteIsolationEventEvidence()
	cases := map[string]SiteIsolationEventEvidence{
		"nested": base,
		"cross symlink": func() SiteIsolationEventEvidence {
			v := base
			v.Rule, v.AttackType = "cross_site_symlink", "cross_site_symlink"
			return v
		}(),
		"shared": func() SiteIsolationEventEvidence {
			v := base
			v.Rule, v.AttackType, v.SiteDomain, v.PeerSite, v.AffectedSiteCount = "shared_docroot", "shared_docroot", "", "", 3
			return v
		}(),
		"world writable": func() SiteIsolationEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType, v.PeerSite, v.SystemUser, v.Mode = SiteIsolationCategoryPermission, "world_writable_docroot", "world_writable_docroot", "", "www-a", "0777"
			return v
		}(),
		"root owner": func() SiteIsolationEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType, v.PeerSite, v.SystemUser = SiteIsolationCategoryOwnership, "docroot_owner_root", "docroot_owner_drift", "", "root"
			return v
		}(),
		"shared user": func() SiteIsolationEventEvidence {
			v := base
			v.Category, v.Rule, v.AttackType, v.TargetPath, v.SiteDomain, v.PeerSite, v.SystemUser, v.AffectedSiteCount = SiteIsolationCategoryOwnership, "no_user_separation", "docroot_owner_drift", "", "", "", "www-data", 2
			return v
		}(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateSiteIsolationEventEvidence(item); err != nil {
				t.Fatalf("item=%+v err=%v", item, err)
			}
		})
	}
}

func TestValidateSiteIsolationEventEvidenceRejectsInventoryAndMixedShapes(t *testing.T) {
	base := sampleSiteIsolationEventEvidence()
	shared := base
	shared.Rule, shared.AttackType, shared.SiteDomain, shared.PeerSite, shared.AffectedSiteCount = "shared_docroot", "shared_docroot", "", "", 2
	world := base
	world.Category, world.Rule, world.AttackType, world.PeerSite, world.SystemUser, world.Mode = SiteIsolationCategoryPermission, "world_writable_docroot", "world_writable_docroot", "", "www-a", "0777"
	cases := map[string]SiteIsolationEventEvidence{
		"inventory":               func() SiteIsolationEventEvidence { v := base; v.Rule = "site_inventory"; return v }(),
		"wrong category":          func() SiteIsolationEventEvidence { v := base; v.Category = "permission"; return v }(),
		"same peer":               func() SiteIsolationEventEvidence { v := base; v.PeerSite = v.SiteDomain; return v }(),
		"resolved target smuggle": func() SiteIsolationEventEvidence { v := base; v.SystemUser = "/srv/www/b"; return v }(),
		"shared peer":             func() SiteIsolationEventEvidence { v := shared; v.PeerSite = "b.example.com"; return v }(),
		"shared one":              func() SiteIsolationEventEvidence { v := shared; v.AffectedSiteCount = 1; return v }(),
		"shared excess": func() SiteIsolationEventEvidence {
			v := shared
			v.AffectedSiteCount = MaxSiteCensusRecords + 1
			return v
		}(),
		"non writable mode": func() SiteIsolationEventEvidence { v := world; v.Mode = "0755"; return v }(),
		"bad mode":          func() SiteIsolationEventEvidence { v := world; v.Mode = "RAW"; return v }(),
		"relative path":     func() SiteIsolationEventEvidence { v := base; v.TargetPath = "srv/www/a"; return v }(),
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateSiteIsolationEventEvidence(item), ErrInvalidSiteIsolationEventEvidence) {
				t.Fatalf("item=%+v", item)
			}
		})
	}
}
