package storage

import (
	"errors"
	"strings"
	"testing"
)

const (
	testSiteID1 = "abcdef00-0000-4000-8000-000000000001"
	testSiteID2 = "abcdef00-0000-4000-8000-000000000002"
)

func TestNormalizeAndValidateSiteCensusFreezesAndDeduplicates(t *testing.T) {
	got, err := NormalizeAndValidateSiteCensus([]SiteInput{
		{DocRoot: " /www/a ", Domain: " ", SystemUser: " www ", CMS: " custom ", PHPVersion: " 8.3 "},
		{DocRoot: "/www/a", Domain: "duplicate.example"},
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidateSiteCensus: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("records=%d, want 1", len(got))
	}
	want := SiteInput{DocRoot: "/www/a", Domain: "/www/a", SystemUser: "www", CMS: "custom", PHPVersion: "8.3"}
	if got[0] != want {
		t.Fatalf("record=%+v, want %+v", got[0], want)
	}
}

func TestNormalizeAndValidateSiteCensusRejectsWholeBadSnapshot(t *testing.T) {
	valid := SiteInput{DocRoot: "/www/a", Domain: "a.example"}
	for _, tc := range []struct {
		name  string
		items []SiteInput
	}{
		{name: "empty root", items: []SiteInput{valid, {Domain: "missing.example"}}},
		{name: "relative root", items: []SiteInput{{DocRoot: "www/a", Domain: "a.example"}}},
		{name: "unclean root", items: []SiteInput{{DocRoot: "/www/../tmp", Domain: "a.example"}}},
		{name: "oversized root", items: []SiteInput{{DocRoot: "/" + strings.Repeat("x", MaxSiteDocRootBytes), Domain: "a.example"}}},
		{name: "control", items: []SiteInput{{DocRoot: "/www/a", Domain: "bad\n.example"}}},
		{name: "trailing control", items: []SiteInput{{DocRoot: "/www/a\n", Domain: "a.example"}}},
		{name: "invalid utf8", items: []SiteInput{{DocRoot: "/www/a", SystemUser: string([]byte{0xff})}}},
		{name: "too many", items: make([]SiteInput, MaxSiteCensusRecords+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NormalizeAndValidateSiteCensus(tc.items); !errors.Is(err, ErrInvalidSiteCensus) {
				t.Fatalf("error=%v, want ErrInvalidSiteCensus", err)
			}
		})
	}
}

func TestValidateSiteRootListBoundaries(t *testing.T) {
	valid := []SiteRoot{{SiteID: testSiteID1, DocRoot: "/www/a", Domain: "a.example"}}
	if err := ValidateSiteRootList(valid); err != nil {
		t.Fatalf("valid roots: %v", err)
	}
	for _, tc := range []struct {
		name  string
		items []SiteRoot
	}{
		{name: "bad uuid", items: []SiteRoot{{SiteID: "site-a", DocRoot: "/www/a", Domain: "a.example"}}},
		{name: "uppercase uuid", items: []SiteRoot{{SiteID: strings.ToUpper(testSiteID1), DocRoot: "/www/a", Domain: "a.example"}}},
		{name: "relative root", items: []SiteRoot{{SiteID: testSiteID1, DocRoot: "www/a", Domain: "a.example"}}},
		{name: "empty domain", items: []SiteRoot{{SiteID: testSiteID1, DocRoot: "/www/a"}}},
		{name: "duplicate root", items: []SiteRoot{
			{SiteID: testSiteID1, DocRoot: "/www/a", Domain: "a.example"},
			{SiteID: testSiteID2, DocRoot: "/www/a", Domain: "b.example"},
		}},
		{name: "too many", items: make([]SiteRoot, MaxSiteCensusRecords+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSiteRootList(tc.items); !errors.Is(err, ErrInvalidSiteRootResult) {
				t.Fatalf("error=%v, want ErrInvalidSiteRootResult", err)
			}
		})
	}
}

func TestCloneSiteRootsDoesNotShareSlice(t *testing.T) {
	original := []SiteRoot{{SiteID: testSiteID1, DocRoot: "/www/a", Domain: "a.example"}}
	clone := CloneSiteRoots(original)
	clone[0].Domain = "changed.example"
	if original[0].Domain != "a.example" {
		t.Fatalf("clone mutated original: %+v", original)
	}
}
