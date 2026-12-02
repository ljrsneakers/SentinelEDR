package storage

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	eventAssetTestOrg    = "10000000-0000-4000-8000-000000000001"
	eventAssetTestServer = "20000000-0000-4000-8000-000000000001"
	eventAssetTestSite   = "30000000-0000-4000-8000-000000000001"
)

func sampleEventAsset() EventAsset {
	return EventAsset{ID: "42", ServerID: eventAssetTestServer, Hostname: "web-01",
		SiteID: eventAssetTestSite, SiteDomain: "example.com", Type: "process",
		Severity: "high", Score: 88, Title: "可疑进程", CreatedAt: time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)}
}

func TestValidateEventAssetQueryAndIdentity(t *testing.T) {
	if !ValidEventAssetID("9223372036854775807") || ValidEventAssetID("0") ||
		ValidEventAssetID("01") || ValidEventAssetID("9223372036854775808") {
		t.Fatal("event bigint identity boundary failed")
	}
	valid := EventAssetQuery{OrgID: eventAssetTestOrg, ServerID: eventAssetTestServer,
		SiteID: eventAssetTestSite, Type: "process"}
	if err := ValidateEventAssetQuery(valid); err != nil {
		t.Fatalf("valid query: %v", err)
	}
	for _, query := range []EventAssetQuery{
		{},
		{OrgID: eventAssetTestOrg, Type: "future"},
		{OrgID: eventAssetTestOrg, Before: time.Now().UTC()},
		{OrgID: eventAssetTestOrg, BeforeID: "1"},
		{OrgID: eventAssetTestOrg, From: time.Now().UTC(), Until: time.Now().UTC().Add(-time.Hour)},
	} {
		if !errors.Is(ValidateEventAssetQuery(query), ErrInvalidEventAssetResult) {
			t.Fatalf("query %+v should be rejected", query)
		}
	}
}

func TestValidateEventAssetRejectsUnsafeOrUnorderedResults(t *testing.T) {
	valid := sampleEventAsset()
	if err := ValidateEventAsset(valid); err != nil {
		t.Fatalf("valid event: %v", err)
	}
	for name, mutate := range map[string]func(*EventAsset){
		"orphan site":  func(item *EventAsset) { item.SiteDomain = "" },
		"bad severity": func(item *EventAsset) { item.Severity = "unknown" },
		"score":        func(item *EventAsset) { item.Score = 101 },
		"title":        func(item *EventAsset) { item.Title = strings.Repeat("x", MaxEventAssetTitleBytes+1) },
		"control":      func(item *EventAsset) { item.Title = "safe\nunsafe" },
	} {
		t.Run(name, func(t *testing.T) {
			item := valid
			mutate(&item)
			if !errors.Is(ValidateEventAsset(item), ErrInvalidEventAssetResult) {
				t.Fatal("unsafe item accepted")
			}
		})
	}
	duplicate := []EventAsset{valid, valid}
	if !errors.Is(ValidateEventAssetList(duplicate, 2), ErrInvalidEventAssetResult) {
		t.Fatal("duplicate composite identity accepted")
	}
	older := valid
	older.ID = "43"
	older.CreatedAt = valid.CreatedAt.Add(time.Minute)
	if !errors.Is(ValidateEventAssetList([]EventAsset{valid, older}, 2), ErrInvalidEventAssetResult) {
		t.Fatal("ascending time accepted")
	}
	sameTimeHigherID := valid
	sameTimeHigherID.ID = "43"
	if !errors.Is(ValidateEventAssetList([]EventAsset{valid, sameTimeHigherID}, 2), ErrInvalidEventAssetResult) {
		t.Fatal("ascending id at same time accepted")
	}
}
