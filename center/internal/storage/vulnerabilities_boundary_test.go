package storage

import (
	"strings"
	"testing"
	"time"
)

func validVulnerabilityForBoundary() Vulnerability {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	return Vulnerability{
		ID: "11111111-1111-4111-8111-111111111111", ServerID: "22222222-2222-4222-8222-222222222222",
		Source: "osv", AdvisoryID: "DSA-1", Category: "system", Component: "openssl",
		InstanceKey: "/usr/lib/openssl", Version: "3.0.1", CVE: "CVE-2026-1",
		FixedVersion: "3.0.2", Severity: "high",
		Detail:    map[string]any{"summary": "issue", "aliases": []string{"CVE-2026-1"}},
		CreatedAt: now, LastSeenAt: now,
	}
}

func TestValidateVulnerabilityListAcceptsFrozenBoundaries(t *testing.T) {
	item := validVulnerabilityForBoundary()
	item.Source = strings.Repeat("s", MaxVulnerabilitySourceBytes)
	item.AdvisoryID = strings.Repeat("a", MaxVulnerabilityAdvisoryBytes)
	item.Component = strings.Repeat("c", MaxVulnerabilityComponentBytes)
	item.InstanceKey = strings.Repeat("i", MaxVulnerabilityInstanceBytes)
	item.Version = strings.Repeat("v", MaxVulnerabilityVersionBytes)
	item.CVE = strings.Repeat("x", MaxVulnerabilityCVEBytes)
	item.FixedVersion = strings.Repeat("f", MaxVulnerabilityVersionBytes)
	aliases := make([]string, MaxVulnerabilityAliases)
	for i := range aliases {
		aliases[i] = strings.Repeat("z", MaxVulnerabilityAliasBytes)
	}
	item.Detail = map[string]any{
		"summary": strings.Repeat("q", MaxVulnerabilitySummaryBytes),
		"aliases": aliases,
	}
	if err := ValidateVulnerabilityList([]Vulnerability{item}, 1); err != nil {
		t.Fatal(err)
	}
}

func TestValidateVulnerabilityListRejectsMalformedSuccessValues(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	tests := map[string]func(*Vulnerability){
		"id":             func(v *Vulnerability) { v.ID = "not-a-uuid" },
		"site":           func(v *Vulnerability) { v.SiteID = "SITE" },
		"source over":    func(v *Vulnerability) { v.Source = strings.Repeat("s", MaxVulnerabilitySourceBytes+1) },
		"source utf8":    func(v *Vulnerability) { v.Source = string([]byte{0xff}) },
		"source trim":    func(v *Vulnerability) { v.Source = " osv" },
		"source control": func(v *Vulnerability) { v.Source = "osv\n" },
		"category":       func(v *Vulnerability) { v.Category = "unknown" },
		"severity":       func(v *Vulnerability) { v.Severity = "urgent" },
		"time zero":      func(v *Vulnerability) { v.CreatedAt = time.Time{} },
		"time order":     func(v *Vulnerability) { v.CreatedAt = now.Add(time.Second) },
		"active fixed at": func(v *Vulnerability) {
			v.Fixed = false
			v.FixedAt = &now
		},
		"detail key":    func(v *Vulnerability) { v.Detail = map[string]any{"secret": "value"} },
		"detail nested": func(v *Vulnerability) { v.Detail = map[string]any{"summary": map[string]any{"x": "y"}} },
		"aliases type":  func(v *Vulnerability) { v.Detail = map[string]any{"aliases": []any{"CVE-1"}} },
		"aliases count": func(v *Vulnerability) {
			v.Detail = map[string]any{"aliases": make([]string, MaxVulnerabilityAliases+1)}
		},
		"alias over": func(v *Vulnerability) {
			v.Detail = map[string]any{"aliases": []string{strings.Repeat("a", MaxVulnerabilityAliasBytes+1)}}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			item := validVulnerabilityForBoundary()
			mutate(&item)
			if err := ValidateVulnerabilityList([]Vulnerability{item}, 1); err != ErrInvalidVulnerabilityList {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestValidateVulnerabilityListRejectsMoreThanEffectiveLimit(t *testing.T) {
	items := []Vulnerability{validVulnerabilityForBoundary(), validVulnerabilityForBoundary()}
	if err := ValidateVulnerabilityList(items, 1); err != ErrInvalidVulnerabilityList {
		t.Fatalf("err=%v", err)
	}
}

func TestValidateVulnerabilityListEnforcesStableTotalOrder(t *testing.T) {
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	makeItem := func(id, severity string, fixed bool, lastSeen time.Time) Vulnerability {
		item := validVulnerabilityForBoundary()
		item.ID = id
		item.Severity = severity
		item.Fixed = fixed
		item.CreatedAt = now.Add(-2 * time.Hour)
		item.LastSeenAt = lastSeen
		return item
	}

	valid := []Vulnerability{
		makeItem("55555555-5555-4555-8555-555555555555", "critical", false, now),
		makeItem("44444444-4444-4444-8444-444444444444", "high", false, now),
		makeItem("33333333-3333-4333-8333-333333333333", "high", false, now),
		makeItem("22222222-2222-4222-8222-222222222222", "high", false, now.Add(-time.Second)),
		makeItem("99999999-9999-4999-8999-999999999999", "critical", true, now.Add(time.Hour)),
	}
	if err := ValidateVulnerabilityList(valid, len(valid)); err != nil {
		t.Fatalf("valid order: %v", err)
	}

	tests := map[string][]Vulnerability{
		"duplicate id": {
			makeItem("55555555-5555-4555-8555-555555555555", "high", false, now),
			makeItem("55555555-5555-4555-8555-555555555555", "high", false, now.Add(-time.Second)),
		},
		"fixed before active": {
			makeItem("55555555-5555-4555-8555-555555555555", "high", true, now),
			makeItem("44444444-4444-4444-8444-444444444444", "high", false, now),
		},
		"severity ascending": {
			makeItem("55555555-5555-4555-8555-555555555555", "low", false, now),
			makeItem("44444444-4444-4444-8444-444444444444", "high", false, now),
		},
		"time ascending": {
			makeItem("55555555-5555-4555-8555-555555555555", "high", false, now.Add(-time.Second)),
			makeItem("44444444-4444-4444-8444-444444444444", "high", false, now),
		},
		"id ascending": {
			makeItem("44444444-4444-4444-8444-444444444444", "high", false, now),
			makeItem("55555555-5555-4555-8555-555555555555", "high", false, now),
		},
	}
	for name, items := range tests {
		t.Run(name, func(t *testing.T) {
			if err := ValidateVulnerabilityList(items, len(items)); err != ErrInvalidVulnerabilityList {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestDecodeVulnerabilityDetailStrictSchemaAndNullCompatibility(t *testing.T) {
	for _, payload := range []string{`{}`, `{"summary":"ok"}`, `{"aliases":null}`, `{"aliases":["CVE-1"]}`} {
		if _, err := decodeVulnerabilityDetail([]byte(payload)); err != nil {
			t.Fatalf("payload=%s err=%v", payload, err)
		}
	}
	for _, payload := range []string{
		`[]`, `{"unknown":"secret"}`, `{"summary":1}`, `{"aliases":["ok",1]}`,
		`{"aliases":{"nested":true}}`, `{"summary":"ok"}{"summary":"second"}`,
	} {
		if _, err := decodeVulnerabilityDetail([]byte(payload)); err != ErrInvalidVulnerabilityList {
			t.Fatalf("payload=%s err=%v", payload, err)
		}
	}
}
