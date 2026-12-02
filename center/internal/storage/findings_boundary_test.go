package storage

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func validFindingBoundary() Finding {
	return Finding{
		ID:                "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		ServerID:          "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		RuleID:            "cccccccc-cccc-cccc-cccc-cccccccccccc",
		Type:              "process",
		Title:             "suspicious process",
		Description:       "spawned from web worker",
		Score:             80,
		Confidence:        0.8,
		Severity:          "high",
		Status:            "open",
		Entities:          map[string]string{"pid": "123"},
		AISummary:         "malicious behavior",
		AssignmentVersion: 1,
		Version:           1,
		CreatedAt:         time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC),
	}
}

func TestValidateFindingListExactBudgets(t *testing.T) {
	finding := validFindingBoundary()
	finding.Type = "integrity"
	finding.Title = strings.Repeat("t", MaxFindingTitleBytes)
	finding.Description = strings.Repeat("d", MaxFindingDescriptionBytes)
	finding.AISummary = strings.Repeat("a", MaxFindingAISummaryBytes)
	finding.Entities = map[string]string{
		strings.Repeat("k", MaxFindingEntityKeyBytes): strings.Repeat("v", MaxFindingEntityValueBytes),
	}
	if err := ValidateFindingList([]Finding{finding}, 1); err != nil {
		t.Fatalf("exact budgets rejected: %v", err)
	}
}

func TestValidateFindingListRejectsMalformedValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Finding)
	}{
		{name: "bad id", mutate: func(f *Finding) { f.ID = "not-a-uuid" }},
		{name: "uppercase id", mutate: func(f *Finding) { f.ID = strings.ToUpper(f.ID) }},
		{name: "bad server", mutate: func(f *Finding) { f.ServerID = "server" }},
		{name: "bad optional rule", mutate: func(f *Finding) { f.RuleID = "rule" }},
		{name: "bad type", mutate: func(f *Finding) { f.Type = "secret-type" }},
		{name: "empty title", mutate: func(f *Finding) { f.Title = "" }},
		{name: "title over", mutate: func(f *Finding) { f.Title = strings.Repeat("t", MaxFindingTitleBytes+1) }},
		{name: "description over", mutate: func(f *Finding) { f.Description = strings.Repeat("d", MaxFindingDescriptionBytes+1) }},
		{name: "summary over", mutate: func(f *Finding) { f.AISummary = strings.Repeat("a", MaxFindingAISummaryBytes+1) }},
		{name: "invalid utf8", mutate: func(f *Finding) { f.Description = string([]byte{0xff}) }},
		{name: "score negative", mutate: func(f *Finding) { f.Score = -1 }},
		{name: "score over", mutate: func(f *Finding) { f.Score = 101 }},
		{name: "confidence nan", mutate: func(f *Finding) { f.Confidence = math.NaN() }},
		{name: "confidence inf", mutate: func(f *Finding) { f.Confidence = math.Inf(1) }},
		{name: "confidence negative", mutate: func(f *Finding) { f.Confidence = -0.1 }},
		{name: "confidence over", mutate: func(f *Finding) { f.Confidence = 1.1 }},
		{name: "bad severity", mutate: func(f *Finding) { f.Severity = "urgent" }},
		{name: "bad status", mutate: func(f *Finding) { f.Status = "deleted" }},
		{name: "version zero", mutate: func(f *Finding) { f.Version = 0 }},
		{name: "version not browser safe", mutate: func(f *Finding) { f.Version = MaxFindingVersion + 1 }},
		{name: "zero time", mutate: func(f *Finding) { f.CreatedAt = time.Time{} }},
		{name: "unencodable time", mutate: func(f *Finding) { f.CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{name: "empty entity key", mutate: func(f *Finding) { f.Entities = map[string]string{"": "value"} }},
		{name: "entity key over", mutate: func(f *Finding) {
			f.Entities = map[string]string{strings.Repeat("k", MaxFindingEntityKeyBytes+1): "value"}
		}},
		{name: "entity value over", mutate: func(f *Finding) {
			f.Entities = map[string]string{"key": strings.Repeat("v", MaxFindingEntityValueBytes+1)}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			finding := validFindingBoundary()
			tc.mutate(&finding)
			if err := ValidateFindingList([]Finding{finding}, 1); err != ErrInvalidFindingList {
				t.Fatalf("error = %v, want fixed ErrInvalidFindingList", err)
			}
		})
	}
}

func TestValidateFindingListRejectsEntityAndPageBudgets(t *testing.T) {
	tooManyEntities := validFindingBoundary()
	tooManyEntities.Entities = make(map[string]string, MaxFindingEntities+1)
	for i := 0; i <= MaxFindingEntities; i++ {
		tooManyEntities.Entities[string(rune('a'+i))] = "v"
	}
	if err := ValidateFindingList([]Finding{tooManyEntities}, 1); err != ErrInvalidFindingList {
		t.Fatalf("entity count error = %v", err)
	}

	tooMuchJSON := validFindingBoundary()
	tooMuchJSON.Entities = make(map[string]string, 17)
	for i := 0; i < 17; i++ {
		tooMuchJSON.Entities[string(rune('a'+i))] = strings.Repeat("v", MaxFindingEntityValueBytes)
	}
	if err := ValidateFindingList([]Finding{tooMuchJSON}, 1); err != ErrInvalidFindingList {
		t.Fatalf("entities JSON error = %v", err)
	}

	tooManyRows := make([]Finding, MaxFindingLimit+1)
	for i := range tooManyRows {
		tooManyRows[i] = validFindingBoundary()
	}
	if err := ValidateFindingList(tooManyRows, MaxFindingLimit); err != ErrInvalidFindingList {
		t.Fatalf("row count error = %v", err)
	}

	batch := make([]Finding, 0, 40)
	for {
		finding := validFindingBoundary()
		finding.ID = fmt.Sprintf("aaaaaaaa-aaaa-aaaa-aaaa-%012x", len(batch)+1)
		finding.CreatedAt = finding.CreatedAt.Add(-time.Duration(len(batch)) * time.Second)
		finding.Description = strings.Repeat("d", MaxFindingDescriptionBytes)
		batch = append(batch, finding)
		if err := ValidateFindingList(batch, MaxFindingLimit); err == ErrInvalidFindingList {
			break
		}
		if len(batch) >= 40 {
			t.Fatal("batch did not exceed the 2 MiB budget")
		}
	}
}

func TestValidateFindingListRequiresStableCompositeOrder(t *testing.T) {
	created := validFindingBoundary().CreatedAt
	makeFinding := func(id string, at time.Time) Finding {
		finding := validFindingBoundary()
		finding.ID = id
		finding.CreatedAt = at
		return finding
	}
	high := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	low := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

	valid := []Finding{
		makeFinding(high, created),
		makeFinding(low, created),
		makeFinding("cccccccc-cccc-cccc-cccc-cccccccccccc", created.Add(-time.Second)),
	}
	if err := ValidateFindingList(valid, len(valid)); err != nil {
		t.Fatalf("stable composite order rejected: %v", err)
	}

	tests := []struct {
		name  string
		items []Finding
	}{
		{name: "same timestamp ascending id", items: []Finding{makeFinding(low, created), makeFinding(high, created)}},
		{name: "time ascending", items: []Finding{makeFinding(high, created.Add(-time.Second)), makeFinding(low, created)}},
		{name: "duplicate tuple", items: []Finding{makeFinding(high, created), makeFinding(high, created)}},
		{name: "duplicate id at different time", items: []Finding{makeFinding(high, created), makeFinding(high, created.Add(-time.Second))}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateFindingList(tt.items, len(tt.items)); err != ErrInvalidFindingList {
				t.Fatalf("error=%v, want ErrInvalidFindingList", err)
			}
		})
	}
}

func TestValidateFindingStatusResultBrowserSafeVersion(t *testing.T) {
	valid := FindingStatusResult{
		ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Status: "resolved", Version: MaxFindingVersion,
	}
	if err := ValidateFindingStatusResult(valid); err != nil {
		t.Fatalf("max safe version rejected: %v", err)
	}
	valid.Version++
	if err := ValidateFindingStatusResult(valid); err != ErrInvalidFindingStatusResult {
		t.Fatalf("unsafe version error=%v", err)
	}
}
