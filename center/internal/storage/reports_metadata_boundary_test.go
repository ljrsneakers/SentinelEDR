package storage

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func validReportMetadataForTest() ReportMeta {
	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	return ReportMeta{
		ID: testReportID1, ServerID: testServerID,
		Kind: ReportKindSecuritySummary, Format: ReportFormatHTML,
		PeriodFrom: &from, PeriodTo: &to, CreatedAt: to,
	}
}

func TestValidateReportMetaBoundaries(t *testing.T) {
	if err := ValidateReportMeta(validReportMetadataForTest()); err != nil {
		t.Fatalf("valid metadata rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*ReportMeta)
	}{
		{name: "short id", mutate: func(m *ReportMeta) { m.ID = "report-1" }},
		{name: "uppercase uuid", mutate: func(m *ReportMeta) { m.ID = strings.ToUpper("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa") }},
		{name: "invalid server", mutate: func(m *ReportMeta) { m.ServerID = "server-1" }},
		{name: "unknown kind", mutate: func(m *ReportMeta) { m.Kind = "custom" }},
		{name: "oversize kind", mutate: func(m *ReportMeta) { m.Kind = strings.Repeat("x", MaxReportMetadataKindBytes+1) }},
		{name: "unknown format", mutate: func(m *ReportMeta) { m.Format = "pdf" }},
		{name: "zero created time", mutate: func(m *ReportMeta) { m.CreatedAt = time.Time{} }},
		{name: "invalid created time", mutate: func(m *ReportMeta) { m.CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{name: "only period from", mutate: func(m *ReportMeta) { m.PeriodTo = nil }},
		{name: "reversed period", mutate: func(m *ReportMeta) { m.PeriodFrom, m.PeriodTo = m.PeriodTo, m.PeriodFrom }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meta := validReportMetadataForTest()
			tc.mutate(&meta)
			if err := ValidateReportMeta(meta); !errors.Is(err, ErrInvalidReportMetadata) {
				t.Fatalf("ValidateReportMeta error=%v, want fixed metadata failure", err)
			}
		})
	}
}

func TestValidateReportMetaListCountAndCumulativeBudget(t *testing.T) {
	valid := validReportMetadataForTest()
	if err := ValidateReportMetaList([]ReportMeta{valid}, 1); err != nil {
		t.Fatalf("single metadata rejected: %v", err)
	}
	if err := ValidateReportMetaList([]ReportMeta{valid, valid}, 1); !errors.Is(err, ErrInvalidReportMetadata) {
		t.Fatalf("over-count error=%v, want fixed metadata failure", err)
	}

	items := make([]ReportMeta, MaxReportListLimit)
	for i := range items {
		items[i] = valid
		items[i].ID = fmt.Sprintf("%08x-0000-0000-0000-000000000000", len(items)-i)
	}
	if err := ValidateReportMetaList(items, MaxReportListLimit); !errors.Is(err, ErrInvalidReportMetadata) {
		t.Fatalf("cumulative budget error=%v, want fixed metadata failure", err)
	}
}

func TestValidateReportMetaListRequiresStrictCompositeOrderAndUniqueIDs(t *testing.T) {
	newer := validReportMetadataForTest()
	newer.ID = "22222222-2222-2222-2222-222222222222"
	older := validReportMetadataForTest()
	older.ID = "11111111-1111-1111-1111-111111111111"

	if err := ValidateReportMetaList([]ReportMeta{newer, older}, 2); err != nil {
		t.Fatalf("valid same-time UUID order rejected: %v", err)
	}
	if err := ValidateReportMetaList([]ReportMeta{older, newer}, 2); !errors.Is(err, ErrInvalidReportMetadata) {
		t.Fatalf("reversed UUID order error=%v, want fixed failure", err)
	}
	if err := ValidateReportMetaList([]ReportMeta{newer, newer}, 2); !errors.Is(err, ErrInvalidReportMetadata) {
		t.Fatalf("duplicate ID error=%v, want fixed failure", err)
	}

	older.CreatedAt = newer.CreatedAt.Add(time.Minute)
	if err := ValidateReportMetaList([]ReportMeta{newer, older}, 2); !errors.Is(err, ErrInvalidReportMetadata) {
		t.Fatalf("ascending time error=%v, want fixed failure", err)
	}
}

func TestValidateReportRowMetadata(t *testing.T) {
	from := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	valid := ReportRow{
		ServerID: testServerID, Kind: ReportKindSecuritySummary,
		Format: ReportFormatMarkdown, PeriodFrom: from, PeriodTo: to,
	}
	if err := ValidateReportRowMetadata(valid); err != nil {
		t.Fatalf("valid row rejected: %v", err)
	}

	badRows := []ReportRow{
		{ServerID: "server-1", Kind: ReportKindSecuritySummary, Format: ReportFormatHTML},
		{Kind: "custom", Format: ReportFormatHTML},
		{Kind: ReportKindSecuritySummary, Format: "pdf"},
		{Kind: ReportKindSecuritySummary, Format: ReportFormatHTML, PeriodFrom: from},
		{Kind: ReportKindSecuritySummary, Format: ReportFormatHTML, PeriodFrom: to, PeriodTo: from},
	}
	for i := range badRows {
		if err := ValidateReportRowMetadata(badRows[i]); !errors.Is(err, ErrInvalidReportMetadata) {
			t.Fatalf("bad row %d error=%v, want fixed metadata failure", i, err)
		}
	}
}
