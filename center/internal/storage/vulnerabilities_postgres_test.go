package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

func expectVulnerabilityParent(mock pgxmock.PgxPoolIface) {
	mock.ExpectQuery("(?s)SELECT true.*FROM servers.*WHERE id=\\$1::uuid AND org_id=\\$2::uuid.*FOR UPDATE").
		WithArgs(testVulnerabilityServerID, testVulnerabilityOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
}

func TestReplaceVulnerabilitiesCompleteSnapshotClosesAndReopens(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	expectVulnerabilityParent(mock)
	mock.ExpectExec("UPDATE vulnerabilities").
		WithArgs(testVulnerabilityOrgID, testVulnerabilityServerID, "osv").
		WillReturnResult(pgxmock.NewResult("UPDATE", 2))
	mock.ExpectExec("INSERT INTO vulnerabilities").
		WithArgs(
			testVulnerabilityOrgID, testVulnerabilityServerID, nil, "osv", "DSA-1", "system", "openssl", "", "3.0.1",
			"CVE-2026-1", "3.0.2", "high",
			`{"aliases":["CVE-2026-1"],"summary":"openssl issue"}`,
		).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	_, err := pg.ReplaceVulnerabilities(context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv", true, []VulnerabilityFactInput{{
		AdvisoryID: "DSA-1", CVE: "CVE-2026-1", Component: "openssl", Version: "3.0.1",
		FixedVersion: "3.0.2", Severity: "high", Summary: "openssl issue", Aliases: []string{"CVE-2026-1"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceVulnerabilitiesIncompleteEmptySnapshotNeverCloses(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	expectVulnerabilityParent(mock)
	mock.ExpectCommit()
	if _, err := pg.ReplaceVulnerabilities(context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListVulnerabilitiesMapsDetail(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 11, 12, 0, 0, 0, time.UTC)
	active := false
	mock.ExpectQuery("(?s)SELECT id::text,server_id::text.*ORDER BY fixed ASC,.*last_seen_at DESC, id DESC LIMIT").
		WithArgs(
			"org-1", MaxVulnerabilitySourceBytes, MaxVulnerabilityAdvisoryBytes,
			MaxVulnerabilityCategoryBytes, MaxVulnerabilityComponentBytes,
			MaxVulnerabilityInstanceBytes, MaxVulnerabilityVersionBytes,
			MaxVulnerabilityCVEBytes, MaxVulnerabilityDetailJSONBytes,
			"srv-1", []string{"critical", "high"}, false, 25, 5,
		).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "server_id", "site_id", "source", "advisory_id", "category", "component",
			"instance_key", "version", "cve", "fixed_version", "severity", "detail", "fixed", "created_at", "last_seen_at", "fixed_at", "fields_ok",
		}).AddRow(
			"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "", "osv", "DSA-1", "system", "openssl", "", "3.0.1",
			"CVE-2026-1", "3.0.2", "high", []byte(`{"summary":"issue"}`), false, now, now, nil, true,
		))

	items, err := pg.ListVulnerabilities(context.Background(), VulnerabilityQuery{
		OrgID: "org-1", ServerID: "srv-1", Severity: []string{"critical", "high"},
		Fixed: &active, Limit: 25, Offset: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].AdvisoryID != "DSA-1" || items[0].Detail["summary"] != "issue" {
		t.Fatalf("items=%#v", items)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListVulnerabilitiesRejectsInvalidSecondRowAsWholePage(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	columns := []string{
		"id", "server_id", "site_id", "source", "advisory_id", "category", "component",
		"instance_key", "version", "cve", "fixed_version", "severity", "detail", "fixed",
		"created_at", "last_seen_at", "fixed_at", "fields_ok",
	}
	rows := pgxmock.NewRows(columns).
		AddRow(
			"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "",
			"osv", "DSA-1", "system", "openssl", "", "3.0.1", "CVE-1", "3.0.2", "high",
			[]byte(`{"summary":"ok"}`), false, now, now, nil, true,
		).
		AddRow(
			"33333333-3333-4333-8333-333333333333", "22222222-2222-4222-8222-222222222222", "",
			"", "DSA-2", "system", "openssl", "", "3.0.1", "CVE-2", "3.0.2", "high",
			[]byte(`{}`), false, now, now, nil, false,
		)
	mock.ExpectQuery("octet_length\\(detail::text\\)").
		WithArgs(
			"org-1", MaxVulnerabilitySourceBytes, MaxVulnerabilityAdvisoryBytes,
			MaxVulnerabilityCategoryBytes, MaxVulnerabilityComponentBytes,
			MaxVulnerabilityInstanceBytes, MaxVulnerabilityVersionBytes,
			MaxVulnerabilityCVEBytes, MaxVulnerabilityDetailJSONBytes,
			50, 0,
		).
		WillReturnRows(rows)
	items, err := pg.ListVulnerabilities(context.Background(), VulnerabilityQuery{OrgID: "org-1"})
	if err != ErrInvalidVulnerabilityList || items != nil {
		t.Fatalf("items=%#v err=%v", items, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListVulnerabilitiesRejectsUnexpectedDetailShape(t *testing.T) {
	mock, pg := newMock(t)
	now := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	mock.ExpectQuery("SELECT id::text,server_id::text").
		WithArgs(
			"org-1", MaxVulnerabilitySourceBytes, MaxVulnerabilityAdvisoryBytes,
			MaxVulnerabilityCategoryBytes, MaxVulnerabilityComponentBytes,
			MaxVulnerabilityInstanceBytes, MaxVulnerabilityVersionBytes,
			MaxVulnerabilityCVEBytes, MaxVulnerabilityDetailJSONBytes,
			50, 0,
		).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "server_id", "site_id", "source", "advisory_id", "category", "component",
			"instance_key", "version", "cve", "fixed_version", "severity", "detail", "fixed",
			"created_at", "last_seen_at", "fixed_at", "fields_ok",
		}).AddRow(
			"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "",
			"osv", "DSA-1", "system", "openssl", "", "3.0.1", "CVE-1", "3.0.2", "high",
			[]byte(`{"summary":{"secret":"SENTINEL"}}`), false, now, now, nil, true,
		))
	items, err := pg.ListVulnerabilities(context.Background(), VulnerabilityQuery{OrgID: "org-1"})
	if err != ErrInvalidVulnerabilityList || items != nil {
		t.Fatalf("items=%#v err=%v", items, err)
	}
}

func TestReplaceVulnerabilitiesCMSInstanceCarriesSiteAndCategory(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	expectVulnerabilityParent(mock)
	mock.ExpectQuery("(?s)SELECT id::text,.*octet_length\\(doc_root\\)").
		WithArgs([]string{"11111111-1111-4111-8111-111111111111"}, testVulnerabilityOrgID, testVulnerabilityServerID, MaxSiteDocRootBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "doc_root", "fields_ok"}).
			AddRow("11111111-1111-4111-8111-111111111111", "/www/example", true))
	mock.ExpectExec("INSERT INTO vulnerabilities").
		WithArgs(
			testVulnerabilityOrgID, testVulnerabilityServerID, "11111111-1111-4111-8111-111111111111", "osv-cms:wordpress-core", "WP-1", "web",
			"wordpress", "/www/example", "6.7.1", "CVE-2026-9", "6.7.2", "critical",
			`{"aliases":null,"summary":"wordpress issue"}`,
		).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	result, err := pg.ReplaceVulnerabilities(context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv-cms:wordpress-core", false, []VulnerabilityFactInput{{
		AdvisoryID: "WP-1", CVE: "CVE-2026-9", Category: "web", Component: "wordpress",
		InstanceKey: "/www/example", SiteID: "11111111-1111-4111-8111-111111111111",
		SiteDocRootProof: "/www/example", Version: "6.7.1", FixedVersion: "6.7.2",
		Severity: "critical", Summary: "wordpress issue",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.SiteLineageDowngraded {
		t.Fatal("valid current site lineage must not be downgraded")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceVulnerabilitiesDowngradesOnlyStaleSiteAndKeepsCompleteSnapshot(t *testing.T) {
	mock, pg := newMock(t)
	validID := "11111111-1111-4111-8111-111111111111"
	staleID := "22222222-2222-4222-8222-222222222222"
	mock.ExpectBegin()
	expectVulnerabilityParent(mock)
	mock.ExpectQuery("(?s)SELECT id::text,.*octet_length\\(doc_root\\)").
		WithArgs([]string{validID, staleID}, testVulnerabilityOrgID, testVulnerabilityServerID, MaxSiteDocRootBytes).
		WillReturnRows(pgxmock.NewRows([]string{"id", "doc_root", "fields_ok"}).
			AddRow(validID, "/www/valid", true).
			AddRow(staleID, "/www/moved", true))
	mock.ExpectExec("UPDATE vulnerabilities").
		WithArgs(testVulnerabilityOrgID, testVulnerabilityServerID, "osv-cms:wordpress-core").
		WillReturnResult(pgxmock.NewResult("UPDATE", 3))
	mock.ExpectExec("INSERT INTO vulnerabilities").
		WithArgs(
			testVulnerabilityOrgID, testVulnerabilityServerID, validID, "osv-cms:wordpress-core", "WP-VALID", "web",
			"wordpress", "/www/valid/plugin", "6.7.1", nil, nil, "high",
			`{"aliases":null,"summary":""}`,
		).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectExec("INSERT INTO vulnerabilities").
		WithArgs(
			testVulnerabilityOrgID, testVulnerabilityServerID, nil, "osv-cms:wordpress-core", "WP-STALE", "web",
			"wordpress", "/www/stale", "6.7.1", nil, nil, "high",
			`{"aliases":null,"summary":""}`,
		).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	result, err := pg.ReplaceVulnerabilities(context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv-cms:wordpress-core", true, []VulnerabilityFactInput{
		{AdvisoryID: "WP-VALID", Category: "web", Component: "wordpress", InstanceKey: "/www/valid/plugin", SiteID: validID, SiteDocRootProof: "/www/valid", Version: "6.7.1", Severity: "high"},
		{AdvisoryID: "WP-STALE", Category: "web", Component: "wordpress", InstanceKey: "/www/stale", SiteID: staleID, SiteDocRootProof: "/www/stale", Version: "6.7.1", Severity: "high"},
	})
	if err != nil || !result.SiteLineageDowngraded {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceVulnerabilitiesSiteLineageQueryFailureRollsBack(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	expectVulnerabilityParent(mock)
	mock.ExpectQuery("(?s)SELECT id::text,.*octet_length\\(doc_root\\)").
		WithArgs([]string{"11111111-1111-4111-8111-111111111111"}, testVulnerabilityOrgID, testVulnerabilityServerID, MaxSiteDocRootBytes).
		WillReturnError(errors.New("site lookup failed"))
	mock.ExpectRollback()

	result, err := pg.ReplaceVulnerabilities(context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv-cms:wordpress-core", true, []VulnerabilityFactInput{{
		AdvisoryID: "WP-1", Component: "wordpress", InstanceKey: "/www/example",
		SiteID: "11111111-1111-4111-8111-111111111111", SiteDocRootProof: "/www/example",
		Severity: "high",
	}})
	if err == nil || result != (VulnerabilityReplaceResult{}) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("database error must remain retryable, got %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceVulnerabilitiesRejectsInvalidParentLineage(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows *pgxmock.Rows
	}{
		{name: "missing", rows: pgxmock.NewRows([]string{"lineage_ok"})},
		{name: "malformed success", rows: pgxmock.NewRows([]string{"lineage_ok"}).AddRow(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectBegin()
			mock.ExpectQuery("(?s)SELECT true.*FROM servers.*FOR UPDATE").
				WithArgs(testVulnerabilityServerID, testVulnerabilityOrgID).
				WillReturnRows(tc.rows)
			mock.ExpectRollback()

			result, err := pg.ReplaceVulnerabilities(
				context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv", true,
				[]VulnerabilityFactInput{validVulnerabilityFactInput()},
			)
			if result != (VulnerabilityReplaceResult{}) || !errors.Is(err, ErrInvalidVulnerabilityLineage) {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if errors.Is(err, ErrInvalidVulnerabilityFacts) {
				t.Fatalf("lineage error must remain retryable, got %v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReplaceVulnerabilitiesParentLineageQueryFailureRollsBack(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectQuery("(?s)SELECT true.*FROM servers.*FOR UPDATE").
		WithArgs(testVulnerabilityServerID, testVulnerabilityOrgID).
		WillReturnError(errors.New("parent lookup failed"))
	mock.ExpectRollback()

	result, err := pg.ReplaceVulnerabilities(
		context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv", true,
		[]VulnerabilityFactInput{validVulnerabilityFactInput()},
	)
	if result != (VulnerabilityReplaceResult{}) || err == nil ||
		errors.Is(err, ErrInvalidVulnerabilityLineage) || errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceVulnerabilitiesRejectsInvalidFactsBeforeBegin(t *testing.T) {
	mock, pg := newMock(t)
	fact := validVulnerabilityFactInput()
	fact.Summary = strings.Repeat("x", MaxVulnerabilitySummaryBytes+1)
	result, err := pg.ReplaceVulnerabilities(
		context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv", true,
		[]VulnerabilityFactInput{fact},
	)
	if !errors.Is(err, ErrInvalidVulnerabilityFacts) || result != (VulnerabilityReplaceResult{}) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestReplaceVulnerabilitiesRejectsDuplicateIdentityBeforeBegin(t *testing.T) {
	mock, pg := newMock(t)
	first := validVulnerabilityFactInput()
	second := first
	second.Summary = "conflicting last value"
	result, err := pg.ReplaceVulnerabilities(
		context.Background(), testVulnerabilityOrgID, testVulnerabilityServerID, "osv", true,
		[]VulnerabilityFactInput{first, second},
	)
	if result != (VulnerabilityReplaceResult{}) || !errors.Is(err, ErrInvalidVulnerabilityFacts) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
