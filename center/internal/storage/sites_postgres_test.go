package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

const (
	testSiteOrgID    = "abcdef00-0000-4000-8000-000000000010"
	testSiteServerID = "abcdef00-0000-4000-8000-000000000020"
)

func expectSiteParent(mock pgxmock.PgxPoolIface) {
	mock.ExpectQuery("SELECT true").
		WithArgs(testSiteServerID, testSiteOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"ok"}).AddRow(true))
}

// These tests cover UpsertCensus and ListSiteRoots against a pgxmock pool in
// ORDERED mode with the REGEXP query matcher. Expected-SQL substrings are kept
// short and free of regex metacharacters (no $, (, [ ), and expectations are
// registered in exact execution order. Empty SystemUser/CMS/PHPVersion map to
// SQL NULL (nullStr), asserted as Go nil in WithArgs.

func TestUpsertCensusAllNewInsert(t *testing.T) {
	mock, pg := newMock(t)

	// Existing census is empty, so both incoming roots are inserted; no soft-delete.
	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "fields_ok"}))
	// Site A: non-empty system_user, empty cms/php -> NULL, NULL.
	mock.ExpectExec("INSERT INTO sites").
		WithArgs(testSiteServerID, testSiteOrgID, "a.com", "/www/a", "www", nil, nil).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	// Site B: empty system_user -> NULL, non-empty cms/php pass through.
	mock.ExpectExec("INSERT INTO sites").
		WithArgs(testSiteServerID, testSiteOrgID, "b.com", "/www/b", nil, "wordpress", "8.1").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{
		{Domain: "a.com", DocRoot: "/www/a", SystemUser: "www"},
		{Domain: "b.com", DocRoot: "/www/b", CMS: "wordpress", PHPVersion: "8.1"},
	})
	if err != nil {
		t.Fatalf("UpsertCensus: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertCensusUpdateExistingKeepsID(t *testing.T) {
	mock, pg := newMock(t)

	// The incoming root matches an existing row, so it is refreshed in place
	// (keeping id-1); nothing is inserted or soft-deleted.
	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "fields_ok"}).
			AddRow(testSiteID1, testSiteOrgID, "/www/a", true))
	mock.ExpectExec("UPDATE sites SET domain").
		WithArgs("a.com", "www", nil, nil, testSiteID1, testSiteServerID, testSiteOrgID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()

	err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{
		{Domain: "a.com", DocRoot: "/www/a", SystemUser: "www"},
	})
	if err != nil {
		t.Fatalf("UpsertCensus: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertCensusSoftDeleteAbsentSingleID(t *testing.T) {
	mock, pg := newMock(t)

	// Two existing rows, census keeps only /www/a: id-1 is updated and the
	// absent /www/b (id-2) is soft-deleted. Exactly one absent id keeps the
	// []string arg deterministic despite map-iteration ordering.
	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "fields_ok"}).
			AddRow(testSiteID1, testSiteOrgID, "/www/a", true).
			AddRow(testSiteID2, testSiteOrgID, "/www/b", true))
	mock.ExpectExec("UPDATE sites SET domain").
		WithArgs("a.com", "www", nil, nil, testSiteID1, testSiteServerID, testSiteOrgID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectExec("UPDATE sites SET deleted_at").
		WithArgs([]string{testSiteID2}, testSiteServerID, testSiteOrgID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()

	err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{
		{Domain: "a.com", DocRoot: "/www/a", SystemUser: "www"},
	})
	if err != nil {
		t.Fatalf("UpsertCensus: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertCensusMixedInsertUpdateNoAbsent(t *testing.T) {
	mock, pg := newMock(t)

	// /www/a matches existing (update, in slice order first), /www/b is new
	// (insert). Every existing root is kept, so no soft-delete runs.
	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "fields_ok"}).
			AddRow(testSiteID1, testSiteOrgID, "/www/a", true))
	mock.ExpectExec("UPDATE sites SET domain").
		WithArgs("a.com", nil, nil, nil, testSiteID1, testSiteServerID, testSiteOrgID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectExec("INSERT INTO sites").
		WithArgs(testSiteServerID, testSiteOrgID, "b.com", "/www/b", nil, nil, nil).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{
		{Domain: "a.com", DocRoot: "/www/a"},
		{Domain: "b.com", DocRoot: "/www/b"},
	})
	if err != nil {
		t.Fatalf("UpsertCensus: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertCensusDedupFirstWins(t *testing.T) {
	mock, pg := newMock(t)

	// Within one valid census a duplicated root keeps first-wins, so /www/a is
	// inserted exactly once with domain a.com.
	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "fields_ok"}))
	mock.ExpectExec("INSERT INTO sites").
		WithArgs(testSiteServerID, testSiteOrgID, "a.com", "/www/a", nil, nil, nil).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{
		{Domain: "a.com", DocRoot: "/www/a"},
		{Domain: "dup", DocRoot: "/www/a"},
	})
	if err != nil {
		t.Fatalf("UpsertCensus: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertCensusDomainDefaultsToDocRoot(t *testing.T) {
	mock, pg := newMock(t)

	// An empty domain defaults to the (trimmed) doc_root, which the schema's
	// non-null domain requires.
	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "fields_ok"}))
	mock.ExpectExec("INSERT INTO sites").
		WithArgs(testSiteServerID, testSiteOrgID, "/www/x", "/www/x", nil, nil, nil).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectCommit()

	err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{
		{DocRoot: "/www/x", Domain: ""},
	})
	if err != nil {
		t.Fatalf("UpsertCensus: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListSiteRootsMapsRowsInOrder(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteDomainBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "domain", "fields_ok"}).
			AddRow(testSiteID1, testSiteOrgID, "/www/aa", "aa.example", true).
			AddRow(testSiteID2, testSiteOrgID, "/www/b", "b.example", true))
	mock.ExpectCommit()

	got, err := pg.ListSiteRoots(context.Background(), testSiteOrgID, testSiteServerID)
	if err != nil {
		t.Fatalf("ListSiteRoots: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d roots, want 2", len(got))
	}
	if got[0].SiteID != testSiteID1 || got[0].DocRoot != "/www/aa" || got[0].Domain != "aa.example" {
		t.Fatalf("roots[0] = %+v, want {%s /www/aa aa.example}", got[0], testSiteID1)
	}
	if got[1].SiteID != testSiteID2 || got[1].DocRoot != "/www/b" || got[1].Domain != "b.example" {
		t.Fatalf("roots[1] = %+v, want {%s /www/b b.example}", got[1], testSiteID2)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListSiteRootsEmptyIsNonNil(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteDomainBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "domain", "fields_ok"}))
	mock.ExpectCommit()

	got, err := pg.ListSiteRoots(context.Background(), testSiteOrgID, testSiteServerID)
	if err != nil {
		t.Fatalf("ListSiteRoots: %v", err)
	}
	if got == nil {
		t.Fatal("ListSiteRoots returned nil, want empty non-nil slice")
	}
	if len(got) != 0 {
		t.Fatalf("got %d roots, want 0", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestUpsertCensusRejectsInvalidBeforeBegin(t *testing.T) {
	mock, pg := newMock(t)
	err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{
		{DocRoot: "/www/a", Domain: "a.example"},
		{DocRoot: "relative", Domain: "bad.example"},
	})
	if !errors.Is(err, ErrInvalidSiteCensus) {
		t.Fatalf("error=%v, want ErrInvalidSiteCensus", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("invalid input touched SQL: %v", err)
	}
}

func TestUpsertCensusRejectsOversizedExistingRow(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	expectSiteParent(mock)
	mock.ExpectQuery("SELECT id::text,").
		WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "fields_ok"}).
			AddRow(testSiteID1, testSiteOrgID, "", false))
	mock.ExpectRollback()

	err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{{DocRoot: "/www/a"}})
	if !errors.Is(err, ErrInvalidSiteRootResult) {
		t.Fatalf("error=%v, want ErrInvalidSiteRootResult", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSiteStoreRejectsInvalidIdentityBeforeSQL(t *testing.T) {
	for _, tc := range []struct {
		name string
		org  string
		srv  string
	}{
		{name: "bad org", org: "org-1", srv: testSiteServerID},
		{name: "uppercase org", org: "ABCDEF00-0000-4000-8000-000000000010", srv: testSiteServerID},
		{name: "bad server", org: testSiteOrgID, srv: "srv-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			if err := pg.UpsertCensus(context.Background(), tc.org, tc.srv, []SiteInput{{DocRoot: "/www/a"}}); !errors.Is(err, ErrInvalidSiteLineage) {
				t.Fatalf("UpsertCensus error=%v, want ErrInvalidSiteLineage", err)
			}
			if roots, err := pg.ListSiteRoots(context.Background(), tc.org, tc.srv); roots != nil || !errors.Is(err, ErrInvalidSiteLineage) {
				t.Fatalf("ListSiteRoots=(%+v,%v), want nil ErrInvalidSiteLineage", roots, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("invalid identity touched SQL: %v", err)
			}
		})
	}
}

func TestSiteStoreRejectsMissingParent(t *testing.T) {
	t.Run("upsert", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT true").
			WithArgs(testSiteServerID, testSiteOrgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}))
		mock.ExpectRollback()
		err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{{DocRoot: "/www/a"}})
		if !errors.Is(err, ErrInvalidSiteLineage) {
			t.Fatalf("error=%v, want ErrInvalidSiteLineage", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unmet expectations: %v", err)
		}
	})
	t.Run("list", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT true").
			WithArgs(testSiteServerID, testSiteOrgID).
			WillReturnRows(pgxmock.NewRows([]string{"ok"}))
		mock.ExpectRollback()
		roots, err := pg.ListSiteRoots(context.Background(), testSiteOrgID, testSiteServerID)
		if roots != nil || !errors.Is(err, ErrInvalidSiteLineage) {
			t.Fatalf("result=(%+v,%v), want nil ErrInvalidSiteLineage", roots, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unmet expectations: %v", err)
		}
	})
}

func TestSiteStoreRejectsForeignOrgActiveSite(t *testing.T) {
	foreignOrg := "abcdef00-0000-4000-8000-000000000099"
	t.Run("upsert", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		expectSiteParent(mock)
		mock.ExpectQuery("SELECT id::text,").
			WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1).
			WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "fields_ok"}).
				AddRow(testSiteID1, foreignOrg, "/www/a", true))
		mock.ExpectRollback()
		err := pg.UpsertCensus(context.Background(), testSiteOrgID, testSiteServerID, []SiteInput{{DocRoot: "/www/a"}})
		if !errors.Is(err, ErrInvalidSiteLineage) {
			t.Fatalf("error=%v, want ErrInvalidSiteLineage", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unmet expectations: %v", err)
		}
	})
	t.Run("list", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectBegin()
		expectSiteParent(mock)
		mock.ExpectQuery("SELECT id::text,").
			WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteDomainBytes, MaxSiteCensusRecords+1).
			WillReturnRows(pgxmock.NewRows([]string{"id", "org_id", "doc_root", "domain", "fields_ok"}).
				AddRow(testSiteID1, foreignOrg, "/www/a", "a.example", true))
		mock.ExpectRollback()
		roots, err := pg.ListSiteRoots(context.Background(), testSiteOrgID, testSiteServerID)
		if roots != nil || !errors.Is(err, ErrInvalidSiteLineage) {
			t.Fatalf("result=(%+v,%v), want nil ErrInvalidSiteLineage", roots, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unmet expectations: %v", err)
		}
	})
}

func TestListSiteRootsRejectsBadOrExcessResult(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows *pgxmock.Rows
	}{
		{
			name: "oversized field",
			rows: pgxmock.NewRows([]string{"id", "org_id", "doc_root", "domain", "fields_ok"}).
				AddRow(testSiteID1, testSiteOrgID, "", "a.example", false),
		},
		{
			name: "bad later row",
			rows: pgxmock.NewRows([]string{"id", "org_id", "doc_root", "domain", "fields_ok"}).
				AddRow(testSiteID1, testSiteOrgID, "/www/a", "a.example", true).
				AddRow(testSiteID2, testSiteOrgID, "/www/../b", "b.example", true),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectBegin()
			expectSiteParent(mock)
			mock.ExpectQuery("SELECT id::text,").
				WithArgs(testSiteServerID, testSiteOrgID, MaxSiteDocRootBytes, MaxSiteDomainBytes, MaxSiteCensusRecords+1).
				WillReturnRows(tc.rows)
			mock.ExpectRollback()
			got, err := pg.ListSiteRoots(context.Background(), testSiteOrgID, testSiteServerID)
			if !errors.Is(err, ErrInvalidSiteRootResult) || got != nil {
				t.Fatalf("result=(%+v,%v), want nil ErrInvalidSiteRootResult", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unmet expectations: %v", err)
			}
		})
	}
}
