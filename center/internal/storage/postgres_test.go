package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
	"github.com/sentineledr/center/internal/model"
)

// newMock returns a fresh pgxmock pool wrapped in a Postgres store. The mock
// satisfies PgxPool via its PgxPoolIface, so NewWithPool accepts it directly.
func newMock(t *testing.T) (pgxmock.PgxPoolIface, *Postgres) {
	t.Helper()
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("new mock pool: %v", err)
	}
	t.Cleanup(mock.Close)
	return mock, NewWithPool(mock, nil)
}

func TestInsertEvent(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true.*FROM agents a.*FOR UPDATE OF a,s").
		WithArgs("11111111-1111-1111-1111-111111111111", "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(7)).
		WillReturnRows(pgxmock.NewRows([]string{"agent_seq"}).AddRow(int64(7)))
	mock.ExpectQuery("SELECT true.*FROM sites.*deleted_at IS NULL.*FOR UPDATE").
		WithArgs("14300000-0000-4000-8000-0000000000AA", "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"site_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO events").
		WithArgs(
			"org-1", "srv-1", int64(7), "process",
			`{"k":"v"}`, "trace-1", "14300000-0000-4000-8000-0000000000AA", pgxmock.AnyArg(),
		).
		WillReturnRows(pgxmock.NewRows([]string{"id", "site_id"}).AddRow(int64(42), "14300000-0000-4000-8000-0000000000aa"))
	mock.ExpectExec("UPDATE event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(7), int64(42)).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()

	result, err := pg.InsertEvent(context.Background(), EventRow{
		AgentID:       "11111111-1111-1111-1111-111111111111",
		OrgID:         "org-1",
		ServerID:      "srv-1",
		AgentSeq:      7,
		Type:          "process",
		TraceKey:      "trace-1",
		SiteID:        "14300000-0000-4000-8000-0000000000AA",
		SiteMatchKind: EventSiteMatchID,
		Data:          map[string]any{"k": "v"},
		OccurredAt:    time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("InsertEvent: %v", err)
	}
	if result.ID != 42 {
		t.Fatalf("id = %d, want 42", result.ID)
	}
	if !result.Inserted {
		t.Fatal("inserted = false, want true")
	}
	if result.SiteID != "14300000-0000-4000-8000-0000000000aa" {
		t.Fatalf("site_id = %q, want database-canonical value", result.SiteID)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestValidateEventWriteResult(t *testing.T) {
	valid := []EventWriteResult{
		{ID: 1, Inserted: true},
		{ID: 1, SiteID: "14300000-0000-4000-8000-000000000011"},
	}
	for _, result := range valid {
		if err := ValidateEventWriteResult(result); err != nil {
			t.Fatalf("valid result %+v rejected: %v", result, err)
		}
	}
	invalid := []EventWriteResult{
		{},
		{ID: -1},
		{ID: 1, SiteID: "14300000-0000-4000-8000-0000000000AA"},
		{ID: 1, SiteID: "not-a-uuid"},
		{ID: 1, SiteID: strings.Repeat("a", 1<<20)},
	}
	for _, result := range invalid {
		if err := ValidateEventWriteResult(result); !errors.Is(err, ErrInvalidEventWriteResult) {
			t.Fatalf("invalid result %+v error=%v", result, err)
		}
	}
}

func TestInsertEventRejectsSequenceOutsidePostgresBeforeIO(t *testing.T) {
	mock, pg := newMock(t)
	result, err := pg.InsertEvent(context.Background(), EventRow{
		AgentID:  "11111111-1111-1111-1111-111111111111",
		AgentSeq: model.MaxEventSequence + 1,
		Data:     map[string]any{"unsupported": make(chan int)},
	})
	if result != (EventWriteResult{}) || !errors.Is(err, errInvalidEventSequence) {
		t.Fatalf("InsertEvent overflow = (%+v,%v)", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected database call: %v", err)
	}
}

func TestInsertEventRejectsPartialAgentIdentityBeforeIO(t *testing.T) {
	for _, row := range []EventRow{
		{AgentID: "11111111-1111-1111-1111-111111111111", Data: map[string]any{"unsupported": make(chan int)}},
		{AgentSeq: 7, Data: map[string]any{"unsupported": make(chan int)}},
	} {
		mock, pg := newMock(t)
		result, err := pg.InsertEvent(context.Background(), row)
		if result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventLineage) {
			t.Fatalf("InsertEvent partial identity = (%+v,%v)", result, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("unexpected database call: %v", err)
		}
	}
}

func TestInsertEventDuplicateKeyIsIdempotent(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true.*FROM agents a.*FOR UPDATE OF a,s").
		WithArgs("11111111-1111-1111-1111-111111111111", "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(7)).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery("SELECT count\\(\\*\\)=1.*FROM event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(7), "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok", "event_id", "site_id"}).AddRow(true, int64(42), "14300000-0000-4000-8000-000000000011"))
	mock.ExpectRollback()

	result, err := pg.InsertEvent(context.Background(), EventRow{
		AgentID:        "11111111-1111-1111-1111-111111111111",
		OrgID:          "org-1",
		ServerID:       "srv-1",
		AgentSeq:       7,
		Type:           "process",
		SiteID:         "not-a-uuid",
		SiteMatchKind:  EventSiteMatchKind(255),
		SiteMatchValue: "stale proof must be ignored on replay",
	})
	if err != nil {
		t.Fatalf("InsertEvent duplicate: %v", err)
	}
	if result != (EventWriteResult{ID: 42, SiteID: "14300000-0000-4000-8000-000000000011"}) {
		t.Fatalf("duplicate result = %+v", result)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertEventRejectsInvalidSiteLineageAfterClaim(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true.*FROM agents a.*FOR UPDATE OF a,s").
		WithArgs("11111111-1111-1111-1111-111111111111", "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(8)).
		WillReturnRows(pgxmock.NewRows([]string{"agent_seq"}).AddRow(int64(8)))
	mock.ExpectQuery("SELECT true.*FROM sites.*deleted_at IS NULL.*FOR UPDATE").
		WithArgs("14300000-0000-4000-8000-000000000011", "org-1", "srv-1").
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()

	result, err := pg.InsertEvent(context.Background(), EventRow{
		AgentID:       "11111111-1111-1111-1111-111111111111",
		OrgID:         "org-1",
		ServerID:      "srv-1",
		AgentSeq:      8,
		Type:          "process",
		SiteID:        "14300000-0000-4000-8000-000000000011",
		SiteMatchKind: EventSiteMatchID,
	})
	if result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventSiteLineage) {
		t.Fatalf("InsertEvent invalid site lineage = (%+v,%v)", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertEventRejectsMalformedSiteOnlyOnFirstWrite(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true.*FROM agents a.*FOR UPDATE OF a,s").
		WithArgs("11111111-1111-1111-1111-111111111111", "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(9)).
		WillReturnRows(pgxmock.NewRows([]string{"agent_seq"}).AddRow(int64(9)))
	mock.ExpectRollback()

	result, err := pg.InsertEvent(context.Background(), EventRow{
		AgentID:  "11111111-1111-1111-1111-111111111111",
		OrgID:    "org-1",
		ServerID: "srv-1",
		AgentSeq: 9,
		Type:     "process",
		SiteID:   "not-a-uuid",
	})
	if result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventSiteLineage) {
		t.Fatalf("InsertEvent malformed site = (%+v,%v)", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertEventDoesNotClassifySiteQueryFailureAsStaleLineage(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true.*FROM agents a.*FOR UPDATE OF a,s").
		WithArgs("11111111-1111-1111-1111-111111111111", "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(10)).
		WillReturnRows(pgxmock.NewRows([]string{"agent_seq"}).AddRow(int64(10)))
	mock.ExpectQuery("SELECT true.*FROM sites.*deleted_at IS NULL.*FOR UPDATE").
		WithArgs("14300000-0000-4000-8000-000000000011", "org-1", "srv-1").
		WillReturnError(errors.New("database failure sentinel"))
	mock.ExpectRollback()

	result, err := pg.InsertEvent(context.Background(), EventRow{
		AgentID:       "11111111-1111-1111-1111-111111111111",
		OrgID:         "org-1",
		ServerID:      "srv-1",
		AgentSeq:      10,
		Type:          "process",
		SiteID:        "14300000-0000-4000-8000-000000000011",
		SiteMatchKind: EventSiteMatchID,
	})
	if result != (EventWriteResult{}) || err == nil || errors.Is(err, ErrInvalidEventSiteLineage) {
		t.Fatalf("InsertEvent site query failure = (%+v,%v), want non-lineage error", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestLockEventSiteLineageMatchProofs(t *testing.T) {
	const (
		orgID    = "11111111-1111-4111-8111-111111111111"
		serverID = "22222222-2222-4222-8222-222222222222"
		siteID   = "33333333-3333-4333-8333-333333333333"
	)
	tests := []struct {
		name    string
		row     EventRow
		expect  func(pgxmock.PgxPoolIface)
		wantErr bool
		wantDB  bool
	}{
		{
			name: "explicit id survives metadata changes",
			row:  EventRow{OrgID: orgID, ServerID: serverID, SiteID: siteID, SiteMatchKind: EventSiteMatchID},
			expect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectQuery("SELECT true.*FROM sites.*deleted_at IS NULL.*FOR UPDATE").
					WithArgs(siteID, orgID, serverID).
					WillReturnRows(pgxmock.NewRows([]string{"site_ok"}).AddRow(true))
			},
		},
		{
			name: "unchanged path",
			row: EventRow{OrgID: orgID, ServerID: serverID, SiteID: siteID,
				SiteMatchKind: EventSiteMatchPath, SiteMatchValue: "/www/app"},
			expect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectQuery("SELECT true.*FROM sites.*doc_root=\\$4.*FOR UPDATE").
					WithArgs(siteID, orgID, serverID, "/www/app").
					WillReturnRows(pgxmock.NewRows([]string{"site_ok"}).AddRow(true))
			},
		},
		{
			name: "stale path",
			row: EventRow{OrgID: orgID, ServerID: serverID, SiteID: siteID,
				SiteMatchKind: EventSiteMatchPath, SiteMatchValue: "/www/old"},
			expect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectQuery("SELECT true.*FROM sites.*doc_root=\\$4.*FOR UPDATE").
					WithArgs(siteID, orgID, serverID, "/www/old").
					WillReturnError(pgx.ErrNoRows)
			},
			wantErr: true,
		},
		{
			name: "domain preserves case insensitive census semantics",
			row: EventRow{OrgID: orgID, ServerID: serverID, SiteID: siteID,
				SiteMatchKind: EventSiteMatchDomain, SiteMatchValue: "app.example"},
			expect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectQuery("SELECT CASE WHEN octet_length\\(domain\\).*FROM sites.*FOR UPDATE").
					WithArgs(siteID, orgID, serverID, MaxSiteDomainBytes).
					WillReturnRows(pgxmock.NewRows([]string{"domain", "fields_ok"}).AddRow("App.Example", true))
			},
		},
		{
			name: "stale domain",
			row: EventRow{OrgID: orgID, ServerID: serverID, SiteID: siteID,
				SiteMatchKind: EventSiteMatchDomain, SiteMatchValue: "old.example"},
			expect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectQuery("SELECT CASE WHEN octet_length\\(domain\\).*FROM sites.*FOR UPDATE").
					WithArgs(siteID, orgID, serverID, MaxSiteDomainBytes).
					WillReturnRows(pgxmock.NewRows([]string{"domain", "fields_ok"}).AddRow("new.example", true))
			},
			wantErr: true,
		},
		{
			name:    "site without proof",
			row:     EventRow{OrgID: orgID, ServerID: serverID, SiteID: siteID},
			wantErr: true,
		},
		{
			name: "empty site with proof",
			row: EventRow{OrgID: orgID, ServerID: serverID,
				SiteMatchKind: EventSiteMatchPath, SiteMatchValue: "/www/app"},
			wantErr: true,
		},
		{
			name: "database error remains retryable",
			row:  EventRow{OrgID: orgID, ServerID: serverID, SiteID: siteID, SiteMatchKind: EventSiteMatchID},
			expect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectQuery("SELECT true.*FROM sites.*FOR UPDATE").
					WithArgs(siteID, orgID, serverID).
					WillReturnError(errors.New("database failure sentinel"))
			},
			wantDB: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectBegin()
			tx, err := pg.pool.Begin(context.Background())
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			if test.expect != nil {
				test.expect(mock)
			}
			err = lockEventSiteLineage(context.Background(), tx, test.row)
			switch {
			case test.wantDB && (err == nil || errors.Is(err, ErrInvalidEventSiteLineage)):
				t.Fatalf("lock error = %v, want non-lineage database error", err)
			case test.wantErr && !errors.Is(err, ErrInvalidEventSiteLineage):
				t.Fatalf("lock error = %v, want ErrInvalidEventSiteLineage", err)
			case !test.wantErr && !test.wantDB && err != nil:
				t.Fatalf("lock error = %v", err)
			}
			mock.ExpectRollback()
			if err := tx.Rollback(context.Background()); err != nil {
				t.Fatalf("Rollback: %v", err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unmet expectations: %v", err)
			}
		})
	}
}

func TestInsertEventRejectsInvalidLineageBeforeClaim(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true.*FROM agents a.*FOR UPDATE OF a,s").
		WithArgs("11111111-1111-1111-1111-111111111111", "org-cross", "srv-cross").
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()

	result, err := pg.InsertEvent(context.Background(), EventRow{
		AgentID:  "11111111-1111-1111-1111-111111111111",
		OrgID:    "org-cross",
		ServerID: "srv-cross",
		AgentSeq: 8,
		Type:     "process",
	})
	if result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventLineage) {
		t.Fatalf("InsertEvent invalid lineage = (%+v,%v)", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertEventRejectsDuplicateWithMismatchedFactLineage(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT true.*FROM agents a.*FOR UPDATE OF a,s").
		WithArgs("11111111-1111-1111-1111-111111111111", "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(7)).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery("SELECT count\\(\\*\\)=1.*FROM event_ingest_keys").
		WithArgs("11111111-1111-1111-1111-111111111111", int64(7), "org-1", "srv-1").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok", "event_id", "site_id"}).AddRow(false, int64(0), ""))
	mock.ExpectRollback()

	result, err := pg.InsertEvent(context.Background(), EventRow{
		AgentID:  "11111111-1111-1111-1111-111111111111",
		OrgID:    "org-1",
		ServerID: "srv-1",
		AgentSeq: 7,
		Type:     "process",
	})
	if result != (EventWriteResult{}) || !errors.Is(err, ErrInvalidEventLineage) {
		t.Fatalf("InsertEvent mismatched replay = (%+v,%v)", result, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertEventNilDataUnknownType(t *testing.T) {
	mock, pg := newMock(t)

	// nil Data -> "{}", zero AgentSeq -> NULL, empty TraceKey -> NULL,
	// zero OccurredAt -> NULL (COALESCE to now()), unknown type -> "other".
	mock.ExpectQuery("INSERT INTO events").
		WithArgs("org-1", "srv-1", nil, "other", `{}`, nil, nil, nil).
		WillReturnRows(pgxmock.NewRows([]string{"id", "site_id"}).AddRow(int64(1), ""))

	result, err := pg.InsertEvent(context.Background(), EventRow{
		OrgID:    "org-1",
		ServerID: "srv-1",
		Type:     "not-a-real-type",
	})
	if err != nil {
		t.Fatalf("InsertEvent: %v", err)
	}
	if result.ID != 1 {
		t.Fatalf("id = %d, want 1", result.ID)
	}
	if !result.Inserted {
		t.Fatal("inserted = false, want true")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertFinding(t *testing.T) {
	mock, pg := newMock(t)

	const wantID = "11111111-1111-1111-1111-111111111111"
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT count\\(\\*\\)=1.*FROM events.*WHERE id=\\$1").
		WithArgs(int64(42), "org-1", "srv-1", nil).
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO finding_ingest_keys").
		WithArgs(int64(42)).
		WillReturnRows(pgxmock.NewRows([]string{"event_id"}).AddRow(int64(42)))
	mock.ExpectQuery("INSERT INTO findings").
		WithArgs(
			"org-1", "srv-1", "rule-1", int64(42), "process",
			"Suspicious process", "spawned by webshell",
			90, 0.9, "high", `{"pid":"1234"}`, "AI says bad", nil,
		).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(wantID))
	mock.ExpectExec("UPDATE finding_ingest_keys").
		WithArgs(int64(42), wantID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()

	id, inserted, err := pg.InsertFinding(context.Background(), FindingRow{
		OrgID:       "org-1",
		ServerID:    "srv-1",
		RuleID:      "rule-1",
		EventID:     42,
		Type:        "process",
		Title:       "Suspicious process",
		Description: "spawned by webshell",
		Score:       90,
		Confidence:  0.9,
		Severity:    "high",
		Entities:    map[string]string{"pid": "1234"},
		AISummary:   "AI says bad",
	})
	if err != nil {
		t.Fatalf("InsertFinding: %v", err)
	}
	if id != wantID {
		t.Fatalf("id = %q, want %q", id, wantID)
	}
	if !inserted {
		t.Fatal("inserted = false, want true")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertFindingDuplicateEventReturnsExisting(t *testing.T) {
	mock, pg := newMock(t)

	const wantID = "22222222-2222-2222-2222-222222222222"
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT count\\(\\*\\)=1.*FROM events.*WHERE id=\\$1").
		WithArgs(int64(42), "org-1", "srv-1", nil).
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO finding_ingest_keys").
		WithArgs(int64(42)).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery("SELECT k.finding_id::text.*JOIN findings f").
		WithArgs(int64(42), "org-1", "srv-1", nil).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(wantID))
	mock.ExpectRollback()

	id, inserted, err := pg.InsertFinding(context.Background(), FindingRow{
		OrgID: "org-1", ServerID: "srv-1", EventID: 42, Type: "process", Title: "same",
	})
	if err != nil {
		t.Fatalf("InsertFinding duplicate: %v", err)
	}
	if id != wantID || inserted {
		t.Fatalf("duplicate result = (%q,%v), want (%q,false)", id, inserted, wantID)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertFindingRejectsInvalidSourceBeforeClaim(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT count\\(\\*\\)=1.*FROM events.*WHERE id=\\$1").
		WithArgs(int64(42), "org-cross", "srv-cross", "33333333-3333-4333-8333-333333333333").
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(false))
	mock.ExpectRollback()

	id, inserted, err := pg.InsertFinding(context.Background(), FindingRow{
		OrgID: "org-cross", ServerID: "srv-cross", SiteID: "33333333-3333-4333-8333-333333333333",
		EventID: 42, Type: "process", Title: "mismatched",
	})
	if id != "" || inserted || !errors.Is(err, ErrInvalidFindingLineage) {
		t.Fatalf("InsertFinding invalid source = (%q,%v,%v)", id, inserted, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertFindingRejectsDuplicateWithMismatchedLineage(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT count\\(\\*\\)=1.*FROM events.*WHERE id=\\$1").
		WithArgs(int64(42), "org-1", "srv-1", nil).
		WillReturnRows(pgxmock.NewRows([]string{"lineage_ok"}).AddRow(true))
	mock.ExpectQuery("INSERT INTO finding_ingest_keys").
		WithArgs(int64(42)).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery("SELECT k.finding_id::text.*JOIN findings f").
		WithArgs(int64(42), "org-1", "srv-1", nil).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()

	id, inserted, err := pg.InsertFinding(context.Background(), FindingRow{
		OrgID: "org-1", ServerID: "srv-1", EventID: 42, Type: "process", Title: "same",
	})
	if id != "" || inserted || !errors.Is(err, ErrInvalidFindingLineage) {
		t.Fatalf("InsertFinding mismatched replay = (%q,%v,%v)", id, inserted, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestInsertFindingWithoutEventKeepsSyntheticPath(t *testing.T) {
	mock, pg := newMock(t)

	const wantID = "44444444-4444-4444-8444-444444444444"
	mock.ExpectQuery("INSERT INTO findings").
		WithArgs("org-1", "srv-1", nil, nil, "process", "synthetic", nil, 0, float64(0), "info", `{}`, nil, nil).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(wantID))

	id, inserted, err := pg.InsertFinding(context.Background(), FindingRow{
		OrgID: "org-1", ServerID: "srv-1", Type: "process", Title: "synthetic", Severity: "info",
	})
	if err != nil || !inserted || id != wantID {
		t.Fatalf("InsertFinding synthetic = (%q,%v,%v)", id, inserted, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestResolveAgentFound(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectQuery("SELECT a.org_id::text.*LEFT JOIN servers s").
		WithArgs("agent-1").
		WillReturnRows(pgxmock.NewRows([]string{"org_id", "server_id", "same_org"}).
			AddRow("org-x", "srv-y", true))

	ref, err := pg.ResolveAgent(context.Background(), "agent-1")
	if err != nil {
		t.Fatalf("ResolveAgent: %v", err)
	}
	if ref.OrgID != "org-x" || ref.ServerID != "srv-y" {
		t.Fatalf("ref = %+v, want {org-x srv-y}", ref)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestResolveAgentNotFoundDoesNotProvision(t *testing.T) {
	mock, pg := newMock(t)

	// Redis 消费路径不得把未知队列身份升级为真实 Agent/Server 资产。
	mock.ExpectQuery("SELECT a.org_id::text.*LEFT JOIN servers s").
		WithArgs("agent-2").
		WillReturnError(pgx.ErrNoRows)

	ref, err := pg.ResolveAgent(context.Background(), "agent-2")
	if !errors.Is(err, ErrNotFound) || ref != (AgentRef{}) {
		t.Fatalf("ResolveAgent = (%+v,%v), want zero,ErrNotFound", ref, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestResolveAgentRejectsInvalidParentLineage(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectQuery("SELECT a.org_id::text.*LEFT JOIN servers s").
		WithArgs("agent-3").
		WillReturnRows(pgxmock.NewRows([]string{"org_id", "server_id", "same_org"}).
			AddRow("org-x", "srv-cross", false))

	ref, err := pg.ResolveAgent(context.Background(), "agent-3")
	if !errors.Is(err, ErrInvalidAgentLineage) || ref != (AgentRef{}) {
		t.Fatalf("ResolveAgent = (%+v,%v), want zero,ErrInvalidAgentLineage", ref, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestAuthorizeAgentAcceptsActiveStatusesAndMatchingFingerprint(t *testing.T) {
	fingerprint := strings.Repeat("a", certificateFingerprintHexBytes)
	for _, status := range []string{"online", "offline", "enrolling", "degraded"} {
		t.Run(status, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery("SELECT a.status::text.*FROM agents a.*LEFT JOIN servers s").
				WithArgs("agent-1").
				WillReturnRows(pgxmock.NewRows([]string{"agent_status", "server_status", "cert_fpr", "deleted", "same_org"}).
					AddRow(status, "online", fingerprint, false, true))
			if err := pg.AuthorizeAgent(context.Background(), "agent-1", fingerprint); err != nil {
				t.Fatalf("AuthorizeAgent(%s): %v", status, err)
			}
		})
	}
}

func TestAuthorizeAgentRejectsRevokedDeletedAndFingerprintMismatch(t *testing.T) {
	fingerprint := strings.Repeat("a", certificateFingerprintHexBytes)
	tests := []struct {
		name, agentStatus, serverStatus, storedFingerprint string
		deleted, sameOrg                                   bool
	}{
		{name: "agent revoked", agentStatus: "revoked", serverStatus: "online", storedFingerprint: fingerprint, sameOrg: true},
		{name: "server revoked", agentStatus: "online", serverStatus: "revoked", storedFingerprint: fingerprint, sameOrg: true},
		{name: "server deleted", agentStatus: "online", serverStatus: "online", storedFingerprint: fingerprint, deleted: true, sameOrg: true},
		{name: "fingerprint mismatch", agentStatus: "online", serverStatus: "online", storedFingerprint: strings.Repeat("b", certificateFingerprintHexBytes), sameOrg: true},
		{name: "fingerprint unbound", agentStatus: "online", serverStatus: "online", storedFingerprint: "", sameOrg: true},
		{name: "parent organization mismatch", agentStatus: "online", serverStatus: "online", storedFingerprint: fingerprint},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, pg := newMock(t)
			mock.ExpectQuery("SELECT a.status::text.*FROM agents a.*LEFT JOIN servers s").
				WithArgs("agent-1").
				WillReturnRows(pgxmock.NewRows([]string{"agent_status", "server_status", "cert_fpr", "deleted", "same_org"}).
					AddRow(test.agentStatus, test.serverStatus, test.storedFingerprint, test.deleted, test.sameOrg))
			if err := pg.AuthorizeAgent(context.Background(), "agent-1", fingerprint); !errors.Is(err, ErrAgentUnauthorized) {
				t.Fatalf("AuthorizeAgent error = %v, want ErrAgentUnauthorized", err)
			}
		})
	}
}

func TestAuthorizeAgentUnknownAndInvalidFingerprintFailClosed(t *testing.T) {
	mock, pg := newMock(t)
	fingerprint := strings.Repeat("a", certificateFingerprintHexBytes)
	mock.ExpectQuery("SELECT a.status::text.*FROM agents a.*LEFT JOIN servers s").
		WithArgs("missing").
		WillReturnError(pgx.ErrNoRows)
	if err := pg.AuthorizeAgent(context.Background(), "missing", fingerprint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing error = %v, want ErrNotFound", err)
	}
	if err := pg.AuthorizeAgent(context.Background(), "agent-1", "invalid"); !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("invalid fingerprint error = %v, want ErrAgentUnauthorized", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestProvisionAgent(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("agent-1").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec("INSERT INTO organizations").
		WithArgs(DefaultOrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectQuery("SELECT a.server_id.*a.status.*FROM agents a").
		WithArgs("agent-1").
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectQuery("INSERT INTO servers").
		WithArgs(DefaultOrgID, "host-1").
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow("srv-1"))
	mock.ExpectQuery("INSERT INTO agents").
		WithArgs("agent-1", "srv-1", DefaultOrgID, "v1.2.3", "fpr-abc").
		WillReturnRows(pgxmock.NewRows([]string{"server_id", "org_id"}).
			AddRow("srv-1", DefaultOrgID))
	mock.ExpectExec("UPDATE servers SET status='online'").
		WithArgs("srv-1", DefaultOrgID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()

	ref, err := pg.ProvisionAgent(context.Background(), ProvisionInput{
		AgentID:     "agent-1",
		Hostname:    "host-1",
		Version:     "v1.2.3",
		Fingerprint: "fpr-abc",
	})
	if err != nil {
		t.Fatalf("ProvisionAgent: %v", err)
	}
	if ref.OrgID != DefaultOrgID || ref.ServerID != "srv-1" {
		t.Fatalf("ref = %+v, want {%s srv-1}", ref, DefaultOrgID)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

// TestProvisionAgentReusesExistingServer covers the idempotency branch added to
// close the orphan-server race: when the agent already owns a server row, a
// re-provision (or a concurrent duplicate that lost the advisory-lock race) must
// reuse that server and skip the server insert entirely — otherwise a second
// server would be created and the first orphaned (agents.server_id is UNIQUE).
// The agent upsert still runs so enroll can refresh cert_fpr/version/status.
func TestProvisionAgentReusesExistingServer(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("agent-9").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec("INSERT INTO organizations").
		WithArgs(DefaultOrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	// Existing server row => reuse it; the server insert must NOT be attempted.
	mock.ExpectQuery("SELECT a.server_id.*a.status.*FROM agents a").
		WithArgs("agent-9").
		WillReturnRows(pgxmock.NewRows([]string{"server_id", "status", "agent_org_id", "server_org_id"}).
			AddRow("srv-existing", "online", DefaultOrgID, DefaultOrgID))
	mock.ExpectQuery("INSERT INTO agents").
		WithArgs("agent-9", "srv-existing", DefaultOrgID, "v2", "fpr-2").
		WillReturnRows(pgxmock.NewRows([]string{"server_id", "org_id"}).
			AddRow("srv-existing", DefaultOrgID))
	mock.ExpectExec("UPDATE servers SET status='online'").
		WithArgs("srv-existing", DefaultOrgID).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()

	ref, err := pg.ProvisionAgent(context.Background(), ProvisionInput{
		AgentID:     "agent-9",
		Hostname:    "host-9",
		Version:     "v2",
		Fingerprint: "fpr-2",
	})
	if err != nil {
		t.Fatalf("ProvisionAgent (reuse): %v", err)
	}
	if ref.OrgID != DefaultOrgID || ref.ServerID != "srv-existing" {
		t.Fatalf("ref = %+v, want {%s srv-existing}", ref, DefaultOrgID)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestProvisionAgentRejectsCrossTenantParentServer(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("agent-cross-org").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec("INSERT INTO organizations").
		WithArgs(DefaultOrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 0))
	mock.ExpectQuery("SELECT a.server_id.*a.status.*LEFT JOIN servers s").
		WithArgs("agent-cross-org").
		WillReturnRows(pgxmock.NewRows([]string{"server_id", "status", "agent_org_id", "server_org_id"}).
			AddRow("srv-foreign", "online", DefaultOrgID, "00000000-0000-4000-8000-000000000099"))
	mock.ExpectRollback()

	ref, err := pg.ProvisionAgent(context.Background(), ProvisionInput{AgentID: "agent-cross-org"})
	if ref != (AgentRef{}) || !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("ProvisionAgent = (%+v,%v), want zero,ErrAgentUnauthorized", ref, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestProvisionAgentCannotReviveRevokedTombstone(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("agent-revoked").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec("INSERT INTO organizations").
		WithArgs(DefaultOrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectQuery("SELECT a.server_id.*a.status.*FROM agents a").
		WithArgs("agent-revoked").
		WillReturnRows(pgxmock.NewRows([]string{"server_id", "status", "agent_org_id", "server_org_id"}).
			AddRow("srv-1", "revoked", DefaultOrgID, DefaultOrgID))
	mock.ExpectRollback()

	_, err := pg.ProvisionAgent(context.Background(), ProvisionInput{AgentID: "agent-revoked"})
	if !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("ProvisionAgent error = %v, want ErrAgentUnauthorized", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestProvisionAgentConflictGuardRejectsConcurrentRevoke(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectBegin()
	mock.ExpectExec("SELECT pg_advisory_xact_lock").
		WithArgs("agent-raced").
		WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec("INSERT INTO organizations").
		WithArgs(DefaultOrgID).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectQuery("SELECT a.server_id.*a.status.*FROM agents a").
		WithArgs("agent-raced").
		WillReturnRows(pgxmock.NewRows([]string{"server_id", "status", "agent_org_id", "server_org_id"}).
			AddRow("srv-1", "online", DefaultOrgID, DefaultOrgID))
	mock.ExpectQuery("INSERT INTO agents.*WHERE agents.status <> 'revoked'").
		WithArgs("agent-raced", "srv-1", DefaultOrgID, nil, nil).
		WillReturnError(pgx.ErrNoRows)
	mock.ExpectRollback()

	_, err := pg.ProvisionAgent(context.Background(), ProvisionInput{AgentID: "agent-raced"})
	if !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("ProvisionAgent error = %v, want ErrAgentUnauthorized", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestVerifyRetiredAgentRequiresOwnRevokedTombstoneAndFingerprint(t *testing.T) {
	fingerprint := strings.Repeat("a", certificateFingerprintHexBytes)
	tests := []struct {
		name, status, stored string
		queryErr             error
		wantErr              error
	}{
		{name: "revoked exact", status: "revoked", stored: fingerprint},
		{name: "online", status: "online", stored: fingerprint, wantErr: ErrAgentUnauthorized},
		{name: "offline", status: "offline", stored: fingerprint, wantErr: ErrAgentUnauthorized},
		{name: "enrolling", status: "enrolling", stored: fingerprint, wantErr: ErrAgentUnauthorized},
		{name: "degraded", status: "degraded", stored: fingerprint, wantErr: ErrAgentUnauthorized},
		{name: "mismatch", status: "revoked", stored: strings.Repeat("b", certificateFingerprintHexBytes), wantErr: ErrAgentUnauthorized},
		{name: "unbound", status: "revoked", stored: "", wantErr: ErrAgentUnauthorized},
		{name: "missing", queryErr: pgx.ErrNoRows, wantErr: ErrNotFound},
		{name: "database failure", queryErr: errors.New("database secret sentinel")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock, pg := newMock(t)
			expectation := mock.ExpectQuery("SELECT status::text.*FROM agents").WithArgs("agent-1")
			if test.queryErr != nil {
				expectation.WillReturnError(test.queryErr)
			} else {
				expectation.WillReturnRows(pgxmock.NewRows([]string{"status", "cert_fpr"}).AddRow(test.status, test.stored))
			}
			err := pg.VerifyRetiredAgent(context.Background(), "agent-1", fingerprint)
			switch {
			case test.wantErr != nil && !errors.Is(err, test.wantErr):
				t.Fatalf("error = %v, want %v", err, test.wantErr)
			case test.wantErr == nil && test.queryErr == nil && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case test.queryErr != nil && !errors.Is(test.queryErr, pgx.ErrNoRows) && err == nil:
				t.Fatal("database failure was accepted")
			}
		})
	}

	mock, pg := newMock(t)
	if err := pg.VerifyRetiredAgent(context.Background(), "agent-1", "invalid"); !errors.Is(err, ErrAgentUnauthorized) {
		t.Fatalf("invalid fingerprint error = %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("invalid fingerprint reached database: %v", err)
	}
}

func TestListFindings(t *testing.T) {
	mock, pg := newMock(t)

	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	serverID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	ruleID := "cccccccc-cccc-cccc-cccc-cccccccccccc"
	finding1 := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2"
	finding2 := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1"
	// The regex asserts the dynamic WHERE carries both the server_id and the
	// severity ANY(...) filter clauses, plus the trailing ORDER/LIMIT.
	pattern := `CASE WHEN octet_length\(f\.title\) BETWEEN 1 AND \$2.*` +
		`FROM findings f .*WHERE f\.org_id=\$1 AND f\.server_id=\$7 ` +
		`AND f\.severity = ANY\(\$8::severity_t\[\]\).*ORDER BY f\.created_at DESC,f\.id DESC LIMIT \$9`

	mock.ExpectQuery(pattern).
		WithArgs("org-1", MaxFindingTitleBytes, MaxFindingDescriptionBytes,
			MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes,
			serverID, []string{"high", "critical"}, 10).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "server_id", "rule_id", "type", "title", "description",
			"score", "confidence", "severity", "status",
			"entities", "ai_summary", "assignee_user_id", "assignee_username",
			"assignee_active", "assignment_version", "version", "created_at", "fields_ok",
		}).
			AddRow(finding1, serverID, ruleID, "process", "T1", "d1",
				80, 0.8, "high", "open",
				[]byte(`{"pid":"1"}`), "s1", assignmentUserID, "alice", true, int64(2), int64(1), created, true).
			AddRow(finding2, serverID, "", "network", "T2", "",
				50, 0.5, "critical", "open",
				[]byte(`{}`), "", "", "", false, int64(1), int64(1), created, true))

	got, err := pg.ListFindings(context.Background(), FindingQuery{
		OrgID:    "org-1",
		ServerID: serverID,
		Severity: []string{"high", "critical"},
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	if got[0].ID != finding1 || got[0].RuleID != ruleID || got[0].Severity != "high" || got[0].Score != 80 {
		t.Fatalf("findings[0] = %+v", got[0])
	}
	if got[0].Entities == nil || got[0].Entities["pid"] != "1" {
		t.Fatalf("findings[0].Entities = %v, want pid=1", got[0].Entities)
	}
	if got[0].AssigneeUserID != assignmentUserID || got[0].AssigneeUsername != "alice" ||
		!got[0].AssigneeActive || got[0].AssignmentVersion != 2 {
		t.Fatalf("findings[0] assignment = %+v", got[0])
	}
	if got[1].ID != finding2 || got[1].Severity != "critical" {
		t.Fatalf("findings[1] = %+v", got[1])
	}
	// An empty JSONB object decodes to no entities (nil), not an empty map.
	if got[1].Entities != nil {
		t.Fatalf("findings[1].Entities = %v, want nil", got[1].Entities)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListFindingsCompositeCursor(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	cursorID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	pattern := `FROM findings f .*WHERE f\.org_id=\$1 ` +
		`AND \(f\.created_at < \$7 OR \(f\.created_at = \$7 AND f\.id < \$8::uuid\)\) ` +
		`ORDER BY f\.created_at DESC,f\.id DESC LIMIT \$9`
	mock.ExpectQuery(pattern).
		WithArgs("org-1", MaxFindingTitleBytes, MaxFindingDescriptionBytes,
			MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes, created, cursorID, 2).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "server_id", "rule_id", "type", "title", "description",
			"score", "confidence", "severity", "status",
			"entities", "ai_summary", "assignee_user_id", "assignee_username",
			"assignee_active", "assignment_version", "version", "created_at", "fields_ok",
		}).AddRow("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", cursorID, "", "process", "T1", "",
			80, 0.8, "high", "open", []byte(`{}`), "", "", "", false, int64(1), int64(1), created, true))

	got, err := pg.ListFindings(context.Background(), FindingQuery{
		OrgID: "org-1", Limit: 2, Before: created, BeforeID: cursorID,
	})
	if err != nil || len(got) != 1 {
		t.Fatalf("ListFindings composite cursor got=%v err=%v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListFindingsAssigneeFilters(t *testing.T) {
	t.Run("exact assignee", func(t *testing.T) {
		mock, pg := newMock(t)
		assigneeID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		pattern := `FROM findings f .*WHERE f\.org_id=\$1 AND f\.assignee_user_id=\$7::uuid ` +
			`ORDER BY f\.created_at DESC,f\.id DESC LIMIT \$8`
		mock.ExpectQuery(pattern).
			WithArgs("org-1", MaxFindingTitleBytes, MaxFindingDescriptionBytes,
				MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes,
				assigneeID, DefaultFindingLimit).
			WillReturnRows(pgxmock.NewRows([]string{
				"id", "server_id", "rule_id", "type", "title", "description",
				"score", "confidence", "severity", "status", "entities", "ai_summary",
				"assignee_user_id", "assignee_username", "assignee_active", "assignment_version",
				"version", "created_at", "fields_ok",
			}))

		got, err := pg.ListFindings(context.Background(), FindingQuery{OrgID: "org-1", AssigneeUserID: assigneeID})
		if err != nil || got == nil || len(got) != 0 {
			t.Fatalf("got=%v err=%v, want empty successful page", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("unassigned", func(t *testing.T) {
		mock, pg := newMock(t)
		pattern := `FROM findings f .*WHERE f\.org_id=\$1 AND f\.assignee_user_id IS NULL ` +
			`ORDER BY f\.created_at DESC,f\.id DESC LIMIT \$7`
		mock.ExpectQuery(pattern).
			WithArgs("org-1", MaxFindingTitleBytes, MaxFindingDescriptionBytes,
				MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes,
				DefaultFindingLimit).
			WillReturnRows(pgxmock.NewRows([]string{
				"id", "server_id", "rule_id", "type", "title", "description",
				"score", "confidence", "severity", "status", "entities", "ai_summary",
				"assignee_user_id", "assignee_username", "assignee_active", "assignment_version",
				"version", "created_at", "fields_ok",
			}))

		got, err := pg.ListFindings(context.Background(), FindingQuery{OrgID: "org-1", Unassigned: true})
		if err != nil || got == nil || len(got) != 0 {
			t.Fatalf("got=%v err=%v, want empty successful page", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestListFindingsRejectsInvalidAssigneeFilterBeforeQuery(t *testing.T) {
	for _, query := range []FindingQuery{
		{OrgID: "org-1", AssigneeUserID: "not-a-uuid"},
		{OrgID: "org-1", AssigneeUserID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Unassigned: true},
	} {
		mock, pg := newMock(t)
		got, err := pg.ListFindings(context.Background(), query)
		if !errors.Is(err, ErrInvalidFindingList) || got != nil {
			t.Fatalf("got=%v err=%v, want fixed assignee failure", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("invalid assignee reached database: %v", err)
		}
	}
}

func TestListFindingsRejectsOrphanOrMalformedCursorIDBeforeQuery(t *testing.T) {
	tests := []FindingQuery{
		{OrgID: "org-1", BeforeID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
		{OrgID: "org-1", Before: time.Now(), BeforeID: "not-a-uuid"},
	}
	for _, query := range tests {
		mock, pg := newMock(t)
		got, err := pg.ListFindings(context.Background(), query)
		if !errors.Is(err, ErrInvalidFindingList) || got != nil {
			t.Fatalf("got=%v err=%v, want fixed cursor failure", got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("invalid cursor reached database: %v", err)
		}
	}
}

func TestListFindingsEmptyIsNonNil(t *testing.T) {
	mock, pg := newMock(t)

	mock.ExpectQuery("FROM findings f .*WHERE f\\.org_id=").
		WithArgs("org-1", MaxFindingTitleBytes, MaxFindingDescriptionBytes,
			MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes, DefaultFindingLimit).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "server_id", "rule_id", "type", "title", "description",
			"score", "confidence", "severity", "status",
			"entities", "ai_summary", "assignee_user_id", "assignee_username",
			"assignee_active", "assignment_version", "version", "created_at", "fields_ok",
		}))

	got, err := pg.ListFindings(context.Background(), FindingQuery{OrgID: "org-1"})
	if err != nil {
		t.Fatalf("ListFindings: %v", err)
	}
	if got == nil {
		t.Fatal("ListFindings returned nil, want empty non-nil slice")
	}
	if len(got) != 0 {
		t.Fatalf("got %d findings, want 0", len(got))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestListFindingsRejectsBadSecondRowAsWholePage(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	columns := []string{
		"id", "server_id", "rule_id", "type", "title", "description",
		"score", "confidence", "severity", "status", "entities", "ai_summary",
		"assignee_user_id", "assignee_username", "assignee_active", "assignment_version",
		"version", "created_at", "fields_ok",
	}
	mock.ExpectQuery(`jsonb_typeof\(f\.entities\)='object'.*octet_length\(f\.entities::text\).*FROM findings f`).
		WithArgs("org-1", MaxFindingTitleBytes, MaxFindingDescriptionBytes,
			MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes, 2).
		WillReturnRows(pgxmock.NewRows(columns).
			AddRow("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "",
				"process", "healthy", "", 80, 0.8, "high", "open", []byte(`{"pid":"1"}`), "",
				"", "", false, int64(1), int64(1), created, true).
			AddRow("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "",
				"process", "", "", 80, 0.8, "high", "open", []byte(`{}`), "",
				"", "", false, int64(1), int64(1), created, false))

	got, err := pg.ListFindings(context.Background(), FindingQuery{OrgID: "org-1", Limit: 2})
	if !errors.Is(err, ErrInvalidFindingList) || got != nil {
		t.Fatalf("got=%v err=%v, want nil fixed finding-list failure", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListFindingsRejectsMalformedEntitiesAsFixedError(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	mock.ExpectQuery("FROM findings f .*WHERE f\\.org_id=").
		WithArgs("org-1", MaxFindingTitleBytes, MaxFindingDescriptionBytes,
			MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes, 1).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "server_id", "rule_id", "type", "title", "description", "score", "confidence",
			"severity", "status", "entities", "ai_summary", "assignee_user_id", "assignee_username",
			"assignee_active", "assignment_version", "version", "created_at", "fields_ok",
		}).AddRow("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "",
			"process", "healthy", "", 80, 0.8, "high", "open", []byte(`{"nested":{}}`), "",
			"", "", false, int64(1), int64(1), created, true))

	got, err := pg.ListFindings(context.Background(), FindingQuery{OrgID: "org-1", Limit: 1})
	if !errors.Is(err, ErrInvalidFindingList) || got != nil {
		t.Fatalf("got=%v err=%v, want nil fixed finding-list failure", got, err)
	}
}

func TestGetFindingTenantScopedSuccess(t *testing.T) {
	mock, pg := newMock(t)
	orgID := "11111111-1111-1111-1111-111111111111"
	findingID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	created := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)
	columns := []string{
		"id", "server_id", "rule_id", "type", "title", "description", "score", "confidence",
		"severity", "status", "entities", "ai_summary", "assignee_user_id", "assignee_username",
		"assignee_active", "assignment_version", "version", "created_at", "fields_ok",
	}
	mock.ExpectQuery(`FROM findings f LEFT JOIN users u .*WHERE f\.org_id=\$1::uuid AND f\.id=\$7::uuid`).
		WithArgs(orgID, MaxFindingTitleBytes, MaxFindingDescriptionBytes,
			MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes, findingID).
		WillReturnRows(pgxmock.NewRows(columns).AddRow(
			findingID, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "", "process", "healthy", "details",
			80, 0.8, "high", "open", []byte(`{"pid":"1"}`), "summary", "", "", false,
			int64(1), int64(2), created, true,
		))

	got, err := pg.GetFinding(context.Background(), orgID, findingID)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.ID != findingID || got.Entities["pid"] != "1" || got.Version != 2 {
		t.Fatalf("GetFinding = %+v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestGetFindingNotFoundAndInvalidIdentity(t *testing.T) {
	orgID := "11111111-1111-1111-1111-111111111111"
	findingID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

	mock, pg := newMock(t)
	mock.ExpectQuery(`WHERE f\.org_id=\$1::uuid AND f\.id=\$7::uuid`).
		WithArgs(orgID, MaxFindingTitleBytes, MaxFindingDescriptionBytes,
			MaxFindingEntitiesJSONBytes, MaxFindingAISummaryBytes, MaxLoginUsernameBytes, findingID).
		WillReturnError(pgx.ErrNoRows)
	if _, err := pg.GetFinding(context.Background(), orgID, findingID); err != ErrNotFound {
		t.Fatalf("GetFinding error = %v, want ErrNotFound", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}

	for _, input := range [][2]string{{"bad-org", findingID}, {orgID, "bad-finding"}} {
		if _, err := pg.GetFinding(context.Background(), input[0], input[1]); err != ErrInvalidFindingList {
			t.Fatalf("GetFinding(%q,%q) error = %v", input[0], input[1], err)
		}
	}
}
