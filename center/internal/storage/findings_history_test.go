package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

func validFindingHistoryEntry(id string, fromVersion int64) FindingStatusHistoryEntry {
	return FindingStatusHistoryEntry{
		AuditID: id, ActorUserID: findingStatusUserID, ActorUsername: "analyst",
		FromStatus: "open", ToStatus: "investigating", FromVersion: fromVersion,
		ToVersion: fromVersion + 1, CreatedAt: time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC),
	}
}

func TestValidateFindingStatusHistoryRejectsBadPage(t *testing.T) {
	valid := validFindingHistoryEntry("2", 1)
	for name, items := range map[string][]FindingStatusHistoryEntry{
		"bad identity": {func() FindingStatusHistoryEntry { v := valid; v.AuditID = "02"; return v }()},
		"bad actor":    {func() FindingStatusHistoryEntry { v := valid; v.ActorUserID = "bad"; return v }()},
		"oversize username": {func() FindingStatusHistoryEntry {
			v := valid
			v.ActorUsername = strings.Repeat("a", MaxFindingHistoryUsernameBytes+1)
			return v
		}()},
		"same status":    {func() FindingStatusHistoryEntry { v := valid; v.ToStatus = v.FromStatus; return v }()},
		"version gap":    {func() FindingStatusHistoryEntry { v := valid; v.ToVersion++; return v }()},
		"not descending": {valid, validFindingHistoryEntry("3", 0)},
		"duplicate":      {valid, valid},
		"broken chain":   {validFindingHistoryEntry("3", 3), validFindingHistoryEntry("2", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateFindingStatusHistory(items, MaxFindingStatusHistoryLimit), ErrInvalidFindingStatusHistory) {
				t.Fatalf("items=%#v", items)
			}
		})
	}
}

func TestValidateFindingStatusHistoryUsesNumericAuditOrderAndContinuousChain(t *testing.T) {
	items := []FindingStatusHistoryEntry{
		{AuditID: "100", ActorUserID: findingStatusUserID, ActorUsername: "analyst",
			FromStatus: "investigating", ToStatus: "resolved", FromVersion: 3, ToVersion: 4,
			CreatedAt: time.Date(2026, 8, 21, 3, 0, 0, 0, time.UTC)},
		{AuditID: "10", ActorUserID: findingStatusUserID, ActorUsername: "analyst",
			FromStatus: "open", ToStatus: "investigating", FromVersion: 2, ToVersion: 3,
			CreatedAt: time.Date(2026, 8, 21, 2, 0, 0, 0, time.UTC)},
		{AuditID: "9", ActorUserID: findingStatusUserID,
			FromStatus: "contained", ToStatus: "open", FromVersion: 1, ToVersion: 2,
			CreatedAt: time.Date(2026, 8, 21, 1, 0, 0, 0, time.UTC)},
	}
	if err := ValidateFindingStatusHistory(items, 3); err != nil {
		t.Fatal(err)
	}
}

func TestListFindingStatusHistoryUsesBoundedProjection(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC)
	mock.ExpectQuery("SELECT EXISTS").WithArgs(findingStatusFinding, findingStatusOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("(?s)WITH raw AS.*ORDER BY raw.id DESC").
		WithArgs(findingStatusOrgID, findingStatusFinding, MaxFindingHistoryUsernameBytes,
			int64(0), DefaultFindingStatusHistoryLimit+1).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "user_id", "username", "from_status", "to_status",
			"from_version", "to_version", "created_at", "fields_ok",
		}).AddRow("2", findingStatusUserID, "analyst", "open", "investigating",
			"1", "2", created, true))

	items, err := pg.ListFindingStatusHistory(context.Background(), FindingStatusHistoryQuery{
		OrgID: findingStatusOrgID, FindingID: findingStatusFinding,
	})
	if err != nil || len(items) != 1 || items[0].AuditID != "2" || items[0].ToVersion != 2 {
		t.Fatalf("items=%#v err=%v", items, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListFindingStatusHistoryUsesExtraRowToProvePageBoundary(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC)
	mock.ExpectQuery("SELECT EXISTS").WithArgs(findingStatusFinding, findingStatusOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("(?s)WITH raw AS.*ORDER BY raw.id DESC").
		WithArgs(findingStatusOrgID, findingStatusFinding, MaxFindingHistoryUsernameBytes,
			int64(0), 2).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "user_id", "username", "from_status", "to_status",
			"from_version", "to_version", "created_at", "fields_ok",
		}).AddRow("100", findingStatusUserID, "analyst", "investigating", "resolved",
			"2", "3", created.Add(time.Minute), true).
			AddRow("9", findingStatusUserID, "analyst", "open", "investigating",
				"1", "2", created, true))

	items, err := pg.ListFindingStatusHistory(context.Background(), FindingStatusHistoryQuery{
		OrgID: findingStatusOrgID, FindingID: findingStatusFinding, Limit: 1,
	})
	if err != nil || len(items) != 1 || items[0].AuditID != "100" {
		t.Fatalf("items=%#v err=%v", items, err)
	}
}

func TestListFindingStatusHistoryFailsWholePageOnBadProjection(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("SELECT EXISTS").WithArgs(findingStatusFinding, findingStatusOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("WITH raw AS").
		WithArgs(findingStatusOrgID, findingStatusFinding, MaxFindingHistoryUsernameBytes,
			int64(0), DefaultFindingStatusHistoryLimit+1).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "user_id", "username", "from_status", "to_status",
			"from_version", "to_version", "created_at", "fields_ok",
		}).AddRow("1", findingStatusUserID, "", "", "", "", "", time.Now(), false))
	items, err := pg.ListFindingStatusHistory(context.Background(), FindingStatusHistoryQuery{
		OrgID: findingStatusOrgID, FindingID: findingStatusFinding,
	})
	if items != nil || !errors.Is(err, ErrInvalidFindingStatusHistory) {
		t.Fatalf("items=%#v err=%v", items, err)
	}
}

func TestListFindingStatusHistoryRejectsBadInputBeforeSQL(t *testing.T) {
	for _, query := range []FindingStatusHistoryQuery{
		{OrgID: "bad", FindingID: findingStatusFinding},
		{OrgID: findingStatusOrgID, FindingID: "bad"},
		{OrgID: findingStatusOrgID, FindingID: findingStatusFinding, BeforeAuditID: -1},
	} {
		mock, pg := newMock(t)
		if _, err := pg.ListFindingStatusHistory(context.Background(), query); !errors.Is(err, ErrInvalidFindingStatusHistory) {
			t.Fatalf("query=%#v err=%v", query, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestListFindingStatusHistoryMapsMissingTarget(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("SELECT EXISTS").WithArgs(findingStatusFinding, findingStatusOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(false))
	items, err := pg.ListFindingStatusHistory(context.Background(), FindingStatusHistoryQuery{
		OrgID: findingStatusOrgID, FindingID: findingStatusFinding,
	})
	if items != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("items=%#v err=%v", items, err)
	}
}
