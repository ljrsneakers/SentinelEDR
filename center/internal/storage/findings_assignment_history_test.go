package storage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

const (
	assignmentHistoryFromUser = "44444444-4444-4444-8444-444444444444"
	assignmentHistoryToUser   = "55555555-5555-4555-8555-555555555555"
)

func validFindingAssignmentHistoryEntry(id string, fromVersion int64) FindingAssignmentHistoryEntry {
	return FindingAssignmentHistoryEntry{
		AuditID: id, ActorUserID: findingStatusUserID, ActorUsername: "analyst",
		FromAssigneeUserID: assignmentHistoryFromUser, FromAssigneeUsername: "alice", FromAssigneeActive: true,
		ToAssigneeUserID: assignmentHistoryToUser, ToAssigneeUsername: "bob", ToAssigneeActive: true,
		FromVersion: fromVersion, ToVersion: fromVersion + 1,
		CreatedAt: time.Date(2026, 8, 21, 2, 3, 4, 0, time.UTC),
	}
}

func TestValidateFindingAssignmentHistoryRejectsBadPage(t *testing.T) {
	valid := validFindingAssignmentHistoryEntry("2", 1)
	for name, items := range map[string][]FindingAssignmentHistoryEntry{
		"bad identity": {func() FindingAssignmentHistoryEntry { v := valid; v.AuditID = "02"; return v }()},
		"same target":  {func() FindingAssignmentHistoryEntry { v := valid; v.ToAssigneeUserID = v.FromAssigneeUserID; return v }()},
		"bad user":     {func() FindingAssignmentHistoryEntry { v := valid; v.ToAssigneeUserID = "bad"; return v }()},
		"orphan display": {func() FindingAssignmentHistoryEntry {
			v := valid
			v.FromAssigneeUserID = ""
			return v
		}()},
		"oversize username": {func() FindingAssignmentHistoryEntry {
			v := valid
			v.ActorUsername = strings.Repeat("a", MaxFindingHistoryUsernameBytes+1)
			return v
		}()},
		"not descending": {valid, validFindingAssignmentHistoryEntry("3", 0)},
		"broken chain":   {validFindingAssignmentHistoryEntry("3", 3), validFindingAssignmentHistoryEntry("2", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateFindingAssignmentHistory(items, MaxFindingStatusHistoryLimit), ErrInvalidFindingAssignmentHistory) {
				t.Fatalf("items=%#v", items)
			}
		})
	}
}

func TestValidateFindingAssignmentHistoryAcceptsUnassignmentAndContinuousChain(t *testing.T) {
	newer := validFindingAssignmentHistoryEntry("100", 2)
	newer.FromAssigneeUserID = assignmentHistoryToUser
	newer.FromAssigneeUsername = "bob"
	newer.ToAssigneeUserID = ""
	newer.ToAssigneeUsername = ""
	newer.ToAssigneeActive = false
	older := validFindingAssignmentHistoryEntry("9", 1)
	if err := ValidateFindingAssignmentHistory([]FindingAssignmentHistoryEntry{newer, older}, 2); err != nil {
		t.Fatal(err)
	}
}

func TestListFindingAssignmentHistoryUsesBoundedProjection(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 21, 2, 3, 4, 0, time.UTC)
	mock.ExpectQuery("SELECT EXISTS").WithArgs(findingStatusFinding, findingStatusOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("(?s)WITH raw AS.*finding.assignee_changed.*ORDER BY raw.id DESC").
		WithArgs(findingStatusOrgID, findingStatusFinding, MaxFindingHistoryUsernameBytes,
			int64(0), DefaultFindingStatusHistoryLimit+1).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "actor_id", "actor_username", "from_id", "from_username", "from_active",
			"to_id", "to_username", "to_active", "from_version", "to_version", "created_at", "fields_ok",
		}).AddRow("2", findingStatusUserID, "analyst", assignmentHistoryFromUser, "alice", true,
			assignmentHistoryToUser, "bob", true, "1", "2", created, true))

	items, err := pg.ListFindingAssignmentHistory(context.Background(), FindingAssignmentHistoryQuery{
		OrgID: findingStatusOrgID, FindingID: findingStatusFinding,
	})
	if err != nil || len(items) != 1 || items[0].ToAssigneeUsername != "bob" || items[0].ToVersion != 2 {
		t.Fatalf("items=%#v err=%v", items, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListFindingAssignmentHistoryUsesExtraRowToProvePageBoundary(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 21, 2, 3, 4, 0, time.UTC)
	mock.ExpectQuery("SELECT EXISTS").WithArgs(findingStatusFinding, findingStatusOrgID).
		WillReturnRows(pgxmock.NewRows([]string{"exists"}).AddRow(true))
	mock.ExpectQuery("(?s)WITH raw AS.*finding.assignee_changed.*ORDER BY raw.id DESC").
		WithArgs(findingStatusOrgID, findingStatusFinding, MaxFindingHistoryUsernameBytes,
			int64(0), 2).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "actor_id", "actor_username", "from_id", "from_username", "from_active",
			"to_id", "to_username", "to_active", "from_version", "to_version", "created_at", "fields_ok",
		}).AddRow("100", findingStatusUserID, "analyst", assignmentHistoryToUser, "bob", true,
			"", "", false, "2", "3", created.Add(time.Minute), true).
			AddRow("9", findingStatusUserID, "analyst", assignmentHistoryFromUser, "alice", true,
				assignmentHistoryToUser, "bob", true, "1", "2", created, true))

	items, err := pg.ListFindingAssignmentHistory(context.Background(), FindingAssignmentHistoryQuery{
		OrgID: findingStatusOrgID, FindingID: findingStatusFinding, Limit: 1,
	})
	if err != nil || len(items) != 1 || items[0].AuditID != "100" {
		t.Fatalf("items=%#v err=%v", items, err)
	}
}

func TestListFindingAssignmentHistoryRejectsBadInputBeforeSQL(t *testing.T) {
	for _, query := range []FindingAssignmentHistoryQuery{
		{OrgID: "bad", FindingID: findingStatusFinding},
		{OrgID: findingStatusOrgID, FindingID: "bad"},
		{OrgID: findingStatusOrgID, FindingID: findingStatusFinding, BeforeAuditID: -1},
	} {
		mock, pg := newMock(t)
		if _, err := pg.ListFindingAssignmentHistory(context.Background(), query); !errors.Is(err, ErrInvalidFindingAssignmentHistory) {
			t.Fatalf("query=%#v err=%v", query, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatal(err)
		}
	}
}
