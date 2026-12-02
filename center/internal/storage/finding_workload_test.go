package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

const (
	workloadOrgID  = "11111111-1111-4111-8111-111111111111"
	workloadUserID = "22222222-2222-4222-8222-222222222222"
)

func TestValidateFindingWorkload(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value FindingWorkload
		ok    bool
	}{
		{name: "zero", value: FindingWorkload{}, ok: true},
		{name: "maximum", value: FindingWorkload{MyActive: MaxFindingWorkloadCount, UnassignedActive: MaxFindingWorkloadCount}, ok: true},
		{name: "negative mine", value: FindingWorkload{MyActive: -1}},
		{name: "negative unassigned", value: FindingWorkload{UnassignedActive: -1}},
		{name: "mine overflow", value: FindingWorkload{MyActive: MaxFindingWorkloadCount + 1}},
		{name: "unassigned overflow", value: FindingWorkload{UnassignedActive: MaxFindingWorkloadCount + 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateFindingWorkload(tc.value)
			if tc.ok && err != nil {
				t.Fatalf("ValidateFindingWorkload() error = %v", err)
			}
			if !tc.ok && !errors.Is(err, ErrInvalidFindingWorkload) {
				t.Fatalf("ValidateFindingWorkload() error = %v, want ErrInvalidFindingWorkload", err)
			}
		})
	}
}

func TestGetFindingWorkload(t *testing.T) {
	mock, pg := newMock(t)
	mock.ExpectQuery("SELECT.*COUNT\\(\\*\\) FILTER.*assignee_user_id=\\$2::uuid.*COUNT\\(\\*\\) FILTER.*assignee_user_id IS NULL.*FROM findings f.*WHERE f.org_id=\\$1::uuid").
		WithArgs(workloadOrgID, workloadUserID).
		WillReturnRows(pgxmock.NewRows([]string{"my_active", "unassigned_active"}).AddRow(int64(7), int64(11)))

	got, err := pg.GetFindingWorkload(context.Background(), workloadOrgID, workloadUserID)
	if err != nil {
		t.Fatalf("GetFindingWorkload() error = %v", err)
	}
	if got.MyActive != 7 || got.UnassignedActive != 11 {
		t.Fatalf("GetFindingWorkload() = %#v, want 7/11", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestGetFindingWorkloadRejectsIdentityBeforeSQL(t *testing.T) {
	for _, tc := range []struct {
		name   string
		orgID  string
		userID string
	}{
		{name: "bad org", orgID: "org-1", userID: workloadUserID},
		{name: "bad user", orgID: workloadOrgID, userID: "user-1"},
		{name: "uppercase user", orgID: workloadOrgID, userID: "22222222-2222-4222-8222-22222222222A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, pg := newMock(t)
			got, err := pg.GetFindingWorkload(context.Background(), tc.orgID, tc.userID)
			if got != (FindingWorkload{}) || !errors.Is(err, ErrInvalidFindingWorkload) {
				t.Fatalf("GetFindingWorkload() = %#v, %v", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("unexpected SQL: %v", err)
			}
		})
	}
}

func TestGetFindingWorkloadRejectsInvalidSuccess(t *testing.T) {
	for _, value := range []int64{-1, MaxFindingWorkloadCount + 1} {
		mock, pg := newMock(t)
		mock.ExpectQuery("SELECT.*COUNT").WithArgs(workloadOrgID, workloadUserID).
			WillReturnRows(pgxmock.NewRows([]string{"my_active", "unassigned_active"}).AddRow(value, int64(1)))
		got, err := pg.GetFindingWorkload(context.Background(), workloadOrgID, workloadUserID)
		if got != (FindingWorkload{}) || !errors.Is(err, ErrInvalidFindingWorkload) {
			t.Fatalf("GetFindingWorkload(%d) = %#v, %v", value, got, err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("expectations: %v", err)
		}
	}
}
