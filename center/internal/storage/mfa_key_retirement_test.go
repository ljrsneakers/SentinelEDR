package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

func TestGlobalMFAKeyRetirementStatusValidatesSafeProjection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		phase MFAKeyRetirementPhase
		totp  int64
		recov int64
		ready bool
	}{
		{name: "single key", phase: MFAKeyRetirementSingleKey},
		{name: "prepared", phase: MFAKeyRetirementPrepared},
		{name: "blocked", phase: MFAKeyRetirementActivePrevious, totp: 7, recov: 3},
		{name: "ready", phase: MFAKeyRetirementActivePrevious, ready: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, err := pgxmock.NewPool()
			if err != nil {
				t.Fatal(err)
			}
			defer mock.Close()
			mock.ExpectQuery(`SELECT phase,previous_totp,previous_recovery_sets.*sentineledr_admin_mfa_key_retirement_status`).
				WillReturnRows(pgxmock.NewRows([]string{"phase", "previous_totp", "previous_recovery_sets"}).
					AddRow(int16(tc.phase), tc.totp, tc.recov))
			got, err := NewWithPool(mock, nil).GlobalMFAKeyRetirementStatus(context.Background())
			if err != nil || got.Phase != tc.phase || got.PreviousTOTP != tc.totp ||
				got.PreviousRecoverySets != tc.recov || got.Ready() != tc.ready || got.PhaseName() == "invalid" {
				t.Fatalf("status=(%+v,%v)", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGlobalMFAKeyRetirementStatusRejectsMalformedSuccess(t *testing.T) {
	for _, tc := range []struct {
		name  string
		phase int16
		totp  int64
		recov int64
	}{
		{name: "invalid phase", phase: 0},
		{name: "unknown phase", phase: 4},
		{name: "negative totp", phase: 3, totp: -1},
		{name: "negative recovery", phase: 3, recov: -1},
		{name: "oversized count", phase: 3, totp: MaxLoginGeneration + 1},
		{name: "single with count", phase: 1, totp: 1},
		{name: "prepared with count", phase: 2, recov: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, err := pgxmock.NewPool()
			if err != nil {
				t.Fatal(err)
			}
			defer mock.Close()
			mock.ExpectQuery(`sentineledr_admin_mfa_key_retirement_status`).
				WillReturnRows(pgxmock.NewRows([]string{"phase", "previous_totp", "previous_recovery_sets"}).
					AddRow(tc.phase, tc.totp, tc.recov))
			got, err := NewWithPool(mock, nil).GlobalMFAKeyRetirementStatus(context.Background())
			if got != (MFAKeyRetirementStatus{}) || !errors.Is(err, ErrInvalidMFAKeyRetirementStatus) {
				t.Fatalf("status=(%+v,%v)", got, err)
			}
		})
	}
}

func TestMFAKeyRetirementPhaseNames(t *testing.T) {
	for phase, want := range map[MFAKeyRetirementPhase]string{
		MFAKeyRetirementInvalid:        "invalid",
		MFAKeyRetirementSingleKey:      "single_key",
		MFAKeyRetirementPrepared:       "prepared",
		MFAKeyRetirementActivePrevious: "active_previous",
		9:                              "invalid",
	} {
		if got := (MFAKeyRetirementStatus{Phase: phase}).PhaseName(); got != want {
			t.Fatalf("phase %d name=%q want=%q", phase, got, want)
		}
	}
}
