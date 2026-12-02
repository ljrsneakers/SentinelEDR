package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

func TestGlobalRefreshKeyRetirementStatusValidatesSafeProjection(t *testing.T) {
	for _, tc := range []struct {
		name     string
		phase    RefreshKeyRetirementPhase
		previous int64
		unknown  int64
		ready    bool
	}{
		{name: "single legacy", phase: RefreshKeyRetirementSingleKey, unknown: 2},
		{name: "prepared legacy", phase: RefreshKeyRetirementPrepared, unknown: 1},
		{name: "blocked", phase: RefreshKeyRetirementActivePrevious, previous: 7, unknown: 3},
		{name: "ready", phase: RefreshKeyRetirementActivePrevious, ready: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, err := pgxmock.NewPool()
			if err != nil {
				t.Fatal(err)
			}
			defer mock.Close()
			mock.ExpectQuery(`SELECT phase,previous_live_families,unknown_live_families.*sentineledr_admin_refresh_key_retirement_status`).
				WillReturnRows(pgxmock.NewRows([]string{"phase", "previous_live_families", "unknown_live_families"}).
					AddRow(int16(tc.phase), tc.previous, tc.unknown))
			got, err := NewWithPool(mock, nil).GlobalRefreshKeyRetirementStatus(context.Background())
			if err != nil || got.Phase != tc.phase || got.PreviousLiveFamilies != tc.previous ||
				got.UnknownLiveFamilies != tc.unknown || got.Ready() != tc.ready || got.PhaseName() == "invalid" {
				t.Fatalf("status=(%+v,%v)", got, err)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGlobalRefreshKeyRetirementStatusRejectsMalformedSuccess(t *testing.T) {
	for _, tc := range []struct {
		name     string
		phase    int16
		previous int64
		unknown  int64
	}{
		{name: "invalid phase", phase: 0},
		{name: "unknown phase", phase: 4},
		{name: "negative previous", phase: 3, previous: -1},
		{name: "negative unknown", phase: 3, unknown: -1},
		{name: "oversized count", phase: 3, previous: MaxLoginGeneration + 1},
		{name: "single with previous", phase: 1, previous: 1},
		{name: "prepared with previous", phase: 2, previous: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, err := pgxmock.NewPool()
			if err != nil {
				t.Fatal(err)
			}
			defer mock.Close()
			mock.ExpectQuery(`sentineledr_admin_refresh_key_retirement_status`).
				WillReturnRows(pgxmock.NewRows([]string{"phase", "previous_live_families", "unknown_live_families"}).
					AddRow(tc.phase, tc.previous, tc.unknown))
			got, err := NewWithPool(mock, nil).GlobalRefreshKeyRetirementStatus(context.Background())
			if got != (RefreshKeyRetirementStatus{}) || !errors.Is(err, ErrInvalidRefreshKeyRetirementStatus) {
				t.Fatalf("status=(%+v,%v)", got, err)
			}
		})
	}
}

func TestRefreshKeyRetirementPhaseNames(t *testing.T) {
	for phase, want := range map[RefreshKeyRetirementPhase]string{
		RefreshKeyRetirementInvalid:        "invalid",
		RefreshKeyRetirementSingleKey:      "single_key",
		RefreshKeyRetirementPrepared:       "prepared",
		RefreshKeyRetirementActivePrevious: "active_previous",
		9:                                  "invalid",
	} {
		if got := (RefreshKeyRetirementStatus{Phase: phase}).PhaseName(); got != want {
			t.Fatalf("phase %d name=%q want=%q", phase, got, want)
		}
	}
}
