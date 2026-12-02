package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/pashagolub/pgxmock/v4"
)

func TestSweepExpiredMFAPending(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`SELECT public\.sentineledr_sweep_expired_mfa_pending\(\)`).
		WillReturnRows(pgxmock.NewRows([]string{"cleared"}).AddRow(int64(17)))

	got, err := NewWithPool(mock, nil).SweepExpiredMFAPending(context.Background())
	if err != nil || got != 17 {
		t.Fatalf("SweepExpiredMFAPending = (%d,%v), want (17,nil)", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSweepExpiredMFAPendingRejectsBadSuccessCount(t *testing.T) {
	for _, count := range []int64{-1, MFAPendingSweepBatch + 1} {
		t.Run(fmtInt64(count), func(t *testing.T) {
			mock, err := pgxmock.NewPool()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(mock.Close)
			mock.ExpectQuery(`SELECT public\.sentineledr_sweep_expired_mfa_pending\(\)`).
				WillReturnRows(pgxmock.NewRows([]string{"cleared"}).AddRow(count))

			got, err := NewWithPool(mock, nil).SweepExpiredMFAPending(context.Background())
			if err == nil || got != 0 {
				t.Fatalf("SweepExpiredMFAPending = (%d,%v), want (0,error)", got, err)
			}
		})
	}
}

func TestSweepExpiredMFAPendingQueryError(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mock.Close)
	mock.ExpectQuery(`SELECT public\.sentineledr_sweep_expired_mfa_pending\(\)`).
		WillReturnError(errors.New("database sentinel"))

	if got, err := NewWithPool(mock, nil).SweepExpiredMFAPending(context.Background()); err == nil || got != 0 {
		t.Fatalf("SweepExpiredMFAPending = (%d,%v), want (0,error)", got, err)
	}
}

func fmtInt64(value int64) string {
	if value < 0 {
		return "negative"
	}
	return "over_batch"
}
