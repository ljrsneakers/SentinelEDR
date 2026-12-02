package storage

import (
	"context"
	"errors"
	"testing"

	pgxmock "github.com/pashagolub/pgxmock/v4"
)

func TestSweepAlertDeliveryHistory(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	mock.ExpectQuery(`SELECT public\.sentineledr_sweep_alert_delivery_history\(\)`).
		WillReturnRows(pgxmock.NewRows([]string{"deleted"}).AddRow(int64(17)))

	got, err := NewWithPool(mock, nil).SweepAlertDeliveryHistory(context.Background())
	if err != nil || got != 17 {
		t.Fatalf("SweepAlertDeliveryHistory = (%d,%v), want (17,nil)", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestSweepAlertDeliveryHistoryRejectsBadSuccessCount(t *testing.T) {
	for _, count := range []int64{-1, AlertDeliveryRetentionBatch + 1} {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatal(err)
		}
		mock.ExpectQuery(`SELECT public\.sentineledr_sweep_alert_delivery_history\(\)`).
			WillReturnRows(pgxmock.NewRows([]string{"deleted"}).AddRow(count))
		got, sweepErr := NewWithPool(mock, nil).SweepAlertDeliveryHistory(context.Background())
		if sweepErr == nil || got != 0 {
			t.Fatalf("count %d = (%d,%v), want (0,error)", count, got, sweepErr)
		}
		mock.Close()
	}
}

func TestSweepAlertDeliveryHistoryQueryError(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	mock.ExpectQuery(`SELECT public\.sentineledr_sweep_alert_delivery_history\(\)`).
		WillReturnError(errors.New("secret-sentinel"))
	if got, err := NewWithPool(mock, nil).SweepAlertDeliveryHistory(context.Background()); err == nil || got != 0 {
		t.Fatalf("SweepAlertDeliveryHistory = (%d,%v), want (0,error)", got, err)
	}
}
