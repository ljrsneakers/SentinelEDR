package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var eventAssetRowCols = []string{
	"id", "server_id", "hostname", "site_id", "site_domain", "type", "severity",
	"score", "title", "created_at", "fields_ok",
}

func TestListEventAssetsUsesSafeViewFiltersAndCompositeCursor(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	before := created.Add(time.Hour)
	pattern := `(?s)SELECT id::text,server_id::text,hostname,.*FROM api_event_assets WHERE org_id=\$1::uuid` +
		` AND server_id=\$2::uuid AND site_id=\$3::uuid AND type=\$4::event_type_t` +
		` AND created_at>=\$5 AND created_at<\$6` +
		` AND \(created_at<\$7 OR \(created_at=\$7 AND id<\$8::bigint\)\)` +
		` ORDER BY created_at DESC,id DESC LIMIT \$9`
	mock.ExpectQuery(pattern).WithArgs(eventAssetTestOrg, eventAssetTestServer, eventAssetTestSite,
		"process", created.Add(-time.Hour), created.Add(time.Hour), before, "50", 10).
		WillReturnRows(pgxmock.NewRows(eventAssetRowCols).AddRow("42", eventAssetTestServer,
			"web-01", eventAssetTestSite, "example.com", "process", "high", 88,
			"可疑进程", created, true))

	items, err := pg.ListEventAssets(context.Background(), EventAssetQuery{
		OrgID: eventAssetTestOrg, ServerID: eventAssetTestServer, SiteID: eventAssetTestSite,
		Type: "process", From: created.Add(-time.Hour), Until: created.Add(time.Hour),
		Before: before, BeforeID: "50", Limit: 10,
	})
	if err != nil || len(items) != 1 || items[0].ID != "42" {
		t.Fatalf("ListEventAssets = %#v, %v", items, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListEventAssetsRejectsInvalidViewRow(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 22, 9, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`(?s)FROM api_event_assets WHERE org_id=\$1::uuid.*LIMIT \$2`).
		WithArgs(eventAssetTestOrg, DefaultEventAssetLimit).
		WillReturnRows(pgxmock.NewRows(eventAssetRowCols).AddRow("42", eventAssetTestServer,
			"web-01", "", "", "process", "", -1, "", created, false))
	items, err := pg.ListEventAssets(context.Background(), EventAssetQuery{OrgID: eventAssetTestOrg})
	if items != nil || !errors.Is(err, ErrInvalidEventAssetResult) {
		t.Fatalf("ListEventAssets = %#v, %v", items, err)
	}
}

func TestGetEventAssetUsesFullPartitionIdentity(t *testing.T) {
	created := time.Date(2026, 8, 22, 9, 0, 0, 123000000, time.UTC)
	t.Run("found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_assets WHERE org_id=\$1::uuid AND id=\$2::bigint AND created_at=\$3`).
			WithArgs(eventAssetTestOrg, "42", created).
			WillReturnRows(pgxmock.NewRows(eventAssetRowCols).AddRow("42", eventAssetTestServer,
				"web-01", "", "", "network", "medium", 55, "网络事件", created, true))
		item, err := pg.GetEventAsset(context.Background(), eventAssetTestOrg, "42", created)
		if err != nil || item.Type != "network" {
			t.Fatalf("GetEventAsset = %#v, %v", item, err)
		}
	})
	t.Run("not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM api_event_assets.*id=\$2::bigint`).
			WithArgs(eventAssetTestOrg, "42", created).WillReturnError(pgx.ErrNoRows)
		_, err := pg.GetEventAsset(context.Background(), eventAssetTestOrg, "42", created)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error = %v", err)
		}
	})
}
