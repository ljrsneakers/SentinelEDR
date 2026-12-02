package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v4"
)

var siteAssetRowCols = []string{
	"id", "server_id", "hostname", "domain", "doc_root", "system_user", "cms",
	"php_version", "created_at", "fields_ok",
}

func TestListSiteAssetsLocksProjectionLineageAndCursor(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 22, 8, 0, 0, 0, time.UTC)
	before := created.Add(time.Hour)
	pattern := `(?s)SELECT st\.id::text, st\.server_id::text,.*srv\.org_id=st\.org_id.*` +
		`FROM sites st JOIN servers srv ON srv\.id=st\.server_id WHERE st\.org_id=\$1 ` +
		`AND st\.deleted_at IS NULL AND srv\.deleted_at IS NULL AND st\.server_id=\$2::uuid ` +
		`AND \(st\.created_at<\$3 OR \(st\.created_at=\$3 AND st\.id<\$4::uuid\)\) ` +
		`ORDER BY st\.created_at DESC,st\.id DESC LIMIT \$5`
	mock.ExpectQuery(pattern).
		WithArgs(siteAssetTestOrg, siteAssetTestServer, before, siteAssetTestID, 10).
		WillReturnRows(pgxmock.NewRows(siteAssetRowCols).
			AddRow(siteAssetTestID, siteAssetTestServer, "web-01", "www.example.com",
				"/www/wwwroot/example", "www", "wordpress", "8.3", created, true))

	got, err := pg.ListSiteAssets(context.Background(), SiteAssetQuery{
		OrgID: siteAssetTestOrg, ServerID: siteAssetTestServer, Limit: 10,
		Before: before, BeforeID: siteAssetTestID,
	})
	if err != nil || len(got) != 1 || got[0].Hostname != "web-01" {
		t.Fatalf("ListSiteAssets = %#v, %v", got, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

func TestListSiteAssetsRejectsInvalidProjectedRow(t *testing.T) {
	mock, pg := newMock(t)
	created := time.Date(2026, 8, 22, 8, 0, 0, 0, time.UTC)
	mock.ExpectQuery(`(?s)FROM sites st JOIN servers srv.*LIMIT \$2 OFFSET \$3`).
		WithArgs(siteAssetTestOrg, DefaultSiteAssetLimit, 0).
		WillReturnRows(pgxmock.NewRows(siteAssetRowCols).
			AddRow(siteAssetTestID, siteAssetTestServer, "", "www.example.com",
				"/www/wwwroot/example", "", "", "", created, false))
	got, err := pg.ListSiteAssets(context.Background(), SiteAssetQuery{OrgID: siteAssetTestOrg})
	if got != nil || !errors.Is(err, ErrInvalidSiteAssetResult) {
		t.Fatalf("ListSiteAssets = %#v, %v", got, err)
	}
}

func TestGetSiteAssetFoundAndNotFound(t *testing.T) {
	t.Run("found", func(t *testing.T) {
		mock, pg := newMock(t)
		created := time.Date(2026, 8, 22, 8, 0, 0, 0, time.UTC)
		pattern := `(?s)SELECT .*FROM sites st JOIN servers srv ON srv\.id=st\.server_id ` +
			`WHERE st\.org_id=\$1 AND st\.id=\$2::uuid AND st\.deleted_at IS NULL AND srv\.deleted_at IS NULL`
		mock.ExpectQuery(pattern).WithArgs(siteAssetTestOrg, siteAssetTestID).
			WillReturnRows(pgxmock.NewRows(siteAssetRowCols).
				AddRow(siteAssetTestID, siteAssetTestServer, "web-01", "www.example.com",
					"/www/wwwroot/example", "www", "wordpress", "8.3", created, true))
		got, err := pg.GetSiteAsset(context.Background(), siteAssetTestOrg, siteAssetTestID)
		if err != nil || got.ID != siteAssetTestID {
			t.Fatalf("GetSiteAsset = %#v, %v", got, err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		mock, pg := newMock(t)
		mock.ExpectQuery(`(?s)FROM sites st JOIN servers srv.*st\.id=\$2::uuid`).
			WithArgs(siteAssetTestOrg, siteAssetTestID).WillReturnError(pgx.ErrNoRows)
		_, err := pg.GetSiteAsset(context.Background(), siteAssetTestOrg, siteAssetTestID)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("error = %v", err)
		}
	})
}
