package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const (
	apiSiteID   = "30000000-0000-4000-8000-000000000001"
	apiServerID = "20000000-0000-4000-8000-000000000001"
)

type fakeSiteAssetReader struct {
	items     []storage.SiteAsset
	item      storage.SiteAsset
	err       error
	panicWith any
	query     storage.SiteAssetQuery
	orgID     string
	id        string
	calls     int
}

func (f *fakeSiteAssetReader) ListSiteAssets(_ context.Context, q storage.SiteAssetQuery) ([]storage.SiteAsset, error) {
	f.calls++
	f.query = q
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.items, f.err
}

func (f *fakeSiteAssetReader) GetSiteAsset(_ context.Context, orgID, id string) (storage.SiteAsset, error) {
	f.calls++
	f.orgID, f.id = orgID, id
	if f.panicWith != nil {
		panic(f.panicWith)
	}
	return f.item, f.err
}

func apiSampleSite() storage.SiteAsset {
	return storage.SiteAsset{
		ID: apiSiteID, ServerID: apiServerID, Hostname: "web-01", Domain: "www.example.com",
		DocRoot: "/www/wwwroot/example", SystemUser: "www", CMS: "wordpress", PHPVersion: "8.3",
		CreatedAt: time.Date(2026, 8, 22, 8, 0, 0, 0, time.UTC),
	}
}

func newSitesMux(store *fakeSiteAssetReader) *http.ServeMux {
	mux := http.NewServeMux()
	NewSitesHandler(store, discardLogger()).Register(mux)
	return mux
}

func TestSitesListHappyPathAndCompositeCursor(t *testing.T) {
	item := apiSampleSite()
	store := &fakeSiteAssetReader{items: []storage.SiteAsset{item}}
	url := "/api/v1/sites?server_id=" + apiServerID + "&limit=1&before=2026-08-22T09:00:00Z&before_id=" + apiSiteID
	rec := do(t, newSitesMux(store), url)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.query.OrgID != storage.DefaultOrgID || store.query.ServerID != apiServerID ||
		store.query.Limit != 1 || store.query.BeforeID != apiSiteID {
		t.Fatalf("query=%+v", store.query)
	}
	var response siteListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Count != 1 || response.NextBeforeID != apiSiteID || response.Items[0].Domain != item.Domain {
		t.Fatalf("response=%+v", response)
	}
}

func TestSitesListRejectsInvalidQueryBeforeStore(t *testing.T) {
	for _, url := range []string{
		"/api/v1/sites?server_id=nope",
		"/api/v1/sites?limit=bad",
		"/api/v1/sites?before=2026-08-22T09:00:00Z",
		"/api/v1/sites?before=2026-08-22T09:00:00Z&before_id=" + apiSiteID + "&offset=0",
		"/api/v1/sites?limit=1&limit=2",
	} {
		store := &fakeSiteAssetReader{}
		rec := do(t, newSitesMux(store), url)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("url=%s status=%d calls=%d", url, rec.Code, store.calls)
		}
	}
}

func TestSitesListRejectsInvalidDependencySuccess(t *testing.T) {
	bad := apiSampleSite()
	bad.DocRoot = "relative"
	store := &fakeSiteAssetReader{items: []storage.SiteAsset{bad}}
	rec := do(t, newSitesMux(store), "/api/v1/sites")
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSiteDetailScopesOrganizationAndMapsNotFound(t *testing.T) {
	store := &fakeSiteAssetReader{item: apiSampleSite()}
	rec := do(t, newSitesMux(store), "/api/v1/sites/"+apiSiteID)
	if rec.Code != http.StatusOK || store.orgID != storage.DefaultOrgID || store.id != apiSiteID {
		t.Fatalf("status=%d org=%q id=%q", rec.Code, store.orgID, store.id)
	}
	store.err = storage.ErrNotFound
	rec = do(t, newSitesMux(store), "/api/v1/sites/"+apiSiteID)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSitesDependencyPanicAndErrorAreSynthetic(t *testing.T) {
	for _, store := range []*fakeSiteAssetReader{
		{panicWith: "secret-response"},
		{err: errors.New("postgres://secret")},
	} {
		rec := do(t, newSitesMux(store), "/api/v1/sites")
		if rec.Code != http.StatusInternalServerError || rec.Body.String() != "{\"error\":\"internal error\"}\n" {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}
