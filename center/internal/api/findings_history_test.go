package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

type fakeFindingHistoryReader struct {
	calls      int
	query      storage.FindingStatusHistoryQuery
	items      []storage.FindingStatusHistoryEntry
	err        error
	panicValue any
}

func (f *fakeFindingHistoryReader) ListFindingStatusHistory(
	_ context.Context,
	q storage.FindingStatusHistoryQuery,
) ([]storage.FindingStatusHistoryEntry, error) {
	f.calls++
	f.query = q
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.items, f.err
}

func historyEntry(id string) storage.FindingStatusHistoryEntry {
	return storage.FindingStatusHistoryEntry{
		AuditID: id, ActorUserID: loginTestUserID, ActorUsername: "analyst",
		FromStatus: "open", ToStatus: "investigating", FromVersion: 1, ToVersion: 2,
		CreatedAt: time.Date(2026, 8, 21, 1, 2, 3, 0, time.UTC),
	}
}

func serveFindingHistory(t *testing.T, reader *fakeFindingHistoryReader, rawURL string) *httptest.ResponseRecorder {
	t.Helper()
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithStatusHistoryReader(reader)
	mux := http.NewServeMux()
	h.RegisterHistory(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, rawURL, nil))
	return rec
}

func TestFindingStatusHistorySuccessAndCursor(t *testing.T) {
	reader := &fakeFindingHistoryReader{items: []storage.FindingStatusHistoryEntry{historyEntry("7")}}
	rec := serveFindingHistory(t, reader,
		"/api/v1/findings/"+strings.ToUpper(findingStatusAPIID)+"/history?limit=1&before_id=9")
	if rec.Code != http.StatusOK || reader.calls != 1 || reader.query.FindingID != findingStatusAPIID ||
		reader.query.Limit != 1 || reader.query.BeforeAuditID != 9 ||
		!strings.Contains(rec.Body.String(), `"next_before_id":"7"`) {
		t.Fatalf("status=%d query=%#v body=%s", rec.Code, reader.query, rec.Body.String())
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Fatal("bounded response must set Content-Length")
	}
}

func TestFindingStatusHistoryIsNotMountedByTheGeneralDevReadRegistration(t *testing.T) {
	reader := &fakeFindingHistoryReader{}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithStatusHistoryReader(reader)
	mux := http.NewServeMux()
	h.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/v1/findings/"+findingStatusAPIID+"/history", nil))
	if rec.Code != http.StatusNotFound || reader.calls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, reader.calls)
	}
}

func TestFindingStatusHistoryRejectsSelectorsBeforeStore(t *testing.T) {
	for _, path := range []string{
		"/api/v1/findings/bad/history",
		"/api/v1/findings/" + findingStatusAPIID + "/history?before_id=01",
		"/api/v1/findings/" + findingStatusAPIID + "/history?before_id=1&before_id=2",
	} {
		reader := &fakeFindingHistoryReader{}
		rec := serveFindingHistory(t, reader, path)
		if rec.Code != http.StatusBadRequest || reader.calls != 0 {
			t.Fatalf("path=%s status=%d calls=%d", path, rec.Code, reader.calls)
		}
	}
}

func TestFindingStatusHistoryMapsMissingAndRejectsBadSuccess(t *testing.T) {
	for name, reader := range map[string]*fakeFindingHistoryReader{
		"missing": {err: storage.ErrNotFound},
		"error":   {err: errors.New("secret database diagnostic")},
		"panic":   {panicValue: "secret panic value"},
		"bad":     {items: []storage.FindingStatusHistoryEntry{historyEntry("01")}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveFindingHistory(t, reader, "/api/v1/findings/"+findingStatusAPIID+"/history")
			want := http.StatusInternalServerError
			if name == "missing" {
				want = http.StatusNotFound
			}
			if rec.Code != want || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}
