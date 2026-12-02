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

const (
	assignmentHistoryFromUser = "44444444-4444-4444-8444-444444444444"
	assignmentHistoryToUser   = "55555555-5555-4555-8555-555555555555"
)

type fakeFindingAssignmentHistoryReader struct {
	calls      int
	query      storage.FindingAssignmentHistoryQuery
	items      []storage.FindingAssignmentHistoryEntry
	err        error
	panicValue any
}

func (f *fakeFindingAssignmentHistoryReader) ListFindingAssignmentHistory(
	_ context.Context, q storage.FindingAssignmentHistoryQuery,
) ([]storage.FindingAssignmentHistoryEntry, error) {
	f.calls++
	f.query = q
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.items, f.err
}

func assignmentHistoryEntry(id string) storage.FindingAssignmentHistoryEntry {
	return storage.FindingAssignmentHistoryEntry{
		AuditID: id, ActorUserID: loginTestUserID, ActorUsername: "analyst",
		FromAssigneeUserID: assignmentHistoryFromUser, FromAssigneeUsername: "alice", FromAssigneeActive: true,
		ToAssigneeUserID: assignmentHistoryToUser, ToAssigneeUsername: "bob", ToAssigneeActive: true,
		FromVersion: 1, ToVersion: 2, CreatedAt: time.Date(2026, 8, 21, 2, 3, 4, 0, time.UTC),
	}
}

func serveFindingAssignmentHistory(t *testing.T, reader *fakeFindingAssignmentHistoryReader, rawURL string) *httptest.ResponseRecorder {
	t.Helper()
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithAssignmentHistoryReader(reader)
	mux := http.NewServeMux()
	h.RegisterHistory(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, rawURL, nil))
	return rec
}

func TestFindingAssignmentHistorySuccessAndCursor(t *testing.T) {
	reader := &fakeFindingAssignmentHistoryReader{items: []storage.FindingAssignmentHistoryEntry{assignmentHistoryEntry("7")}}
	rec := serveFindingAssignmentHistory(t, reader,
		"/api/v1/findings/"+strings.ToUpper(findingStatusAPIID)+"/assignment/history?limit=1&before_id=9")
	if rec.Code != http.StatusOK || reader.calls != 1 || reader.query.FindingID != findingStatusAPIID ||
		reader.query.BeforeAuditID != 9 || !strings.Contains(rec.Body.String(), `"next_before_id":"7"`) {
		t.Fatalf("status=%d query=%#v body=%s", rec.Code, reader.query, rec.Body.String())
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Fatal("bounded response must set Content-Length")
	}
}

func TestFindingAssignmentHistoryNotMountedInDevRead(t *testing.T) {
	reader := &fakeFindingAssignmentHistoryReader{}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithAssignmentHistoryReader(reader)
	mux := http.NewServeMux()
	h.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/v1/findings/"+findingStatusAPIID+"/assignment/history", nil))
	if rec.Code != http.StatusNotFound || reader.calls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, reader.calls)
	}
}

func TestFindingAssignmentHistoryRejectsSelectorsAndBadSuccess(t *testing.T) {
	reader := &fakeFindingAssignmentHistoryReader{}
	for _, path := range []string{
		"/api/v1/findings/bad/assignment/history",
		"/api/v1/findings/" + findingStatusAPIID + "/assignment/history?before_id=01",
		"/api/v1/findings/" + findingStatusAPIID + "/assignment/history?limit=1&limit=2",
	} {
		rec := serveFindingAssignmentHistory(t, reader, path)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("path=%s status=%d", path, rec.Code)
		}
	}
	bad := assignmentHistoryEntry("01")
	for name, dependency := range map[string]*fakeFindingAssignmentHistoryReader{
		"missing": {err: storage.ErrNotFound},
		"error":   {err: errors.New("secret dependency")},
		"panic":   {panicValue: "secret panic"},
		"bad":     {items: []storage.FindingAssignmentHistoryEntry{bad}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveFindingAssignmentHistory(t, dependency,
				"/api/v1/findings/"+findingStatusAPIID+"/assignment/history")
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
