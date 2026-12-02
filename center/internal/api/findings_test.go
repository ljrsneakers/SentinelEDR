package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// fakeReader is a storage.FindingReader test double: it records the last query
// it received and returns a canned result (or a preset error).
type fakeReader struct {
	lastQuery  storage.FindingQuery
	lastGetOrg string
	lastGetID  string
	called     bool
	findings   []storage.Finding
	finding    storage.Finding
	err        error
	panicValue any
	calls      int
}

func (f *fakeReader) GetFinding(_ context.Context, orgID, findingID string) (storage.Finding, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.called = true
	f.lastGetOrg = orgID
	f.lastGetID = findingID
	if f.err != nil {
		return storage.Finding{}, f.err
	}
	return f.finding, nil
}

func (f *fakeReader) ListFindings(_ context.Context, q storage.FindingQuery) ([]storage.Finding, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.called = true
	f.lastQuery = q
	if f.err != nil {
		return nil, f.err
	}
	return f.findings, nil
}

// discardLogger keeps test output clean while exercising the slog paths.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newMux builds the routed mux under test for the given fake store.
func newMux(fr *fakeReader) *http.ServeMux {
	h := NewFindingsHandler(fr, discardLogger())
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

// do drives one request through the mux and returns the recorder.
func do(t *testing.T, mux *http.ServeMux, rawURL string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// sampleFindings returns n findings with strictly descending CreatedAt so the
// last element's timestamp is deterministic for next_before assertions.
func sampleFindings(n int) []storage.Finding {
	base := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	out := make([]storage.Finding, n)
	for i := 0; i < n; i++ {
		out[i] = storage.Finding{
			ID:                fmt.Sprintf("aaaaaaaa-aaaa-aaaa-aaaa-%012d", i),
			ServerID:          "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
			Type:              "webshell",
			Title:             "suspicious upload",
			Score:             90,
			Confidence:        0.92,
			Severity:          "high",
			Status:            "open",
			Version:           1,
			AssignmentVersion: 1,
			CreatedAt:         base.Add(-time.Duration(i) * time.Minute),
		}
	}
	return out
}

func TestList_HappyPath(t *testing.T) {
	fr := &fakeReader{findings: sampleFindings(3)}
	rec := do(t, newMux(fr), "/api/v1/findings")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if !fr.called {
		t.Fatal("store was not called")
	}

	var resp listResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Count != 3 || len(resp.Items) != 3 {
		t.Errorf("count = %d, len(items) = %d, want 3/3", resp.Count, len(resp.Items))
	}
	if resp.Limit != storage.DefaultFindingLimit {
		t.Errorf("limit = %d, want default %d", resp.Limit, storage.DefaultFindingLimit)
	}
	if resp.Items[0].ID != "aaaaaaaa-aaaa-aaaa-aaaa-000000000000" {
		t.Errorf("items[0].ID = %q, want canonical first UUID", resp.Items[0].ID)
	}
	// The handler always injects the default org until JWT lands.
	if fr.lastQuery.OrgID != storage.DefaultOrgID {
		t.Errorf("OrgID = %q, want %q", fr.lastQuery.OrgID, storage.DefaultOrgID)
	}
}

func TestList_EmptyResultIsArrayNotNull(t *testing.T) {
	fr := &fakeReader{findings: nil}
	rec := do(t, newMux(fr), "/api/v1/findings")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	// Assert the wire shape: items must serialize as [] not null.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got := string(raw["items"]); got != "[]" {
		t.Errorf("items = %s, want []", got)
	}
}

func TestList_QueryParsing(t *testing.T) {
	tests := []struct {
		name           string
		url            string
		wantServer     string
		wantSeverity   []string
		wantStatus     []string
		wantAssignee   string
		wantUnassigned bool
		wantLimit      int
		wantBefore     time.Time
		wantBeforeID   string
	}{
		{
			name:         "server_id + csv severity + status",
			url:          "/api/v1/findings?server_id=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb&severity=high,critical&status=open",
			wantServer:   "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
			wantSeverity: []string{"high", "critical"},
			wantStatus:   []string{"open"},
		},
		{
			name:         "repeated severity flattens",
			url:          "/api/v1/findings?severity=high&severity=low",
			wantSeverity: []string{"high", "low"},
		},
		{
			name:         "mixed repeated + csv with blank tokens skipped",
			url:          "/api/v1/findings?severity=high,%20critical&severity=,low,",
			wantSeverity: []string{"high", "critical", "low"},
		},
		{
			name:      "limit passthrough (raw, unclamped)",
			url:       "/api/v1/findings?limit=17",
			wantLimit: 17,
		},
		{
			name:         "explicit assignee UUID normalized",
			url:          "/api/v1/findings?assignee=AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
			wantAssignee: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		},
		{
			name:           "unassigned selector",
			url:            "/api/v1/findings?assignee=unassigned",
			wantUnassigned: true,
		},
		{
			name:         "composite cursor parsed and UUID normalized",
			url:          "/api/v1/findings?before=2026-08-05T12:00:00Z&before_id=AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
			wantBefore:   time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
			wantBeforeID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		},
		{
			name:       "legacy timestamp cursor remains accepted",
			url:        "/api/v1/findings?before=2026-08-05T12:00:00Z",
			wantBefore: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fr := &fakeReader{findings: sampleFindings(1)}
			rec := do(t, newMux(fr), tt.url)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
			}
			q := fr.lastQuery
			if q.ServerID != tt.wantServer {
				t.Errorf("ServerID = %q, want %q", q.ServerID, tt.wantServer)
			}
			if !reflect.DeepEqual(q.Severity, tt.wantSeverity) {
				t.Errorf("Severity = %#v, want %#v", q.Severity, tt.wantSeverity)
			}
			if !reflect.DeepEqual(q.Status, tt.wantStatus) {
				t.Errorf("Status = %#v, want %#v", q.Status, tt.wantStatus)
			}
			if q.AssigneeUserID != tt.wantAssignee {
				t.Errorf("AssigneeUserID = %q, want %q", q.AssigneeUserID, tt.wantAssignee)
			}
			if q.Unassigned != tt.wantUnassigned {
				t.Errorf("Unassigned = %v, want %v", q.Unassigned, tt.wantUnassigned)
			}
			if q.Limit != tt.wantLimit {
				t.Errorf("Limit = %d, want %d", q.Limit, tt.wantLimit)
			}
			if !q.Before.Equal(tt.wantBefore) {
				t.Errorf("Before = %v, want %v", q.Before, tt.wantBefore)
			}
			if q.BeforeID != tt.wantBeforeID {
				t.Errorf("BeforeID = %q, want %q", q.BeforeID, tt.wantBeforeID)
			}
		})
	}
}

func TestList_BadRequests(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{"invalid severity", "/api/v1/findings?severity=bogus"},
		{"invalid severity within csv", "/api/v1/findings?severity=high,bogus"},
		{"invalid status", "/api/v1/findings?status=nope"},
		{"invalid limit", "/api/v1/findings?limit=abc"},
		{"invalid before", "/api/v1/findings?before=notatime"},
		{"zero before", "/api/v1/findings?before=0001-01-01T00:00:00Z"},
		{"before id without time", "/api/v1/findings?before_id=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
		{"invalid before id", "/api/v1/findings?before=2026-08-05T12:00:00Z&before_id=not-a-uuid"},
		{"duplicate before id", "/api/v1/findings?before=2026-08-05T12:00:00Z&before_id=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa&before_id=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"},
		{"invalid assignee", "/api/v1/findings?assignee=alice"},
		{"uppercase alias rejected", "/api/v1/findings?assignee=ME"},
		{"me requires verified claims", "/api/v1/findings?assignee=me"},
		{"duplicate assignee", "/api/v1/findings?assignee=me&assignee=unassigned"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fr := &fakeReader{findings: sampleFindings(1)}
			rec := do(t, newMux(fr), tt.url)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if fr.called {
				t.Error("store should not be called on a validation failure")
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode error body: %v", err)
			}
			if body["error"] == "" {
				t.Errorf("expected non-empty error message, got %v", body)
			}
		})
	}
}

func TestList_LimitClampedInResponse(t *testing.T) {
	fr := &fakeReader{findings: sampleFindings(2)}
	rec := do(t, newMux(fr), "/api/v1/findings?limit=1000")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	// Raw value passes through to the store; the store owns the real clamp.
	if fr.lastQuery.Limit != 1000 {
		t.Errorf("query Limit = %d, want raw 1000 passthrough", fr.lastQuery.Limit)
	}
	var resp listResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	// The echoed effective limit is clamped to the max.
	if resp.Limit != storage.MaxFindingLimit {
		t.Errorf("response limit = %d, want %d", resp.Limit, storage.MaxFindingLimit)
	}
}

func TestList_NextBefore(t *testing.T) {
	t.Run("full page includes cursor", func(t *testing.T) {
		items := sampleFindings(3)
		fr := &fakeReader{findings: items}
		rec := do(t, newMux(fr), "/api/v1/findings?limit=3") // effective 3 == returned 3

		var resp listResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		want := items[len(items)-1].CreatedAt.UTC().Format(time.RFC3339Nano)
		if resp.NextBefore != want {
			t.Errorf("next_before = %q, want %q", resp.NextBefore, want)
		}
		if resp.NextBeforeID != items[len(items)-1].ID {
			t.Errorf("next_before_id = %q, want %q", resp.NextBeforeID, items[len(items)-1].ID)
		}
	})

	t.Run("short page omits cursor", func(t *testing.T) {
		fr := &fakeReader{findings: sampleFindings(2)}
		rec := do(t, newMux(fr), "/api/v1/findings?limit=3") // effective 3 > returned 2

		// Presence check on the raw JSON: the key must be absent (omitempty).
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if _, ok := raw["next_before"]; ok {
			t.Errorf("next_before should be omitted on a short page, got %s", raw["next_before"])
		}
		if _, ok := raw["next_before_id"]; ok {
			t.Errorf("next_before_id should be omitted on a short page, got %s", raw["next_before_id"])
		}
	})
}

func TestList_StoreError(t *testing.T) {
	fr := &fakeReader{err: fmt.Errorf("db connection reset")}
	rec := do(t, newMux(fr), "/api/v1/findings")

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	// Internal details must not leak; a stable generic message is returned.
	if body["error"] != "internal error" {
		t.Errorf("error = %q, want %q", body["error"], "internal error")
	}
}

func TestList_InvalidStoreSuccessFailsAtomically(t *testing.T) {
	const secret = "secret-finding-success-sentinel"
	tests := []struct {
		name   string
		mutate func([]storage.Finding) []storage.Finding
	}{
		{name: "bad second row", mutate: func(items []storage.Finding) []storage.Finding {
			items[1].Description = secret + string([]byte{0xff})
			return items
		}},
		{name: "nan confidence", mutate: func(items []storage.Finding) []storage.Finding {
			items[0].Confidence = math.NaN()
			return items
		}},
		{name: "unencodable time", mutate: func(items []storage.Finding) []storage.Finding {
			items[0].CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			return items
		}},
		{name: "too many rows", mutate: func(_ []storage.Finding) []storage.Finding {
			return sampleFindings(storage.MaxFindingLimit + 1)
		}},
		{name: "same timestamp ascending id", mutate: func(items []storage.Finding) []storage.Finding {
			items[1].CreatedAt = items[0].CreatedAt
			return items
		}},
		{name: "duplicate id", mutate: func(items []storage.Finding) []storage.Finding {
			items[1].ID = items[0].ID
			return items
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			items := tc.mutate(sampleFindings(2))
			handler := NewFindingsHandler(&fakeReader{findings: items}, slog.New(slog.NewTextHandler(&logs, nil)))
			mux := http.NewServeMux()
			handler.Register(mux)
			rec := do(t, mux, "/api/v1/findings?limit=200")
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%q, want fixed 500", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), secret) || strings.Contains(logs.String(), secret) ||
				strings.Contains(rec.Body.String(), `"items"`) {
				t.Fatalf("invalid success leaked or left a partial page: body=%q logs=%q", rec.Body.String(), logs.String())
			}
		})
	}
}

func TestFindingListJSONBufferExactLimit(t *testing.T) {
	var exact findingListJSONBuffer
	if n, err := exact.Write(make([]byte, maxFindingListJSONBytes)); err != nil || n != maxFindingListJSONBytes {
		t.Fatalf("exact write=(%d,%v)", n, err)
	}
	if n, err := exact.Write([]byte{'x'}); err != errFindingListResponseTooLarge || n != 0 {
		t.Fatalf("overflow write=(%d,%v), want fixed failure", n, err)
	}
}

func TestGetFindingStableTenantScopedAddress(t *testing.T) {
	item := sampleFindings(1)[0]
	fr := &fakeReader{finding: item}
	rec := do(t, newMux(fr), "/api/v1/findings/AAAAAAAA-AAAA-AAAA-AAAA-000000000000")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if fr.lastGetOrg != storage.DefaultOrgID || fr.lastGetID != item.ID {
		t.Fatalf("GetFinding=(%q,%q), want (%q,%q)", fr.lastGetOrg, fr.lastGetID, storage.DefaultOrgID, item.ID)
	}
	var got storage.Finding
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ID != item.ID || rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("response=%+v headers=%v", got, rec.Header())
	}
}

func TestGetFindingRejectsMalformedIDBeforeStore(t *testing.T) {
	fr := &fakeReader{}
	rec := do(t, newMux(fr), "/api/v1/findings/not-a-uuid")
	if rec.Code != http.StatusBadRequest || fr.calls != 0 {
		t.Fatalf("status=%d calls=%d body=%q", rec.Code, fr.calls, rec.Body.String())
	}
}

func TestGetFindingNotFoundAndDependencyFailures(t *testing.T) {
	id := sampleFindings(1)[0].ID
	for _, tc := range []struct {
		name string
		fake *fakeReader
		want int
	}{
		{name: "not found", fake: &fakeReader{err: storage.ErrNotFound}, want: http.StatusNotFound},
		{name: "dependency error", fake: &fakeReader{err: errors.New("secret-store-error")}, want: http.StatusInternalServerError},
		{name: "dependency panic", fake: &fakeReader{panicValue: "secret-panic"}, want: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newMux(tc.fake), "/api/v1/findings/"+id)
			if rec.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%q", rec.Code, tc.want, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("response leaked dependency value: %q", rec.Body.String())
			}
		})
	}
}

func TestGetFindingRejectsMismatchedOrMalformedSuccess(t *testing.T) {
	id := sampleFindings(1)[0].ID
	for _, item := range []storage.Finding{
		func() storage.Finding {
			value := sampleFindings(1)[0]
			value.ID = "aaaaaaaa-aaaa-aaaa-aaaa-999999999999"
			return value
		}(),
		func() storage.Finding { value := sampleFindings(1)[0]; value.Title = ""; return value }(),
	} {
		rec := do(t, newMux(&fakeReader{finding: item}), "/api/v1/findings/"+id)
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), item.ID) {
			t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
		}
	}
}

func TestList_ControlCharacterExpansionStaysWithinAtomicEnvelope(t *testing.T) {
	items := sampleFindings(28)
	for i := range items {
		items[i].Description = strings.Repeat("\x00", storage.MaxFindingDescriptionBytes)
	}
	rec := do(t, newMux(&fakeReader{findings: items}), "/api/v1/findings?limit=200")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() >= maxFindingListJSONBytes {
		t.Fatalf("encoded body=%d, want below %d", rec.Body.Len(), maxFindingListJSONBytes)
	}
	if rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("Content-Length=%q body=%d", rec.Header().Get("Content-Length"), rec.Body.Len())
	}
}

func TestList_MethodNotAllowed(t *testing.T) {
	fr := &fakeReader{findings: sampleFindings(1)}
	mux := newMux(fr)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/findings", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	// The GET method-pattern route makes the mux reject non-GET with 405.
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
	if fr.called {
		t.Error("store should not be called for a rejected method")
	}
}

func TestNewFindingsHandler_NilLogger(t *testing.T) {
	// A nil logger must not panic: the constructor substitutes slog.Default().
	h := NewFindingsHandler(&fakeReader{findings: sampleFindings(1)}, nil)
	if h.log == nil {
		t.Fatal("expected a non-nil default logger")
	}
	mux := http.NewServeMux()
	h.Register(mux)
	rec := do(t, mux, "/api/v1/findings")
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}
