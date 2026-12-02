package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const findingStatusAPIID = "30000000-0000-4000-8000-000000000001"

type fakeFindingStatusStore struct {
	calls      int
	update     storage.FindingStatusUpdate
	result     storage.FindingStatusResult
	err        error
	panicValue any
}

func (f *fakeFindingStatusStore) UpdateFindingStatus(_ context.Context, update storage.FindingStatusUpdate) (storage.FindingStatusResult, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.update = update
	return f.result, f.err
}

func serveFindingStatus(t *testing.T, store *fakeFindingStatusStore, role, body string) *httptest.ResponseRecorder {
	return serveFindingStatusHeaders(t, store, role, body, nil)
}

func serveFindingStatusHeaders(t *testing.T, store *fakeFindingStatusStore, role, body string, mutate func(http.Header)) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithStatusWriter(store)
	inner := http.NewServeMux()
	h.RegisterWrite(inner)
	handler := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleAnalyst))(inner))
	req := httptest.NewRequest(http.MethodPatch,
		"/api/v1/findings/"+strings.ToUpper(findingStatusAPIID)+"/status", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if mutate != nil {
		mutate(req.Header)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestFindingStatusUpdateRejectsAmbiguousRepresentationBeforeStore(t *testing.T) {
	for name, mutate := range map[string]func(http.Header){
		"media type": func(header http.Header) { header.Set("Content-Type", "text/plain") },
		"encoding":   func(header http.Header) { header.Set("Content-Encoding", "gzip") },
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeFindingStatusStore{}
			rec := serveFindingStatusHeaders(t, store, string(auth.RoleAnalyst),
				`{"status":"resolved","expected_version":1}`, mutate)
			if rec.Code != http.StatusUnsupportedMediaType || store.calls != 0 {
				t.Fatalf("status=%d calls=%d", rec.Code, store.calls)
			}
		})
	}
}

func TestFindingStatusUpdateAnalystSuccessFreezesClaimsAndPath(t *testing.T) {
	store := &fakeFindingStatusStore{result: storage.FindingStatusResult{
		ID: findingStatusAPIID, Status: "investigating", Version: 2,
	}}
	rec := serveFindingStatus(t, store, string(auth.RoleAnalyst),
		`{"status":"investigating","expected_version":1}`)
	if rec.Code != http.StatusOK || store.calls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", rec.Code, store.calls, rec.Body.String())
	}
	want := storage.FindingStatusUpdate{OrgID: tenantOrgA, ActorUserID: loginTestUserID,
		FindingID: findingStatusAPIID, Status: "investigating", ExpectedVersion: 1}
	if store.update != want {
		t.Fatalf("update=%#v want=%#v", store.update, want)
	}
	if got := rec.Header().Get("Content-Length"); got == "" {
		t.Fatal("bounded response must set Content-Length")
	}
}

func TestFindingStatusUpdateViewerIsForbiddenBeforeStore(t *testing.T) {
	store := &fakeFindingStatusStore{}
	rec := serveFindingStatus(t, store, string(auth.RoleViewer),
		`{"status":"resolved","expected_version":1}`)
	if rec.Code != http.StatusForbidden || store.calls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, store.calls)
	}
}

func TestFindingStatusUpdateRejectsStrictEnvelopeBeforeStore(t *testing.T) {
	cases := []string{
		``, `null`, `{"status":"closed","expected_version":1}`,
		`{"status":"open","expected_version":0}`,
		`{"status":"open","expected_version":9007199254740991}`,
		`{"status":"open","status":"resolved","expected_version":1}`,
		`{"status":"open","expected_version":1,"future":true}`,
		`{"status":"open","expected_version":1}{}`,
	}
	for _, body := range cases {
		store := &fakeFindingStatusStore{}
		rec := serveFindingStatus(t, store, string(auth.RoleAnalyst), body)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("body=%q status=%d calls=%d response=%s", body, rec.Code, store.calls, rec.Body.String())
		}
	}
}

func TestFindingStatusUpdateMapsControlledStoreErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"missing":      {storage.ErrNotFound, http.StatusNotFound},
		"conflict":     {storage.ErrFindingStatusVersionConflict, http.StatusConflict},
		"unauthorized": {storage.ErrFindingStatusActorUnauthorized, http.StatusUnauthorized},
		"dependency":   {errors.New("secret database diagnostic"), http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeFindingStatusStore{err: tc.err}
			rec := serveFindingStatus(t, store, string(auth.RoleAnalyst),
				`{"status":"resolved","expected_version":1}`)
			if rec.Code != tc.want || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestFindingStatusUpdateRejectsDependencyPanicAndBadSuccess(t *testing.T) {
	for name, store := range map[string]*fakeFindingStatusStore{
		"panic": {panicValue: "secret panic value"},
		"bad success": {result: storage.FindingStatusResult{
			ID: "bad", Status: "resolved", Version: 2,
		}},
		"mismatched success": {result: storage.FindingStatusResult{
			ID: findingStatusAPIID, Status: "contained", Version: 2,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveFindingStatus(t, store, string(auth.RoleAnalyst),
				`{"status":"resolved","expected_version":1}`)
			if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}
