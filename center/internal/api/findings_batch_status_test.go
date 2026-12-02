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

const findingBatchStatusIDB = "30000000-0000-4000-8000-000000000002"

type fakeFindingBatchStatusStore struct {
	calls      int
	update     storage.FindingStatusBatchUpdate
	result     storage.FindingStatusBatchResult
	err        error
	panicValue any
}

func (f *fakeFindingBatchStatusStore) BatchUpdateFindingStatus(_ context.Context, update storage.FindingStatusBatchUpdate) (storage.FindingStatusBatchResult, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.update = update
	return f.result, f.err
}

func serveFindingBatchStatus(t *testing.T, store *fakeFindingBatchStatusStore, role, body string) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithBatchStatusWriter(store)
	inner := http.NewServeMux()
	h.RegisterBatchWrite(inner)
	handler := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleAnalyst))(inner))
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/findings/status/batch", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func validFindingBatchStatusBody() string {
	return `{"status":"resolved","items":[{"id":"` + strings.ToUpper(findingStatusAPIID) + `","expected_version":1},{"id":"` + findingBatchStatusIDB + `","expected_version":3}]}`
}

func TestFindingBatchStatusAnalystSuccessFreezesClaimsAndOrder(t *testing.T) {
	store := &fakeFindingBatchStatusStore{result: storage.FindingStatusBatchResult{Count: 2,
		Items: []storage.FindingStatusResult{{ID: findingStatusAPIID, Status: "resolved", Version: 2}, {ID: findingBatchStatusIDB, Status: "resolved", Version: 4}}}}
	rec := serveFindingBatchStatus(t, store, string(auth.RoleAnalyst), validFindingBatchStatusBody())
	if rec.Code != http.StatusOK || store.calls != 1 || store.update.OrgID != tenantOrgA ||
		store.update.ActorUserID != loginTestUserID || store.update.Items[0].FindingID != findingStatusAPIID {
		t.Fatalf("status=%d calls=%d update=%#v body=%s", rec.Code, store.calls, store.update, rec.Body.String())
	}
}

func TestFindingBatchStatusRejectsAmbiguousOrDuplicateBeforeStore(t *testing.T) {
	cases := []string{"", "null", `{"status":"resolved","items":[]}`,
		`{"status":"resolved","items":[{"id":"` + findingStatusAPIID + `","expected_version":1},{"id":"` + findingStatusAPIID + `","expected_version":1}]}`,
		`{"status":"resolved","status":"open","items":[{"id":"` + findingStatusAPIID + `","expected_version":1}]}`,
		`{"status":"closed","items":[{"id":"` + findingStatusAPIID + `","expected_version":1}]}`}
	for _, body := range cases {
		store := &fakeFindingBatchStatusStore{}
		rec := serveFindingBatchStatus(t, store, string(auth.RoleAnalyst), body)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("body=%q status=%d calls=%d", body, rec.Code, store.calls)
		}
	}
}

func TestFindingBatchStatusViewerForbiddenAndErrorsControlled(t *testing.T) {
	viewer := &fakeFindingBatchStatusStore{}
	if rec := serveFindingBatchStatus(t, viewer, string(auth.RoleViewer), validFindingBatchStatusBody()); rec.Code != http.StatusForbidden || viewer.calls != 0 {
		t.Fatalf("viewer status=%d calls=%d", rec.Code, viewer.calls)
	}
	for name, tc := range map[string]struct {
		store  *fakeFindingBatchStatusStore
		status int
	}{
		"conflict": {&fakeFindingBatchStatusStore{err: storage.ErrFindingStatusVersionConflict}, http.StatusConflict},
		"error":    {&fakeFindingBatchStatusStore{err: errors.New("secret")}, http.StatusInternalServerError},
		"panic":    {&fakeFindingBatchStatusStore{panicValue: "secret"}, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveFindingBatchStatus(t, tc.store, string(auth.RoleAnalyst), validFindingBatchStatusBody())
			if rec.Code != tc.status || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestFindingBatchStatusIsNotMountedByGeneralDevRegistration(t *testing.T) {
	store := &fakeFindingBatchStatusStore{}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithBatchStatusWriter(store)
	mux := http.NewServeMux()
	h.Register(mux)
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/findings/status/batch", strings.NewReader(validFindingBatchStatusBody()))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || store.calls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, store.calls)
	}
}
