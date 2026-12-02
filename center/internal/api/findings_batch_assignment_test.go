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

const findingBatchAssignmentIDB = "30000000-0000-4000-8000-000000000002"

type fakeFindingBatchAssignmentStore struct {
	calls      int
	update     storage.FindingAssignmentBatchUpdate
	result     storage.FindingAssignmentBatchResult
	err        error
	panicValue any
}

func (f *fakeFindingBatchAssignmentStore) BatchUpdateFindingAssignment(_ context.Context, update storage.FindingAssignmentBatchUpdate) (storage.FindingAssignmentBatchResult, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.update = update
	return f.result, f.err
}

func serveFindingBatchAssignment(t *testing.T, store *fakeFindingBatchAssignmentStore, role, body string) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithBatchAssignmentWriter(store)
	inner := http.NewServeMux()
	h.RegisterAssignmentWrite(inner)
	handler := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleAnalyst))(inner))
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/findings/assignment/batch", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func validFindingBatchAssignmentBody() string {
	return `{"assignee_user_id":"` + strings.ToUpper(findingAssigneeID) + `","items":[{"id":"` +
		strings.ToUpper(findingStatusAPIID) + `","expected_assignment_version":1},{"id":"` +
		findingBatchAssignmentIDB + `","expected_assignment_version":3}]}`
}

func TestFindingBatchAssignmentAnalystSuccessFreezesClaimsAndOrder(t *testing.T) {
	store := &fakeFindingBatchAssignmentStore{result: storage.FindingAssignmentBatchResult{Count: 2,
		Items: []storage.FindingAssignment{
			{FindingID: findingStatusAPIID, AssigneeUserID: findingAssigneeID, AssigneeUsername: "alice", AssigneeActive: true, AssignmentVersion: 2},
			{FindingID: findingBatchAssignmentIDB, AssigneeUserID: findingAssigneeID, AssigneeUsername: "alice", AssigneeActive: true, AssignmentVersion: 4},
		}}}
	rec := serveFindingBatchAssignment(t, store, string(auth.RoleAnalyst), validFindingBatchAssignmentBody())
	if rec.Code != http.StatusOK || store.calls != 1 || store.update.OrgID != tenantOrgA ||
		store.update.ActorUserID != loginTestUserID || store.update.AssigneeUserID != findingAssigneeID ||
		store.update.Items[0].FindingID != findingStatusAPIID {
		t.Fatalf("status=%d calls=%d update=%#v body=%s", rec.Code, store.calls, store.update, rec.Body.String())
	}
}

func TestFindingBatchAssignmentAcceptsExplicitNullUnassign(t *testing.T) {
	store := &fakeFindingBatchAssignmentStore{result: storage.FindingAssignmentBatchResult{Count: 1,
		Items: []storage.FindingAssignment{{FindingID: findingStatusAPIID, AssignmentVersion: 2}}}}
	rec := serveFindingBatchAssignment(t, store, string(auth.RoleAnalyst),
		`{"assignee_user_id":null,"items":[{"id":"`+findingStatusAPIID+`","expected_assignment_version":1}]}`)
	if rec.Code != http.StatusOK || store.calls != 1 || store.update.AssigneeUserID != "" {
		t.Fatalf("status=%d calls=%d update=%#v body=%s", rec.Code, store.calls, store.update, rec.Body.String())
	}
}

func TestFindingBatchAssignmentRejectsAmbiguousOrDuplicateBeforeStore(t *testing.T) {
	cases := []string{"", "null", `{"items":[]}`,
		`{"assignee_user_id":null,"items":[]}`,
		`{"assignee_user_id":null,"items":[{"id":"` + findingStatusAPIID + `","expected_assignment_version":1},{"id":"` + findingStatusAPIID + `","expected_assignment_version":1}]}`,
		`{"assignee_user_id":null,"assignee_user_id":null,"items":[{"id":"` + findingStatusAPIID + `","expected_assignment_version":1}]}`,
		`{"assignee_user_id":"bad","items":[{"id":"` + findingStatusAPIID + `","expected_assignment_version":1}]}`}
	for _, body := range cases {
		store := &fakeFindingBatchAssignmentStore{}
		rec := serveFindingBatchAssignment(t, store, string(auth.RoleAnalyst), body)
		if rec.Code != http.StatusBadRequest || store.calls != 0 {
			t.Fatalf("body=%q status=%d calls=%d", body, rec.Code, store.calls)
		}
	}
}

func TestFindingBatchAssignmentViewerForbiddenAndErrorsControlled(t *testing.T) {
	viewer := &fakeFindingBatchAssignmentStore{}
	if rec := serveFindingBatchAssignment(t, viewer, string(auth.RoleViewer), validFindingBatchAssignmentBody()); rec.Code != http.StatusForbidden || viewer.calls != 0 {
		t.Fatalf("viewer status=%d calls=%d", rec.Code, viewer.calls)
	}
	for name, tc := range map[string]struct {
		store  *fakeFindingBatchAssignmentStore
		status int
	}{
		"conflict":         {&fakeFindingBatchAssignmentStore{err: storage.ErrFindingAssignmentVersionConflict}, http.StatusConflict},
		"missing assignee": {&fakeFindingBatchAssignmentStore{err: storage.ErrFindingAssigneeUnavailable}, http.StatusNotFound},
		"error":            {&fakeFindingBatchAssignmentStore{err: errors.New("secret")}, http.StatusInternalServerError},
		"panic":            {&fakeFindingBatchAssignmentStore{panicValue: "secret"}, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveFindingBatchAssignment(t, tc.store, string(auth.RoleAnalyst), validFindingBatchAssignmentBody())
			if rec.Code != tc.status || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestFindingBatchAssignmentIsNotMountedByGeneralDevRegistration(t *testing.T) {
	store := &fakeFindingBatchAssignmentStore{}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithBatchAssignmentWriter(store)
	mux := http.NewServeMux()
	h.Register(mux)
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/findings/assignment/batch", strings.NewReader(validFindingBatchAssignmentBody()))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || store.calls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, store.calls)
	}
}
