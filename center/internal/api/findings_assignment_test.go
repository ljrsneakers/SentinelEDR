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

const findingAssigneeID = "40000000-0000-4000-8000-000000000002"

type fakeFindingAssignmentStore struct {
	getCalls    int
	listCalls   int
	updateCalls int
	orgID       string
	findingID   string
	update      storage.FindingAssignmentUpdate
	assignment  storage.FindingAssignment
	users       []storage.AssignableFindingUser
	err         error
	panicValue  any
}

func (f *fakeFindingAssignmentStore) maybePanic() {
	if f.panicValue != nil {
		panic(f.panicValue)
	}
}

func (f *fakeFindingAssignmentStore) GetFindingAssignment(_ context.Context, orgID, findingID string) (storage.FindingAssignment, error) {
	f.getCalls++
	f.orgID, f.findingID = orgID, findingID
	f.maybePanic()
	return f.assignment, f.err
}

func (f *fakeFindingAssignmentStore) ListAssignableFindingUsers(_ context.Context, orgID string) ([]storage.AssignableFindingUser, error) {
	f.listCalls++
	f.orgID = orgID
	f.maybePanic()
	return f.users, f.err
}

func (f *fakeFindingAssignmentStore) UpdateFindingAssignment(_ context.Context, update storage.FindingAssignmentUpdate) (storage.FindingAssignment, error) {
	f.updateCalls++
	f.update = update
	f.maybePanic()
	return f.assignment, f.err
}

func assignmentSuccess() storage.FindingAssignment {
	return storage.FindingAssignment{FindingID: findingStatusAPIID, AssigneeUserID: findingAssigneeID,
		AssigneeUsername: "alice", AssigneeActive: true, AssignmentVersion: 2}
}

func serveFindingAssignment(t *testing.T, store *fakeFindingAssignmentStore, role, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithAssignmentStore(store)
	inner := http.NewServeMux()
	if method == http.MethodGet && strings.HasSuffix(path, "/assignment") {
		h.RegisterAssignmentRead(inner)
	} else {
		h.RegisterAssignmentWrite(inner)
	}
	minimum := string(auth.RoleAnalyst)
	if method == http.MethodGet && strings.HasSuffix(path, "/assignment") {
		minimum = string(auth.RoleViewer)
	}
	handler := auth.Middleware(issuer)(auth.RequireRole(minimum)(inner))
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestFindingAssignmentViewerReadsCurrentWithoutDirectoryAccess(t *testing.T) {
	store := &fakeFindingAssignmentStore{assignment: assignmentSuccess()}
	rec := serveFindingAssignment(t, store, string(auth.RoleViewer), http.MethodGet,
		"/api/v1/findings/"+strings.ToUpper(findingStatusAPIID)+"/assignment", "")
	if rec.Code != http.StatusOK || store.getCalls != 1 || store.orgID != tenantOrgA ||
		store.findingID != findingStatusAPIID || !strings.Contains(rec.Body.String(), `"assignee_username":"alice"`) {
		t.Fatalf("status=%d store=%#v body=%s", rec.Code, store, rec.Body.String())
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Fatal("bounded response must set Content-Length")
	}
}

func TestFindingAssigneeDirectoryRequiresAnalystAndValidatesSuccess(t *testing.T) {
	store := &fakeFindingAssignmentStore{users: []storage.AssignableFindingUser{
		{ID: findingAssigneeID, Username: "alice", Role: "analyst"},
	}}
	viewer := serveFindingAssignment(t, store, string(auth.RoleViewer), http.MethodGet,
		"/api/v1/findings/assignees", "")
	if viewer.Code != http.StatusForbidden || store.listCalls != 0 {
		t.Fatalf("status=%d calls=%d", viewer.Code, store.listCalls)
	}
	analyst := serveFindingAssignment(t, store, string(auth.RoleAnalyst), http.MethodGet,
		"/api/v1/findings/assignees", "")
	if analyst.Code != http.StatusOK || store.listCalls != 1 ||
		!strings.Contains(analyst.Body.String(), `"username":"alice"`) {
		t.Fatalf("status=%d calls=%d body=%s", analyst.Code, store.listCalls, analyst.Body.String())
	}

	store = &fakeFindingAssignmentStore{users: []storage.AssignableFindingUser{
		{ID: "bad", Username: "secret", Role: "viewer"},
	}}
	bad := serveFindingAssignment(t, store, string(auth.RoleAnalyst), http.MethodGet,
		"/api/v1/findings/assignees", "")
	if bad.Code != http.StatusInternalServerError || strings.Contains(bad.Body.String(), "secret") {
		t.Fatalf("status=%d body=%s", bad.Code, bad.Body.String())
	}
}

func TestFindingAssignmentUpdateFreezesClaimsAndNullableTarget(t *testing.T) {
	store := &fakeFindingAssignmentStore{assignment: assignmentSuccess()}
	rec := serveFindingAssignment(t, store, string(auth.RoleAnalyst), http.MethodPatch,
		"/api/v1/findings/"+findingStatusAPIID+"/assignment",
		`{"assignee_user_id":"`+strings.ToUpper(findingAssigneeID)+`","expected_assignment_version":1}`)
	if rec.Code != http.StatusOK || store.updateCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", rec.Code, store.updateCalls, rec.Body.String())
	}
	want := storage.FindingAssignmentUpdate{OrgID: tenantOrgA, ActorUserID: loginTestUserID,
		FindingID: findingStatusAPIID, AssigneeUserID: findingAssigneeID, ExpectedAssignmentVersion: 1}
	if store.update != want {
		t.Fatalf("update=%#v want=%#v", store.update, want)
	}

	store = &fakeFindingAssignmentStore{assignment: storage.FindingAssignment{
		FindingID: findingStatusAPIID, AssignmentVersion: 2,
	}}
	unassign := serveFindingAssignment(t, store, string(auth.RoleAnalyst), http.MethodPatch,
		"/api/v1/findings/"+findingStatusAPIID+"/assignment",
		`{"assignee_user_id":null,"expected_assignment_version":1}`)
	if unassign.Code != http.StatusOK || store.update.AssigneeUserID != "" {
		t.Fatalf("status=%d update=%#v body=%s", unassign.Code, store.update, unassign.Body.String())
	}
}

func TestFindingAssignmentUpdateRejectsStrictEnvelopeBeforeStore(t *testing.T) {
	for _, body := range []string{
		``, `null`, `{}`, `{"expected_assignment_version":1}`,
		`{"assignee_user_id":"bad","expected_assignment_version":1}`,
		`{"assignee_user_id":null,"expected_assignment_version":0}`,
		`{"assignee_user_id":null,"assignee_user_id":null,"expected_assignment_version":1}`,
		`{"assignee_user_id":null,"expected_assignment_version":1,"future":true}`,
		`{"assignee_user_id":null,"expected_assignment_version":1}{}`,
	} {
		store := &fakeFindingAssignmentStore{}
		rec := serveFindingAssignment(t, store, string(auth.RoleAnalyst), http.MethodPatch,
			"/api/v1/findings/"+findingStatusAPIID+"/assignment", body)
		if rec.Code != http.StatusBadRequest || store.updateCalls != 0 {
			t.Fatalf("body=%q status=%d calls=%d response=%s", body, rec.Code, store.updateCalls, rec.Body.String())
		}
	}
}

func TestFindingAssignmentMapsErrorsAndDependencyPanic(t *testing.T) {
	for name, tc := range map[string]struct {
		store *fakeFindingAssignmentStore
		want  int
	}{
		"missing finding": {&fakeFindingAssignmentStore{err: storage.ErrNotFound}, http.StatusNotFound},
		"missing user":    {&fakeFindingAssignmentStore{err: storage.ErrFindingAssigneeUnavailable}, http.StatusNotFound},
		"conflict":        {&fakeFindingAssignmentStore{err: storage.ErrFindingAssignmentVersionConflict}, http.StatusConflict},
		"unauthorized":    {&fakeFindingAssignmentStore{err: storage.ErrFindingAssignmentActorUnauthorized}, http.StatusUnauthorized},
		"dependency":      {&fakeFindingAssignmentStore{err: errors.New("secret database diagnostic")}, http.StatusInternalServerError},
		"panic":           {&fakeFindingAssignmentStore{panicValue: "secret panic value"}, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveFindingAssignment(t, tc.store, string(auth.RoleAnalyst), http.MethodPatch,
				"/api/v1/findings/"+findingStatusAPIID+"/assignment",
				`{"assignee_user_id":"`+findingAssigneeID+`","expected_assignment_version":1}`)
			if rec.Code != tc.want || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestFindingAssignmentIsNotMountedByGeneralDevRegistration(t *testing.T) {
	store := &fakeFindingAssignmentStore{assignment: assignmentSuccess()}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithAssignmentStore(store)
	mux := http.NewServeMux()
	h.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/v1/findings/"+findingStatusAPIID+"/assignment", nil))
	if rec.Code != http.StatusNotFound || store.getCalls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, store.getCalls)
	}
}
