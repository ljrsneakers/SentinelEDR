package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const commentAPIRequestID = "60000000-0000-4000-8000-000000000001"

type fakeFindingCommentStore struct {
	listCalls   int
	createCalls int
	query       storage.FindingCommentQuery
	create      storage.FindingCommentCreate
	items       []storage.FindingComment
	result      storage.FindingCommentWriteResult
	err         error
	panicValue  any
}

func (f *fakeFindingCommentStore) maybePanic() {
	if f.panicValue != nil {
		panic(f.panicValue)
	}
}

func (f *fakeFindingCommentStore) ListFindingComments(_ context.Context, q storage.FindingCommentQuery) ([]storage.FindingComment, error) {
	f.listCalls++
	f.query = q
	f.maybePanic()
	return f.items, f.err
}

func (f *fakeFindingCommentStore) CreateFindingComment(_ context.Context, create storage.FindingCommentCreate) (storage.FindingCommentWriteResult, error) {
	f.createCalls++
	f.create = create
	f.maybePanic()
	return f.result, f.err
}

func commentAPISuccess() storage.FindingComment {
	return storage.FindingComment{CommentID: "7", RequestID: commentAPIRequestID,
		FindingID: findingStatusAPIID, ActorUserID: loginTestUserID, ActorUsername: "alice",
		Body: "正在核查", CreatedAt: time.Date(2026, 8, 21, 8, 0, 0, 0, time.UTC)}
}

func serveFindingComments(t *testing.T, store *fakeFindingCommentStore, role, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithCommentStore(store)
	inner := http.NewServeMux()
	if method == http.MethodGet {
		h.RegisterCommentRead(inner)
	} else {
		h.RegisterCommentWrite(inner)
	}
	minimum := string(auth.RoleViewer)
	if method == http.MethodPost {
		minimum = string(auth.RoleAnalyst)
	}
	handler := auth.Middleware(issuer)(auth.RequireRole(minimum)(inner))
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestFindingCommentsViewerReadsButCannotAppend(t *testing.T) {
	comment := commentAPISuccess()
	store := &fakeFindingCommentStore{items: []storage.FindingComment{comment}}
	get := serveFindingComments(t, store, string(auth.RoleViewer), http.MethodGet,
		"/api/v1/findings/"+findingStatusAPIID+"/comments?limit=10", "")
	if get.Code != http.StatusOK || store.listCalls != 1 ||
		!strings.Contains(get.Body.String(), `"body":"正在核查"`) || get.Header().Get("Content-Length") == "" {
		t.Fatalf("status=%d calls=%d body=%s", get.Code, store.listCalls, get.Body.String())
	}
	post := serveFindingComments(t, store, string(auth.RoleViewer), http.MethodPost,
		"/api/v1/findings/"+findingStatusAPIID+"/comments",
		`{"request_id":"`+commentAPIRequestID+`","body":"test"}`)
	if post.Code != http.StatusForbidden || store.createCalls != 0 {
		t.Fatalf("status=%d calls=%d", post.Code, store.createCalls)
	}
}

func TestFindingCommentAnalystAppendsCanonicalBody(t *testing.T) {
	comment := commentAPISuccess()
	store := &fakeFindingCommentStore{result: storage.FindingCommentWriteResult{Comment: comment, Inserted: true}}
	rec := serveFindingComments(t, store, string(auth.RoleAnalyst), http.MethodPost,
		"/api/v1/findings/"+findingStatusAPIID+"/comments",
		`{"request_id":"`+strings.ToUpper(commentAPIRequestID)+`","body":"  正在核查  "}`)
	if rec.Code != http.StatusCreated || store.createCalls != 1 || store.create.Body != "正在核查" ||
		store.create.RequestID != commentAPIRequestID || store.create.ActorUserID != loginTestUserID {
		t.Fatalf("status=%d create=%#v body=%s", rec.Code, store.create, rec.Body.String())
	}
}

func TestFindingCommentStrictEnvelopeRejectsBeforeStore(t *testing.T) {
	for _, body := range []string{"", "null", `{}`, `{"request_id":"bad","body":"ok"}`,
		`{"request_id":"` + commentAPIRequestID + `","body":"bad\rtext"}`,
		`{"request_id":"` + commentAPIRequestID + `","body":"ok","body":"again"}`,
		`{"request_id":"` + commentAPIRequestID + `","body":"ok","future":1}`,
		`{"request_id":"` + commentAPIRequestID + `","body":"ok"}{}`} {
		store := &fakeFindingCommentStore{}
		rec := serveFindingComments(t, store, string(auth.RoleAnalyst), http.MethodPost,
			"/api/v1/findings/"+findingStatusAPIID+"/comments", body)
		if rec.Code != http.StatusBadRequest || store.createCalls != 0 {
			t.Fatalf("body=%q status=%d calls=%d response=%s", body, rec.Code, store.createCalls, rec.Body.String())
		}
	}
}

func TestFindingCommentControlledErrorsAndPanic(t *testing.T) {
	for name, tc := range map[string]struct {
		store *fakeFindingCommentStore
		want  int
	}{
		"missing":  {&fakeFindingCommentStore{err: storage.ErrNotFound}, http.StatusNotFound},
		"conflict": {&fakeFindingCommentStore{err: storage.ErrFindingCommentRequestConflict}, http.StatusConflict},
		"actor":    {&fakeFindingCommentStore{err: storage.ErrFindingCommentActorUnauthorized}, http.StatusUnauthorized},
		"error":    {&fakeFindingCommentStore{err: errors.New("secret body")}, http.StatusInternalServerError},
		"panic":    {&fakeFindingCommentStore{panicValue: "secret panic"}, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serveFindingComments(t, tc.store, string(auth.RoleAnalyst), http.MethodPost,
				"/api/v1/findings/"+findingStatusAPIID+"/comments",
				`{"request_id":"`+commentAPIRequestID+`","body":"ok"}`)
			if rec.Code != tc.want || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestFindingCommentsAreNotMountedByGeneralDevRegistration(t *testing.T) {
	store := &fakeFindingCommentStore{items: []storage.FindingComment{commentAPISuccess()}}
	h := NewFindingsHandler(&fakeReader{}, discardLogger()).WithCommentStore(store)
	mux := http.NewServeMux()
	h.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/v1/findings/"+findingStatusAPIID+"/comments", nil))
	if rec.Code != http.StatusNotFound || store.listCalls != 0 {
		t.Fatalf("status=%d calls=%d", rec.Code, store.listCalls)
	}
}
