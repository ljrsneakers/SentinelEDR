package api

import (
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

const apiNotificationFindingID = "33333333-3333-4333-8333-333333333333"

type fakeNotificationStore struct {
	items                 []storage.Notification
	item                  storage.Notification
	err                   error
	panicValue            any
	listCalls             int
	markCalls             int
	throughCalls          int
	countCalls            int
	query                 storage.NotificationQuery
	read                  storage.NotificationRead
	through               storage.NotificationReadThrough
	throughResult         storage.NotificationReadThroughResult
	unread                storage.NotificationUnreadCount
	countOrg              string
	countUser             string
	preferences           storage.NotificationPreferences
	preferencesUpdate     storage.NotificationPreferencesUpdate
	preferenceCalls       int
	preferenceUpdateCalls int
}

func (f *fakeNotificationStore) GetNotificationPreferences(
	_ context.Context, orgID, recipientUserID string,
) (storage.NotificationPreferences, error) {
	f.preferenceCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.preferences, f.err
}

func (f *fakeNotificationStore) UpdateNotificationPreferences(
	_ context.Context, update storage.NotificationPreferencesUpdate,
) (storage.NotificationPreferences, error) {
	f.preferenceUpdateCalls++
	f.preferencesUpdate = update
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.preferences, f.err
}

func (f *fakeNotificationStore) GetNotificationUnreadCount(
	_ context.Context, orgID, recipientUserID string,
) (storage.NotificationUnreadCount, error) {
	f.countCalls++
	f.countOrg = orgID
	f.countUser = recipientUserID
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.unread, f.err
}

func (f *fakeNotificationStore) ListNotifications(_ context.Context, q storage.NotificationQuery) ([]storage.Notification, error) {
	f.listCalls++
	f.query = q
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.items, f.err
}

func (f *fakeNotificationStore) MarkNotificationRead(_ context.Context, read storage.NotificationRead) (storage.Notification, error) {
	f.markCalls++
	f.read = read
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.item, f.err
}

func (f *fakeNotificationStore) MarkNotificationsReadThrough(
	_ context.Context, read storage.NotificationReadThrough,
) (storage.NotificationReadThroughResult, error) {
	f.throughCalls++
	f.through = read
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.throughResult, f.err
}

func serveNotification(t *testing.T, store *fakeNotificationStore, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	mux := http.NewServeMux()
	NewNotificationsHandler(store, discardLogger()).Register(mux)
	handler := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleViewer))(mux))
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func serveNotificationJSON(t *testing.T, store *fakeNotificationStore, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	mux := http.NewServeMux()
	NewNotificationsHandler(store, discardLogger()).Register(mux)
	handler := auth.Middleware(issuer)(auth.RequireRole(string(auth.RoleViewer))(mux))
	req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestNotificationsUseClaimsAndAreIdempotentlyRead(t *testing.T) {
	created := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	readAt := created.Add(time.Minute)
	store := &fakeNotificationStore{items: []storage.Notification{{ID: "7", Kind: "assigned", FindingID: apiNotificationFindingID, CreatedAt: created}},
		item: storage.Notification{ID: "7", Kind: "assigned", FindingID: apiNotificationFindingID, CreatedAt: created, ReadAt: &readAt}}
	rec := serveNotification(t, store, http.MethodGet, "/api/v1/notifications?limit=25")
	if rec.Code != http.StatusOK || store.query.OrgID != tenantOrgA || store.query.RecipientUserID != loginTestUserID {
		t.Fatalf("list status/query = %d/%#v", rec.Code, store.query)
	}
	rec = serveNotification(t, store, http.MethodPut, "/api/v1/notifications/7/read")
	if rec.Code != http.StatusOK || store.read.NotificationID != 7 || store.read.RecipientUserID != loginTestUserID {
		t.Fatalf("read status/input = %d/%#v", rec.Code, store.read)
	}
}

func TestNotificationPreferencesUseClaimsAndKeepAssignmentMandatory(t *testing.T) {
	value := storage.NotificationPreferences{Assigned: true, StatusChanged: false, CommentAdded: true, Version: 3}
	store := &fakeNotificationStore{preferences: value}
	rec := serveNotification(t, store, http.MethodGet, "/api/v1/notifications/preferences")
	if rec.Code != http.StatusOK || store.preferenceCalls != 1 ||
		!strings.Contains(rec.Body.String(), `"assigned":true`) ||
		!strings.Contains(rec.Body.String(), `"status_changed":false`) {
		t.Fatalf("get status/body = %d/%q", rec.Code, rec.Body.String())
	}

	rec = serveNotificationJSON(t, store, "/api/v1/notifications/preferences",
		`{"status_changed":false,"comment_added":true,"expected_version":3}`)
	if rec.Code != http.StatusOK || store.preferenceUpdateCalls != 1 ||
		store.preferencesUpdate.OrgID != tenantOrgA ||
		store.preferencesUpdate.RecipientUserID != loginTestUserID ||
		store.preferencesUpdate.ExpectedVersion != 3 {
		t.Fatalf("put status/update = %d/%#v", rec.Code, store.preferencesUpdate)
	}
}

func TestNotificationPreferencesRejectAssignedAndMalformedBodies(t *testing.T) {
	for _, body := range []string{
		`{"assigned":false,"status_changed":true,"comment_added":true,"expected_version":0}`,
		`{"status_changed":true,"comment_added":true}`,
		`{"status_changed":true,"status_changed":false,"comment_added":true,"expected_version":0}`,
		`{"status_changed":true,"comment_added":true,"expected_version":9007199254740991}`,
		`{"status_changed":true,"comment_added":true,"expected_version":0}{}`,
	} {
		store := &fakeNotificationStore{}
		rec := serveNotificationJSON(t, store, "/api/v1/notifications/preferences", body)
		if rec.Code != http.StatusBadRequest || store.preferenceUpdateCalls != 0 {
			t.Fatalf("body=%q status/calls=%d/%d", body, rec.Code, store.preferenceUpdateCalls)
		}
	}
}

func TestNotificationPreferencesMapsVersionConflict(t *testing.T) {
	store := &fakeNotificationStore{err: storage.ErrNotificationPreferencesConflict}
	rec := serveNotificationJSON(t, store, "/api/v1/notifications/preferences",
		`{"status_changed":false,"comment_added":true,"expected_version":1}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status/body = %d/%q", rec.Code, rec.Body.String())
	}
}

func TestNotificationsAcceptFixedStatusChangedProjection(t *testing.T) {
	created := time.Date(2026, 8, 26, 4, 0, 0, 0, time.UTC)
	store := &fakeNotificationStore{items: []storage.Notification{{
		ID: "8", Kind: storage.NotificationKindStatusChanged,
		FindingID: apiNotificationFindingID, CreatedAt: created,
	}}}
	rec := serveNotification(t, store, http.MethodGet, "/api/v1/notifications")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kind":"status_changed"`) {
		t.Fatalf("status/body = %d/%q", rec.Code, rec.Body.String())
	}
}

func TestNotificationsAcceptFixedCommentAddedProjection(t *testing.T) {
	created := time.Date(2026, 8, 26, 6, 0, 0, 0, time.UTC)
	store := &fakeNotificationStore{items: []storage.Notification{{
		ID: "9", Kind: storage.NotificationKindCommentAdded,
		FindingID: apiNotificationFindingID, CreatedAt: created,
	}}}
	rec := serveNotification(t, store, http.MethodGet, "/api/v1/notifications")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kind":"comment_added"`) ||
		strings.Contains(rec.Body.String(), "comment_id") || strings.Contains(rec.Body.String(), "body") {
		t.Fatalf("status/body = %d/%q", rec.Code, rec.Body.String())
	}
}

func TestNotificationUnreadCountUsesClaimsAndExactSuccess(t *testing.T) {
	store := &fakeNotificationStore{unread: storage.NotificationUnreadCount{Unread: 100}}
	rec := serveNotification(t, store, http.MethodGet, "/api/v1/notifications/unread-count")
	if rec.Code != http.StatusOK || store.countCalls != 1 || store.countOrg != tenantOrgA ||
		store.countUser != loginTestUserID || rec.Body.String() != "{\"unread\":100}\n" {
		t.Fatalf("count status/store/body = %d/%d/%s/%s/%q", rec.Code, store.countCalls,
			store.countOrg, store.countUser, rec.Body.String())
	}
}

func TestNotificationUnreadCountFailsClosed(t *testing.T) {
	for _, store := range []*fakeNotificationStore{
		{err: errors.New("secret")},
		{panicValue: "secret panic"},
		{unread: storage.NotificationUnreadCount{Unread: -1}},
		{unread: storage.NotificationUnreadCount{Unread: storage.MaxNotificationUnread + 1}},
	} {
		rec := serveNotification(t, store, http.MethodGet, "/api/v1/notifications/unread-count")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d", rec.Code)
		}
	}
}

func TestNotificationUnreadCountRequiresVerifiedClaims(t *testing.T) {
	store := &fakeNotificationStore{unread: storage.NotificationUnreadCount{Unread: 7}}
	mux := http.NewServeMux()
	NewNotificationsHandler(store, discardLogger()).Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/notifications/unread-count", nil))
	if rec.Code != http.StatusUnauthorized || store.countCalls != 0 {
		t.Fatalf("status/calls = %d/%d", rec.Code, store.countCalls)
	}
}

func TestNotificationsMarkReadThroughUsesClaimsAndCanonicalWatermark(t *testing.T) {
	store := &fakeNotificationStore{throughResult: storage.NotificationReadThroughResult{ThroughID: "17", Marked: "9"}}
	rec := serveNotificationJSON(t, store, "/api/v1/notifications/read-through", `{"through_id":"17"}`)
	if rec.Code != http.StatusOK || store.throughCalls != 1 || store.through.OrgID != tenantOrgA ||
		store.through.RecipientUserID != loginTestUserID || store.through.ThroughID != 17 ||
		rec.Body.String() != "{\"through_id\":\"17\",\"marked\":\"9\"}\n" {
		t.Fatalf("status/call/input/body = %d/%d/%#v/%q", rec.Code, store.throughCalls, store.through, rec.Body.String())
	}
}

func TestNotificationsMarkReadThroughRejectsAmbiguousBodies(t *testing.T) {
	for _, body := range []string{
		`{}`, `{"through_id":"01"}`, `{"through_id":" 1"}`,
		`{"through_id":"1","through_id":"2"}`, `{"through_id":"1","extra":true}`,
		`{"through_id":"1"}{"through_id":"2"}`,
	} {
		store := &fakeNotificationStore{}
		rec := serveNotificationJSON(t, store, "/api/v1/notifications/read-through", body)
		if rec.Code != http.StatusBadRequest || store.throughCalls != 0 {
			t.Fatalf("body=%q status/calls=%d/%d", body, rec.Code, store.throughCalls)
		}
	}
}

func TestNotificationsMarkReadThroughHidesForeignAndFailsClosed(t *testing.T) {
	foreign := &fakeNotificationStore{err: storage.ErrNotFound}
	if rec := serveNotificationJSON(t, foreign, "/api/v1/notifications/read-through", `{"through_id":"17"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign status = %d", rec.Code)
	}
	for _, store := range []*fakeNotificationStore{
		{err: errors.New("secret")},
		{panicValue: "secret panic"},
		{throughResult: storage.NotificationReadThroughResult{ThroughID: "18", Marked: "1"}},
		{throughResult: storage.NotificationReadThroughResult{ThroughID: "17", Marked: "01"}},
	} {
		rec := serveNotificationJSON(t, store, "/api/v1/notifications/read-through", `{"through_id":"17"}`)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("store=%#v status=%d", store, rec.Code)
		}
	}
}

func TestNotificationsRejectBadSelectorsAndForeignRows(t *testing.T) {
	store := &fakeNotificationStore{}
	for _, path := range []string{
		"/api/v1/notifications?limit=1&limit=2",
		"/api/v1/notifications?before_id=01",
		"/api/v1/notifications/not-a-number/read",
	} {
		method := http.MethodGet
		if path[len(path)-5:] == "/read" {
			method = http.MethodPut
		}
		rec := serveNotification(t, store, method, path)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s status = %d", path, rec.Code)
		}
	}
	store.err = storage.ErrNotFound
	rec := serveNotification(t, store, http.MethodPut, "/api/v1/notifications/9/read")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("foreign status = %d", rec.Code)
	}
}

func TestNotificationsFailClosedOnDependencyAndBadSuccess(t *testing.T) {
	created := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	for _, store := range []*fakeNotificationStore{
		{err: errors.New("secret")},
		{panicValue: "secret panic"},
		{items: []storage.Notification{{ID: "1", Kind: "other", FindingID: apiNotificationFindingID, CreatedAt: created}}},
	} {
		rec := serveNotification(t, store, http.MethodGet, "/api/v1/notifications")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d", rec.Code)
		}
	}
}
