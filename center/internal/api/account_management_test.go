package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const managedAccountTestHash = "$argon2id$v=19$m=65536,t=1,p=4$" +
	"AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type fakeAccountManagementStore struct {
	items         []storage.ManagedAccount
	deletedItems  []storage.ManagedDeletedAccount
	created       storage.ManagedAccount
	createInput   storage.CreateManagedAccountInput
	updateInput   storage.UpdateManagedAccountInput
	resetInput    storage.ResetManagedAccountPasswordInput
	restoreInput  storage.RestoreManagedAccountInput
	revokeInput   storage.RevokeManagedAccountSessionsInput
	mfaResetInput storage.ResetManagedAccountMFAInput
	deleteInput   storage.DeleteManagedAccountInput
	updated       storage.ManagedAccount
	deleted       storage.DeletedManagedAccount
	listQuery     storage.ManagedAccountQuery
	deletedQuery  storage.ManagedDeletedAccountQuery
	err           error
}

func (f *fakeAccountManagementStore) ResetManagedAccountMFA(_ context.Context, in storage.ResetManagedAccountMFAInput) (storage.ManagedAccount, error) {
	f.mfaResetInput = in
	return f.updated, f.err
}

func (f *fakeAccountManagementStore) RevokeManagedAccountSessions(_ context.Context, in storage.RevokeManagedAccountSessionsInput) (storage.ManagedAccount, error) {
	f.revokeInput = in
	return f.updated, f.err
}

func (f *fakeAccountManagementStore) RestoreManagedAccount(_ context.Context, in storage.RestoreManagedAccountInput) (storage.ManagedAccount, error) {
	f.restoreInput = in
	return f.updated, f.err
}

func (f *fakeAccountManagementStore) ListDeletedManagedAccounts(_ context.Context, q storage.ManagedDeletedAccountQuery) ([]storage.ManagedDeletedAccount, error) {
	f.deletedQuery = q
	return f.deletedItems, f.err
}

func (f *fakeAccountManagementStore) DeleteManagedAccount(_ context.Context, in storage.DeleteManagedAccountInput) (storage.DeletedManagedAccount, error) {
	f.deleteInput = in
	return f.deleted, f.err
}

func (f *fakeAccountManagementStore) ResetManagedAccountPassword(_ context.Context, in storage.ResetManagedAccountPasswordInput) (storage.ManagedAccount, error) {
	f.resetInput = in
	return f.updated, f.err
}

func (f *fakeAccountManagementStore) UpdateManagedAccount(_ context.Context, in storage.UpdateManagedAccountInput) (storage.ManagedAccount, error) {
	f.updateInput = in
	return f.updated, f.err
}

func (f *fakeAccountManagementStore) ListManagedAccounts(_ context.Context, q storage.ManagedAccountQuery) ([]storage.ManagedAccount, error) {
	f.listQuery = q
	return f.items, f.err
}

func (f *fakeAccountManagementStore) CreateManagedAccount(_ context.Context, in storage.CreateManagedAccountInput) (storage.ManagedAccount, error) {
	f.createInput = in
	return f.created, f.err
}

func accountManagementHandler(t *testing.T, store *fakeAccountManagementStore, role string) http.Handler {
	t.Helper()
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("m"), 32), time.Hour, "managed-account-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h := NewAccountManagementHandler(store, nil)
	h.admission = newLoginAdmission(2)
	h.passwords.hash = func(string) (string, error) { return managedAccountTestHash, nil }
	h.Register(mux)
	guarded := auth.Middleware(issuer)(auth.RequireRole("owner")(mux))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		guarded.ServeHTTP(w, r)
	})
}

func TestAccountManagementListUsesClaimsAndCursor(t *testing.T) {
	created := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)
	item := storage.ManagedAccount{ID: accountTestUserID, Username: "admin", Role: "owner", IsActive: true, AuthVersion: 1, CreatedAt: created}
	store := &fakeAccountManagementStore{items: []storage.ManagedAccount{item}}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts?limit=1", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.listQuery.OrgID != accountTestOrgID || store.listQuery.ActorUserID != accountTestUserID {
		t.Fatalf("status=%d query=%#v body=%q", rec.Code, store.listQuery, rec.Body.String())
	}
	var body managedAccountListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.NextBeforeID != item.ID || body.Count != 1 {
		t.Fatalf("body=%#v err=%v", body, err)
	}
}

func TestAccountManagementResetPasswordHashesAndReturnsNoCredential(t *testing.T) {
	updated := storage.ManagedAccount{
		ID: "20000000-0000-4000-8000-000000000003", Username: "alice", Role: "viewer",
		IsActive: false, AuthVersion: 3, MustChangePassword: true,
		CreatedAt: time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC),
	}
	store := &fakeAccountManagementStore{updated: updated}
	handler := accountManagementHandler(t, store, "owner")
	body := `{"expected_auth_version":2,"temporary_password":"Temporary123!"}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/accounts/"+updated.ID+"/password", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.resetInput.PasswordHash != managedAccountTestHash ||
		store.resetInput.TargetUserID != updated.ID {
		t.Fatalf("status=%d input=%#v body=%q", rec.Code, store.resetInput, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Temporary123!") || strings.Contains(rec.Body.String(), "argon2") {
		t.Fatalf("credential leaked: %q", rec.Body.String())
	}
}

func TestAccountManagementRevokesTargetSessionsWithVersionCAS(t *testing.T) {
	updated := storage.ManagedAccount{ID: "20000000-0000-4000-8000-000000000003", Username: "alice",
		Role: "viewer", IsActive: true, AuthVersion: 4,
		CreatedAt: time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)}
	store := &fakeAccountManagementStore{updated: updated}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/accounts/"+updated.ID+"/sessions/revoke",
		strings.NewReader(`{"expected_auth_version":3}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.revokeInput.TargetUserID != updated.ID ||
		store.revokeInput.ExpectedAuthVersion != 3 {
		t.Fatalf("status=%d input=%#v body=%q", rec.Code, store.revokeInput, rec.Body.String())
	}
}

func TestAccountManagementResetsTargetMFAWithVersionCAS(t *testing.T) {
	updated := storage.ManagedAccount{ID: "20000000-0000-4000-8000-000000000003", Username: "alice",
		Role: "viewer", IsActive: true, AuthVersion: 5, MFAEnabled: false,
		CreatedAt: time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)}
	store := &fakeAccountManagementStore{updated: updated}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPut, "/api/v1/accounts/"+updated.ID+"/mfa/reset",
		strings.NewReader(`{"expected_auth_version":4}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.mfaResetInput.TargetUserID != updated.ID ||
		store.mfaResetInput.ExpectedAuthVersion != 4 || store.mfaResetInput.ActorUserID != accountTestUserID {
		t.Fatalf("status=%d input=%#v body=%q", rec.Code, store.mfaResetInput, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret") || strings.Contains(rec.Body.String(), "recovery") {
		t.Fatalf("MFA credential metadata leaked: %q", rec.Body.String())
	}
}

func TestAccountManagementRejectsSelfMFAResetBeforeStore(t *testing.T) {
	store := &fakeAccountManagementStore{}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPut, "/api/v1/accounts/"+accountTestUserID+"/mfa/reset",
		strings.NewReader(`{"expected_auth_version":1}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.mfaResetInput.TargetUserID != "" {
		t.Fatalf("status=%d input=%#v body=%q", rec.Code, store.mfaResetInput, rec.Body.String())
	}
}

func TestAccountManagementCreateHashesAndNeverReturnsPassword(t *testing.T) {
	created := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)
	store := &fakeAccountManagementStore{created: storage.ManagedAccount{
		ID: accountTestUserID, Username: "alice", Role: "analyst", IsActive: true, AuthVersion: 1, CreatedAt: created,
	}}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/accounts",
		bytes.NewBufferString(`{"username":"alice","password":"Secret123!","role":"analyst"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || store.createInput.OrgID != accountTestOrgID ||
		store.createInput.ActorUserID != accountTestUserID || store.createInput.PasswordHash != managedAccountTestHash {
		t.Fatalf("status=%d input=%#v body=%q", rec.Code, store.createInput, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("Secret123")) || bytes.Contains(rec.Body.Bytes(), []byte("argon2")) {
		t.Fatalf("response leaked credential material: %q", rec.Body.String())
	}
}

func TestAccountManagementRejectsDuplicateJSONAndNonOwnerBeforeStore(t *testing.T) {
	store := &fakeAccountManagementStore{}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/accounts",
		bytes.NewBufferString(`{"username":"alice","username":"bob","password":"Secret123!","role":"viewer"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.createInput.Username != "" {
		t.Fatalf("duplicate status=%d input=%#v", rec.Code, store.createInput)
	}

	viewerStore := &fakeAccountManagementStore{}
	viewer := accountManagementHandler(t, viewerStore, "viewer")
	rec = httptest.NewRecorder()
	viewer.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil))
	if rec.Code != http.StatusForbidden || viewerStore.listQuery.OrgID != "" {
		t.Fatalf("viewer status=%d query=%#v", rec.Code, viewerStore.listQuery)
	}
}

func TestAccountManagementUpdateUsesClaimsAndCAS(t *testing.T) {
	created := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)
	store := &fakeAccountManagementStore{updated: storage.ManagedAccount{
		ID: accountTestUserID, Username: "admin", Role: "analyst", IsActive: true,
		AuthVersion: 2, CreatedAt: created,
	}}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/accounts/"+accountTestUserID,
		bytes.NewBufferString(`{"expected_auth_version":1,"role":"analyst"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.updateInput.OrgID != accountTestOrgID ||
		store.updateInput.ActorUserID != accountTestUserID || store.updateInput.TargetUserID != accountTestUserID ||
		!store.updateInput.ChangeRole || store.updateInput.Role != "analyst" || store.updateInput.ExpectedAuthVersion != 1 {
		t.Fatalf("status=%d input=%#v body=%q", rec.Code, store.updateInput, rec.Body.String())
	}
}

func TestAccountManagementUpdateRejectsMissingVersionBeforeStore(t *testing.T) {
	store := &fakeAccountManagementStore{}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/accounts/"+accountTestUserID,
		bytes.NewBufferString(`{"is_active":false}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.updateInput.TargetUserID != "" {
		t.Fatalf("status=%d input=%#v", rec.Code, store.updateInput)
	}
}

func TestAccountManagementUpdateRejectsUntrustedSuccessThatDoesNotMatchCAS(t *testing.T) {
	store := &fakeAccountManagementStore{updated: storage.ManagedAccount{
		ID: accountTestUserID, Username: "admin", Role: "viewer", IsActive: true,
		AuthVersion: 9, CreatedAt: time.Now().UTC(),
	}}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/accounts/"+accountTestUserID,
		bytes.NewBufferString(`{"expected_auth_version":1,"role":"analyst"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "viewer") || strings.Contains(rec.Body.String(), "9") {
		t.Fatal("untrusted success value leaked into response")
	}
}

func TestAccountManagementDeleteUsesClaimsCASAndReturnsNoCredentialBody(t *testing.T) {
	targetID := "20000000-0000-4000-8000-000000000009"
	deletedAt := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	store := &fakeAccountManagementStore{deleted: storage.DeletedManagedAccount{
		ID: targetID, AuthVersion: 2, DeletedAt: deletedAt,
	}}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/accounts/"+targetID,
		bytes.NewBufferString(`{"expected_auth_version":1}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 ||
		store.deleteInput.OrgID != accountTestOrgID || store.deleteInput.ActorUserID != accountTestUserID ||
		store.deleteInput.TargetUserID != targetID || store.deleteInput.ExpectedAuthVersion != 1 {
		t.Fatalf("status=%d input=%#v body=%q", rec.Code, store.deleteInput, rec.Body.String())
	}
}

func TestAccountManagementDeleteRejectsSelfBeforeStore(t *testing.T) {
	store := &fakeAccountManagementStore{}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/accounts/"+accountTestUserID,
		bytes.NewBufferString(`{"expected_auth_version":1}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || store.deleteInput.TargetUserID != "" {
		t.Fatalf("status=%d input=%#v", rec.Code, store.deleteInput)
	}
}

func TestAccountManagementListsDeletedAccountsWithDeletionCursor(t *testing.T) {
	deletedAt := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)
	item := storage.ManagedDeletedAccount{
		ID: "20000000-0000-4000-8000-000000000009", Username: "former", Role: "viewer",
		AuthVersion: 2, CreatedAt: deletedAt.Add(-time.Hour), DeletedAt: deletedAt,
	}
	store := &fakeAccountManagementStore{deletedItems: []storage.ManagedDeletedAccount{item}}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts/deleted?limit=1", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.deletedQuery.OrgID != accountTestOrgID ||
		store.deletedQuery.ActorUserID != accountTestUserID || store.deletedQuery.Limit != 1 ||
		!strings.Contains(rec.Body.String(), `"next_before_id":"`+item.ID+`"`) {
		t.Fatalf("status=%d query=%#v body=%q", rec.Code, store.deletedQuery, rec.Body.String())
	}
}

func TestAccountManagementRestoreHashesTemporaryPasswordAndKeepsInactive(t *testing.T) {
	targetID := "20000000-0000-4000-8000-000000000009"
	createdAt := time.Date(2026, 8, 21, 10, 0, 0, 0, time.UTC)
	store := &fakeAccountManagementStore{updated: storage.ManagedAccount{
		ID: targetID, Username: "former", Role: "viewer", IsActive: false,
		AuthVersion: 3, MustChangePassword: true, CreatedAt: createdAt,
	}}
	handler := accountManagementHandler(t, store, "owner")
	req := httptest.NewRequest(http.MethodPut, "/api/v1/accounts/"+targetID+"/restore",
		bytes.NewBufferString(`{"expected_auth_version":2,"temporary_password":"Temporary123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || store.restoreInput.OrgID != accountTestOrgID ||
		store.restoreInput.ActorUserID != accountTestUserID || store.restoreInput.TargetUserID != targetID ||
		store.restoreInput.ExpectedAuthVersion != 2 || store.restoreInput.PasswordHash != managedAccountTestHash ||
		!strings.Contains(rec.Body.String(), `"is_active":false`) ||
		!strings.Contains(rec.Body.String(), `"must_change_password":true`) {
		t.Fatalf("status=%d input=%#v body=%q", rec.Code, store.restoreInput, rec.Body.String())
	}
}
