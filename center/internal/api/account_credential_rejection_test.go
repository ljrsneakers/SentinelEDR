package api

// M4.515a：补齐 M4.514a D-44① 的处理器测试。已通过会话中间件的改密与撤销全部会话请求，
// 若当前口令证明失败（错误口令，或账户在中间件之后被并发停用/删除/读出畸形行），一律 422
// "current credentials are invalid"，且零写入；401 只保留给“请求没有已验证身份”。临时口令
// purpose 会话复用同一改密处理器，获得同一语义。

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

const m4515aCredentialRejection = "current credentials are invalid"

// m4515aAccountStore 在 fakeAccountSecurityStore 之上注入 UserByID 的成功值/错误，模拟
// 会话中间件放行之后账户被并发停用、删除，或读出不可信的畸形行。
type m4515aAccountStore struct {
	fakeAccountSecurityStore
	override  *storage.UserRow
	userErr   error
	userPanic bool
}

func (s *m4515aAccountStore) UserByID(ctx context.Context, orgID, userID string) (storage.UserRow, error) {
	if s.userPanic {
		s.userCalls++
		panic("m4515a-user-store-secret")
	}
	if s.userErr != nil {
		s.userCalls++
		return storage.UserRow{}, s.userErr
	}
	if s.override != nil {
		s.userCalls++
		return *s.override, nil
	}
	return s.fakeAccountSecurityStore.UserByID(ctx, orgID, userID)
}

type m4515aAccountRequest struct {
	name, method, path, body string
}

var m4515aAccountProofRequests = []m4515aAccountRequest{
	{name: "change-password", method: http.MethodPut, path: "/api/v1/account/password",
		body: `{"current_password":"Wrong123!","new_password":"NextPassword456!"}`},
	{name: "revoke-sessions", method: http.MethodPost, path: "/api/v1/account/sessions/revoke",
		body: `{"current_password":"Wrong123!"}`},
}

func m4515aAccountUser(t *testing.T) storage.UserRow {
	t.Helper()
	hash, err := auth.HashPassword("Current123!")
	if err != nil {
		t.Fatal(err)
	}
	return storage.UserRow{ID: accountTestUserID, OrgID: accountTestOrgID, Username: "admin",
		PasswordHash: hash, Role: "owner", IsActive: true, AuthVersion: 7}
}

func m4515aServeAccount(t *testing.T, handler http.Handler, token string, req m4515aAccountRequest) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(req.method, req.path, bytes.NewBufferString(req.body))
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func m4515aIssuer(t *testing.T) *auth.Issuer {
	t.Helper()
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("s"), 32), time.Hour, "account-test")
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

func TestAccountPasswordProofFailuresReturn422WithoutMutation(t *testing.T) {
	inactive := func(u storage.UserRow) *storage.UserRow { u.IsActive = false; return &u }
	foreign := func(u storage.UserRow) *storage.UserRow { u.ID = "20000000-0000-4000-8000-000000000099"; return &u }
	badRole := func(u storage.UserRow) *storage.UserRow { u.Role = "superuser"; return &u }
	cases := []struct {
		name      string
		configure func(*m4515aAccountStore, storage.UserRow)
	}{
		{name: "wrong-password", configure: func(*m4515aAccountStore, storage.UserRow) {}},
		{name: "deactivated-after-middleware", configure: func(s *m4515aAccountStore, u storage.UserRow) { s.override = inactive(u) }},
		{name: "deleted-after-middleware", configure: func(s *m4515aAccountStore, _ storage.UserRow) { s.userErr = storage.ErrNotFound }},
		{name: "foreign-identity-success-value", configure: func(s *m4515aAccountStore, u storage.UserRow) { s.override = foreign(u) }},
		{name: "invalid-account-success-value", configure: func(s *m4515aAccountStore, u storage.UserRow) { s.override = badRole(u) }},
	}
	issuer := m4515aIssuer(t)
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		for _, req := range m4515aAccountProofRequests {
			t.Run(tc.name+"/"+req.name, func(t *testing.T) {
				user := m4515aAccountUser(t)
				store := &m4515aAccountStore{fakeAccountSecurityStore: fakeAccountSecurityStore{user: user}}
				tc.configure(store, user)
				if tc.name != "wrong-password" {
					// 非口令错误的形态用正确口令请求，证明 422 来自账户状态而非口令。
					req.body = strings.ReplaceAll(req.body, "Wrong123!", "Current123!")
				}
				mux := http.NewServeMux()
				newTestAccountHandler(store, slog.New(slog.NewTextHandler(io.Discard, nil))).Register(mux)
				rec := m4515aServeAccount(t, auth.Middleware(issuer)(mux), token, req)
				if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), m4515aCredentialRejection) {
					t.Fatalf("status=%d body=%q, want 422 %q", rec.Code, rec.Body.String(), m4515aCredentialRejection)
				}
				if store.calls != 0 || store.revokeCalls != 0 || store.changedHash != "" {
					t.Fatalf("口令证明失败后发生写入：change=%d revoke=%d", store.calls, store.revokeCalls)
				}
				if store.userCalls != 1 {
					t.Fatalf("user_calls=%d, want 1", store.userCalls)
				}
			})
		}
	}
}

func TestAccountPasswordProofDependencyFailuresStay500(t *testing.T) {
	issuer := m4515aIssuer(t)
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "owner", 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"error", "panic"} {
		for _, req := range m4515aAccountProofRequests {
			t.Run(mode+"/"+req.name, func(t *testing.T) {
				store := &m4515aAccountStore{fakeAccountSecurityStore: fakeAccountSecurityStore{user: m4515aAccountUser(t)}}
				if mode == "error" {
					store.userErr = errors.New("postgres://m4515a-secret@db/body")
				} else {
					store.userPanic = true
				}
				var logs bytes.Buffer
				mux := http.NewServeMux()
				newTestAccountHandler(store, slog.New(slog.NewTextHandler(&logs, nil))).Register(mux)
				rec := m4515aServeAccount(t, auth.Middleware(issuer)(mux), token, req)
				if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), m4515aCredentialRejection) ||
					strings.Contains(rec.Body.String(), "m4515a") || strings.Contains(logs.String(), "m4515a") {
					t.Fatalf("status=%d body=%q logs=%q, want synthetic 500", rec.Code, rec.Body.String(), logs.String())
				}
			})
		}
	}
}

func TestAccountPasswordProofWithoutClaimsStays401(t *testing.T) {
	for _, req := range m4515aAccountProofRequests {
		t.Run(req.name, func(t *testing.T) {
			store := &fakeAccountSecurityStore{user: m4515aAccountUser(t)}
			mux := http.NewServeMux()
			newTestAccountHandler(store, nil).Register(mux)
			// 不经会话中间件：请求没有已验证身份。
			rec := m4515aServeAccount(t, mux, "", req)
			if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), m4515aCredentialRejection) {
				t.Fatalf("status=%d body=%q, want 401", rec.Code, rec.Body.String())
			}
			if store.userCalls != 0 || store.calls != 0 || store.revokeCalls != 0 {
				t.Fatalf("无身份请求触达 Store：user=%d change=%d revoke=%d", store.userCalls, store.calls, store.revokeCalls)
			}
		})
	}
	// 会话中间件本身拒绝的无效/缺失 token 仍为 401（客户端据此刷新或登出）。
	issuer := m4515aIssuer(t)
	store := &fakeAccountSecurityStore{user: m4515aAccountUser(t)}
	mux := http.NewServeMux()
	newTestAccountHandler(store, nil).Register(mux)
	for _, token := range []string{"", "not-a-jwt"} {
		rec := m4515aServeAccount(t, auth.Middleware(issuer)(mux), token, m4515aAccountProofRequests[0])
		if rec.Code != http.StatusUnauthorized || store.userCalls != 0 {
			t.Fatalf("token=%q status=%d user_calls=%d, want 401 before handler", token, rec.Code, store.userCalls)
		}
	}
}

func TestAccountPasswordChangePurposeSessionSharesCredentialSemantics(t *testing.T) {
	issuer := m4515aIssuer(t)
	token, _, err := issuer.IssuePasswordChange(accountTestUserID, accountTestOrgID, "owner", 7)
	if err != nil {
		t.Fatal(err)
	}
	user := m4515aAccountUser(t)
	user.MustChangePassword = true
	store := &fakeAccountSecurityStore{user: user}
	mux := http.NewServeMux()
	newTestAccountHandler(store, nil).Register(mux)
	// 与 cmd/api 装配一致：改密路由只挂会话中间件，不要求完整会话。
	passwordRoute := auth.Middleware(issuer)(mux)

	wrong := m4515aServeAccount(t, passwordRoute, token, m4515aAccountProofRequests[0])
	if wrong.Code != http.StatusUnprocessableEntity || !strings.Contains(wrong.Body.String(), m4515aCredentialRejection) ||
		store.calls != 0 {
		t.Fatalf("临时口令错误 status=%d body=%q calls=%d, want 422 without write", wrong.Code, wrong.Body.String(), store.calls)
	}
	correct := m4515aAccountRequest{name: "change-password", method: http.MethodPut, path: "/api/v1/account/password",
		body: `{"current_password":"Current123!","new_password":"NextPassword456!"}`}
	if rec := m4515aServeAccount(t, passwordRoute, token, correct); rec.Code != http.StatusNoContent || store.calls != 1 {
		t.Fatalf("临时口令正确 status=%d calls=%d body=%q, want 204", rec.Code, store.calls, rec.Body.String())
	}

	// 撤销全部会话需要完整会话：purpose 会话在到达处理器前即被 403，不会出现 422/401 混淆。
	fullGuard := auth.Middleware(issuer)(auth.RequireFullSession(auth.RequireRole(string(auth.RoleViewer))(mux)))
	revoke := m4515aAccountRequest{name: "revoke-sessions", method: http.MethodPost, path: "/api/v1/account/sessions/revoke",
		body: `{"current_password":"Current123!"}`}
	before := store.userCalls
	if rec := m4515aServeAccount(t, fullGuard, token, revoke); rec.Code != http.StatusForbidden ||
		store.userCalls != before || store.revokeCalls != 0 {
		t.Fatalf("purpose 会话撤销 status=%d user_calls=%d revoke=%d, want 403 before handler",
			rec.Code, store.userCalls-before, store.revokeCalls)
	}
}
