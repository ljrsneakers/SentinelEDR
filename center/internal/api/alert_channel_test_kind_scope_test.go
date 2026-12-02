package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// M4.506a / D-45（配合 M4.507a 的 GetAlertChannelTestForKind）：连接测试轮询把路径通道交给
// Store 谓词。同组织其它通道的 request_id 与未知/他组织请求同为 404，而不是成功值 kind 复检
// 失败的 500；忽略谓词的替代 Store 仍被 API 侧 kind 复检拦为固定 500。
func TestAlertChannelConnectionTestPollIsScopedToPathKind(t *testing.T) {
	telegram := validAPIAlertChannelTest(storage.AlertChannelTestSucceeded)
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, string(auth.RoleAdmin), 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		store    *fakeAlertPolicyStore
		kind     string
		wantKind string
		want     int
		wantBody string
	}{
		{name: "same kind", store: &fakeAlertPolicyStore{testResult: telegram}, kind: "telegram",
			wantKind: storage.AlertChannelTelegram, want: http.StatusOK},
		{name: "path kind is normalized", store: &fakeAlertPolicyStore{testResult: telegram}, kind: "TELEGRAM",
			wantKind: storage.AlertChannelTelegram, want: http.StatusOK},
		{name: "other kind webhook", store: &fakeAlertPolicyStore{testResult: telegram}, kind: "webhook",
			wantKind: storage.AlertChannelWebhook, want: http.StatusNotFound,
			wantBody: "{\"error\":\"alert channel test not found\"}\n"},
		{name: "other kind email", store: &fakeAlertPolicyStore{testResult: telegram}, kind: "email",
			wantKind: storage.AlertChannelEmail, want: http.StatusNotFound,
			wantBody: "{\"error\":\"alert channel test not found\"}\n"},
		{name: "unknown or other tenant", store: &fakeAlertPolicyStore{testErr: storage.ErrAlertChannelTestNotFound},
			kind: "telegram", wantKind: storage.AlertChannelTelegram, want: http.StatusNotFound,
			wantBody: "{\"error\":\"alert channel test not found\"}\n"},
		{name: "substitute ignoring kind predicate", store: &fakeAlertPolicyStore{testResult: telegram, testIgnoreKind: true},
			kind: "webhook", wantKind: storage.AlertChannelWebhook, want: http.StatusInternalServerError,
			wantBody: "{\"error\":\"internal error\"}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/alert-channels/"+tc.kind+"/test/"+telegram.RequestID, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			auth.Middleware(issuer)(newAlertPolicyMux(tc.store)).ServeHTTP(rec, req)
			if rec.Code != tc.want || tc.store.testGetCalls != 1 || tc.store.testGetKind != tc.wantKind ||
				tc.store.testOrg != tenantOrgA || tc.store.testActor != loginTestUserID ||
				tc.store.testInput.RequestID != telegram.RequestID {
				t.Fatalf("status=%d calls=%d kind=%q org=%q actor=%q request=%q body=%s", rec.Code,
					tc.store.testGetCalls, tc.store.testGetKind, tc.store.testOrg, tc.store.testActor,
					tc.store.testInput.RequestID, rec.Body.String())
			}
			if tc.wantBody != "" && rec.Body.String() != tc.wantBody {
				t.Fatalf("body=%q want=%q", rec.Body.String(), tc.wantBody)
			}
		})
	}
}
