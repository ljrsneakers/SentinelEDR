package api

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

// M4.506a / D-45：security_rules.version 是 PostgreSQL INT（int4）。超出 1..2147483647 的
// expected 无法成为真实版本，修复前会穿透到 pgx 参数编码失败而得 500；现于 API 边界 400、
// 零 Store 调用。真实 PostgreSQL 证据见 security_rules_version_bound_integration_test.go。
func TestSecurityRulesUpdateRejectsVersionOutsideInt4BeforeStore(t *testing.T) {
	const ruleID = "11111111-1111-1111-1111-111111111111"
	for _, tc := range []struct {
		version   string
		wantCode  int
		wantStore bool
	}{
		{version: "0", wantCode: http.StatusBadRequest},
		{version: "-1", wantCode: http.StatusBadRequest},
		{version: "2147483648", wantCode: http.StatusBadRequest},
		{version: "9007199254740991", wantCode: http.StatusBadRequest},
		{version: "9223372036854775807", wantCode: http.StatusBadRequest},
		{version: "1", wantCode: http.StatusConflict, wantStore: true},
		{version: "2147483647", wantCode: http.StatusConflict, wantStore: true},
	} {
		t.Run(tc.version, func(t *testing.T) {
			store := &fakeSecurityRuleStore{updateErr: storage.ErrSecurityRuleVersionConflict}
			mux := http.NewServeMux()
			NewSecurityRulesHandler(store, discardLogger()).RegisterWrite(mux)
			req := securityRuleRequest(http.MethodPut, "/api/v1/rules/"+ruleID,
				strings.NewReader(securityRuleJSON(`,"version":`+tc.version)))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode || (store.updateCalls == 1) != tc.wantStore {
				t.Fatalf("status=%d calls=%d body=%s", rec.Code, store.updateCalls, rec.Body.String())
			}
			if tc.wantStore {
				if want, _ := strconv.Atoi(tc.version); store.expectedVersion != want {
					t.Fatalf("store expected version=%d want=%d", store.expectedVersion, want)
				}
			} else if rec.Body.String() != "{\"error\":\"version must be between 1 and 2147483647\"}\n" {
				t.Fatalf("body=%s", rec.Body.String())
			}
		})
	}
}
