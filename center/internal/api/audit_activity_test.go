package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

type fakeAuditActivityReader struct {
	items []storage.AuditActivity
	query storage.AuditActivityQuery
	calls int
	err   error
}

func (f *fakeAuditActivityReader) ListAuditActivities(_ context.Context, q storage.AuditActivityQuery) ([]storage.AuditActivity, error) {
	f.calls++
	f.query = q
	return f.items, f.err
}

func auditActivityAPIItem() storage.AuditActivity {
	return storage.AuditActivity{
		AuditID: "42", ActorKind: "user", ActorUserID: loginTestUserID, ActorUsername: "admin",
		Action: "finding.status_changed", TargetType: "finding", TargetID: findingStatusAPIID,
		FromStatus: "open", ToStatus: "investigating",
		CreatedAt: time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC),
	}
}

func serveAuditActivity(t *testing.T, reader *fakeAuditActivityReader, role, path string) *httptest.ResponseRecorder {
	t.Helper()
	issuer := newTestIssuer(t)
	token, _, err := issuer.Issue(loginTestUserID, tenantOrgA, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewAuditActivityHandler(reader, discardLogger()).Register(mux)
	handler := auth.Middleware(issuer)(auth.RequireRole("admin")(mux))
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestAuditActivityAdminListUsesClaimTenantAndSealedWire(t *testing.T) {
	reader := &fakeAuditActivityReader{items: []storage.AuditActivity{auditActivityAPIItem()}}
	path := "/api/v1/audit-activities?limit=1&before_id=100&target_type=finding&action=finding.status_changed&actor=" +
		strings.ToUpper(loginTestUserID) + "&target_id=" + strings.ToUpper(findingStatusAPIID)
	rec := serveAuditActivity(t, reader, "admin", path)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || reader.calls != 1 ||
		reader.query.OrgID != tenantOrgA || reader.query.Actor != loginTestUserID ||
		reader.query.TargetID != findingStatusAPIID || reader.query.BeforeAuditID != 100 ||
		!strings.Contains(rec.Body.String(), `"next_before_id":"42"`) {
		t.Fatalf("status=%d calls=%d query=%+v body=%s", rec.Code, reader.calls, reader.query, rec.Body.String())
	}
	for _, sealed := range []string{"detail", "ip", "password", "token", "secret"} {
		if strings.Contains(strings.ToLower(rec.Body.String()), sealed) {
			t.Fatalf("wire contains sealed field %q: %s", sealed, rec.Body.String())
		}
	}
}

func TestAuditActivityRBACAndQueryBoundary(t *testing.T) {
	viewer := &fakeAuditActivityReader{items: []storage.AuditActivity{auditActivityAPIItem()}}
	if rec := serveAuditActivity(t, viewer, "viewer", "/api/v1/audit-activities"); rec.Code != http.StatusForbidden || viewer.calls != 0 {
		t.Fatalf("viewer status=%d calls=%d", rec.Code, viewer.calls)
	}
	for _, path := range []string{
		"/api/v1/audit-activities?before_id=01",
		"/api/v1/audit-activities?action=raw.action",
		"/api/v1/audit-activities?action=agent.revoked&target_type=user",
		"/api/v1/audit-activities?actor=root",
		"/api/v1/audit-activities?target_id=bad",
		"/api/v1/audit-activities?limit=1&limit=2",
	} {
		reader := &fakeAuditActivityReader{}
		rec := serveAuditActivity(t, reader, "owner", path)
		if rec.Code != http.StatusBadRequest || reader.calls != 0 {
			t.Fatalf("path=%s status=%d calls=%d body=%s", path, rec.Code, reader.calls, rec.Body.String())
		}
	}
}

func TestAuditActivityRejectsBadStoreSuccess(t *testing.T) {
	bad := auditActivityAPIItem()
	bad.Action = "raw.action"
	reader := &fakeAuditActivityReader{items: []storage.AuditActivity{bad}}
	rec := serveAuditActivity(t, reader, "owner", "/api/v1/audit-activities")
	if rec.Code != http.StatusInternalServerError || reader.calls != 1 || strings.Contains(rec.Body.String(), "raw.action") {
		t.Fatalf("status=%d calls=%d body=%s", rec.Code, reader.calls, rec.Body.String())
	}
}
