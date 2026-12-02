package api

// 租户作用域(M1.6c)的鉴权集成测试。与各 handler 的单元测试(不带 Authorization 头、
// 天然走 dev 回落分支)不同,这里把请求真实地穿过 auth.Middleware(iss) —— 即生产 guard
// 注入 *Claims 的同一条路径 —— 以证明整链路 token -> claims -> orgScope(r) -> storage 查询:
// JWT 的 `org` 声明会被回灌进查询,实现按租户强隔离;空/畸形 org 在认证中间件前
// 失败关闭，只有完全无 Claims 的开发模式才回落默认 org，单机既有行为不变。
//
// 这些测试刻意不 mock claims,而是签发真 token 并过真中间件,覆盖"签名令牌 -> 解出声明 ->
// 收口 orgScope"的全过程,避免只测 orgScope 内部而漏掉装配环节。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// tenantOrgA 是一个与 storage.DefaultOrgID 不同的组织 id。断言用它(而非默认 org)才能
// 排除"恰好等于默认 org"的假阳性 —— 只有真正采用了 claim 的 org,断言才会通过。
const tenantOrgA = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

// newTestIssuer 用一枚满足 HS256 32 字节下限的密钥构造签发器;失败即 Fatal。auth_test.go
// 也复用它(同包)。
func newTestIssuer(t *testing.T) *auth.Issuer {
	t.Helper()
	iss, err := auth.NewIssuer([]byte("0123456789abcdef0123456789abcdef"), 5*time.Minute, "sedr-test")
	if err != nil {
		t.Fatalf("new issuer: %v", err)
	}
	return iss
}

// serveWithOrg 把 handler 注册到内层 mux,用 auth.Middleware(iss) 包裹(与生产 guard 相同的
// claims 注入路径),再签发一枚 org=orgID 的 viewer token 驱动一次 method+url 请求,返回
// recorder。orgID 必须是规范 UUID；空/畸形 claims 已在 auth.Middleware 前失败关闭。
func serveWithOrg(t *testing.T, iss *auth.Issuer, register func(*http.ServeMux), method, url, orgID string) *httptest.ResponseRecorder {
	t.Helper()
	token, _, err := iss.Issue(loginTestUserID, orgID, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	inner := http.NewServeMux()
	register(inner)
	handler := auth.Middleware(iss)(inner)

	var req *http.Request
	if method == http.MethodPost && url == "/api/v1/reports" {
		req = httptest.NewRequest(method, url, strings.NewReader(withReportRequestID(`{}`)))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, url, nil)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestOrgScope_FindingsListUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fr := &fakeReader{findings: sampleFindings(1)}
	rec := serveWithOrg(t, iss, NewFindingsHandler(fr, discardLogger()).Register,
		http.MethodGet, "/api/v1/findings", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fr.lastQuery.OrgID != tenantOrgA {
		t.Errorf("OrgID = %q, want claim org %q (tenant isolation not applied on findings list)", fr.lastQuery.OrgID, tenantOrgA)
	}
}

func TestFindingsListMeFilterUsesVerifiedClaimUser(t *testing.T) {
	iss := newTestIssuer(t)
	fr := &fakeReader{findings: sampleFindings(1)}
	rec := serveWithOrg(t, iss, NewFindingsHandler(fr, discardLogger()).Register,
		http.MethodGet, "/api/v1/findings?assignee=me", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fr.lastQuery.AssigneeUserID != loginTestUserID || fr.lastQuery.Unassigned {
		t.Errorf("assignee filter = (%q,%v), want verified claim user %q", fr.lastQuery.AssigneeUserID, fr.lastQuery.Unassigned, loginTestUserID)
	}
}

func TestOrgScope_ServersListUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fs := &fakeAssetStore{servers: sampleServers(1)}
	rec := serveWithOrg(t, iss, NewServersHandler(fs, discardLogger()).Register,
		http.MethodGet, "/api/v1/servers", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fs.lastQuery.OrgID != tenantOrgA {
		t.Errorf("OrgID = %q, want claim org %q (tenant isolation not applied on servers list)", fs.lastQuery.OrgID, tenantOrgA)
	}
}

func TestOrgScope_ServerGetUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fs := &fakeAssetStore{server: storage.Server{
		ID: "11111111-1111-4111-8111-111111111111", Hostname: "web01", Status: "online",
		CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
	}}
	rec := serveWithOrg(t, iss, NewServersHandler(fs, discardLogger()).Register,
		http.MethodGet, "/api/v1/servers/11111111-1111-4111-8111-111111111111", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	// get-by-id 路径同样经 orgScope:store 应收到 claim 的 org 作精确读取谓词,
	// 越权访问他组织的 server UUID 会因 org 不匹配而落 404。
	if fs.lastGetOrgID != tenantOrgA {
		t.Errorf("GetServer orgID = %q, want claim org %q (cross-tenant id lookup not scoped)", fs.lastGetOrgID, tenantOrgA)
	}
}

func TestOrgScope_ChainsListUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fr := &fakeChainReader{chains: sampleChains(1)}
	rec := serveWithOrg(t, iss, NewChainsHandler(fr, discardLogger()).Register,
		http.MethodGet, "/api/v1/chains", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fr.lastQuery.OrgID != tenantOrgA {
		t.Errorf("OrgID = %q, want claim org %q (tenant isolation not applied on chains list)", fr.lastQuery.OrgID, tenantOrgA)
	}
}

func TestOrgScope_ChainGetUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fr := &fakeChainReader{detail: storage.ChainDetail{
		Chain: storage.Chain{
			ID: chainAPITestID, ServerID: chainAPITestServerID, Severity: "info", Status: "open",
			CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
		},
		Timeline: []storage.ChainEvent{},
	}}
	rec := serveWithOrg(t, iss, NewChainsHandler(fr, discardLogger()).Register,
		http.MethodGet, "/api/v1/chains/"+chainAPITestID, tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	// get-by-id 路径同样经 orgScope:store 应收到 claim 的 org 作精确读取谓词。
	if fr.lastOrgID != tenantOrgA {
		t.Errorf("GetChain orgID = %q, want claim org %q (cross-tenant id lookup not scoped)", fr.lastOrgID, tenantOrgA)
	}
}

func TestOrgScope_ReportsListUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fake := &fakeReportService{list: []storage.ReportMeta{apiTestReportMeta(apiTestReportID1, "html")}}
	rec := serveWithOrg(t, iss, newPermissiveReportsHandler(fake, discardLogger()).Register,
		http.MethodGet, "/api/v1/reports", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fake.gotQuery.OrgID != tenantOrgA {
		t.Errorf("OrgID = %q, want claim org %q (tenant isolation not applied on reports list)", fake.gotQuery.OrgID, tenantOrgA)
	}
}

func TestOrgScope_ReportCreateUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fake := &fakeReportService{stored: storage.StoredReport{ReportMeta: apiTestReportMeta(apiTestReportID1, "html")}}
	rec := serveWithOrg(t, iss, newPermissiveReportsHandler(fake, discardLogger()).Register,
		http.MethodPost, "/api/v1/reports", tenantOrgA)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body %s)", rec.Code, rec.Body.String())
	}
	// 生成也须落在 claim 的 org:避免越权跨租户汇总报告。
	if fake.gotReq.OrgID != tenantOrgA || fake.gotReq.ActorUserID != loginTestUserID ||
		fake.gotReq.GenerationSource != storage.ReportGenerationManual {
		t.Errorf("GenerateRequest scope/actor/source = %q/%q/%q, want %q/%q/manual",
			fake.gotReq.OrgID, fake.gotReq.ActorUserID, fake.gotReq.GenerationSource,
			tenantOrgA, loginTestUserID)
	}
}

func TestOrgScope_ReportGetUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fake := &fakeReportService{stored: storage.StoredReport{ReportMeta: apiTestReportMeta(apiTestReportID1, "html"), Content: "<html></html>"}}
	rec := serveWithOrg(t, iss, newPermissiveReportsHandler(fake, discardLogger()).Register,
		http.MethodGet, "/api/v1/reports/"+apiTestReportID1, tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fake.gotOrgID != tenantOrgA {
		t.Errorf("Get orgID = %q, want claim org %q (cross-tenant report id lookup not scoped)", fake.gotOrgID, tenantOrgA)
	}
}

// TestOrgScope_ReportRawUsesClaimOrg 锁定 GET /api/v1/reports/{id}/raw:raw 是独立于 get 的
// 第二个 orgScope(r) 调用点(reports.go:266),直出报告正文。若此处退化为硬编码默认 org,将
// 越权直出他组织报告全文,故与 get 一样必须经中间件断言隔离。
func TestOrgScope_ReportRawUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fake := &fakeReportService{stored: storage.StoredReport{ReportMeta: apiTestReportMeta(apiTestReportID1, "html"), Content: "<html></html>"}}
	rec := serveWithOrg(t, iss, newPermissiveReportsHandler(fake, discardLogger()).Register,
		http.MethodGet, "/api/v1/reports/"+apiTestReportID1+"/raw", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fake.gotOrgID != tenantOrgA {
		t.Errorf("Get orgID = %q, want claim org %q (cross-tenant report raw lookup not scoped)", fake.gotOrgID, tenantOrgA)
	}
}

func TestOrgScope_RecordingsListUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fake := &fakeRecordingStore{list: []storage.RecordingMeta{validRecordingMetaForAPI(apiRecordingID, 0)}}
	rec := serveWithOrg(t, iss, NewRecordingsHandler(fake, discardLogger()).Register,
		http.MethodGet, "/api/v1/recordings", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fake.gotQuery.OrgID != tenantOrgA {
		t.Errorf("OrgID = %q, want claim org %q (tenant isolation not applied on recordings list)", fake.gotQuery.OrgID, tenantOrgA)
	}
}

func TestOrgScope_RecordingGetUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fake := &fakeRecordingStore{stored: storage.StoredRecording{RecordingMeta: validRecordingMetaForAPI(apiRecordingID, 0)}}
	rec := serveWithOrg(t, iss, NewRecordingsHandler(fake, discardLogger()).Register,
		http.MethodGet, "/api/v1/recordings/"+apiRecordingID, tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fake.gotOrgID != tenantOrgA {
		t.Errorf("Get orgID = %q, want claim org %q (cross-tenant recording id lookup not scoped)", fake.gotOrgID, tenantOrgA)
	}
}

// TestOrgScope_RecordingReplayUsesClaimOrg 锁定 GET /api/v1/recordings/{id}/replay:replay 是独立于
// get 的第二个 orgScope(r) 调用点(recordings.go:147),直出会话时间线。若此处退化为硬编码默认 org,
// 将越权直出他组织会话录像回放,故与 get 一样必须经中间件断言隔离。
func TestOrgScope_RecordingReplayUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	fake := &fakeRecordingStore{stored: storage.StoredRecording{RecordingMeta: validRecordingMetaForAPI(apiRecordingID, 0)}}
	rec := serveWithOrg(t, iss, NewRecordingsHandler(fake, discardLogger()).Register,
		http.MethodGet, "/api/v1/recordings/"+apiRecordingID+"/replay", tenantOrgA)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if fake.gotOrgID != tenantOrgA {
		t.Errorf("Get orgID = %q, want claim org %q (cross-tenant recording replay lookup not scoped)", fake.gotOrgID, tenantOrgA)
	}
}

// TestOrgScope_DevModeNoClaimUsesDefaultOrg 明确锁定"无鉴权(dev/单机)模式":请求不过
// Middleware、context 无 Claims,orgScope 必须回落默认 org,保证既有单机拉起行为不变。
func TestOrgScope_DevModeNoClaimUsesDefaultOrg(t *testing.T) {
	fr := &fakeReader{findings: sampleFindings(1)}
	rec := do(t, newMux(fr), "/api/v1/findings") // do 不带 Authorization 头

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if fr.lastQuery.OrgID != storage.DefaultOrgID {
		t.Errorf("OrgID = %q, want default org %q in no-auth mode", fr.lastQuery.OrgID, storage.DefaultOrgID)
	}
}
