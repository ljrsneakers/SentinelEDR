package api

// M4.515a：补齐 M4.514a D-44⑦ 的处理器测试。主机处置状态响应的 event_created_at 只在可选
// 只读接口 HostResponseSourceEventTimeReader 返回可证明的时间时出现；error、panic、畸形时间、
// 零行（ErrNotFound）都只省略该字段，账本状态主响应（含 prepare/approve 已提交的结果）照常
// 2xx，且不回显依赖错误正文。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// m4515aSourceEventStore 为既有主机处置伪 Store 补上来源事件时间只读接口。
type m4515aSourceEventStore struct {
	*fakeHostResponseStore
	at      time.Time
	err     error
	panicV  any
	calls   int
	orgID   string
	server  string
	eventID int64
}

func (s *m4515aSourceEventStore) GetHostResponseSourceEventTime(_ context.Context, orgID, serverID string,
	sourceEventID int64) (time.Time, error) {
	s.calls++
	s.orgID, s.server, s.eventID = orgID, serverID, sourceEventID
	if s.panicV != nil {
		panic(s.panicV)
	}
	return s.at, s.err
}

var _ storage.HostResponseSourceEventTimeReader = (*m4515aSourceEventStore)(nil)

func m4515aHostResponseHandler(t *testing.T, store storage.HostResponseManagementStore, log *slog.Logger) http.Handler {
	t.Helper()
	issuer, err := auth.NewIssuer(bytes.Repeat([]byte("h"), 32), time.Hour, "host-response-test")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := issuer.Issue(accountTestUserID, accountTestOrgID, "admin", 1)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewHostResponsesHandler(store, log).Register(mux)
	guarded := auth.Middleware(issuer)(auth.RequireFullSession(auth.RequireRole("admin")(mux)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		guarded.ServeHTTP(w, r)
	})
}

func m4515aDecodeStatus(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode status body %q: %v", body, err)
	}
	return decoded
}

func TestHostResponseStatusIncludesProvenSourceEventTime(t *testing.T) {
	// 非 UTC 时区输入必须以 UTC、微秒精度原样输出，与事件详情 at 参数精确相等。
	at := time.Date(2026, 10, 13, 17, 0, 0, 123456000, time.FixedZone("UTC+8", 8*3600))
	store := &m4515aSourceEventStore{fakeHostResponseStore: validHostResponseAPIStore(), at: at}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/host-responses/"+hostResponseTestRequest, nil)
	rec := httptest.NewRecorder()
	m4515aHostResponseHandler(t, store, nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	decoded := m4515aDecodeStatus(t, rec.Body.Bytes())
	if decoded["event_created_at"] != "2026-10-13T09:00:00.123456Z" {
		t.Fatalf("event_created_at=%v", decoded["event_created_at"])
	}
	// 富化必须按 claims 的组织与账本冻结的 Server/事件 ID 查询，不得由客户端指定。
	if store.calls != 1 || store.orgID != accountTestOrgID || store.server != hostResponseTestServer ||
		store.eventID != store.view.SourceEventID {
		t.Fatalf("reader calls=%d org=%q server=%q event=%d", store.calls, store.orgID, store.server, store.eventID)
	}
	parsed, err := time.Parse(time.RFC3339Nano, decoded["event_created_at"].(string))
	if err != nil || !parsed.Equal(at) {
		t.Fatalf("event_created_at 往返=%v err=%v", parsed, err)
	}
}

func TestHostResponsePrepareAndApproveCarrySourceEventTime(t *testing.T) {
	at := time.Date(2026, 10, 13, 9, 0, 0, 5000, time.UTC)
	store := &m4515aSourceEventStore{fakeHostResponseStore: validHostResponseAPIStore(), at: at}
	handler := m4515aHostResponseHandler(t, store, nil)
	prepare := httptest.NewRequest(http.MethodPost, "/api/v1/host-responses", strings.NewReader(
		`{"request_id":"`+hostResponseTestRequest+`","event_id":95,"action":"terminate_process","escalate":false,"approval_ttl_seconds":300}`))
	prepare.Header.Set("Content-Type", "application/json")
	prepareRec := httptest.NewRecorder()
	handler.ServeHTTP(prepareRec, prepare)
	approve := httptest.NewRequest(http.MethodPost, "/api/v1/host-responses/"+hostResponseTestRequest+"/approve",
		strings.NewReader(`{"confirm_hostname":"`+hostResponseTestHost+`"}`))
	approve.Header.Set("Content-Type", "application/json")
	approveRec := httptest.NewRecorder()
	handler.ServeHTTP(approveRec, approve)
	for name, rec := range map[string]*httptest.ResponseRecorder{"prepare": prepareRec, "approve": approveRec} {
		want := map[string]int{"prepare": http.StatusCreated, "approve": http.StatusOK}[name]
		if rec.Code != want {
			t.Fatalf("%s status=%d body=%q", name, rec.Code, rec.Body.String())
		}
		if got := m4515aDecodeStatus(t, rec.Body.Bytes())["event_created_at"]; got != "2026-10-13T09:00:00.000005Z" {
			t.Fatalf("%s event_created_at=%v", name, got)
		}
	}
	if store.calls != 2 {
		t.Fatalf("reader calls=%d, want one per status write", store.calls)
	}
}

func TestHostResponseSourceEventTimeFailuresOnlyOmitField(t *testing.T) {
	const secret = "postgres://m4515a-secret@db/body"
	cases := []struct {
		name       string
		at         time.Time
		err        error
		panicV     any
		wantLogged bool
	}{
		{name: "not-found", err: storage.ErrNotFound, wantLogged: false},
		{name: "wrapped-not-found", err: errors.Join(errors.New("ctx"), storage.ErrNotFound), wantLogged: false},
		{name: "store-error", err: errors.New(secret), wantLogged: true},
		{name: "invalid-result", err: storage.ErrInvalidHostResponse, wantLogged: true},
		{name: "panic", panicV: secret, wantLogged: true},
		{name: "zero-time", at: time.Time{}, wantLogged: true},
		{name: "sub-microsecond", at: time.Date(2026, 10, 13, 9, 0, 0, 1, time.UTC), wantLogged: true},
		{name: "not-json-representable", at: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), wantLogged: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &m4515aSourceEventStore{fakeHostResponseStore: validHostResponseAPIStore(),
				at: tc.at, err: tc.err, panicV: tc.panicV}
			var logs bytes.Buffer
			handler := m4515aHostResponseHandler(t, store, slog.New(slog.NewTextHandler(&logs, nil)))
			req := httptest.NewRequest(http.MethodGet, "/api/v1/host-responses/"+hostResponseTestRequest, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%q, want 200 main response", rec.Code, rec.Body.String())
			}
			decoded := m4515aDecodeStatus(t, rec.Body.Bytes())
			if _, present := decoded["event_created_at"]; present {
				t.Fatalf("不可证明的来源时间仍被输出：%v", decoded["event_created_at"])
			}
			if decoded["request_id"] != hostResponseTestRequest || decoded["status"] != storage.HostResponsePrepared {
				t.Fatalf("主响应字段缺失：%v", decoded)
			}
			if strings.Contains(rec.Body.String(), "m4515a") || strings.Contains(logs.String(), "m4515a") {
				t.Fatalf("依赖错误正文被回显：body=%q logs=%q", rec.Body.String(), logs.String())
			}
			logged := strings.Contains(logs.String(), "category=get_host_response")
			if logged != tc.wantLogged {
				t.Fatalf("logged=%v, want %v; logs=%q", logged, tc.wantLogged, logs.String())
			}
		})
	}
}

func TestHostResponseStatusWithoutSourceEventReaderOmitsField(t *testing.T) {
	store := validHostResponseAPIStore()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/host-responses/"+hostResponseTestRequest, nil)
	rec := httptest.NewRecorder()
	m4515aHostResponseHandler(t, store, nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "event_created_at") {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestHostResponseSourceEventTimeNotReadWhenLedgerFails(t *testing.T) {
	store := &m4515aSourceEventStore{fakeHostResponseStore: validHostResponseAPIStore(),
		at: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)}
	store.fakeHostResponseStore.err = storage.ErrNotFound
	req := httptest.NewRequest(http.MethodGet, "/api/v1/host-responses/"+hostResponseTestRequest, nil)
	rec := httptest.NewRecorder()
	m4515aHostResponseHandler(t, store, nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || store.calls != 0 {
		t.Fatalf("status=%d reader calls=%d, want 404 without enrichment", rec.Code, store.calls)
	}
	// 账本成功值本身畸形时同样不读取富化，直接固定 500。
	store = &m4515aSourceEventStore{fakeHostResponseStore: validHostResponseAPIStore(),
		at: time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)}
	store.view.ServerID = "not-a-uuid"
	rec = httptest.NewRecorder()
	m4515aHostResponseHandler(t, store, nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/v1/host-responses/"+hostResponseTestRequest, nil))
	if rec.Code != http.StatusInternalServerError || store.calls != 0 {
		t.Fatalf("status=%d reader calls=%d, want 500 without enrichment", rec.Code, store.calls)
	}
}
