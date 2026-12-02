package api

// CommandsHandler 的 HTTP 层测试。用一个记账式 fakeCommandStore 断言手动封禁/解封端点的
// 校验与入队编排:合法可路由 IP + 合法 action 才入队;非法 JSON/缺 agent_id/非法 action/
// 非法 IP/block 针对保留地址/负 ttl 都在触达存储前短路成 400(store 绝不被调用);dedup
// (空 id)=> 200 duplicate;入队出错 => 500。另有一组鉴权集成测试:经真中间件 +
// RequireRole(analyst) 证明 viewer 被 403、analyst 放行且入队 org 取自 claim。
//
// 复用 findings_test.go 的 discardLogger 与 tenant_test.go 的 newTestIssuer/tenantOrgA(同包)。
// 与 responder_test.go 同约定:"应入队"的样本用真正可路由的公网 IP(45.9.148.99),保留段
// (10.0.0.5 私网 / 203.0.113.5 TEST-NET-3 / 127.0.0.1 环回)用于验证 block 的拒绝守卫。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/storage"
)

// routableIP 是一个真正可路由的公网占位地址(不落入任何保留段),用作 block_ip 的
// "应入队"样本。与 responder / threatintel 测试保持同一占位,避免被 ClassifyReserved 拒绝。
const routableIP = "45.9.148.99"

const (
	commandAgentID      = "11111111-1111-1111-1111-111111111111"
	otherCommandAgentID = "22222222-2222-2222-2222-222222222222"
	commandID           = "33333333-3333-3333-3333-333333333333"
	otherCommandID      = "44444444-4444-4444-4444-444444444444"
)

// fakeCommandStore 是 storage.CommandStore 的记账伪实现:把每次 EnqueueCommand 的入参
// 追加进 enq 供断言,并按 retID/retErr 返回可控结果。其余方法为无操作桩。
type fakeCommandStore struct {
	enq        []storage.CommandRow
	retID      string
	retErr     error
	panicValue any
	calls      int
}

type commandBodyReadSpy struct {
	reads int
}

func (s *commandBodyReadSpy) Read([]byte) (int, error) {
	s.reads++
	return 0, errors.New("command body must not be read")
}

func (f *fakeCommandStore) EnqueueCommand(_ context.Context, cmd storage.CommandRow) (string, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.enq = append(f.enq, cmd)
	return f.retID, f.retErr
}

func (f *fakeCommandStore) PendingCommands(_ context.Context, _ string, _ int) ([]storage.Command, error) {
	return nil, nil
}

func (f *fakeCommandStore) AckCommand(_ context.Context, _ string, _ storage.CommandResult) error {
	return nil
}

// newCommandsMux 构造被测的已挂路由 mux(复用共享的 discardLogger 保持测试输出干净)。
func newCommandsMux(store storage.CommandStore) *http.ServeMux {
	h := NewCommandsHandler(store, discardLogger())
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

// fakeCommandReader 是 storage.CommandReader 的记账伪实现:捕获收到的 CommandQuery 供断言,
// 并按 rows/retErr 返回可控结果。用于命令历史列表端点(GET)的测试。
type fakeCommandReader struct {
	rows       []storage.CommandView
	retErr     error
	panicValue any
	calls      int

	lastQuery storage.CommandQuery
	called    bool
}

func (f *fakeCommandReader) ListCommands(_ context.Context, q storage.CommandQuery) ([]storage.CommandView, error) {
	f.calls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.called = true
	f.lastQuery = q
	if f.retErr != nil {
		return nil, f.retErr
	}
	return f.rows, nil
}

// newCommandsReadMux 构造只挂了 GET 读路由的被测 mux(注入 fakeCommandReader)。
func newCommandsReadMux(reader storage.CommandReader) *http.ServeMux {
	h := NewCommandsHandler(&fakeCommandStore{}, discardLogger()).WithReader(reader)
	mux := http.NewServeMux()
	h.RegisterRead(mux)
	return mux
}

// commandsEnvelope 镜像 commandListResponse,用于在测试里解码列表响应。
type commandsEnvelope struct {
	Items        []storage.CommandView `json:"items"`
	Count        int                   `json:"count"`
	Limit        int                   `json:"limit"`
	Offset       int                   `json:"offset"`
	NextBefore   string                `json:"next_before"`
	NextBeforeID string                `json:"next_before_id"`
}

// doPostJSON 驱动一次带 JSON body 的 POST(不同于 reports_test.go 的 doPost —— 后者走 query、
// 无 body),返回 recorder。
func doPostJSON(mux *http.ServeMux, url, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestEnqueueCommandRequiresUniqueJSONContentTypeBeforeBody(t *testing.T) {
	const body = `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","ttl_sec":60}`
	tests := []struct {
		name   string
		values []string
		want   int
	}{
		{name: "missing", want: http.StatusUnsupportedMediaType},
		{name: "empty", values: []string{""}, want: http.StatusUnsupportedMediaType},
		{name: "text plain", values: []string{"text/plain; secret=command-media-sentinel"}, want: http.StatusUnsupportedMediaType},
		{name: "form", values: []string{"application/x-www-form-urlencoded"}, want: http.StatusUnsupportedMediaType},
		{name: "vendor json", values: []string{"application/problem+json"}, want: http.StatusUnsupportedMediaType},
		{name: "wrong charset", values: []string{"application/json; charset=iso-8859-1"}, want: http.StatusUnsupportedMediaType},
		{name: "unknown parameter", values: []string{"application/json; profile=test"}, want: http.StatusUnsupportedMediaType},
		{name: "comma combined", values: []string{"application/json, text/plain"}, want: http.StatusUnsupportedMediaType},
		{name: "duplicate same", values: []string{"application/json", "application/json"}, want: http.StatusUnsupportedMediaType},
		{name: "duplicate mixed", values: []string{"text/plain", "application/json"}, want: http.StatusUnsupportedMediaType},
		{name: "json", values: []string{"application/json"}, want: http.StatusCreated},
		{name: "case insensitive", values: []string{"Application/JSON"}, want: http.StatusCreated},
		{name: "utf8 charset", values: []string{"application/json; charset=UTF-8"}, want: http.StatusCreated},
		{name: "quoted utf8 charset", values: []string{`application/json; charset="utf-8"`}, want: http.StatusCreated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeCommandStore{retID: commandID}
			var logs bytes.Buffer
			h := NewCommandsHandler(store, slog.New(slog.NewTextHandler(&logs, nil)))
			mux := http.NewServeMux()
			h.Register(mux)

			spy := &commandBodyReadSpy{}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/commands", spy)
			if tt.want == http.StatusCreated {
				req = httptest.NewRequest(http.MethodPost, "/api/v1/commands", strings.NewReader(body))
			}
			for _, value := range tt.values {
				req.Header.Add("Content-Type", value)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != tt.want {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tt.want, rec.Body.String())
			}
			wantCalls := 0
			if tt.want == http.StatusCreated {
				wantCalls = 1
			}
			if store.calls != wantCalls {
				t.Fatalf("store calls=%d want=%d", store.calls, wantCalls)
			}
			if tt.want == http.StatusUnsupportedMediaType {
				if spy.reads != 0 {
					t.Fatalf("body reads=%d want=0", spy.reads)
				}
				if rec.Body.String() != "{\"error\":\"content type must be application/json\"}\n" {
					t.Fatalf("unexpected 415 body %q", rec.Body.String())
				}
				if logs.Len() != 0 || strings.Contains(rec.Body.String(), "command-media-sentinel") {
					t.Fatalf("rejected media type reached audit or response: logs=%q body=%q", logs.String(), rec.Body.String())
				}
			}
		})
	}
}

func TestEnqueueCommandRecoversAfterRejectedContentType(t *testing.T) {
	store := &fakeCommandStore{retID: commandID}
	mux := newCommandsMux(store)
	rejected := httptest.NewRequest(http.MethodPost, "/api/v1/commands", strings.NewReader("command-media-sentinel"))
	rejected.Header.Set("Content-Type", "text/plain")
	rejectedRec := httptest.NewRecorder()
	mux.ServeHTTP(rejectedRec, rejected)
	if rejectedRec.Code != http.StatusUnsupportedMediaType || store.calls != 0 {
		t.Fatalf("rejected status/calls=%d/%d", rejectedRec.Code, store.calls)
	}

	body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","ttl_sec":60}`
	healthy := doPostJSON(mux, "/api/v1/commands", body)
	if healthy.Code != http.StatusCreated || store.calls != 1 {
		t.Fatalf("healthy status/calls=%d/%d body=%s", healthy.Code, store.calls, healthy.Body.String())
	}
}

// TestEnqueueCommand_BlockSuccess:合法 block_ip + 可路由 IP => 201 status=queued,
// 且 store 收到字段完整、OrgID=DefaultOrgID(无鉴权回落)的 CommandRow。
func TestEnqueueCommand_BlockSuccess(t *testing.T) {
	store := &fakeCommandStore{retID: commandID}
	body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"manual block","ttl_sec":3600}`
	rec := doPostJSON(newCommandsMux(store), "/api/v1/commands", body)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var got commandEnqueueResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got.Status != "queued" || got.ID != commandID {
		t.Fatalf("resp = %+v, want status=queued id=%s", got, commandID)
	}
	if got.AgentID != commandAgentID || got.Action != storage.CmdBlockIP || got.IP != routableIP {
		t.Fatalf("resp echo = %+v", got)
	}
	if len(store.enq) != 1 {
		t.Fatalf("enqueued %d rows, want 1", len(store.enq))
	}
	row := store.enq[0]
	if row.OrgID != storage.DefaultOrgID {
		t.Errorf("OrgID = %q, want default %q", row.OrgID, storage.DefaultOrgID)
	}
	if row.AgentID != commandAgentID || row.Action != storage.CmdBlockIP || row.IP != routableIP {
		t.Errorf("row = %+v, want %s/block_ip/%s", row, commandAgentID, routableIP)
	}
	if row.Reason != "manual block" || row.TTLSec != 3600 {
		t.Errorf("row reason/ttl = %q/%d, want 'manual block'/3600", row.Reason, row.TTLSec)
	}
	if row.SourceFinding != "" {
		t.Errorf("SourceFinding = %q, want empty (manual actions carry no finding link)", row.SourceFinding)
	}
}

// TestEnqueueCommand_UnblockAllowsReserved:unblock_ip 的撤销方向不施加保留地址守卫 ——
// 即便目标是 RFC1918 私网(10.0.0.5),也应正常入队(在 agent 侧是无害幂等 no-op)。
// 这条与 block 的保留拒绝形成对照,锁定"拒绝仅施于 block_ip"的设计。
func TestEnqueueCommand_UnblockAllowsReserved(t *testing.T) {
	store := &fakeCommandStore{retID: otherCommandID}
	body := `{"agent_id":"` + commandAgentID + `","action":"unblock_ip","ip":"10.0.0.5"}`
	rec := doPostJSON(newCommandsMux(store), "/api/v1/commands", body)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	if len(store.enq) != 1 || store.enq[0].Action != storage.CmdUnblockIP {
		t.Fatalf("enq = %+v, want one unblock_ip row", store.enq)
	}
}

// TestEnqueueCommand_Dedup:store 返回 ("",nil)(等价命令已在队列)=> 200 status=duplicate,
// id 为空。
func TestEnqueueCommand_Dedup(t *testing.T) {
	store := &fakeCommandStore{retID: ""} // 幂等去重
	body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
	rec := doPostJSON(newCommandsMux(store), "/api/v1/commands", body)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var got commandEnqueueResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got.Status != "duplicate" || got.ID != "" {
		t.Fatalf("resp = %+v, want status=duplicate empty id", got)
	}
}

// TestEnqueueCommand_BadRequests:非法输入一律 400,且校验失败时绝不触达 store。
// 覆盖非法 JSON、缺 agent_id、非法 action、非法 IP、block 针对保留地址(私网/TEST-NET/环回)、
// 负 ttl。
func TestEnqueueCommand_BadRequests(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"invalid json", `{not json`},
		{"null body", `null`},
		{"unknown field", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","surprise":true}`},
		{"trailing document", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"} {}`},
		{"invalid utf8", string([]byte(`{"agent_id":"`+commandAgentID+`","action":"block_ip","ip":"`+routableIP+`","reason":"`)) + string([]byte{0xff}) + `"}`},
		{"missing agent_id", `{"action":"block_ip","ip":"` + routableIP + `"}`},
		{"blank agent_id", `{"agent_id":"  ","action":"block_ip","ip":"` + routableIP + `"}`},
		{"invalid agent_id", `{"agent_id":"not-a-uuid","action":"block_ip","ip":"` + routableIP + `"}`},
		{"invalid action", `{"agent_id":"` + commandAgentID + `","action":"reboot","ip":"` + routableIP + `"}`},
		{"empty action", `{"agent_id":"` + commandAgentID + `","action":"","ip":"` + routableIP + `"}`},
		{"invalid ip", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"999.999.0.1"}`},
		{"empty ip", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":""}`},
		{"block private", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"10.0.0.5"}`},
		{"block test-net", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"203.0.113.5"}`},
		{"block loopback", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"127.0.0.1"}`},
		{"negative ttl", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","ttl_sec":-1}`},
		{"ttl int overflow", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","ttl_sec":2147483648}`},
		{"reason nul", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"bad\u0000reason"}`},
		{"reason cr", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"bad\rreason"}`},
		{"reason lf", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"bad\nreason"}`},
		{"reason tab", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"bad\treason"}`},
		{"reason backspace", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"bad\breason"}`},
		{"reason form feed", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"bad\freason"}`},
		{"reason unicode control", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"bad\u0085reason"}`},
		{"oversized body", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"` + strings.Repeat("r", maxCommandEnqueueBodyBytes) + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeCommandStore{retID: "should-not-be-used"}
			rec := doPostJSON(newCommandsMux(store), "/api/v1/commands", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			if store.calls != 0 || len(store.enq) != 0 {
				t.Fatalf("store.EnqueueCommand called on 400 (calls=%d enq=%+v)", store.calls, store.enq)
			}
			if strings.Contains(rec.Body.String(), "secret-sentinel") {
				t.Fatalf("request value leaked in error body: %s", rec.Body.String())
			}
		})
	}
}

func TestEnqueueCommandRejectsDuplicateJSONKeysWithoutSideEffects(t *testing.T) {
	const sentinel = "duplicate-command-secret-sentinel"
	tests := []struct {
		name string
		body string
	}{
		{"same action", `{"agent_id":"` + commandAgentID + `","action":"block_ip","action":"block_ip","ip":"` + routableIP + `"}`},
		{"opposite action", `{"agent_id":"` + commandAgentID + `","action":"block_ip","action":"unblock_ip","ip":"` + routableIP + `"}`},
		{"escaped action", `{"agent_id":"` + commandAgentID + `","action":"block_ip","acti\u006fn":"unblock_ip","ip":"` + routableIP + `"}`},
		{"different agent", `{"agent_id":"` + commandAgentID + `","agent_id":"` + otherCommandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`},
		{"escaped agent", `{"agent_id":"` + commandAgentID + `","agent_\u0069d":"` + otherCommandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`},
		{"different ip", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","ip":"45.9.148.100"}`},
		{"different ttl", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","ttl_sec":0,"ttl_sec":2147483647}`},
		{"different reason", `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `","reason":"` + sentinel + `","reason":"public"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			store := &fakeCommandStore{retID: commandID}
			handler := NewCommandsHandler(store, slog.New(slog.NewTextHandler(&logs, nil)))
			mux := http.NewServeMux()
			handler.Register(mux)

			rec := doPostJSON(mux, "/api/v1/commands", tt.body)
			if rec.Code != http.StatusBadRequest || rec.Body.String() != "{\"error\":\"invalid JSON body\"}\n" {
				t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
			}
			if store.calls != 0 || len(store.enq) != 0 {
				t.Fatalf("store side effect calls=%d enq=%+v", store.calls, store.enq)
			}
			if strings.Contains(logs.String(), sentinel) || strings.Contains(logs.String(), "manual command") {
				t.Fatalf("audit side effect/log leak: %q", logs.String())
			}

			healthy := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
			rec = doPostJSON(mux, "/api/v1/commands", healthy)
			if rec.Code != http.StatusCreated || store.calls != 1 {
				t.Fatalf("healthy status=%d calls=%d body=%s", rec.Code, store.calls, rec.Body.String())
			}
		})
	}
}

func TestEnqueueCommandNormalizesIdentityIPAndAcceptsMaxTTL(t *testing.T) {
	store := &fakeCommandStore{retID: commandID}
	body := `{"agent_id":"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA","action":"unblock_ip",` +
		`"ip":"2001:4860:4860:0:0:0:0:8888","ttl_sec":2147483647}`
	rec := doPostJSON(newCommandsMux(store), "/api/v1/commands", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(store.enq) != 1 {
		t.Fatalf("enqueue calls=%d", len(store.enq))
	}
	got := store.enq[0]
	if got.AgentID != "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" ||
		got.IP != "2001:4860:4860::8888" || got.TTLSec != 2147483647 {
		t.Fatalf("normalized row=%+v", got)
	}
	var response commandEnqueueResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.AgentID != got.AgentID || response.IP != got.IP {
		t.Fatalf("response=%+v row=%+v", response, got)
	}
}

func TestEnqueueCommandRejectsInvalidStoreIDWithoutLoggingIt(t *testing.T) {
	ids := []string{
		"secret-command-id-sentinel",
		strings.Repeat("x", maxCommandEnqueueJSONBytes+1),
		"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
	}
	for _, id := range ids {
		t.Run(fmt.Sprintf("length_%d", len(id)), func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			store := &fakeCommandStore{retID: id}
			body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
			rec := doPostJSON(func() *http.ServeMux {
				h := NewCommandsHandler(store, logger)
				mux := http.NewServeMux()
				h.Register(mux)
				return mux
			}(), "/api/v1/commands", body)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), id) || strings.Contains(logs.String(), id) {
				t.Fatalf("store success leaked: logs=%q body=%q", logs.String(), rec.Body.String())
			}
		})
	}
}

func TestEnqueueCommandAuditLoggerPanicDoesNotChangeCompletion(t *testing.T) {
	store := &fakeCommandStore{retID: commandID}
	h := NewCommandsHandler(store, slog.New(panickingSlogHandler{}))
	mux := http.NewServeMux()
	h.Register(mux)
	body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
	rec := doPostJSON(mux, "/api/v1/commands", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(store.enq) != 1 {
		t.Fatalf("enqueue calls=%d", len(store.enq))
	}
}

func TestCommandEnqueueJSONBufferExactAndOverflow(t *testing.T) {
	var exact commandEnqueueJSONBuffer
	if n, err := exact.Write(make([]byte, maxCommandEnqueueJSONBytes)); err != nil || n != maxCommandEnqueueJSONBytes {
		t.Fatalf("exact write n=%d err=%v", n, err)
	}
	if n, err := exact.Write([]byte{'x'}); !errors.Is(err, errCommandEnqueueResponseTooLarge) || n != 0 {
		t.Fatalf("overflow write n=%d err=%v", n, err)
	}
}

func TestValidCommandReasonBoundaries(t *testing.T) {
	if !validCommandReason(strings.Repeat("r", storage.MaxCommandReasonBytes)) {
		t.Fatal("exact maximum reason rejected")
	}
	invalid := []string{
		strings.Repeat("r", storage.MaxCommandReasonBytes+1),
		string([]byte{0xff}),
		"bad\x00reason",
		"bad\rreason",
		"bad\nreason",
		"bad\treason",
		"bad\breason",
		"bad\freason",
		"bad\u0085reason",
	}
	for _, value := range invalid {
		if validCommandReason(value) {
			t.Fatalf("invalid reason accepted: length=%d", len(value))
		}
	}
}

// TestEnqueueCommand_StoreError:store 返回错误 => 500。
func TestEnqueueCommand_StoreError(t *testing.T) {
	store := &fakeCommandStore{retErr: context.DeadlineExceeded}
	body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
	rec := doPostJSON(newCommandsMux(store), "/api/v1/commands", body)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
}

// TestEnqueueCommand_CrossTenantAgentIsNotFound:存储层发现 agent 不属于调用者 org 时
// 返回 ErrNotFound;HTTP 层映射为租户内 404,不把跨租户目标误报成 500 或 duplicate。
func TestEnqueueCommand_CrossTenantAgentIsNotFound(t *testing.T) {
	store := &fakeCommandStore{retErr: storage.ErrNotFound}
	body := `{"agent_id":"` + otherCommandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
	rec := doPostJSON(newCommandsMux(store), "/api/v1/commands", body)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
}

// serveCommandWithRole 复刻 cmd/api/main.go 的鉴权装配:auth.Middleware(iss) 外、
// RequireRole(analyst) 内,包裹 CommandsHandler。签发一枚指定 role/org 的 token 驱动一次
// POST,返回 recorder。用于证明 analyst 门禁与 org 收口在整链路上生效。
func serveCommandWithRole(t *testing.T, iss *auth.Issuer, store storage.CommandStore, role, orgID, body string) *httptest.ResponseRecorder {
	t.Helper()
	token, _, err := iss.Issue(loginTestUserID, orgID, role, 1)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	inner := http.NewServeMux()
	NewCommandsHandler(store, discardLogger()).Register(inner)
	handler := auth.Middleware(iss)(auth.RequireRole(string(auth.RoleAnalyst))(inner))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/commands", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// TestEnqueueCommand_ViewerForbidden:viewer 角色被 analyst 门禁挡下 => 403,且 store 未被调用
// (授权在业务逻辑之前短路)。
func TestEnqueueCommand_ViewerForbidden(t *testing.T) {
	iss := newTestIssuer(t)
	store := &fakeCommandStore{retID: commandID}
	body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
	rec := serveCommandWithRole(t, iss, store, string(auth.RoleViewer), tenantOrgA, body)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", rec.Code, rec.Body.String())
	}
	if len(store.enq) != 0 {
		t.Fatalf("store called despite 403 (enq=%+v)", store.enq)
	}
}

// TestEnqueueCommand_AnalystAllowedUsesClaimOrg:analyst 放行 => 201,且入队 OrgID 取自
// claim 的 org(而非硬编码默认 org),证明租户收口在写侧同样生效。
func TestEnqueueCommand_AnalystAllowedUsesClaimOrg(t *testing.T) {
	iss := newTestIssuer(t)
	store := &fakeCommandStore{retID: commandID}
	body := `{"agent_id":"` + commandAgentID + `","action":"block_ip","ip":"` + routableIP + `"}`
	rec := serveCommandWithRole(t, iss, store, string(auth.RoleAnalyst), tenantOrgA, body)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	if len(store.enq) != 1 {
		t.Fatalf("enqueued %d rows, want 1", len(store.enq))
	}
	if store.enq[0].OrgID != tenantOrgA {
		t.Errorf("OrgID = %q, want claim org %q", store.enq[0].OrgID, tenantOrgA)
	}
	if store.enq[0].ActorUserID != loginTestUserID {
		t.Errorf("ActorUserID = %q, want claim user %q", store.enq[0].ActorUserID, loginTestUserID)
	}
}

// TestEnqueueCommand_AdminAllowed:高于门禁的 admin 角色同样放行(AtLeast 全序语义)。
func TestEnqueueCommand_AdminAllowed(t *testing.T) {
	iss := newTestIssuer(t)
	store := &fakeCommandStore{retID: commandID}
	body := `{"agent_id":"` + commandAgentID + `","action":"unblock_ip","ip":"` + routableIP + `"}`
	rec := serveCommandWithRole(t, iss, store, string(auth.RoleAdmin), tenantOrgA, body)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
}

// sampleCommands 造 n 条命令历史投影(字段够断言即可)。
func sampleCommands(n int) []storage.CommandView {
	out := make([]storage.CommandView, n)
	created := time.Date(2026, 8, 17, 10, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		out[i] = storage.CommandView{
			ID:        fmt.Sprintf("%08x-1111-1111-1111-111111111111", i+1),
			AgentID:   commandAgentID,
			Action:    storage.CmdBlockIP,
			IP:        routableIP,
			Status:    storage.CmdPending,
			TTLSec:    3600,
			CreatedAt: created.Add(-time.Duration(i) * time.Second),
		}
	}
	return out
}

// TestListCommands_HappyPath:合法 GET => 200 + 信封 {items,count,limit,offset};
// 空过滤时 limit 回显默认值、offset=0,OrgID 回落默认 org(无鉴权)。
func TestListCommands_HappyPath(t *testing.T) {
	reader := &fakeCommandReader{rows: sampleCommands(2)}
	rec := do(t, newCommandsReadMux(reader), "/api/v1/commands")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var resp commandsEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Count != 2 || len(resp.Items) != 2 {
		t.Errorf("count = %d, len(items) = %d, want 2/2", resp.Count, len(resp.Items))
	}
	if resp.Limit != storage.DefaultCommandLimit {
		t.Errorf("limit = %d, want default %d", resp.Limit, storage.DefaultCommandLimit)
	}
	if resp.Offset != 0 {
		t.Errorf("offset = %d, want 0", resp.Offset)
	}
	if reader.lastQuery.OrgID != storage.DefaultOrgID {
		t.Errorf("OrgID = %q, want %q", reader.lastQuery.OrgID, storage.DefaultOrgID)
	}
}

// TestListCommands_FiltersForwarded:agent_id 在 Store 前冻结，action/status/limit/offset
// 按既有语义传给 reader 的 CommandQuery(action/status 为 any-of 切片)。
func TestListCommands_FiltersForwarded(t *testing.T) {
	reader := &fakeCommandReader{rows: sampleCommands(1)}
	rec := do(t, newCommandsReadMux(reader),
		"/api/v1/commands?agent_id="+commandAgentID+"&action=block_ip,unblock_ip&status=pending&status=acked&limit=17&offset=5")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	q := reader.lastQuery
	if q.AgentID != commandAgentID {
		t.Errorf("AgentID = %q, want %s", q.AgentID, commandAgentID)
	}
	if !reflect.DeepEqual(q.Action, []string{"block_ip", "unblock_ip"}) {
		t.Errorf("Action = %#v, want [block_ip unblock_ip]", q.Action)
	}
	if !reflect.DeepEqual(q.Status, []string{"pending", "acked"}) {
		t.Errorf("Status = %#v, want [pending acked]", q.Status)
	}
	if q.Limit != 17 {
		t.Errorf("Limit = %d, want raw 17 passthrough", q.Limit)
	}
	if q.Offset != 5 {
		t.Errorf("Offset = %d, want 5", q.Offset)
	}
}

// TestListCommands_EmptyResultIsArrayNotNull:reader 返回 nil 时 items 序列化成 [] 而非 null。
func TestListCommands_EmptyResultIsArrayNotNull(t *testing.T) {
	reader := &fakeCommandReader{rows: nil}
	rec := do(t, newCommandsReadMux(reader), "/api/v1/commands")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got := string(raw["items"]); got != "[]" {
		t.Errorf("items = %s, want []", got)
	}
}

// TestListCommands_LimitClamped:超过上限的 limit 在信封里回显被夹到 MaxCommandLimit,
// 但透传给 reader 的仍是原始值(夹取只作用于回显,与 servers 一致)。
func TestListCommands_LimitClamped(t *testing.T) {
	reader := &fakeCommandReader{rows: sampleCommands(1)}
	rec := do(t, newCommandsReadMux(reader), "/api/v1/commands?limit=9999")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var resp commandsEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Limit != storage.MaxCommandLimit {
		t.Errorf("limit = %d, want clamped %d", resp.Limit, storage.MaxCommandLimit)
	}
	if reader.lastQuery.Limit != 9999 {
		t.Errorf("forwarded Limit = %d, want raw 9999 passthrough", reader.lastQuery.Limit)
	}
}

// TestListCommands_NegativeOffsetZeroed:负 offset 被归零后再透传给 reader。
func TestListCommands_NegativeOffsetZeroed(t *testing.T) {
	reader := &fakeCommandReader{rows: sampleCommands(1)}
	rec := do(t, newCommandsReadMux(reader), "/api/v1/commands?offset=-5")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if reader.lastQuery.Offset != 0 {
		t.Errorf("Offset = %d, want 0 (negative zeroed)", reader.lastQuery.Offset)
	}
}

// TestListCommands_BadRequests:非法 action/status/limit/offset 一律 400,且 reader 不被调用。
func TestListCommands_BadRequests(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{"invalid action", "/api/v1/commands?action=reboot"},
		{"invalid action within csv", "/api/v1/commands?action=block_ip,reboot"},
		{"invalid status", "/api/v1/commands?status=bogus"},
		{"invalid limit", "/api/v1/commands?limit=abc"},
		{"invalid offset", "/api/v1/commands?offset=xyz"},
		{"before alone", "/api/v1/commands?before=2026-08-17T10:00:00Z"},
		{"before id alone", "/api/v1/commands?before_id=" + commandID},
		{"invalid before", "/api/v1/commands?before=not-time&before_id=" + commandID},
		{"invalid before id", "/api/v1/commands?before=2026-08-17T10:00:00Z&before_id=bad"},
		{"cursor with offset", "/api/v1/commands?before=2026-08-17T10:00:00Z&before_id=" + commandID + "&offset=0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := &fakeCommandReader{rows: sampleCommands(1)}
			rec := do(t, newCommandsReadMux(reader), tt.url)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if reader.called {
				t.Error("reader should not be called on a validation failure")
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode error body: %v", err)
			}
			if body["error"] == "" {
				t.Errorf("expected non-empty error message, got %v", body)
			}
		})
	}
}

func TestListCommandsCompositeCursorAndResponsePair(t *testing.T) {
	rows := sampleCommands(2)
	reader := &fakeCommandReader{rows: rows}
	rec := do(t, newCommandsReadMux(reader), "/api/v1/commands?limit=2")
	if rec.Code != http.StatusOK {
		t.Fatalf("first status=%d body=%s", rec.Code, rec.Body.String())
	}
	var first commandsEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	wantTime := rows[1].CreatedAt.UTC().Format(time.RFC3339Nano)
	if first.NextBefore != wantTime || first.NextBeforeID != rows[1].ID {
		t.Fatalf("cursor=%q/%q want=%q/%q", first.NextBefore, first.NextBeforeID, wantTime, rows[1].ID)
	}

	reader.rows = sampleCommands(1)
	rec = do(t, newCommandsReadMux(reader), "/api/v1/commands?limit=2&before="+wantTime+
		"&before_id="+strings.ToUpper(rows[1].ID))
	if rec.Code != http.StatusOK {
		t.Fatalf("cursor status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !reader.lastQuery.Before.Equal(rows[1].CreatedAt) || reader.lastQuery.BeforeID != rows[1].ID || reader.lastQuery.Offset != 0 {
		t.Fatalf("query cursor=%v/%q offset=%d", reader.lastQuery.Before, reader.lastQuery.BeforeID, reader.lastQuery.Offset)
	}
	var short commandsEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &short); err != nil {
		t.Fatal(err)
	}
	if short.NextBefore != "" || short.NextBeforeID != "" {
		t.Fatalf("short page advertised cursor=%q/%q", short.NextBefore, short.NextBeforeID)
	}
}

// TestListCommands_StoreError:reader 返回错误 => 500。
func TestListCommands_StoreError(t *testing.T) {
	reader := &fakeCommandReader{retErr: context.DeadlineExceeded}
	rec := do(t, newCommandsReadMux(reader), "/api/v1/commands")

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
}

func TestListCommandsRejectsInvalidOrOversizedSuccessWithoutPartialOK(t *testing.T) {
	tests := []struct {
		name string
		rows []storage.CommandView
	}{
		{"bad later row", func() []storage.CommandView {
			rows := sampleCommands(2)
			rows[1].Reason = "secret-sentinel\x00"
			return rows
		}()},
		{"too many rows", sampleCommands(storage.MaxCommandLimit + 1)},
		{"same timestamp ascending id", func() []storage.CommandView {
			rows := sampleCommands(2)
			rows[1].CreatedAt = rows[0].CreatedAt
			return rows
		}()},
		{"duplicate id", func() []storage.CommandView {
			rows := sampleCommands(2)
			rows[1].ID = rows[0].ID
			return rows
		}()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, newCommandsReadMux(&fakeCommandReader{rows: tc.rows}), "/api/v1/commands?limit=200")
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secret-sentinel") || rec.Header().Get("Content-Length") != "" {
				t.Fatalf("leaked/partial response headers=%v body=%q", rec.Header(), rec.Body.String())
			}
		})
	}
}

func TestCloneCommandListCopiesTimes(t *testing.T) {
	rows := sampleCommands(1)
	delivered := rows[0].CreatedAt.Add(time.Minute)
	acked := delivered.Add(time.Minute)
	rows[0].DeliveredAt = &delivered
	rows[0].AckedAt = &acked
	cloned := cloneCommandList(rows)
	wantDelivered := delivered
	if cloned[0].DeliveredAt == rows[0].DeliveredAt || cloned[0].AckedAt == rows[0].AckedAt {
		t.Fatal("time pointers were not cloned")
	}
	*rows[0].DeliveredAt = rows[0].CreatedAt.Add(10 * time.Minute)
	if !cloned[0].DeliveredAt.Equal(wantDelivered) {
		t.Fatalf("clone changed after source mutation: %v", cloned[0].DeliveredAt)
	}
}

func TestCommandListJSONBufferExactAndOverflow(t *testing.T) {
	var exact commandListJSONBuffer
	if n, err := exact.Write(make([]byte, maxCommandListJSONBytes)); err != nil || n != maxCommandListJSONBytes {
		t.Fatalf("exact write n=%d err=%v", n, err)
	}
	if n, err := exact.Write([]byte{'x'}); !errors.Is(err, errCommandListResponseTooLarge) || n != 0 {
		t.Fatalf("overflow write n=%d err=%v", n, err)
	}
}

// TestListCommands_NoReaderSkipsRoute:reader 为 nil 时 RegisterRead 不挂 GET 路由 =>
// GET 落空回 404,确保读端点仅在注入 reader 后才存在(避免空指针解引用)。
func TestListCommands_NoReaderSkipsRoute(t *testing.T) {
	h := NewCommandsHandler(&fakeCommandStore{}, discardLogger()) // 无 WithReader
	mux := http.NewServeMux()
	h.RegisterRead(mux)

	rec := do(t, mux, "/api/v1/commands")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (route must be absent without reader)", rec.Code)
	}
}

// TestListCommands_ViewerAccepted:命令历史是 viewer 可读的 —— 经真中间件 +
// RequireRole(viewer) 装配后,一枚 viewer token 应被放行到 handler 并拿到 200。
func TestListCommands_ViewerAccepted(t *testing.T) {
	iss := newTestIssuer(t)
	reader := &fakeCommandReader{rows: sampleCommands(1)}

	inner := http.NewServeMux()
	NewCommandsHandler(&fakeCommandStore{}, discardLogger()).WithReader(reader).RegisterRead(inner)
	handler := auth.Middleware(iss)(auth.RequireRole(string(auth.RoleViewer))(inner))

	token, _, err := iss.Issue(loginTestUserID, tenantOrgA, string(auth.RoleViewer), 1)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/commands", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (viewer must be accepted); body=%s", rec.Code, rec.Body.String())
	}
	// 租户收口:viewer 的 claim org 应透传到 reader 查询。
	if reader.lastQuery.OrgID != tenantOrgA {
		t.Errorf("OrgID = %q, want claim org %q", reader.lastQuery.OrgID, tenantOrgA)
	}
}
