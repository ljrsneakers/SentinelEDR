package api

// ChainsHandler 的 HTTP 层测试。复用 findings_test.go 里已定义的 discardLogger 与 do
// (同包),仅新增一个实现 storage.ChainReader 的伪 store 与专用 mux 构造器。测试全程走
// 内存伪 store,不触碰任何 DB 驱动 —— 这正是窄读接口解耦的价值所在。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const (
	chainAPITestID        = "11111111-1111-4111-8111-111111111111"
	chainAPITestServerID  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	chainAPITestFindingID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

// fakeChainReader 是 storage.ChainReader 的测试替身:记录收到的 ChainQuery / chainID 以
// 断言参数透传,并按需返回预设结果或错误(含 storage.ErrNotFound)。
type fakeChainReader struct {
	// 注入项
	chains     []storage.Chain
	detail     storage.ChainDetail
	listErr    error
	getErr     error
	panicValue any
	listCalls  int
	getCalls   int

	// 回放项(供断言透传)
	lastQuery   storage.ChainQuery
	lastOrgID   string
	lastChainID string
	listCalled  bool
	getCalled   bool
}

func (f *fakeChainReader) ListChains(_ context.Context, q storage.ChainQuery) ([]storage.Chain, error) {
	f.listCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.listCalled = true
	f.lastQuery = q
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.chains, nil
}

func (f *fakeChainReader) GetChain(_ context.Context, orgID, chainID string) (storage.ChainDetail, error) {
	f.getCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.getCalled = true
	f.lastOrgID = orgID
	f.lastChainID = chainID
	if f.getErr != nil {
		return storage.ChainDetail{}, f.getErr
	}
	return f.detail, nil
}

// chainsEnvelope 镜像 assetListResponse,用于在测试里解码列表响应。
type chainsEnvelope struct {
	Items  []storage.Chain `json:"items"`
	Count  int             `json:"count"`
	Limit  int             `json:"limit"`
	Offset int             `json:"offset"`
}

// newChainsMux 为给定伪 store 构建被测 mux。
func newChainsMux(fr *fakeChainReader) *http.ServeMux {
	h := NewChainsHandler(fr, discardLogger())
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

// sampleChains 返回 n 条链,字段确定,便于断言。
func sampleChains(n int) []storage.Chain {
	base := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	out := make([]storage.Chain, n)
	for i := 0; i < n; i++ {
		started := base.Add(-time.Duration(i+1) * time.Hour)
		last := base.Add(-time.Duration(i) * time.Minute)
		out[i] = storage.Chain{
			ID:         fmt.Sprintf("%08x-1111-4111-8111-111111111111", i+1),
			ServerID:   chainAPITestServerID,
			SrcIP:      "10.0.0.1",
			Title:      "lateral movement",
			Stage:      "execution",
			TotalScore: 90 - i,
			Severity:   "high",
			Status:     "open",
			EventCount: 3,
			StartedAt:  &started,
			LastAt:     &last,
			CreatedAt:  base.Add(-time.Duration(i) * time.Minute),
		}
	}
	return out
}

func sampleChainDetail(events int) storage.ChainDetail {
	created := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	detail := storage.ChainDetail{
		Chain: storage.Chain{
			ID:         chainAPITestID,
			ServerID:   chainAPITestServerID,
			Title:      "webshell to persistence",
			Stage:      "persistence",
			TotalScore: 88,
			Severity:   "critical",
			Status:     "investigating",
			EventCount: events,
			CreatedAt:  created,
		},
		Timeline: make([]storage.ChainEvent, events),
	}
	for i := range detail.Timeline {
		detail.Timeline[i] = storage.ChainEvent{
			Seq:         i + 1,
			FindingID:   chainAPITestFindingID,
			OccurredAt:  created.Add(time.Duration(i) * time.Minute),
			Tactic:      "execution",
			Action:      "webshell_write",
			Description: "suspicious php dropped",
			EntityAfter: map[string]string{"path": "/var/www/x.php"},
		}
	}
	return detail
}

func TestChains_ListHappyPath(t *testing.T) {
	fr := &fakeChainReader{chains: sampleChains(2)}
	rec := do(t, newChainsMux(fr), "/api/v1/chains")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if !fr.listCalled {
		t.Fatal("store was not called")
	}

	var resp chainsEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if resp.Count != 2 || len(resp.Items) != 2 {
		t.Errorf("count = %d, len(items) = %d, want 2/2", resp.Count, len(resp.Items))
	}
	if resp.Limit != storage.DefaultChainLimit {
		t.Errorf("limit = %d, want default %d", resp.Limit, storage.DefaultChainLimit)
	}
	if resp.Offset != 0 {
		t.Errorf("offset = %d, want 0", resp.Offset)
	}
	// 字段应完整序列化:抽查首条链的关键字段。
	first := resp.Items[0]
	if first.ID != "00000001-1111-4111-8111-111111111111" || first.Severity != "high" || first.Status != "open" || first.EventCount != 3 {
		t.Errorf("items[0] = %+v", first)
	}
	// handler 在 JWT 落地前恒注入默认 org。
	if fr.lastQuery.OrgID != storage.DefaultOrgID {
		t.Errorf("OrgID = %q, want %q", fr.lastQuery.OrgID, storage.DefaultOrgID)
	}
}

func TestChains_ListFilterPassthrough(t *testing.T) {
	fr := &fakeChainReader{chains: sampleChains(1)}
	rec := do(t, newChainsMux(fr),
		"/api/v1/chains?severity=high,critical&status=open&server_id="+chainAPITestServerID+"&limit=10&offset=5")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	q := fr.lastQuery
	if q.OrgID != storage.DefaultOrgID {
		t.Errorf("OrgID = %q, want %q", q.OrgID, storage.DefaultOrgID)
	}
	if q.ServerID != chainAPITestServerID {
		t.Errorf("ServerID = %q, want %s", q.ServerID, chainAPITestServerID)
	}
	if !reflect.DeepEqual(q.Severity, []string{"high", "critical"}) {
		t.Errorf("Severity = %#v, want [high critical]", q.Severity)
	}
	if !reflect.DeepEqual(q.Status, []string{"open"}) {
		t.Errorf("Status = %#v, want [open]", q.Status)
	}
	if q.Limit != 10 {
		t.Errorf("Limit = %d, want raw 10 passthrough", q.Limit)
	}
	if q.Offset != 5 {
		t.Errorf("Offset = %d, want 5", q.Offset)
	}
}

func TestChains_ListNegativeOffsetClampedToZero(t *testing.T) {
	fr := &fakeChainReader{chains: sampleChains(1)}
	rec := do(t, newChainsMux(fr), "/api/v1/chains?offset=-3")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	if fr.lastQuery.Offset != 0 {
		t.Errorf("Offset = %d, want 0 (negative clamped)", fr.lastQuery.Offset)
	}
}

func TestChains_ListLimitClampedInResponse(t *testing.T) {
	fr := &fakeChainReader{chains: sampleChains(2)}
	rec := do(t, newChainsMux(fr), "/api/v1/chains?limit=1000")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	// 原值透传给 store,真正的夹取由 store 负责。
	if fr.lastQuery.Limit != 1000 {
		t.Errorf("query Limit = %d, want raw 1000 passthrough", fr.lastQuery.Limit)
	}
	var resp chainsEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	// 回显的生效 limit 被夹到上限。
	if resp.Limit != storage.MaxChainLimit {
		t.Errorf("response limit = %d, want %d", resp.Limit, storage.MaxChainLimit)
	}
}

func TestChains_ListBadRequests(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{"invalid severity", "/api/v1/chains?severity=bogus"},
		{"invalid severity within csv", "/api/v1/chains?severity=high,bogus"},
		{"invalid status", "/api/v1/chains?status=nope"},
		{"invalid limit", "/api/v1/chains?limit=abc"},
		{"invalid offset", "/api/v1/chains?offset=xyz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fr := &fakeChainReader{chains: sampleChains(1)}
			rec := do(t, newChainsMux(fr), tt.url)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body: %s)", rec.Code, rec.Body.String())
			}
			if fr.listCalled {
				t.Error("store should not be called on a validation failure")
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

func TestChains_ListStoreError(t *testing.T) {
	fr := &fakeChainReader{listErr: fmt.Errorf("db connection reset")}
	rec := do(t, newChainsMux(fr), "/api/v1/chains")

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	// 内部细节不外泄:返回稳定的通用错误信息。
	if body["error"] != "internal error" {
		t.Errorf("error = %q, want %q", body["error"], "internal error")
	}
}

func TestChains_ListEmptyResultIsArrayNotNull(t *testing.T) {
	fr := &fakeChainReader{chains: nil}
	rec := do(t, newChainsMux(fr), "/api/v1/chains")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	// 断言线上形态:items 必须是 [] 而非 null。
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got := string(raw["items"]); got != "[]" {
		t.Errorf("items = %s, want []", got)
	}
}

func TestChains_GetHit(t *testing.T) {
	occurred := time.Date(2026, 8, 5, 11, 30, 0, 0, time.UTC)
	created := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	fr := &fakeChainReader{detail: storage.ChainDetail{
		Chain: storage.Chain{
			ID:         chainAPITestID,
			ServerID:   chainAPITestServerID,
			Title:      "webshell to persistence",
			Stage:      "persistence",
			TotalScore: 88,
			Severity:   "critical",
			Status:     "investigating",
			EventCount: 2,
			CreatedAt:  created,
		},
		Timeline: []storage.ChainEvent{
			{
				Seq:         1,
				FindingID:   chainAPITestFindingID,
				OccurredAt:  occurred,
				Tactic:      "execution",
				Action:      "webshell_write",
				Description: "suspicious php dropped",
				EntityAfter: map[string]string{"path": "/var/www/x.php"},
			},
			{
				Seq:        2,
				OccurredAt: occurred.Add(time.Minute),
				Tactic:     "persistence",
				Action:     "cron_add",
			},
		},
	}}

	rec := do(t, newChainsMux(fr), "/api/v1/chains/"+chainAPITestID)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	// 透传断言:handler 应以默认 org + 路径 id 调用 store。
	if fr.lastOrgID != storage.DefaultOrgID {
		t.Errorf("orgID = %q, want %q", fr.lastOrgID, storage.DefaultOrgID)
	}
	if fr.lastChainID != chainAPITestID {
		t.Errorf("chainID = %q, want %s", fr.lastChainID, chainAPITestID)
	}

	var got storage.ChainDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got.ID != chainAPITestID || got.Severity != "critical" || got.Status != "investigating" {
		t.Errorf("chain = %+v", got.Chain)
	}
	if len(got.Timeline) != 2 {
		t.Fatalf("len(timeline) = %d, want 2", len(got.Timeline))
	}
	if got.Timeline[0].Seq != 1 || got.Timeline[0].Action != "webshell_write" {
		t.Errorf("timeline[0] = %+v", got.Timeline[0])
	}
	if got.Timeline[0].EntityAfter["path"] != "/var/www/x.php" {
		t.Errorf("timeline[0].EntityAfter = %#v", got.Timeline[0].EntityAfter)
	}
	if got.Timeline[1].Seq != 2 || got.Timeline[1].Action != "cron_add" {
		t.Errorf("timeline[1] = %+v", got.Timeline[1])
	}
}

func TestChains_GetNotFound(t *testing.T) {
	fr := &fakeChainReader{getErr: storage.ErrNotFound}
	rec := do(t, newChainsMux(fr), "/api/v1/chains/22222222-2222-4222-8222-222222222222")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if body["error"] != "chain not found" {
		t.Errorf("error = %q, want %q", body["error"], "chain not found")
	}
}

func TestChains_GetStoreError(t *testing.T) {
	fr := &fakeChainReader{getErr: fmt.Errorf("db connection reset")}
	rec := do(t, newChainsMux(fr), "/api/v1/chains/"+chainAPITestID)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if body["error"] != "internal error" {
		t.Errorf("error = %q, want %q", body["error"], "internal error")
	}
}

func TestChains_MethodNotAllowed(t *testing.T) {
	fr := &fakeChainReader{chains: sampleChains(1)}
	mux := newChainsMux(fr)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/chains", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	// GET 方法模式使 mux 对非 GET 请求天然回 405。
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", rec.Code)
	}
	if fr.listCalled {
		t.Error("store should not be called for a rejected method")
	}
}

func TestNewChainsHandler_NilLogger(t *testing.T) {
	// nil logger 不得 panic:构造器应替换为 slog.Default()。
	h := NewChainsHandler(&fakeChainReader{chains: sampleChains(1)}, nil)
	if h.log == nil {
		t.Fatal("expected a non-nil default logger")
	}
	mux := http.NewServeMux()
	h.Register(mux)
	rec := do(t, mux, "/api/v1/chains")
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func TestChains_ListInvalidStoreSuccessFailsAtomically(t *testing.T) {
	const secret = "secret-chain-list-success-sentinel"
	tests := []struct {
		name   string
		mutate func([]storage.Chain) []storage.Chain
	}{
		{name: "bad second row", mutate: func(items []storage.Chain) []storage.Chain {
			items[1].Title = secret + string([]byte{0xff})
			return items
		}},
		{name: "bad time", mutate: func(items []storage.Chain) []storage.Chain {
			items[0].CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			return items
		}},
		{name: "too many rows", mutate: func(_ []storage.Chain) []storage.Chain {
			return sampleChains(storage.MaxChainLimit + 1)
		}},
		{name: "duplicate id", mutate: func(items []storage.Chain) []storage.Chain {
			items[1].ID = items[0].ID
			return items
		}},
		{name: "unordered page", mutate: func(items []storage.Chain) []storage.Chain {
			items[0], items[1] = items[1], items[0]
			return items
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			reader := &fakeChainReader{chains: tt.mutate(sampleChains(2))}
			handler := NewChainsHandler(reader, slog.New(slog.NewTextHandler(&logs, nil)))
			mux := http.NewServeMux()
			handler.Register(mux)
			rec := do(t, mux, "/api/v1/chains?limit=200")
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%q, want fixed 500", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), secret) || strings.Contains(logs.String(), secret) ||
				strings.Contains(rec.Body.String(), `"items"`) {
				t.Fatalf("invalid success leaked or left partial page: body=%q logs=%q", rec.Body.String(), logs.String())
			}
		})
	}
}

func TestChains_GetInvalidStoreSuccessFailsAtomically(t *testing.T) {
	const secret = "secret-chain-detail-success-sentinel"
	tests := []struct {
		name   string
		mutate func(storage.ChainDetail) storage.ChainDetail
	}{
		{name: "bad second event", mutate: func(detail storage.ChainDetail) storage.ChainDetail {
			detail.Timeline[1].Description = secret + string([]byte{0xff})
			return detail
		}},
		{name: "duplicate seq", mutate: func(detail storage.ChainDetail) storage.ChainDetail {
			detail.Timeline[1].Seq = detail.Timeline[0].Seq
			return detail
		}},
		{name: "nil timeline", mutate: func(detail storage.ChainDetail) storage.ChainDetail {
			detail.Timeline = nil
			return detail
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			reader := &fakeChainReader{detail: tt.mutate(sampleChainDetail(2))}
			handler := NewChainsHandler(reader, slog.New(slog.NewTextHandler(&logs, nil)))
			mux := http.NewServeMux()
			handler.Register(mux)
			rec := do(t, mux, "/api/v1/chains/"+chainAPITestID)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%q, want fixed 500", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), secret) || strings.Contains(logs.String(), secret) ||
				strings.Contains(rec.Body.String(), `"timeline"`) {
				t.Fatalf("invalid success leaked or left partial detail: body=%q logs=%q", rec.Body.String(), logs.String())
			}
		})
	}
}

func TestChainJSONBufferExactLimit(t *testing.T) {
	var exact chainJSONBuffer
	if n, err := exact.Write(make([]byte, maxChainResponseJSONBytes)); err != nil || n != maxChainResponseJSONBytes {
		t.Fatalf("exact write=(%d,%v)", n, err)
	}
	if n, err := exact.Write([]byte{'x'}); err != errChainResponseTooLarge || n != 0 {
		t.Fatalf("overflow write=(%d,%v), want fixed failure", n, err)
	}
}

func TestChains_GetControlCharacterExpansionStaysWithinAtomicEnvelope(t *testing.T) {
	detail := sampleChainDetail(28)
	for i := range detail.Timeline {
		detail.Timeline[i].FindingID = ""
		detail.Timeline[i].EntityAfter = nil
		detail.Timeline[i].Description = strings.Repeat("\x00", storage.MaxChainDescriptionBytes)
	}
	rec := do(t, newChainsMux(&fakeChainReader{detail: detail}), "/api/v1/chains/"+chainAPITestID)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() >= maxChainResponseJSONBytes {
		t.Fatalf("encoded body=%d, want below %d", rec.Body.Len(), maxChainResponseJSONBytes)
	}
	if rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("Content-Length=%q body=%d", rec.Header().Get("Content-Length"), rec.Body.Len())
	}
}
