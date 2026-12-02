package api

// ReportsHandler 的 HTTP 层测试。复用 findings_test.go 里已定义的 discardLogger 与 do
// (同包,do 专用于 GET),仅新增一个实现 reportService 的伪实现、一个 mux 构造器与一个
// POST 驱动器。测试全程走内存伪 service,不触碰任何 DB / AI provider —— 这正是窄服务接口
// 解耦的价值所在。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/analysis/report"
	"github.com/sentineledr/center/internal/reportpdf"
	"github.com/sentineledr/center/internal/storage"
)

const (
	apiTestReportID1       = "11111111-1111-1111-1111-111111111111"
	apiTestReportID2       = "22222222-2222-2222-2222-222222222222"
	apiTestServerID        = "33333333-3333-3333-3333-333333333333"
	apiTestReportRequestID = "66666666-6666-4666-8666-666666666666"
)

func apiTestReportMeta(id, format string) storage.ReportMeta {
	return storage.ReportMeta{
		ID: id, Kind: storage.ReportKindSecuritySummary, Format: format,
		CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
	}
}

type reportGenerateFuncService struct {
	generate func(context.Context, report.GenerateRequest) (storage.StoredReport, error)
}

type trackedReportBody struct {
	reads atomic.Int32
}

func (b *trackedReportBody) Read([]byte) (int, error) {
	b.reads.Add(1)
	return 0, errors.New("secret-body-must-not-be-read")
}

func (*trackedReportBody) Close() error { return nil }

func (s reportGenerateFuncService) Generate(ctx context.Context, req report.GenerateRequest) (storage.StoredReport, error) {
	stored, err := s.generate(ctx, req)
	stored.Inserted = err == nil
	return stored, err
}

func (reportGenerateFuncService) ResolveRequest(context.Context, report.GenerateRequest) (storage.StoredReport, bool, error) {
	return storage.StoredReport{}, false, nil
}

func (reportGenerateFuncService) List(context.Context, storage.ReportListQuery) ([]storage.ReportMeta, error) {
	return nil, nil
}

func (reportGenerateFuncService) Get(context.Context, string, string) (storage.StoredReport, error) {
	return storage.StoredReport{}, storage.ErrNotFound
}

// fakeReportService 是 reportService 的测试替身:记录收到的 GenerateRequest / ReportListQuery
// / (orgID,id) 以断言参数透传,并按需返回预设结果或错误(含 storage.ErrNotFound)。
type fakeReportService struct {
	// 注入项
	stored           storage.StoredReport
	list             []storage.ReportMeta
	genErr           error
	listErr          error
	getErr           error
	resolveErr       error
	resolveStored    storage.StoredReport
	resolveFound     bool
	replayOnGenerate bool
	panicValue       any
	genCalls         int
	listCalls        int
	getCalls         int
	resolveCalls     int

	// 回放项(供断言透传)
	gotReq        report.GenerateRequest
	gotResolveReq report.GenerateRequest
	gotQuery      storage.ReportListQuery
	gotOrgID      string
	gotID         string
	genCalled     bool
}

type fakePDFRenderer struct {
	pdf        []byte
	err        error
	panicValue any
	calls      int
	gotHTML    string
}

func (f *fakePDFRenderer) Render(_ context.Context, html string) ([]byte, error) {
	f.calls++
	f.gotHTML = html
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	return f.pdf, f.err
}

var apiTestPDF = []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")

func (f *fakeReportService) Generate(_ context.Context, req report.GenerateRequest) (storage.StoredReport, error) {
	f.genCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.genCalled = true
	f.gotReq = req
	if f.genErr != nil {
		return storage.StoredReport{}, f.genErr
	}
	f.stored.Inserted = !f.replayOnGenerate
	return f.stored, nil
}

func (f *fakeReportService) ResolveRequest(_ context.Context, req report.GenerateRequest) (storage.StoredReport, bool, error) {
	f.resolveCalls++
	f.gotResolveReq = req
	if f.resolveErr != nil {
		return storage.StoredReport{}, false, f.resolveErr
	}
	return f.resolveStored, f.resolveFound, nil
}

func (f *fakeReportService) List(_ context.Context, q storage.ReportListQuery) ([]storage.ReportMeta, error) {
	f.listCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.gotQuery = q
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.list, nil
}

func (f *fakeReportService) Get(_ context.Context, orgID, id string) (storage.StoredReport, error) {
	f.getCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.gotOrgID = orgID
	f.gotID = id
	if f.getErr != nil {
		return storage.StoredReport{}, f.getErr
	}
	return f.stored, nil
}

// newReportsMux 构造被测的已挂路由 mux(复用共享的 discardLogger 保持测试输出干净)。
func newReportsMux(svc reportService) *http.ServeMux {
	h := newPermissiveReportsHandler(svc, discardLogger())
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

func newReportsMuxWithPDF(svc reportService, renderer reportpdf.Renderer) *http.ServeMux {
	h := NewReportsHandler(svc, discardLogger(), renderer)
	h.admission = newReportGenerationAdmission(1024)
	h.rate = newReportGenerationRate(1024, time.Hour, time.Now)
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

// newPermissiveReportsHandler keeps pre-M4.127 handler tests independent from the
// process-global production bucket. Tests for the real admission semantics inject
// deliberately small, shared gates explicitly below.
func newPermissiveReportsHandler(svc reportService, log *slog.Logger) *ReportsHandler {
	h := NewReportsHandler(svc, log)
	h.admission = newReportGenerationAdmission(1024)
	h.rate = newReportGenerationRate(1024, time.Hour, time.Now)
	return h
}

// doPost 驱动一次无 body 的 POST(参数走 query),返回 recorder。GET 用例复用 findings_test.go
// 里的 do。
func doPost(mux *http.ServeMux, rawURL string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, rawURL,
		strings.NewReader(`{"request_id":"`+apiTestReportRequestID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func doPostBody(mux *http.ServeMux, rawURL, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, rawURL, strings.NewReader(withReportRequestID(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func withReportRequestID(body string) string {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") || strings.Contains(trimmed, `"request_id"`) {
		return body
	}
	prefix := `{"request_id":"` + apiTestReportRequestID + `"`
	if strings.HasPrefix(trimmed, "{}") {
		return strings.Replace(body, "{}", prefix+"}", 1)
	}
	return strings.Replace(body, "{", prefix+",", 1)
}

func TestCreateReport_OptionalJSONContentTypeBoundary(t *testing.T) {
	validStored := storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    "ok",
	}

	for _, tc := range []struct {
		name   string
		values []string
	}{
		{name: "plain", values: []string{"application/json"}},
		{name: "case insensitive", values: []string{"Application/JSON"}},
		{name: "utf8 charset", values: []string{"application/json; charset=utf-8"}},
		{name: "quoted utf8 charset", values: []string{`application/json; charset="UTF-8"`}},
	} {
		t.Run("accept "+tc.name, func(t *testing.T) {
			fake := &fakeReportService{stored: validStored}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/reports", strings.NewReader(withReportRequestID(`{}`)))
			for _, value := range tc.values {
				req.Header.Add("Content-Type", value)
			}
			rec := httptest.NewRecorder()
			newReportsMux(fake).ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated || fake.genCalls != 1 {
				t.Fatalf("status/calls=%d/%d, want 201/1; body=%q", rec.Code, fake.genCalls, rec.Body.String())
			}
		})
	}

	for _, tc := range []struct {
		name   string
		values []string
	}{
		{name: "empty", values: []string{""}},
		{name: "text plain", values: []string{"text/plain"}},
		{name: "form", values: []string{"application/x-www-form-urlencoded"}},
		{name: "vendor json", values: []string{"application/vnd.sentineledr+json"}},
		{name: "wrong charset", values: []string{"application/json; charset=latin1"}},
		{name: "unknown parameter", values: []string{"application/json; profile=secret-sentinel"}},
		{name: "comma combined", values: []string{"application/json, application/json"}},
		{name: "duplicate same", values: []string{"application/json", "application/json"}},
		{name: "duplicate mixed", values: []string{"application/json", "text/plain"}},
	} {
		t.Run("reject "+tc.name, func(t *testing.T) {
			fake := &fakeReportService{}
			body := &trackedReportBody{}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/reports", nil)
			req.Body = body
			for _, value := range tc.values {
				req.Header.Add("Content-Type", value)
			}
			rec := httptest.NewRecorder()
			newReportsMux(fake).ServeHTTP(rec, req)
			if rec.Code != http.StatusUnsupportedMediaType || fake.genCalls != 0 || body.reads.Load() != 0 {
				t.Fatalf("status/calls/reads=%d/%d/%d, want 415/0/0", rec.Code, fake.genCalls, body.reads.Load())
			}
			if got := rec.Body.String(); got != "{\"error\":\"content type must be application/json\"}\n" || strings.Contains(got, "secret-sentinel") {
				t.Fatalf("failure body=%q, want fixed non-reflective response", got)
			}
		})
	}

	t.Run("missing type with non-empty body", func(t *testing.T) {
		fake := &fakeReportService{}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/reports", strings.NewReader(`{}`))
		req.Header.Del("Content-Type")
		rec := httptest.NewRecorder()
		newReportsMux(fake).ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType || fake.genCalls != 0 {
			t.Fatalf("status/calls=%d/%d, want 415/0", rec.Code, fake.genCalls)
		}
	})

	t.Run("zero bytes without type remain query only", func(t *testing.T) {
		fake := &fakeReportService{stored: validStored}
		rec := doPost(newReportsMux(fake), "/api/v1/reports")
		if rec.Code != http.StatusCreated || fake.genCalls != 1 {
			t.Fatalf("status/calls=%d/%d, want 201/1", rec.Code, fake.genCalls)
		}
	})

	t.Run("zero bytes with json type lack required request id", func(t *testing.T) {
		fake := &fakeReportService{stored: validStored}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/reports", nil)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		newReportsMux(fake).ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || fake.genCalls != 0 {
			t.Fatalf("status/calls=%d/%d, want 400/0", rec.Code, fake.genCalls)
		}
	})
}

// TestCreateReport_ReversedOrZeroWindowReturns400 钉死:客户端提供的时间窗次序非法
// (from 晚于 to,或 from==to 的零跨度)必须在 API 客户端边界回 400,并且绝不触达
// service(既不查重放 ResolveRequest,也不昂贵生成 Generate)。回归前该输入会穿过
// create,由 Generator.prepareGenerateRequest 回泛化 ErrInvalidReportMetadata,经
// ResolveRequest 落到 create 的 default 分支被误报成 500 并污染服务端失败日志。
func TestCreateReport_ReversedOrZeroWindowReturns400(t *testing.T) {
	validStored := storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    "ok",
	}

	for _, tc := range []struct {
		name string
		from string
		to   string
	}{
		{name: "reversed", from: "2026-09-03T00:00:00Z", to: "2026-09-01T00:00:00Z"},
		{name: "zero span", from: "2026-09-01T00:00:00Z", to: "2026-09-01T00:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeReportService{stored: validStored}
			url := "/api/v1/reports?from=" + tc.from + "&to=" + tc.to
			rec := doPost(newReportsMux(fake), url)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d, want 400; body=%q", rec.Code, rec.Body.String())
			}
			// 客户端次序错误绝不消耗昂贵路径,亦不查重放。
			if fake.genCalls != 0 || fake.resolveCalls != 0 {
				t.Fatalf("genCalls/resolveCalls=%d/%d, want 0/0", fake.genCalls, fake.resolveCalls)
			}
		})
	}

	// 保序窗口(from 严格早于 to)不受新校验影响,照常生成。
	t.Run("ordered window still generates", func(t *testing.T) {
		fake := &fakeReportService{stored: validStored}
		url := "/api/v1/reports?from=2026-09-01T00:00:00Z&to=2026-09-03T00:00:00Z"
		rec := doPost(newReportsMux(fake), url)
		if rec.Code != http.StatusCreated || fake.genCalls != 1 {
			t.Fatalf("status/calls=%d/%d, want 201/1; body=%q", rec.Code, fake.genCalls, rec.Body.String())
		}
	})
}

func TestCreateReport_ContentTypePrecedesBodySyntaxAndDoesNotConsumeBudget(t *testing.T) {
	fake := &fakeReportService{}
	h := NewReportsHandler(fake, discardLogger())
	h.admission = newReportGenerationAdmission(1)
	h.rate = newReportGenerationRate(1, time.Hour, time.Now)
	mux := http.NewServeMux()
	h.RegisterWrite(mux)

	rejected := httptest.NewRequest(http.MethodPost, "/api/v1/reports", strings.NewReader(`{"format":`))
	rejected.Header.Set("Content-Type", "text/plain")
	rejectedRec := httptest.NewRecorder()
	mux.ServeHTTP(rejectedRec, rejected)
	if rejectedRec.Code != http.StatusUnsupportedMediaType || fake.genCalls != 0 {
		t.Fatalf("rejected status/calls=%d/%d, want 415/0", rejectedRec.Code, fake.genCalls)
	}

	malformed := httptest.NewRequest(http.MethodPost, "/api/v1/reports", strings.NewReader(`{"format":`))
	malformed.Header.Set("Content-Type", "application/json")
	malformedRec := httptest.NewRecorder()
	mux.ServeHTTP(malformedRec, malformed)
	if malformedRec.Code != http.StatusBadRequest || fake.genCalls != 0 {
		t.Fatalf("malformed status/calls=%d/%d, want 400/0", malformedRec.Code, fake.genCalls)
	}

	fake.stored = storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    "ok",
	}
	healthy := doPost(mux, "/api/v1/reports")
	if healthy.Code != http.StatusCreated || fake.genCalls != 1 {
		t.Fatalf("healthy status/calls=%d/%d, rejected media/body consumed admission or rate", healthy.Code, fake.genCalls)
	}
}

func TestReportGenerationRateRefillCapAndClockRollback(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rate := newReportGenerationRate(2, time.Minute, func() time.Time { return now })
	initialFirst, initialSecond, initialThird := rate.allow(), rate.allow(), rate.allow()
	if !initialFirst || !initialSecond || initialThird {
		t.Fatal("initial burst must allow exactly two reports")
	}
	now = now.Add(time.Minute - time.Nanosecond)
	if rate.allow() {
		t.Fatal("partial refill interval unexpectedly produced a token")
	}
	now = now.Add(time.Nanosecond)
	if !rate.allow() || rate.allow() {
		t.Fatal("one full minute must refill exactly one token")
	}
	now = now.Add(10 * time.Minute)
	cappedFirst, cappedSecond, cappedThird := rate.allow(), rate.allow(), rate.allow()
	if !cappedFirst || !cappedSecond || cappedThird {
		t.Fatal("a large forward jump must cap the bucket at its burst")
	}
	rollback := now.Add(-time.Hour)
	now = rollback
	if rate.allow() {
		t.Fatal("clock rollback must not refill an empty bucket")
	}
	now = rollback.Add(2 * time.Hour)
	if !rate.allow() {
		t.Fatal("a later monotonic-forward observation should refill the bucket")
	}
}

func TestReportGenerationRateClockPanicFailsClosedWithoutMutation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	panicClock := true
	rate := newReportGenerationRate(1, time.Minute, func() time.Time {
		if panicClock {
			panic("secret-clock-value")
		}
		return now
	})
	if rate.allow() {
		t.Fatal("panicking clock must fail closed")
	}
	panicClock = false
	if !rate.allow() {
		t.Fatal("clock panic must not consume the initial token")
	}
}

func TestReportGenerationAdmissionPrecedesRateAndRecovers(t *testing.T) {
	entered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var calls atomic.Int32
	svc := reportGenerateFuncService{generate: func(context.Context, report.GenerateRequest) (storage.StoredReport, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-releaseFirst
		}
		return storage.StoredReport{ReportMeta: apiTestReportMeta(apiTestReportID1, "html"), Content: "ok"}, nil
	}}
	admission := newReportGenerationAdmission(1)
	rate := newReportGenerationRate(2, time.Hour, time.Now)
	newMux := func() *http.ServeMux {
		h := NewReportsHandler(svc, discardLogger())
		h.admission = admission
		h.rate = rate
		mux := http.NewServeMux()
		h.RegisterWrite(mux)
		return mux
	}
	muxA, muxB := newMux(), newMux()

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstDone <- doPost(muxA, "/api/v1/reports") }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first generation did not enter service")
	}

	second := doPost(muxB, "/api/v1/reports?kind=security_summary")
	if second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") != "60" {
		t.Fatalf("saturated response=%d retry=%q, want 429/60", second.Code, second.Header().Get("Retry-After"))
	}
	if strings.Contains(second.Body.String(), "secret-saturated-input") || calls.Load() != 1 {
		t.Fatalf("saturated request reached dependency or leaked input: calls=%d body=%q", calls.Load(), second.Body.String())
	}

	close(releaseFirst)
	if first := <-firstDone; first.Code != http.StatusCreated {
		t.Fatalf("first status=%d body=%q", first.Code, first.Body.String())
	}
	third := doPost(muxB, "/api/v1/reports")
	if third.Code != http.StatusCreated || calls.Load() != 2 {
		t.Fatalf("third status=%d calls=%d, saturated request consumed a token", third.Code, calls.Load())
	}
	fourth := doPost(muxA, "/api/v1/reports")
	if fourth.Code != http.StatusTooManyRequests || calls.Load() != 2 {
		t.Fatalf("fourth status=%d calls=%d, want rate rejection", fourth.Code, calls.Load())
	}
}

func TestReportGenerationStartedWorkNeverRefundsRate(t *testing.T) {
	tests := []struct {
		name     string
		generate func(context.Context, report.GenerateRequest) (storage.StoredReport, error)
	}{
		{name: "error", generate: func(context.Context, report.GenerateRequest) (storage.StoredReport, error) {
			return storage.StoredReport{}, errors.New("secret-store-error")
		}},
		{name: "panic", generate: func(context.Context, report.GenerateRequest) (storage.StoredReport, error) {
			panic("secret-provider-panic")
		}},
		{name: "cancel", generate: func(ctx context.Context, _ report.GenerateRequest) (storage.StoredReport, error) {
			return storage.StoredReport{}, ctx.Err()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			svc := reportGenerateFuncService{generate: func(ctx context.Context, req report.GenerateRequest) (storage.StoredReport, error) {
				calls.Add(1)
				return tt.generate(ctx, req)
			}}
			h := NewReportsHandler(svc, discardLogger())
			h.admission = newReportGenerationAdmission(1)
			h.rate = newReportGenerationRate(1, time.Hour, time.Now)
			mux := http.NewServeMux()
			h.RegisterWrite(mux)

			req := httptest.NewRequest(http.MethodPost, "/api/v1/reports",
				strings.NewReader(withReportRequestID(`{}`)))
			req.Header.Set("Content-Type", "application/json")
			if tt.name == "cancel" {
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			first := httptest.NewRecorder()
			mux.ServeHTTP(first, req)
			if first.Code != http.StatusInternalServerError {
				t.Fatalf("first status=%d body=%q, want 500", first.Code, first.Body.String())
			}
			if strings.Contains(first.Body.String(), "secret-") {
				t.Fatalf("untrusted failure leaked: %q", first.Body.String())
			}
			second := doPost(mux, "/api/v1/reports")
			if second.Code != http.StatusTooManyRequests || calls.Load() != 1 {
				t.Fatalf("second status=%d calls=%d, started work was refunded or slot leaked", second.Code, calls.Load())
			}
		})
	}
}

// TestCreateReport_Defaults:POST 无参 => 201 + StoredReport;断言 fake 收到零值 Window
// (交给 Generator 用默认窗口)、Format=html、Lang=zh、OrgID=DefaultOrgID。
func TestCreateReport_Defaults(t *testing.T) {
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    "<html></html>",
	}}
	rec := doPost(newReportsMux(fake), "/api/v1/reports")

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var got storage.StoredReport
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if got.ID != apiTestReportID1 || got.Content != "<html></html>" {
		t.Fatalf("body = %+v, want canonical id and content", got)
	}
	if !fake.gotReq.Window.From.IsZero() || !fake.gotReq.Window.To.IsZero() {
		t.Fatalf("window = %+v, want zero (defer to Generator)", fake.gotReq.Window)
	}
	if fake.gotReq.Format != report.FormatHTML {
		t.Fatalf("format = %q, want html", fake.gotReq.Format)
	}
	if fake.gotReq.Lang != report.LangZH {
		t.Fatalf("lang = %q, want zh", fake.gotReq.Lang)
	}
	if fake.gotReq.OrgID != storage.DefaultOrgID {
		t.Fatalf("org = %q, want %q", fake.gotReq.OrgID, storage.DefaultOrgID)
	}
	if fake.gotReq.GenerationSource != storage.ReportGenerationManual {
		t.Fatalf("generation source = %q, want manual", fake.gotReq.GenerationSource)
	}
	if fake.gotReq.RequestID != apiTestReportRequestID || fake.gotResolveReq.RequestID != apiTestReportRequestID {
		t.Fatalf("request ids generate/resolve=%q/%q, want canonical client id",
			fake.gotReq.RequestID, fake.gotResolveReq.RequestID)
	}
}

func TestCreateReportRequestReplayReturnsOriginalWithoutGenerationBudget(t *testing.T) {
	original := storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, storage.ReportFormatHTML),
		Content:    "original",
	}
	fake := &fakeReportService{stored: original, resolveStored: original, resolveFound: true}
	h := NewReportsHandler(fake, discardLogger())
	h.admission = newReportGenerationAdmission(1)
	h.rate = newReportGenerationRate(1, time.Hour, time.Now)
	mux := http.NewServeMux()
	h.RegisterWrite(mux)

	rec := doPost(mux, "/api/v1/reports")
	if rec.Code != http.StatusOK || fake.resolveCalls != 1 || fake.genCalls != 0 {
		t.Fatalf("status/resolve/generate=%d/%d/%d body=%q, want 200/1/0",
			rec.Code, fake.resolveCalls, fake.genCalls, rec.Body.String())
	}
	// Replays must not spend the sole rate token; a distinct request can still generate.
	fake.resolveFound = false
	req := httptest.NewRequest(http.MethodPost, "/api/v1/reports",
		strings.NewReader(`{"request_id":"77777777-7777-4777-8777-777777777777"}`))
	req.Header.Set("Content-Type", "application/json")
	next := httptest.NewRecorder()
	mux.ServeHTTP(next, req)
	if next.Code != http.StatusCreated || fake.genCalls != 1 {
		t.Fatalf("next status/generate=%d/%d, replay consumed budget", next.Code, fake.genCalls)
	}
}

func TestCreateReportRequestConflictIsFixedAndDoesNotGenerate(t *testing.T) {
	fake := &fakeReportService{resolveErr: fmt.Errorf("wrapped: %w", storage.ErrReportRequestConflict)}
	rec := doPost(newReportsMux(fake), "/api/v1/reports")
	if rec.Code != http.StatusConflict || fake.resolveCalls != 1 || fake.genCalls != 0 ||
		rec.Body.String() != "{\"error\":\"report request id already used\"}\n" {
		t.Fatalf("status/resolve/generate/body=%d/%d/%d/%q, want fixed 409/1/0",
			rec.Code, fake.resolveCalls, fake.genCalls, rec.Body.String())
	}
}

func TestCreateReportConcurrentWinnerReplayReturns200(t *testing.T) {
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, storage.ReportFormatHTML), Content: "winner",
	}, replayOnGenerate: true}
	rec := doPost(newReportsMux(fake), "/api/v1/reports")
	if rec.Code != http.StatusOK || fake.resolveCalls != 1 || fake.genCalls != 1 {
		t.Fatalf("status/resolve/generate=%d/%d/%d body=%q, want 200/1/1",
			rec.Code, fake.resolveCalls, fake.genCalls, rec.Body.String())
	}
}

func TestCreateReportRequiresCanonicalRequestID(t *testing.T) {
	for _, body := range []string{"", `{}`, `{"request_id":"BAD"}`, `{"request_id":"66666666-6666-4666-8666-66666666666A"}`} {
		fake := &fakeReportService{}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/reports", strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		newReportsMux(fake).ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || fake.resolveCalls != 0 || fake.genCalls != 0 {
			t.Fatalf("body=%q status/resolve/generate=%d/%d/%d, want 400/0/0",
				body, rec.Code, fake.resolveCalls, fake.genCalls)
		}
	}
}

func TestCreateReportRevokedActorReturnsFixedUnauthorized(t *testing.T) {
	fake := &fakeReportService{genErr: fmt.Errorf("wrapped: %w", storage.ErrReportActorUnauthorized)}
	rec := doPost(newReportsMux(fake), "/api/v1/reports")
	if rec.Code != http.StatusUnauthorized || fake.genCalls != 1 ||
		rec.Body.String() != "{\"error\":\"authentication required\"}\n" {
		t.Fatalf("status/calls/body=%d/%d/%q, want fixed 401", rec.Code, fake.genCalls, rec.Body.String())
	}
}

func TestCreateReport_StrictOptionalBodyAndQueryPrecedence(t *testing.T) {
	validStored := storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "markdown"),
		Content:    "ok",
	}
	for _, tc := range []struct {
		name       string
		body       string
		url        string
		wantFormat report.Format
		wantLang   report.Lang
	}{
		{name: "empty object", body: `{}`, url: "/api/v1/reports", wantFormat: report.FormatHTML, wantLang: report.LangZH},
		{name: "body fallback", body: `{"format":"markdown","lang":"en"}`, url: "/api/v1/reports", wantFormat: report.FormatMarkdown, wantLang: report.LangEN},
		{name: "single empty query falls back", body: `{"format":"markdown","lang":"en"}`, url: "/api/v1/reports?format=&lang=", wantFormat: report.FormatMarkdown, wantLang: report.LangEN},
		{name: "query wins", body: `{"format":"markdown","lang":"en"}`, url: "/api/v1/reports?format=html&lang=zh", wantFormat: report.FormatHTML, wantLang: report.LangZH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeReportService{stored: validStored}
			rec := doPostBody(newReportsMux(fake), tc.url, tc.body)
			if rec.Code != http.StatusCreated || fake.genCalls != 1 {
				t.Fatalf("status=%d calls=%d body=%q", rec.Code, fake.genCalls, rec.Body.String())
			}
			if fake.gotReq.Format != tc.wantFormat || fake.gotReq.Lang != tc.wantLang {
				t.Fatalf("format/lang=%q/%q, want %q/%q", fake.gotReq.Format, fake.gotReq.Lang, tc.wantFormat, tc.wantLang)
			}
		})
	}
}

func TestCreateReport_RejectsDuplicateSingletonQueryBeforeBodyAdmissionAndService(t *testing.T) {
	for _, key := range reportCreateSingletonQueryKeys {
		t.Run(key, func(t *testing.T) {
			fake := &fakeReportService{}
			h := NewReportsHandler(fake, discardLogger())
			h.admission = newReportGenerationAdmission(1)
			h.rate = newReportGenerationRate(1, time.Hour, time.Now)
			mux := http.NewServeMux()
			h.RegisterWrite(mux)

			// 两个完全相同的值仍然是歧义输入，不能被折叠成一个值；检查还必须
			// 发生在读取可选正文之前。
			body := &trackedReportBody{}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/reports?"+key+"=sentinel&"+key+"=sentinel", nil)
			req.Body = body
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || fake.genCalls != 0 {
				t.Fatalf("status=%d calls=%d body=%q, want 400/0", rec.Code, fake.genCalls, rec.Body.String())
			}
			if body.reads.Load() != 0 {
				t.Fatalf("duplicate query read optional body %d times", body.reads.Load())
			}
			if got := rec.Body.String(); got != "{\"error\":\"duplicate query parameter\"}\n" || strings.Contains(got, "sentinel") {
				t.Fatalf("failure body=%q, want fixed non-reflective response", got)
			}

			// 重复 query 必须在 admission/rate 前退出；同一 handler 的首个健康请求
			// 仍可使用唯一 token。正文哨兵若先被解析，本次会得到另一固定错误。
			fake.stored = storage.StoredReport{
				ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
				Content:    "ok",
			}
			healthy := doPost(mux, "/api/v1/reports")
			if healthy.Code != http.StatusCreated || fake.genCalls != 1 {
				t.Fatalf("healthy status=%d calls=%d, duplicate query consumed admission/rate", healthy.Code, fake.genCalls)
			}
		})
	}
}

func TestCreateReport_IgnoresDuplicateUnknownQueryKeys(t *testing.T) {
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    "ok",
	}}
	rec := doPost(newReportsMux(fake), "/api/v1/reports?future=value-a&future=value-b")
	if rec.Code != http.StatusCreated || fake.genCalls != 1 {
		t.Fatalf("status=%d calls=%d body=%q, unknown query compatibility changed", rec.Code, fake.genCalls, rec.Body.String())
	}
}

func TestCreateReport_RejectsMalformedOptionalBodyBeforeAdmissionAndService(t *testing.T) {
	invalidBodies := []struct {
		name string
		body string
	}{
		{name: "null", body: `null`},
		{name: "whitespace only", body: " \r\n\t"},
		{name: "array", body: `[]`},
		{name: "malformed", body: `{"format":`},
		{name: "unknown field", body: `{"secret_field":"sentinel"}`},
		{name: "duplicate field", body: `{"format":"html","format":"markdown"}`},
		{name: "null field", body: `{"format":null}`},
		{name: "wrong type", body: `{"format":1}`},
		{name: "trailing document", body: `{} {"format":"html"}`},
		{name: "invalid utf8", body: string([]byte{'{', '}', 0xff})},
		{name: "oversized", body: `{}` + strings.Repeat(" ", maxReportCreateBodyBytes-1)},
	}
	for _, tc := range invalidBodies {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeReportService{}
			h := NewReportsHandler(fake, discardLogger())
			h.admission = newReportGenerationAdmission(1)
			h.rate = newReportGenerationRate(1, time.Hour, time.Now)
			mux := http.NewServeMux()
			h.RegisterWrite(mux)

			rec := doPostBody(mux, "/api/v1/reports", tc.body)
			if rec.Code != http.StatusBadRequest || fake.genCalls != 0 {
				t.Fatalf("status=%d calls=%d body=%q, want 400/0", rec.Code, fake.genCalls, rec.Body.String())
			}
			if got := rec.Body.String(); got != "{\"error\":\"invalid request body\"}\n" || strings.Contains(got, "sentinel") {
				t.Fatalf("failure body=%q, want fixed non-reflective response", got)
			}

			// 坏正文必须在 admission/rate 前退出；同一 handler 的首个合法请求仍可
			// 使用唯一 token 并进入 Generate。
			fake.stored = storage.StoredReport{
				ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
				Content:    "ok",
			}
			healthy := doPost(mux, "/api/v1/reports")
			if healthy.Code != http.StatusCreated || fake.genCalls != 1 {
				t.Fatalf("healthy status=%d calls=%d, bad body consumed admission/rate", healthy.Code, fake.genCalls)
			}
		})
	}
}

func TestCreateReport_BodyByteBoundary(t *testing.T) {
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    "ok",
	}}
	payload := withReportRequestID(`{}`)
	exact := `{}` + strings.Repeat(" ", maxReportCreateBodyBytes-len(payload))
	if len(withReportRequestID(exact)) != maxReportCreateBodyBytes {
		t.Fatalf("exact fixture=%d, want %d", len(exact), maxReportCreateBodyBytes)
	}
	if rec := doPostBody(newReportsMux(fake), "/api/v1/reports", exact); rec.Code != http.StatusCreated {
		t.Fatalf("exact status=%d body=%q", rec.Code, rec.Body.String())
	}
}

// TestCreateReport_ExplicitParams:显式 format/lang/from/to/server_id/kind => 全部正确透传。
func TestCreateReport_ExplicitParams(t *testing.T) {
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID2, "markdown"),
	}}
	const from = "2026-08-01T00:00:00Z"
	const to = "2026-08-05T00:00:00Z"
	url := "/api/v1/reports?format=markdown&lang=en&from=" + from + "&to=" + to +
		"&server_id=" + apiTestServerID + "&kind=security_summary"
	rec := doPost(newReportsMux(fake), url)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	if fake.gotReq.Format != report.FormatMarkdown {
		t.Fatalf("format = %q, want markdown", fake.gotReq.Format)
	}
	if fake.gotReq.Lang != report.LangEN {
		t.Fatalf("lang = %q, want en", fake.gotReq.Lang)
	}
	wantFrom, _ := time.Parse(time.RFC3339, from)
	wantTo, _ := time.Parse(time.RFC3339, to)
	if !fake.gotReq.Window.From.Equal(wantFrom) || !fake.gotReq.Window.To.Equal(wantTo) {
		t.Fatalf("window = %+v, want [%s,%s)", fake.gotReq.Window, from, to)
	}
	if fake.gotReq.ServerID != apiTestServerID {
		t.Fatalf("server_id = %q, want %s", fake.gotReq.ServerID, apiTestServerID)
	}
	if fake.gotReq.Kind != "security_summary" {
		t.Fatalf("kind = %q, want security_summary", fake.gotReq.Kind)
	}
}

// TestCreateReport_BadParams:非法 format / lang、只给 from 不给 to、from 格式错 => 400,
// 且校验失败时绝不触达 service。
func TestCreateReport_BadParams(t *testing.T) {
	cases := []struct {
		name string
		url  string
	}{
		{"bad format", "/api/v1/reports?format=pdf"},
		{"bad lang", "/api/v1/reports?lang=fr"},
		{"bad kind", "/api/v1/reports?kind=secret_custom"},
		{"bad server", "/api/v1/reports?server_id=server-1"},
		{"only from", "/api/v1/reports?from=2026-08-01T00:00:00Z"},
		{"only to", "/api/v1/reports?to=2026-08-05T00:00:00Z"},
		{"bad from", "/api/v1/reports?from=nope&to=2026-08-05T00:00:00Z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeReportService{}
			rec := doPost(newReportsMux(fake), tc.url)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			if fake.genCalled {
				t.Fatalf("service.Generate should not be called on 400")
			}
		})
	}
}

// TestListReports:fake 返回 2 条 => 200 + reportListResponse{Count:2, Limit:Default};
// OrgID 固定为 DefaultOrgID。
func TestListReports(t *testing.T) {
	t0 := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	fake := &fakeReportService{list: []storage.ReportMeta{
		{ID: apiTestReportID2, Kind: "security_summary", Format: "markdown", CreatedAt: t0},
		{ID: apiTestReportID1, Kind: "security_summary", Format: "html", CreatedAt: t0},
	}}
	rec := do(t, newReportsMux(fake), "/api/v1/reports")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("Content-Length=%q, want %d", got, rec.Body.Len())
	}
	if rec.Body.Len() > maxReportListJSONBytes {
		t.Fatalf("list JSON=%d bytes, max %d", rec.Body.Len(), maxReportListJSONBytes)
	}
	var env reportListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Count != 2 {
		t.Fatalf("count = %d, want 2", env.Count)
	}
	if env.Limit != storage.DefaultReportListLimit {
		t.Fatalf("limit = %d, want %d (default)", env.Limit, storage.DefaultReportListLimit)
	}
	if fake.gotQuery.OrgID != storage.DefaultOrgID {
		t.Fatalf("org = %q, want %q", fake.gotQuery.OrgID, storage.DefaultOrgID)
	}
}

// TestListReports_BadLimit:limit 非数字 => 400。
func TestListReports_BadLimit(t *testing.T) {
	rec := do(t, newReportsMux(&fakeReportService{}), "/api/v1/reports?limit=abc")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
}

func TestListReportsCompositeCursor(t *testing.T) {
	created := time.Date(2026, 8, 5, 12, 0, 0, 123, time.UTC)
	fake := &fakeReportService{list: []storage.ReportMeta{
		{ID: apiTestReportID2, Kind: storage.ReportKindSecuritySummary, Format: storage.ReportFormatHTML, CreatedAt: created},
		{ID: apiTestReportID1, Kind: storage.ReportKindSecuritySummary, Format: storage.ReportFormatMarkdown, CreatedAt: created},
	}}
	upperID := strings.ToUpper(apiTestReportID2)
	url := "/api/v1/reports?limit=2&before=" + created.Format(time.RFC3339Nano) + "&before_id=" + upperID
	rec := do(t, newReportsMux(fake), url)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !fake.gotQuery.Before.Equal(created) || fake.gotQuery.BeforeID != apiTestReportID2 || fake.gotQuery.Offset != 0 {
		t.Fatalf("query cursor=%v/%q offset=%d", fake.gotQuery.Before, fake.gotQuery.BeforeID, fake.gotQuery.Offset)
	}
	var env reportListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if env.NextBefore != created.Format(time.RFC3339Nano) || env.NextBeforeID != apiTestReportID1 {
		t.Fatalf("next cursor=%q/%q", env.NextBefore, env.NextBeforeID)
	}

	short := &fakeReportService{list: fake.list[:1]}
	rec = do(t, newReportsMux(short), "/api/v1/reports?limit=2")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "next_before") {
		t.Fatalf("short page status=%d body=%s, want no cursor", rec.Code, rec.Body.String())
	}
}

// TestListReports_Empty:空结果的 items 必须序列化为 [](而非 null)。
func TestListReports_Empty(t *testing.T) {
	rec := do(t, newReportsMux(&fakeReportService{list: nil}), "/api/v1/reports")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("body = %s, want items:[]", rec.Body.String())
	}
}

func TestListReportsRejectsInvalidSuccessBeforeHeaders(t *testing.T) {
	badTime := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		items []storage.ReportMeta
		url   string
	}{
		{name: "bad uuid", items: []storage.ReportMeta{{ID: "secret-report-id", Kind: storage.ReportKindSecuritySummary, Format: "html"}}},
		{name: "bad kind", items: []storage.ReportMeta{{ID: apiTestReportID1, Kind: "secret_custom", Format: "html"}}},
		{name: "bad time", items: []storage.ReportMeta{{ID: apiTestReportID1, Kind: storage.ReportKindSecuritySummary, Format: "html", CreatedAt: badTime}}},
		{name: "over count", items: []storage.ReportMeta{
			apiTestReportMeta(apiTestReportID2, "html"), apiTestReportMeta(apiTestReportID1, "html"),
		}, url: "/api/v1/reports?limit=1"},
		{name: "out of order", items: []storage.ReportMeta{
			apiTestReportMeta(apiTestReportID1, "html"), apiTestReportMeta(apiTestReportID2, "html"),
		}},
		{name: "duplicate id", items: []storage.ReportMeta{
			apiTestReportMeta(apiTestReportID1, "html"), apiTestReportMeta(apiTestReportID1, "html"),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := tc.url
			if url == "" {
				url = "/api/v1/reports"
			}
			rec := do(t, newReportsMux(&fakeReportService{list: tc.items}), url)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status=%d body=%q, want fixed 500", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Length"); got != "" {
				t.Fatalf("failed response retained success Content-Length %q", got)
			}
			if got := rec.Body.String(); got != "{\"error\":\"internal error\"}\n" || strings.Contains(got, "secret") {
				t.Fatalf("body=%q, want fixed failure without sentinel", got)
			}
		})
	}
}

func TestListReportsRejectsInvalidFiltersBeforeService(t *testing.T) {
	for _, url := range []string{
		"/api/v1/reports?kind=custom",
		"/api/v1/reports?server_id=server-1",
		"/api/v1/reports?before=2026-08-05T12:00:00Z",
		"/api/v1/reports?before_id=" + apiTestReportID1,
		"/api/v1/reports?before=nope&before_id=" + apiTestReportID1,
		"/api/v1/reports?before=2026-08-05T12:00:00Z&before_id=report-1",
		"/api/v1/reports?before=2026-08-05T12:00:00Z&before_id=" + apiTestReportID1 + "&offset=0",
	} {
		fake := &fakeReportService{}
		rec := do(t, newReportsMux(fake), url)
		if rec.Code != http.StatusBadRequest || fake.listCalls != 0 {
			t.Fatalf("url=%s status=%d calls=%d, want 400/0", url, rec.Code, fake.listCalls)
		}
	}
}

func TestReportListJSONBufferExactLimitAndOverflow(t *testing.T) {
	var exact reportListJSONBuffer
	if n, err := exact.Write(make([]byte, maxReportListJSONBytes)); err != nil || n != maxReportListJSONBytes {
		t.Fatalf("exact write n=%d err=%v", n, err)
	}
	if n, err := exact.Write([]byte{'x'}); !errors.Is(err, errReportListResponseTooLarge) || n != 0 {
		t.Fatalf("overflow write n=%d err=%v, want fixed failure", n, err)
	}
}

// TestGetReport:命中 => 200 + 含正文;并断言 (orgID,id) 透传正确。
func TestGetReport(t *testing.T) {
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    "<html>hi</html>",
	}}
	rec := do(t, newReportsMux(fake), "/api/v1/reports/"+apiTestReportID1)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var got storage.StoredReport
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Content != "<html>hi</html>" {
		t.Fatalf("content = %q", got.Content)
	}
	if fake.gotID != apiTestReportID1 || fake.gotOrgID != storage.DefaultOrgID {
		t.Fatalf("got id=%q org=%q, want %s / %q", fake.gotID, fake.gotOrgID, apiTestReportID1, storage.DefaultOrgID)
	}
}

// TestGetReport_NotFound:ErrNotFound => 404。
func TestGetReport_NotFound(t *testing.T) {
	rec := do(t, newReportsMux(&fakeReportService{getErr: storage.ErrNotFound}), "/api/v1/reports/"+apiTestReportID2)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
}

// TestGetReportRaw_HTML:html 报告 => Content-Type text/html 且 body==content。
func TestGetReportRaw_HTML(t *testing.T) {
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    "<html>body</html>",
	}}
	rec := do(t, newReportsMux(fake), "/api/v1/reports/"+apiTestReportID1+"/raw")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("content-type = %q, want text/html; charset=utf-8", ct)
	}
	if rec.Body.String() != "<html>body</html>" {
		t.Fatalf("body = %q, want raw content", rec.Body.String())
	}
}

// TestGetReportRaw_Markdown:markdown 报告 => Content-Type text/markdown 且 body==content。
func TestGetReportRaw_Markdown(t *testing.T) {
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID2, "markdown"),
		Content:    "# hi",
	}}
	rec := do(t, newReportsMux(fake), "/api/v1/reports/"+apiTestReportID2+"/raw")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/markdown; charset=utf-8" {
		t.Fatalf("content-type = %q, want text/markdown; charset=utf-8", ct)
	}
	if rec.Body.String() != "# hi" {
		t.Fatalf("body = %q, want raw content", rec.Body.String())
	}
}

func TestStoredReportSuccessfulContentBoundary(t *testing.T) {
	oversize := strings.Repeat("report-secret-sentinel", storage.MaxReportContentBytes/8)
	if len(oversize) <= storage.MaxReportContentBytes {
		t.Fatalf("test fixture = %d bytes, want over %d", len(oversize), storage.MaxReportContentBytes)
	}
	cases := []struct {
		name   string
		method string
		path   string
	}{
		{name: "create", method: http.MethodPost, path: "/api/v1/reports"},
		{name: "get", method: http.MethodGet, path: "/api/v1/reports/" + apiTestReportID1},
		{name: "raw", method: http.MethodGet, path: "/api/v1/reports/" + apiTestReportID1 + "/raw"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeReportService{stored: storage.StoredReport{
				ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
				Content:    oversize,
			}}
			var req *http.Request
			if tc.method == http.MethodPost {
				req = httptest.NewRequest(tc.method, tc.path,
					strings.NewReader(withReportRequestID(`{}`)))
				req.Header.Set("Content-Type", "application/json")
			} else {
				req = httptest.NewRequest(tc.method, tc.path, nil)
			}
			rec := httptest.NewRecorder()
			newReportsMux(fake).ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500", rec.Code)
			}
			if strings.Contains(rec.Body.String(), "report-secret-sentinel") {
				t.Fatal("response leaked or partially wrote report content")
			}
			if got := rec.Body.String(); got != "{\"error\":\"internal error\"}\n" {
				t.Fatalf("body = %q, want fixed error", got)
			}
		})
	}
}

func TestStoredReportRejectsInvalidUTF8AndFormat(t *testing.T) {
	cases := []storage.StoredReport{
		{ReportMeta: apiTestReportMeta(apiTestReportID1, "html"), Content: string([]byte{'x', 0xff})},
		{ReportMeta: apiTestReportMeta(apiTestReportID1, "text/plain"), Content: "sentinel"},
	}
	for i, stored := range cases {
		rec := do(t, newReportsMux(&fakeReportService{stored: stored}), "/api/v1/reports/"+apiTestReportID1+"/raw")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("case %d status = %d, want 500", i, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "sentinel") || strings.Contains(rec.Body.String(), "�") {
			t.Fatalf("case %d leaked invalid success value: %q", i, rec.Body.String())
		}
	}
}

func TestStoredReportJSONEscapeExpansionIsBounded(t *testing.T) {
	content := strings.Repeat("\x00", storage.MaxReportContentBytes)
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: apiTestReportMeta(apiTestReportID1, "html"),
		Content:    content,
	}}
	rec := do(t, newReportsMux(fake), "/api/v1/reports/"+apiTestReportID1)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body bytes=%d", rec.Code, rec.Body.Len())
	}
	if rec.Body.Len() > maxStoredReportJSONBytes {
		t.Fatalf("JSON response = %d bytes, max %d", rec.Body.Len(), maxStoredReportJSONBytes)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("Content-Length = %q, want %d", got, rec.Body.Len())
	}
}

func TestStoredReportJSONRejectsOversizedMetadataBeforeHeaders(t *testing.T) {
	// Content 本身合法；超大、不可信元数据通过 JSON 转义尝试放大完整响应。
	fake := &fakeReportService{stored: storage.StoredReport{
		ReportMeta: storage.ReportMeta{
			ID:     apiTestReportID1,
			Kind:   strings.Repeat("\x00", 2<<20),
			Format: "html",
		},
		Content: "ok",
	}}
	rec := do(t, newReportsMux(fake), "/api/v1/reports/"+apiTestReportID1)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if got := rec.Header().Get("Content-Length"); got != "" {
		t.Fatalf("failed response retained success Content-Length %q", got)
	}
	if got := rec.Body.String(); got != "{\"error\":\"internal error\"}\n" {
		t.Fatalf("body = %q, want fixed error", got)
	}
}

const apiReportHTML = `<!DOCTYPE html>
<html lang="zh"><head><meta charset="utf-8"><title>报告</title><style>body{color:#111}</style></head>
<body><main class="wrap"><p>安全报告</p></main></body></html>`

func TestGetReportPDF(t *testing.T) {
	stored := storage.StoredReport{ReportMeta: apiTestReportMeta(apiTestReportID1, "html"), Content: apiReportHTML}
	t.Run("success is fully buffered with fixed headers", func(t *testing.T) {
		renderer := &fakePDFRenderer{pdf: apiTestPDF}
		fake := &fakeReportService{stored: stored}
		rec := do(t, newReportsMuxWithPDF(fake, renderer), "/api/v1/reports/"+apiTestReportID1+"/pdf")
		if rec.Code != http.StatusOK || rec.Body.String() != string(apiTestPDF) {
			t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
		}
		if renderer.calls != 1 || renderer.gotHTML != apiReportHTML {
			t.Fatalf("renderer calls=%d html=%q", renderer.calls, renderer.gotHTML)
		}
		for key, want := range map[string]string{
			"Content-Type":           "application/pdf",
			"Content-Length":         strconv.Itoa(len(apiTestPDF)),
			"Cache-Control":          "no-store",
			"X-Content-Type-Options": "nosniff",
			"Content-Disposition":    `attachment; filename="sentineledr-report-` + apiTestReportID1 + `.pdf"`,
		} {
			if got := rec.Header().Get(key); got != want {
				t.Fatalf("%s=%q want %q", key, got, want)
			}
		}
	})

	t.Run("markdown is rejected without renderer", func(t *testing.T) {
		renderer := &fakePDFRenderer{pdf: apiTestPDF}
		fake := &fakeReportService{stored: storage.StoredReport{ReportMeta: apiTestReportMeta(apiTestReportID1, "markdown"), Content: "# report"}}
		rec := do(t, newReportsMuxWithPDF(fake, renderer), "/api/v1/reports/"+apiTestReportID1+"/pdf")
		if rec.Code != http.StatusConflict || renderer.calls != 0 {
			t.Fatalf("status=%d calls=%d", rec.Code, renderer.calls)
		}
	})

	t.Run("unconfigured renderer is unavailable", func(t *testing.T) {
		rec := do(t, newReportsMux(&fakeReportService{stored: stored}), "/api/v1/reports/"+apiTestReportID1+"/pdf")
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
		}
	})

	for _, tc := range []struct {
		name     string
		renderer *fakePDFRenderer
		want     int
	}{
		{name: "busy", renderer: &fakePDFRenderer{err: reportpdf.ErrBusy}, want: http.StatusTooManyRequests},
		{name: "error", renderer: &fakePDFRenderer{err: errors.New("secret renderer error")}, want: http.StatusInternalServerError},
		{name: "panic", renderer: &fakePDFRenderer{panicValue: "secret renderer panic"}, want: http.StatusInternalServerError},
		{name: "bad magic", renderer: &fakePDFRenderer{pdf: []byte("not-pdf%%EOF")}, want: http.StatusInternalServerError},
		{name: "missing eof", renderer: &fakePDFRenderer{pdf: []byte("%PDF-1.7\nmissing")}, want: http.StatusInternalServerError},
	} {
		t.Run(tc.name+" has no partial success", func(t *testing.T) {
			rec := do(t, newReportsMuxWithPDF(&fakeReportService{stored: stored}, tc.renderer), "/api/v1/reports/"+apiTestReportID1+"/pdf")
			if rec.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%q", rec.Code, tc.want, rec.Body.String())
			}
			if rec.Header().Get("Content-Type") == "application/pdf" || strings.Contains(rec.Body.String(), "secret") {
				t.Fatalf("partial/leaked response: headers=%v body=%q", rec.Header(), rec.Body.String())
			}
		})
	}

	t.Run("bad id and cross tenant not found do not render", func(t *testing.T) {
		renderer := &fakePDFRenderer{pdf: apiTestPDF}
		bad := do(t, newReportsMuxWithPDF(&fakeReportService{stored: stored}, renderer), "/api/v1/reports/not-a-uuid/pdf")
		if bad.Code != http.StatusBadRequest || renderer.calls != 0 {
			t.Fatalf("bad status=%d calls=%d", bad.Code, renderer.calls)
		}
		notFound := do(t, newReportsMuxWithPDF(&fakeReportService{getErr: storage.ErrNotFound}, renderer), "/api/v1/reports/"+apiTestReportID1+"/pdf")
		if notFound.Code != http.StatusNotFound || renderer.calls != 0 {
			t.Fatalf("not found status=%d calls=%d", notFound.Code, renderer.calls)
		}
	})
}
