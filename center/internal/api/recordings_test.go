package api

// RecordingsHandler 的 HTTP 层测试。复用 findings_test.go 里已定义的 discardLogger 与 do
// (同包,do 专用于 GET),仅新增一个实现 storage.RecordingReader 的伪实现与一个 mux 构造器。
// 测试全程走内存伪 store,不触碰任何 DB —— 录像端点是纯只读回放面,这正是窄读接口解耦的价值。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// fakeRecordingStore 是 storage.RecordingReader 的测试替身:记录收到的 RecordingListQuery /
// (orgID,id) 以断言参数透传,并按需返回预设结果或错误(含 storage.ErrNotFound)。
type fakeRecordingStore struct {
	// 注入项
	list       []storage.RecordingMeta
	stored     storage.StoredRecording
	listErr    error
	getErr     error
	panicValue any
	listCalls  int
	getCalls   int

	// 回放项(供断言透传)
	gotQuery storage.RecordingListQuery
	gotOrgID string
	gotID    string
}

func (f *fakeRecordingStore) ListRecordings(_ context.Context, q storage.RecordingListQuery) ([]storage.RecordingMeta, error) {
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

func (f *fakeRecordingStore) GetRecording(_ context.Context, orgID, id string) (storage.StoredRecording, error) {
	f.getCalls++
	if f.panicValue != nil {
		panic(f.panicValue)
	}
	f.gotOrgID = orgID
	f.gotID = id
	if f.getErr != nil {
		return storage.StoredRecording{}, f.getErr
	}
	return f.stored, nil
}

// newRecordingsMux 构造被测的已挂路由 mux(复用共享的 discardLogger 保持测试输出干净)。
func newRecordingsMux(store storage.RecordingReader) *http.ServeMux {
	h := NewRecordingsHandler(store, discardLogger())
	mux := http.NewServeMux()
	h.Register(mux)
	return mux
}

const (
	apiRecordingID  = "13500000-0000-4000-8000-000000000011"
	apiRecordingID2 = "13500000-0000-4000-8000-000000000012"
	apiRecordServer = "13500000-0000-4000-8000-000000000013"
)

func validRecordingMetaForAPI(id string, eventCount int) storage.RecordingMeta {
	return storage.RecordingMeta{
		ID: id, ServerID: apiRecordServer, SessionKind: "ssh_pty",
		EventCount: eventCount, CreatedAt: time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC),
	}
}

// TestListRecordings:fake 返回 2 条 => 200 + assetListResponse{Count:2, Limit:Default};
// OrgID 固定为 DefaultOrgID。
func TestListRecordings(t *testing.T) {
	fake := &fakeRecordingStore{list: []storage.RecordingMeta{
		func() storage.RecordingMeta {
			meta := validRecordingMetaForAPI(apiRecordingID2, 0)
			meta.SessionKind = "webshell"
			return meta
		}(),
		validRecordingMetaForAPI(apiRecordingID, 3),
	}}
	rec := do(t, newRecordingsMux(fake), "/api/v1/recordings")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var env recordingListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Count != 2 {
		t.Fatalf("count = %d, want 2", env.Count)
	}
	if env.Limit != storage.DefaultRecordingListLimit {
		t.Fatalf("limit = %d, want %d (default)", env.Limit, storage.DefaultRecordingListLimit)
	}
	if fake.gotQuery.OrgID != storage.DefaultOrgID {
		t.Fatalf("org = %q, want %q", fake.gotQuery.OrgID, storage.DefaultOrgID)
	}
	if env.NextBefore != "" || env.NextBeforeID != "" {
		t.Fatalf("short page advertised cursor=%q/%q", env.NextBefore, env.NextBeforeID)
	}
}

// TestListRecordings_Filters:server_id/trace_key/session_kind/limit/offset 全部正确透传;
// 负 offset 归零。
func TestListRecordings_Filters(t *testing.T) {
	fake := &fakeRecordingStore{}
	rec := do(t, newRecordingsMux(fake),
		"/api/v1/recordings?server_id="+apiRecordServer+"&trace_key=trace-1&session_kind=ssh_pty&limit=25&offset=-4")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	q := fake.gotQuery
	if q.ServerID != apiRecordServer || q.TraceKey != "trace-1" || q.SessionKind != "ssh_pty" {
		t.Fatalf("query filters = %+v", q)
	}
	if q.Limit != 25 {
		t.Fatalf("limit = %d, want 25", q.Limit)
	}
	if q.Offset != 0 {
		t.Fatalf("offset = %d, want 0 (negative clamped)", q.Offset)
	}
}

func TestListRecordings_FilterBoundaries(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  storage.RecordingListQuery
	}{
		{name: "trace exact", query: "trace_key=" + strings.Repeat("t", storage.MaxRecordingTraceKeyBytes), want: storage.RecordingListQuery{TraceKey: strings.Repeat("t", storage.MaxRecordingTraceKeyBytes)}},
		{name: "trace trimmed", query: "trace_key=%20trace-%E6%94%BB%E5%87%BB%E9%93%BE%20", want: storage.RecordingListQuery{TraceKey: "trace-攻击链"}},
		{name: "empty optional", query: "trace_key=&session_kind=", want: storage.RecordingListQuery{}},
		{name: "session exact", query: "session_kind=reverse_shell", want: storage.RecordingListQuery{SessionKind: "reverse_shell"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeRecordingStore{}
			rec := do(t, newRecordingsMux(fake), "/api/v1/recordings?"+tt.query)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			if fake.listCalls != 1 || fake.gotQuery.TraceKey != tt.want.TraceKey || fake.gotQuery.SessionKind != tt.want.SessionKind {
				t.Fatalf("calls/query = %d/%+v, want filters %+v", fake.listCalls, fake.gotQuery, tt.want)
			}
		})
	}
}

func TestListRecordings_InvalidFiltersFailBeforeStore(t *testing.T) {
	tests := []struct {
		name     string
		rawQuery string
	}{
		{name: "trace too long", rawQuery: "trace_key=" + strings.Repeat("t", storage.MaxRecordingTraceKeyBytes+1)},
		{name: "trace invalid utf8", rawQuery: "trace_key=%FF"},
		{name: "trace nul", rawQuery: "trace_key=trace%00key"},
		{name: "trace cr", rawQuery: "trace_key=trace%0Dkey"},
		{name: "trace lf", rawQuery: "trace_key=trace%0Akey"},
		{name: "session unknown", rawQuery: "session_kind=cron_shell"},
		{name: "session uppercase", rawQuery: "session_kind=SSH_PTY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeRecordingStore{}
			rec := do(t, newRecordingsMux(fake), "/api/v1/recordings?"+tt.rawQuery)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			if fake.listCalls != 0 {
				t.Fatalf("ListRecordings calls = %d, want 0", fake.listCalls)
			}
			if strings.Contains(rec.Body.String(), "cron_shell") || strings.Contains(rec.Body.String(), "SSH_PTY") ||
				strings.Contains(rec.Body.String(), strings.Repeat("t", 32)) {
				t.Fatalf("response reflected invalid selector: %s", rec.Body.String())
			}
		})
	}
}

// TestListRecordings_BadLimit:limit 非数字 => 400。
func TestListRecordings_BadLimit(t *testing.T) {
	rec := do(t, newRecordingsMux(&fakeRecordingStore{}), "/api/v1/recordings?limit=abc")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
}

// TestListRecordings_BadOffset:offset 非数字 => 400。
func TestListRecordings_BadOffset(t *testing.T) {
	rec := do(t, newRecordingsMux(&fakeRecordingStore{}), "/api/v1/recordings?offset=xyz")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
}

func TestListRecordingsCompositeCursor(t *testing.T) {
	created := time.Date(2026, 8, 18, 5, 6, 7, 8000000, time.UTC)
	newer := validRecordingMetaForAPI(apiRecordingID2, 0)
	newer.CreatedAt = created
	older := validRecordingMetaForAPI(apiRecordingID, 0)
	older.CreatedAt = created
	fake := &fakeRecordingStore{list: []storage.RecordingMeta{newer, older}}
	url := "/api/v1/recordings?limit=2&before=" + created.Format(time.RFC3339Nano) +
		"&before_id=" + strings.ToUpper(apiRecordingID2)
	rec := do(t, newRecordingsMux(fake), url)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !fake.gotQuery.Before.Equal(created) || fake.gotQuery.BeforeID != apiRecordingID2 || fake.gotQuery.Offset != 0 {
		t.Fatalf("query cursor=%v/%q offset=%d", fake.gotQuery.Before, fake.gotQuery.BeforeID, fake.gotQuery.Offset)
	}
	var env recordingListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if env.NextBefore != created.Format(time.RFC3339Nano) || env.NextBeforeID != apiRecordingID {
		t.Fatalf("next cursor=%q/%q", env.NextBefore, env.NextBeforeID)
	}
}

func TestListRecordingsRejectsInvalidCursorBeforeStore(t *testing.T) {
	for _, path := range []string{
		"/api/v1/recordings?before=2026-08-18T05:06:07Z",
		"/api/v1/recordings?before_id=" + apiRecordingID,
		"/api/v1/recordings?before=bad&before_id=" + apiRecordingID,
		"/api/v1/recordings?before=2026-08-18T05:06:07Z&before_id=bad",
		"/api/v1/recordings?before=2026-08-18T05:06:07Z&before_id=" + apiRecordingID + "&offset=0",
	} {
		fake := &fakeRecordingStore{}
		rec := do(t, newRecordingsMux(fake), path)
		if rec.Code != http.StatusBadRequest || fake.listCalls != 0 {
			t.Fatalf("%s status/calls=%d/%d body=%s", path, rec.Code, fake.listCalls, rec.Body.String())
		}
	}
}

func TestListRecordingsRejectsUnorderedOrDuplicateSuccess(t *testing.T) {
	newer := validRecordingMetaForAPI(apiRecordingID2, 0)
	older := validRecordingMetaForAPI(apiRecordingID, 0)
	for _, items := range [][]storage.RecordingMeta{{older, newer}, {newer, newer}} {
		rec := do(t, newRecordingsMux(&fakeRecordingStore{list: items}), "/api/v1/recordings?limit=2")
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), apiRecordingID) {
			t.Fatalf("status/body=%d/%q", rec.Code, rec.Body.String())
		}
	}
}

// TestListRecordings_Empty:空结果的 items 必须序列化为 [](而非 null)。
func TestListRecordings_Empty(t *testing.T) {
	rec := do(t, newRecordingsMux(&fakeRecordingStore{list: nil}), "/api/v1/recordings")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("body = %s, want items:[]", rec.Body.String())
	}
}

// TestGetRecording:命中 => 200 + 含时间线;并断言 (orgID,id) 透传正确。
func TestGetRecording(t *testing.T) {
	ts := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	fake := &fakeRecordingStore{stored: storage.StoredRecording{
		RecordingMeta: validRecordingMetaForAPI(apiRecordingID, 1),
		Timeline: []storage.RecordingEvent{
			{TS: ts, Kind: "exec", Detail: "whoami"},
		},
	}}
	rec := do(t, newRecordingsMux(fake), "/api/v1/recordings/"+apiRecordingID)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var got storage.StoredRecording
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ID != apiRecordingID || len(got.Timeline) != 1 || got.Timeline[0].Detail != "whoami" {
		t.Fatalf("body = %+v", got)
	}
	if fake.gotID != apiRecordingID || fake.gotOrgID != storage.DefaultOrgID {
		t.Fatalf("got id=%q org=%q, want %s / %q", fake.gotID, fake.gotOrgID, apiRecordingID, storage.DefaultOrgID)
	}
}

// TestGetRecording_NotFound:ErrNotFound => 404。
func TestGetRecording_NotFound(t *testing.T) {
	rec := do(t, newRecordingsMux(&fakeRecordingStore{getErr: storage.ErrNotFound}), "/api/v1/recordings/"+apiRecordingID2)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
}

// TestReplay:命中 => 200 + 直出时间线 JSON 数组(非 StoredRecording 信封)。
func TestReplay(t *testing.T) {
	ts := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	fake := &fakeRecordingStore{stored: storage.StoredRecording{
		RecordingMeta: validRecordingMetaForAPI(apiRecordingID, 2),
		Timeline: []storage.RecordingEvent{
			{TS: ts, Kind: "exec", Detail: "whoami"},
			{TS: ts, Kind: "file", Detail: "/etc/passwd"},
		},
	}}
	rec := do(t, newRecordingsMux(fake), "/api/v1/recordings/"+apiRecordingID+"/replay")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	// 直出的是数组,不是对象:解码成 []RecordingEvent 应成功。
	var events []storage.RecordingEvent
	if err := json.Unmarshal(rec.Body.Bytes(), &events); err != nil {
		t.Fatalf("decode timeline array: %v; body=%s", err, rec.Body.String())
	}
	if len(events) != 2 || events[0].Kind != "exec" || events[1].Detail != "/etc/passwd" {
		t.Fatalf("events = %+v", events)
	}
}

// TestReplay_EmptyTimeline:nil 时间线必须直出为 [](而非 null),播放器可无条件遍历。
func TestReplay_EmptyTimeline(t *testing.T) {
	fake := &fakeRecordingStore{stored: storage.StoredRecording{
		RecordingMeta: func() storage.RecordingMeta {
			meta := validRecordingMetaForAPI("13500000-0000-4000-8000-000000000019", 0)
			meta.SessionKind = "reverse_shell"
			return meta
		}(),
		// Timeline 留 nil。
	}}
	rec := do(t, newRecordingsMux(fake), "/api/v1/recordings/13500000-0000-4000-8000-000000000019/replay")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if got := strings.TrimSpace(rec.Body.String()); got != "[]" {
		t.Fatalf("body = %q, want []", got)
	}
}

// TestReplay_NotFound:ErrNotFound => 404。
func TestReplay_NotFound(t *testing.T) {
	rec := do(t, newRecordingsMux(&fakeRecordingStore{getErr: storage.ErrNotFound}), "/api/v1/recordings/"+apiRecordingID2+"/replay")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
}

func TestRecordingsRejectInvalidSuccessWithoutPartialOK(t *testing.T) {
	bad := validRecordingMetaForAPI(apiRecordingID2, 0)
	bad.ActorUser = "sentinel\nsecret"
	list := newRecordingsMux(&fakeRecordingStore{list: []storage.RecordingMeta{
		validRecordingMetaForAPI(apiRecordingID, 0), bad,
	}})
	listRec := do(t, list, "/api/v1/recordings")
	if listRec.Code != http.StatusInternalServerError || strings.Contains(listRec.Body.String(), "sentinel") {
		t.Fatalf("list status/body=%d/%q", listRec.Code, listRec.Body.String())
	}

	stored := storage.StoredRecording{
		RecordingMeta: validRecordingMetaForAPI(apiRecordingID, 1),
		Timeline: []storage.RecordingEvent{{
			TS: time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC), Kind: "bad", Detail: "sentinel-secret",
		}},
	}
	for _, path := range []string{
		"/api/v1/recordings/" + apiRecordingID,
		"/api/v1/recordings/" + apiRecordingID + "/replay",
	} {
		rec := do(t, newRecordingsMux(&fakeRecordingStore{stored: stored}), path)
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "sentinel") {
			t.Fatalf("%s status/body=%d/%q", path, rec.Code, rec.Body.String())
		}
	}
}

func TestWriteRecordingJSONCommitsOnlyAfterBoundedEncode(t *testing.T) {
	exact := httptest.NewRecorder()
	if !writeRecordingJSON(exact, "abc", len(`"abc"`)+1) {
		t.Fatal("exact-sized response rejected")
	}
	if exact.Code != http.StatusOK || exact.Body.String() != `"abc"`+"\n" {
		t.Fatalf("exact status/body=%d/%q", exact.Code, exact.Body.String())
	}

	over := httptest.NewRecorder()
	if writeRecordingJSON(over, "abc", len(`"abc"`)) {
		t.Fatal("oversized response accepted")
	}
	if over.Body.Len() != 0 || over.Header().Get("Content-Type") != "" {
		t.Fatalf("oversized response committed body/header=%q/%q", over.Body.String(), over.Header().Get("Content-Type"))
	}
}

func TestCloneStoredRecordingFreezesMutableValues(t *testing.T) {
	started := time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)
	original := storage.StoredRecording{
		RecordingMeta: validRecordingMetaForAPI(apiRecordingID, 1),
		Timeline:      []storage.RecordingEvent{{TS: started, Kind: "exec", Detail: "safe"}},
	}
	original.StartedAt = &started
	cloned := cloneStoredRecording(original)
	original.Timeline[0].Detail = "mutated"
	changed := started.Add(time.Hour)
	*original.StartedAt = changed
	if cloned.Timeline[0].Detail != "safe" || !cloned.StartedAt.Equal(time.Date(2026, 8, 5, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("clone changed: %+v", cloned)
	}
}
