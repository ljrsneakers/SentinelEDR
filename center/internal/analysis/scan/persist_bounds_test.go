package scan

// M4.515a：补齐 M4.513a 落库规范化（D-42，persist_bounds.go）的单元测试。
//
// 覆盖四条承重性质：
//   - trace_key：诚实键逐字节恒等；超长/非法 UTF-8/含 NUL 的键改写为“可落库前缀 + …sha256: +
//     原值摘要”，总长不超过 2304 字节、合法 UTF-8、确定且幂等，不同原值不因截断/替换而合并；
//   - events.data：只把 NUL 换成 U+FFFD（键与嵌套值都覆盖），其余内容（含大整数字面量、字面
//     反斜杠转义）逐字保留，且不修改来源事件；
//   - Finding/攻击链时间线：按 storage 读侧常量做 rune 边界截断与 entity 数量/键/值/JSON
//     预算收敛，结果能通过 storage 读侧成功值验证，情报富化追加的键同样计费；
//   - Processor 接线：Handle 写出的事件行、Finding 行与攻击链时间线都已规范化，同一记录重放
//     写出完全相同的行，相同超长原值仍缝合到同一条攻击链。

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/chain"
	"github.com/sentineledr/center/internal/analysis/threatintel"
	"github.com/sentineledr/center/internal/analysis/triage"
	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

const (
	m4515aFindingID = "51500000-0000-4000-8000-000000000001"
	m4515aServerID  = "51500000-0000-4000-8000-000000000002"
	m4515aChainID   = "51500000-0000-4000-8000-000000000003"
)

// m4515aIncompressible 生成确定性的高熵 ASCII 文本（SHA-256 计数器流的 base64url），
// 模拟被攻陷 Agent 发送的不可压缩超长键：PostgreSQL 无法靠 TOAST 压缩把它塞进 B-tree。
func m4515aIncompressible(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		sum := sha256.Sum256([]byte("m4515a-" + strconv.Itoa(i)))
		b.WriteString(base64.RawURLEncoding.EncodeToString(sum[:]))
	}
	return b.String()[:n]
}

// m4515aDigestSuffix 独立计算改写后 trace_key 应携带的后缀：摘要必须覆盖原始字节。
func m4515aDigestSuffix(original string) string {
	sum := sha256.Sum256([]byte(original))
	return persistedTraceDigestMarker + hex.EncodeToString(sum[:])
}

func m4515aPersistable(s string) bool {
	return utf8.ValidString(s) && !strings.Contains(s, "\x00")
}

func TestNormalizePersistedTraceKeyPreservesHonestKeys(t *testing.T) {
	// 诚实采集器展示路径上限 2048 字节，加最长固定前缀约 2058 字节（M4.513a 注释）。
	wordpressPath := "wordpress:/" + strings.Repeat("d", 2047)
	if len(wordpressPath) != 2058 {
		t.Fatalf("fixture length=%d, want 2058", len(wordpressPath))
	}
	for name, key := range map[string]string{
		"empty":                  "",
		"ip":                     "45.9.148.99",
		"prefixed-2058":          wordpressPath,
		"cjk-path":               "fim:/www/wwwroot/站点/上传/" + strings.Repeat("文件", 300),
		"exact-limit-ascii":      strings.Repeat("a", maxPersistedTraceKeyBytes),
		"exact-limit-multibyte":  strings.Repeat("中", maxPersistedTraceKeyBytes/3),
		"literal-replacement":    "session:\uFFFD",
		"looks-like-digest-form": "x" + m4515aDigestSuffix("other"),
		"tab-and-newline":        "proc:1\t2\n3",
	} {
		t.Run(name, func(t *testing.T) {
			if got := normalizePersistedTraceKey(key); got != key {
				t.Fatalf("诚实键被改写：len %d -> %d", len(key), len(got))
			}
		})
	}
}

func TestNormalizePersistedTraceKeyRewritesUnpersistableKeys(t *testing.T) {
	asciiPrefix := maxPersistedTraceKeyBytes - len(m4515aDigestSuffix(""))
	if len(m4515aDigestSuffix("")) != len(persistedTraceDigestMarker)+64 || asciiPrefix != 2230 {
		t.Fatalf("摘要后缀长度=%d，可用前缀=%d", len(m4515aDigestSuffix("")), asciiPrefix)
	}
	huge := m4515aIncompressible(1 << 20)
	oversize3000 := m4515aIncompressible(3000)
	// "ab" + 3 字节 rune：2230 字节预算落在 rune 中间，前缀只能取到 2228 字节。
	multibyte := "ab" + strings.Repeat("中", 1000)
	mixed := "x\x00y\xff" + m4515aIncompressible(2500)
	for _, tc := range []struct {
		name       string
		key        string
		wantPrefix string
		wantLen    int // 0 表示不检查精确总长
	}{
		{name: "oversize-by-one", key: m4515aIncompressible(maxPersistedTraceKeyBytes + 1),
			wantPrefix: m4515aIncompressible(maxPersistedTraceKeyBytes + 1)[:asciiPrefix],
			wantLen:    maxPersistedTraceKeyBytes},
		{name: "oversize-3000", key: oversize3000, wantPrefix: oversize3000[:asciiPrefix],
			wantLen: maxPersistedTraceKeyBytes},
		{name: "oversize-1MiB", key: huge, wantPrefix: huge[:asciiPrefix], wantLen: maxPersistedTraceKeyBytes},
		{name: "multibyte-rune-boundary", key: multibyte, wantPrefix: "ab" + strings.Repeat("中", 742),
			wantLen: 2228 + len(m4515aDigestSuffix(""))},
		{name: "invalid-utf8-short", key: "ip:\xff\xfe45.9.148.99", wantPrefix: "ip:\uFFFD\uFFFD45.9.148.99"},
		{name: "nul-short", key: "session:\x00abc", wantPrefix: "session:\uFFFDabc"},
		{name: "oversize-with-nul-and-invalid", key: mixed,
			wantPrefix: persistableText(mixed[:4]) + mixed[4:asciiPrefix-4]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizePersistedTraceKey(tc.key)
			suffix := m4515aDigestSuffix(tc.key)
			if len(got) > maxPersistedTraceKeyBytes || !m4515aPersistable(got) {
				t.Fatalf("改写结果不可落库：len=%d valid=%v", len(got), utf8.ValidString(got))
			}
			if !strings.HasSuffix(got, suffix) {
				t.Fatalf("改写结果未携带原值 SHA-256：%q", got[max(0, len(got)-80):])
			}
			if prefix := strings.TrimSuffix(got, suffix); prefix != tc.wantPrefix {
				t.Fatalf("前缀不符：len=%d want len=%d", len(prefix), len(tc.wantPrefix))
			}
			if tc.wantLen != 0 && len(got) != tc.wantLen {
				t.Fatalf("总长=%d，want %d", len(got), tc.wantLen)
			}
			if again := normalizePersistedTraceKey(tc.key); again != got {
				t.Fatal("同一原值两次规范化结果不同（PEL 重投会写出不同行）")
			}
			if fixed := normalizePersistedTraceKey(got); fixed != got {
				t.Fatal("对规范化结果再规范化不是恒等（Handle 与 persistEvent 两次调用会漂移）")
			}
		})
	}
}

func TestNormalizePersistedTraceKeySeparatesDistinctOriginals(t *testing.T) {
	base := m4515aIncompressible(3000)
	sharedTail := base[:2999] + "X"
	if base[2999] == 'X' {
		t.Fatal("fixture must differ in the last byte")
	}
	pairs := []struct {
		name string
		a, b string
	}{
		// 共享远超可落库前缀的长前缀：纯截断会把两者合并为同一 trace。
		{name: "shared-2999-byte-prefix", a: base, b: sharedTail},
		// 仅在不可落库字节上不同：纯替换会把两者合并。
		{name: "nul-vs-invalid-oversize", a: base + "\x00", b: base + "\xff"},
		{name: "nul-vs-invalid-short", a: "k\x00", b: "k\xff"},
		// NUL 键绝不与诚实的字面 U+FFFD 键合并。
		{name: "nul-vs-literal-replacement", a: "k\x00", b: "k\uFFFD"},
		{name: "invalid-vs-literal-replacement", a: "k\xff", b: "k\uFFFD"},
		// 恰在上限的诚实键与多一个字节的超限键。
		{name: "limit-vs-limit-plus-one", a: base[:maxPersistedTraceKeyBytes], b: base[:maxPersistedTraceKeyBytes+1]},
	}
	for _, tc := range pairs {
		t.Run(tc.name, func(t *testing.T) {
			if normalizePersistedTraceKey(tc.a) == normalizePersistedTraceKey(tc.b) {
				t.Fatal("不同原值被规范化为同一 trace_key")
			}
		})
	}
	// 同一超长原值的不同副本（不同 string 头）仍落到同一 trace，攻击链缝合不受影响。
	copyOfBase := string([]byte(base))
	if normalizePersistedTraceKey(base) != normalizePersistedTraceKey(copyOfBase) {
		t.Fatal("相同原值得到不同 trace_key")
	}
}

// m4515aReplaceNUL 是期望值的独立实现：递归地把字符串值与键中的 NUL 换成 U+FFFD。
func m4515aReplaceNUL(value any) any {
	switch typed := value.(type) {
	case string:
		return strings.ReplaceAll(typed, "\x00", "\uFFFD")
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[strings.ReplaceAll(key, "\x00", "\uFFFD")] = m4515aReplaceNUL(item)
		}
		return out
	case map[string]string:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[strings.ReplaceAll(key, "\x00", "\uFFFD")] = strings.ReplaceAll(item, "\x00", "\uFFFD")
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = m4515aReplaceNUL(item)
		}
		return out
	default:
		return typed
	}
}

// m4515aContainsNUL 判断解码后的 JSON 值（键或字符串值）是否含 NUL。直接在编码文本上
// 找 `\u0000` 会误中字面反斜杠转义，因此必须先解码再判断。
func m4515aContainsNUL(value any) bool {
	switch typed := value.(type) {
	case string:
		return strings.Contains(typed, "\x00")
	case map[string]any:
		for key, item := range typed {
			if strings.Contains(key, "\x00") || m4515aContainsNUL(item) {
				return true
			}
		}
	case []any:
		for _, item := range typed {
			if m4515aContainsNUL(item) {
				return true
			}
		}
	}
	return false
}

// m4515aCanonicalJSON 把任意值编码后以 UseNumber 解回，便于比较“编码后的内容”而非 Go 类型。
func m4515aCanonicalJSON(t *testing.T, value any) any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var out any
	if err := decoder.Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func TestPersistedEventDataReplacesOnlyNUL(t *testing.T) {
	event := model.Event{
		Title:    "ti\x00tle",
		Severity: "high",
		Score:    80,
		Message:  "msg\x00body <b>&amp;</b>",
		Entities: map[string]string{"file": "/www/a\x00.php", "k\x00": "v", "ip": "45.9.148.99"},
		Data: map[string]any{
			"nested": map[string]any{
				"list":   []any{"x\x00y", float64(1.5), true, nil, "keep", []any{"deep\x00"}},
				"\x00k":  "v",
				"intact": "no nul here",
			},
			// 字面 6 字符 `\u0000` 不是 NUL，必须原样保留。
			"literal_escape": `\u0000`,
			// 反斜杠后紧跟真实 NUL：只替换 NUL，反斜杠保留。
			"backslash_nul": "\\\x00",
			// 超出 float64 精度的整数字面量必须逐字保留（UseNumber 解回）。
			"big_number": json.Number("12345678901234567890123"),
			"html":       "<script>&</script>",
		},
	}
	before := m4515aCanonicalJSON(t, eventData(event))

	got := persistedEventData(event)

	if m4515aContainsNUL(m4515aCanonicalJSON(t, got)) {
		t.Fatal("落库投影编码后仍含 JSONB 拒收的 NUL")
	}
	want := m4515aCanonicalJSON(t, m4515aReplaceNUL(eventData(event)))
	if gotCanonical := m4515aCanonicalJSON(t, got); !reflect.DeepEqual(gotCanonical, want) {
		t.Fatalf("除 NUL 外内容被改变：\n got=%v\nwant=%v", gotCanonical, want)
	}
	detail, ok := got["detail"].(map[string]any)
	if !ok {
		t.Fatalf("detail 形状=%T", got["detail"])
	}
	if detail["literal_escape"] != `\u0000` {
		t.Fatalf("字面转义被误改：%q", detail["literal_escape"])
	}
	if detail["backslash_nul"] != "\\\uFFFD" {
		t.Fatalf("反斜杠+NUL 处理错误：%q", detail["backslash_nul"])
	}
	if number, ok := detail["big_number"].(json.Number); !ok || number.String() != "12345678901234567890123" {
		t.Fatalf("大整数字面量未逐字保留：%#v", detail["big_number"])
	}
	nested, ok := detail["nested"].(map[string]any)
	if !ok {
		t.Fatalf("nested 形状=%T", detail["nested"])
	}
	if _, ok := nested["\uFFFDk"]; !ok {
		t.Fatalf("嵌套键中的 NUL 未替换：%v", nested)
	}
	// 来源事件（语义消费者读取的原始 Event）不得被修改。
	if after := m4515aCanonicalJSON(t, eventData(event)); !reflect.DeepEqual(after, before) {
		t.Fatal("persistedEventData 修改了来源事件")
	}
	if !strings.Contains(event.Title, "\x00") || !strings.Contains(event.Entities["file"], "\x00") {
		t.Fatal("来源事件中的 NUL 被原地替换")
	}
}

func TestJSONBSafeObjectLeavesNULFreeDataIdentical(t *testing.T) {
	for name, data := range map[string]map[string]any{
		"decoded-shapes": {"s": "x", "n": float64(1), "b": true, "z": nil, "l": []any{"a", map[string]any{"k": "v"}},
			"num": json.Number("7"), "ss": []string{"a"}, "ms": map[string]string{"k": "v"}},
		// 未知类型走保守编码路径；编码结果无 \u0000 时仍原样返回同一 map。
		"unknown-types": {"ints": []int{1, 2}, "struct": struct{ A string }{A: "a"}, "mi": map[string]int{"k": 1}},
	} {
		t.Run(name, func(t *testing.T) {
			got := jsonbSafeObject(data)
			if reflect.ValueOf(got).Pointer() != reflect.ValueOf(data).Pointer() {
				t.Fatal("无 NUL 的数据未走恒等路径")
			}
		})
	}
	if got := jsonbSafeObject(nil); got != nil {
		t.Fatalf("nil 数据=%v", got)
	}
}

func TestJSONBSafeObjectReplacementCollisionIsDeterministic(t *testing.T) {
	// 替换后两个键重名：按 encoding/json 排序后的后者（原始字节序更大的 "a\uFFFD"）为准。
	for i := 0; i < 32; i++ {
		got := jsonbSafeObject(map[string]any{"a\x00": "first", "a\uFFFD": "second", "z": "keep"})
		if len(got) != 2 || got["a\uFFFD"] != "second" || got["z"] != "keep" {
			t.Fatalf("第 %d 次结果=%v", i, got)
		}
	}
}

func TestJSONBSafeObjectMarshalFailureFallsBackToStoreSemantics(t *testing.T) {
	// 非有限浮点已被 ingest/Consumer 的 Event 成功值边界拒绝；此处只锁定“编码失败原样返回、
	// 交由 Store 既有错误语义”的文档化行为，不在规范化层吞掉或伪造数据。
	data := map[string]any{"bad": math.Inf(1), "nul": "\x00"}
	got := jsonbSafeObject(data)
	if reflect.ValueOf(got).Pointer() != reflect.ValueOf(data).Pointer() {
		t.Fatal("编码失败时应原样返回")
	}
}

func TestReplaceJSONNULEscapesSkipsEscapedBackslash(t *testing.T) {
	raw := []byte(`{"a":"\\u0000","b":"\u0000","c":"\\\u0000","d":"x\u0000\u0000y"}`)
	replaceJSONNULEscapes(raw)
	want := `{"a":"\\u0000","b":"\ufffd","c":"\\\ufffd","d":"x\ufffd\ufffdy"}`
	if string(raw) != want {
		t.Fatalf("got  %s\nwant %s", raw, want)
	}
}

// m4515aStoredFinding 用读侧需要的稳定元数据包装一行待落库 Finding。
func m4515aStoredFinding(row storage.FindingRow) storage.Finding {
	return storage.Finding{ID: m4515aFindingID, ServerID: m4515aServerID, Type: row.Type,
		Title: row.Title, Description: row.Description, Score: row.Score, Confidence: row.Confidence,
		Severity: row.Severity, Status: "open", Entities: row.Entities, AISummary: row.AISummary,
		Version: 1, AssignmentVersion: 1, CreatedAt: time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC)}
}

func m4515aAssertFindingReadable(t *testing.T, row storage.FindingRow) {
	t.Helper()
	if err := storage.ValidateFindingList([]storage.Finding{m4515aStoredFinding(row)}, 1); err != nil {
		t.Fatalf("规范化后的 Finding 仍被读侧整页拒绝：%v", err)
	}
	if len(row.Entities) > storage.MaxFindingEntities {
		t.Fatalf("entities=%d > %d", len(row.Entities), storage.MaxFindingEntities)
	}
	for key, value := range row.Entities {
		if key == "" || len(key) > storage.MaxFindingEntityKeyBytes || !m4515aPersistable(key) ||
			len(value) > storage.MaxFindingEntityValueBytes || !m4515aPersistable(value) {
			t.Fatalf("entity 越界：key len=%d value len=%d", len(key), len(value))
		}
	}
	encoded, err := json.Marshal(row.Entities)
	if err != nil || len(encoded) > storage.MaxFindingEntitiesJSONBytes {
		t.Fatalf("entities JSON=%d err=%v", len(encoded), err)
	}
	for name, text := range map[string]string{"title": row.Title, "description": row.Description, "ai_summary": row.AISummary} {
		if !m4515aPersistable(text) {
			t.Fatalf("%s 不可落库", name)
		}
	}
}

func m4515aHonestFinding() storage.FindingRow {
	return storage.FindingRow{OrgID: storage.DefaultOrgID, ServerID: m4515aServerID, EventID: 7,
		Type: "webshell", Title: "eval upload", Description: "a webshell was uploaded <b>",
		Score: 80, Confidence: 0.5, Severity: "high",
		Entities:  map[string]string{"file": "/www/wwwroot/s/x.php", "ip": "45.9.148.99", "note": `"quoted" & <tag>`},
		AISummary: "clear webshell"}
}

func TestBoundPersistedFindingKeepsHonestRowsUnchanged(t *testing.T) {
	row := m4515aHonestFinding()
	got := boundPersistedFinding(row)
	if !reflect.DeepEqual(got, row) {
		t.Fatalf("诚实 Finding 被改写：%+v", got)
	}
	if reflect.ValueOf(got.Entities).Pointer() != reflect.ValueOf(row.Entities).Pointer() {
		t.Fatal("合法 entities 未走恒等快速路径")
	}
	// 恰在逐值上限的值与 64 个条目同样是诚实形态。
	row.Entities = make(map[string]string, storage.MaxFindingEntities)
	for i := 0; i < storage.MaxFindingEntities; i++ {
		row.Entities[fmt.Sprintf("k%02d", i)] = "v"
	}
	row.Entities["k00"] = strings.Repeat("a", storage.MaxFindingEntityValueBytes)
	row.Title = strings.Repeat("t", storage.MaxFindingTitleBytes)
	if got := boundPersistedFinding(row); !reflect.DeepEqual(got, row) {
		t.Fatal("恰在上限的 Finding 被改写")
	}
}

// m4515aCJKKey 恰为 64 字节（21 个 3 字节 rune + 1 字节），按字节序排在全部 ASCII 键之后。
var m4515aCJKKey = strings.Repeat("中", 21) + "x"

func m4515aHostileFinding() storage.FindingRow {
	entities := map[string]string{
		"":                      "empty key is dropped",
		strings.Repeat("k", 65): "oversize key is dropped",
		"dup\x00":               "first after normalization",
		"dup\uFFFD":             "second after normalization",
		"bad\xff":               "invalid key byte",
		"nul":                   "value\x00with nul",
		"ip":                    "45.9.148.99",
		"big":                   strings.Repeat("a", storage.MaxFindingEntityValueBytes+808),
		m4515aCJKKey:            "sorted after every ascii key",
	}
	// 70 个 JSON 成本偏高（'<' 计 6 字节）但总量不触 JSON 预算的条目，使数量上限成为约束。
	for i := 0; i < 70; i++ {
		entities[fmt.Sprintf("zz%02d", i)] = strings.Repeat("<", 100)
	}
	return storage.FindingRow{OrgID: storage.DefaultOrgID, ServerID: m4515aServerID, EventID: 7,
		Type: "webshell", Title: strings.Repeat("中", 2000),
		Description: "d\x00" + strings.Repeat("é", storage.MaxFindingDescriptionBytes),
		Score:       90, Confidence: 0.5, Severity: "critical", Entities: entities,
		AISummary: "s\xff" + strings.Repeat("<", storage.MaxFindingAISummaryBytes)}
}

func TestBoundPersistedFindingFitsReadSideBudgets(t *testing.T) {
	row := m4515aHostileFinding()
	originalEntities := len(row.Entities)
	if err := storage.ValidateFindingList([]storage.Finding{m4515aStoredFinding(row)}, 1); err == nil {
		t.Fatal("夹具本身应被读侧拒绝，否则无法证明规范化的必要性")
	}

	got := boundPersistedFinding(row)
	m4515aAssertFindingReadable(t, got)

	// title：rune 边界截断，以截断标记收尾，且是原文前缀。
	if len(got.Title) > storage.MaxFindingTitleBytes || !strings.HasSuffix(got.Title, persistedTextEllipsis) ||
		!strings.HasPrefix(row.Title, strings.TrimSuffix(got.Title, persistedTextEllipsis)) {
		t.Fatalf("title 截断不符：len=%d", len(got.Title))
	}
	if len(got.Title) <= storage.MaxFindingTitleBytes-utf8.UTFMax-len(persistedTextEllipsis) {
		t.Fatalf("title 截断过度：len=%d", len(got.Title))
	}
	if !strings.HasPrefix(got.Description, "d\uFFFD") || len(got.Description) > storage.MaxFindingDescriptionBytes {
		t.Fatalf("description 前缀或长度不符：len=%d", len(got.Description))
	}
	if !strings.HasPrefix(got.AISummary, "s\uFFFD") || len(got.AISummary) > storage.MaxFindingAISummaryBytes {
		t.Fatalf("ai_summary 前缀或长度不符：len=%d", len(got.AISummary))
	}

	// entity 键规范：空键与超长键丢弃；NUL/非法字节替换；替换后重名保留原始字节序靠前者。
	if _, ok := got.Entities[""]; ok {
		t.Fatal("空键未丢弃")
	}
	if _, ok := got.Entities[strings.Repeat("k", 65)]; ok {
		t.Fatal("超长键未丢弃")
	}
	if got.Entities["dup\uFFFD"] != "first after normalization" {
		t.Fatalf("替换后重名应保留原始字节序靠前者：%q", got.Entities["dup\uFFFD"])
	}
	if got.Entities["bad\uFFFD"] != "invalid key byte" || got.Entities["nul"] != "value\uFFFDwith nul" {
		t.Fatalf("键/值替换不符：%q %q", got.Entities["bad\uFFFD"], got.Entities["nul"])
	}
	if got.Entities["ip"] != "45.9.148.99" {
		t.Fatalf("合法 entity 被改写：%q", got.Entities["ip"])
	}
	if big := got.Entities["big"]; len(big) != storage.MaxFindingEntityValueBytes ||
		big != strings.Repeat("a", storage.MaxFindingEntityValueBytes-len(persistedTextEllipsis))+persistedTextEllipsis {
		t.Fatalf("超长值未按上限截断：len=%d", len(big))
	}
	// 数量上限按原始键字节序截止：bad/big/dup/ip/nul 与 zz00..zz58 共 64 条，其后全部丢弃。
	if len(got.Entities) != storage.MaxFindingEntities {
		t.Fatalf("entities=%d，want 恰好上限 %d", len(got.Entities), storage.MaxFindingEntities)
	}
	if _, kept := got.Entities["zz58"]; !kept {
		t.Fatal("字节序第 64 个键应保留")
	}
	for _, dropped := range []string{"zz59", "zz69", m4515aCJKKey} {
		if _, kept := got.Entities[dropped]; kept {
			t.Fatalf("超过数量上限的键 %q 未丢弃", dropped)
		}
	}

	// 确定性、幂等，且不修改调用方共享的来源 map。
	if again := boundPersistedFinding(row); !reflect.DeepEqual(again, got) {
		t.Fatal("同一输入两次规范化结果不同")
	}
	if twice := boundPersistedFinding(got); !reflect.DeepEqual(twice, got) {
		t.Fatal("对规范化结果再规范化不是恒等")
	}
	if len(row.Entities) != originalEntities || row.Entities["nul"] != "value\x00with nul" {
		t.Fatal("来源 entities map 被修改")
	}
}

func TestBoundPersistedFindingEmptyTitleFallsBackToEventType(t *testing.T) {
	for eventType, want := range map[string]string{"webshell": "webshell", "unknown-type": "other"} {
		row := m4515aHonestFinding()
		row.Type, row.Title = eventType, ""
		if got := boundPersistedFinding(row); got.Title != want {
			t.Fatalf("type=%q title=%q，want %q", eventType, got.Title, want)
		}
	}
}

func TestBoundedPersistEntitiesChargesJSONEscapes(t *testing.T) {
	// 原始字节只有 80 KiB，但每个 '"' 编码为 2 字节，JSON 文本约 160 KiB：只按原始长度
	// 计费会放行读侧必然拒绝的 entities。
	entities := make(map[string]string, 10)
	for i := 0; i < 10; i++ {
		entities[fmt.Sprintf("q%d", i)] = strings.Repeat(`"`, storage.MaxFindingEntityValueBytes)
	}
	raw := 0
	for key, value := range entities {
		raw += len(key) + len(value)
	}
	if raw > storage.MaxFindingEntitiesJSONBytes {
		t.Fatalf("fixture raw bytes=%d must stay under the JSON budget", raw)
	}
	got := boundedPersistEntities(entities, findingEntityLimits)
	encoded, err := json.Marshal(got)
	if err != nil || len(encoded) > storage.MaxFindingEntitiesJSONBytes {
		t.Fatalf("entities JSON=%d err=%v", len(encoded), err)
	}
	row := m4515aHonestFinding()
	row.Entities = got
	m4515aAssertFindingReadable(t, row)
	for _, value := range got {
		if strings.HasSuffix(value, persistedTextEllipsis) {
			return
		}
	}
	t.Fatal("JSON 预算耗尽时应有值被截断")
}

func TestBoundedPersistEntitiesChainLimitsSatisfyChainReadSide(t *testing.T) {
	hostile := m4515aHostileFinding().Entities
	got := boundedPersistEntities(hostile, chainEntityLimits)
	detail := storage.ChainDetail{
		Chain: storage.Chain{ID: m4515aChainID, ServerID: m4515aServerID, SrcIP: "45.9.148.99",
			Title: "chain", Stage: "persistence", TotalScore: 90, Severity: "critical", Status: "open",
			EventCount: 1, CreatedAt: time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC)},
		Timeline: []storage.ChainEvent{{Seq: 1, FindingID: m4515aFindingID,
			OccurredAt: time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC), Tactic: "persistence",
			Action: "eval upload", Description: boundedPersistText(strings.Repeat("中", 30000), storage.MaxChainDescriptionBytes),
			EntityAfter: got}},
	}
	if err := storage.ValidateChainDetail(detail); err != nil {
		t.Fatalf("规范化后的时间线仍被读侧拒绝：%v", err)
	}
	detail.Timeline[0].EntityAfter = hostile
	if err := storage.ValidateChainDetail(detail); err == nil {
		t.Fatal("夹具本身应被读侧拒绝")
	}
}

func TestFitPersistTextRuneBoundaryAndTinyBudgets(t *testing.T) {
	// 截断永远落在 rune 边界：3 字节 rune 序列在任意上限下都保持合法 UTF-8 且不超限。
	value := strings.Repeat("中", 100)
	for maxBytes := 0; maxBytes <= 40; maxBytes++ {
		got := boundedPersistText(value, maxBytes)
		if len(got) > maxBytes || !utf8.ValidString(got) {
			t.Fatalf("maxBytes=%d got len=%d valid=%v", maxBytes, len(got), utf8.ValidString(got))
		}
		if maxBytes < len(persistedTextEllipsis) && got != "" {
			t.Fatalf("预算不足以容纳截断标记时应返回空串：maxBytes=%d got=%q", maxBytes, got)
		}
	}
	// JSON 成本预算同样计入：'<' 每个计 6 字节。
	text, cost := fitPersistText(strings.Repeat("<", 100), 1000, 60)
	if cost > 60 || jsonStringCost(text) != cost || !strings.HasSuffix(text, persistedTextEllipsis) {
		t.Fatalf("cost=%d text=%q", cost, text)
	}
}

// m4515aHostileRecord 构造被攻陷 Agent 可直接发送的毒字段事件：不可压缩的超长 trace_key、
// 证据与正文中的 NUL、超限标题/描述与 entities。
func m4515aHostileRecord(seq uint64, traceKey, file string) pipeline.Record {
	entities := map[string]string{"file": file, "ip": "45.9.148.99", "k\x00": "v\x00"}
	for i := 0; i < 70; i++ {
		entities[fmt.Sprintf("heavy%02d", i)] = strings.Repeat("<", storage.MaxFindingEntityValueBytes+1)
	}
	return pipeline.Record{
		AgentID: "agent-7",
		Event: model.Event{
			Seq: seq, Type: "webshell", Score: 90, Severity: "critical",
			Title:     strings.Repeat("中", 2000),
			Message:   "m\x00" + strings.Repeat("<", storage.MaxFindingDescriptionBytes),
			TraceKey:  traceKey,
			Entities:  entities,
			Data:      map[string]any{"snippet": "x\x00y", "n": float64(3)},
			Timestamp: time.Date(2026, 10, 14, 1, 0, int(seq), 0, time.UTC),
		},
	}
}

func TestProcessorPersistsNormalizedEventFindingAndChain(t *testing.T) {
	store := &fakeStore{}
	sink := &fakeChainSink{}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, discardLog()).
		WithChains(chain.New(0), sink)
	traceKey := m4515aIncompressible(3000)
	rec := m4515aHostileRecord(41, traceKey, "/www/a.php")
	originalEntities := len(rec.Event.Entities)

	for i := 0; i < 2; i++ {
		if err := p.Handle(context.Background(), rec); err != nil {
			t.Fatalf("Handle #%d: %v", i, err)
		}
	}
	if len(store.events) != 2 || len(store.findings) != 2 {
		t.Fatalf("events=%d findings=%d, want 2/2", len(store.events), len(store.findings))
	}
	event := store.events[0]
	if event.TraceKey != normalizePersistedTraceKey(traceKey) || event.TraceKey == traceKey ||
		len(event.TraceKey) > maxPersistedTraceKeyBytes {
		t.Fatalf("事件 trace_key 未规范化：len=%d", len(event.TraceKey))
	}
	if m4515aContainsNUL(m4515aCanonicalJSON(t, event.Data)) {
		t.Fatal("事件 data 编码后仍含 NUL")
	}
	// PEL 重投写出完全相同的事件与 Finding 行（fakeStore 不去重，EventID 由其顺序发号）。
	replayed := store.findings[1]
	replayed.EventID = store.findings[0].EventID
	if !reflect.DeepEqual(store.events[0], store.events[1]) || !reflect.DeepEqual(store.findings[0], replayed) {
		t.Fatal("同一记录重放写出不同的行")
	}
	m4515aAssertFindingReadable(t, store.findings[0])

	// 攻击链：时间线描述与 entity 快照、链头标题都满足链读侧预算。
	if len(sink.created) != 1 || len(sink.appended) != 2 {
		t.Fatalf("chains=%d appended=%d", len(sink.created), len(sink.appended))
	}
	if len(sink.created[0].Title) > storage.MaxChainTitleBytes || !utf8.ValidString(sink.created[0].Title) {
		t.Fatalf("链标题越界：len=%d", len(sink.created[0].Title))
	}
	timeline := make([]storage.ChainEvent, 0, len(sink.appended))
	for i, row := range sink.appended {
		timeline = append(timeline, storage.ChainEvent{Seq: i + 1, FindingID: m4515aFindingID,
			OccurredAt: row.OccurredAt, Tactic: row.Tactic, Action: row.Action,
			Description: row.Description, EntityAfter: row.EntityAfter})
	}
	detail := storage.ChainDetail{Chain: storage.Chain{ID: m4515aChainID, ServerID: m4515aServerID,
		SrcIP: "45.9.148.99", Title: sink.created[0].Title, TotalScore: 90, Severity: "critical",
		Status: "open", EventCount: len(timeline), CreatedAt: time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC)},
		Timeline: timeline}
	if err := storage.ValidateChainDetail(detail); err != nil {
		t.Fatalf("时间线被链读侧拒绝：%v", err)
	}
	if len(rec.Event.Entities) != originalEntities || rec.Event.Entities["k\x00"] != "v\x00" {
		t.Fatal("语义消费者读取的原始 Event entities 被修改")
	}
}

func TestProcessorStitchesChainsByNormalizedTraceIdentity(t *testing.T) {
	store := &fakeStore{}
	sink := &fakeChainSink{}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, discardLog()).
		WithChains(chain.New(0), sink)
	shared := m4515aIncompressible(3000)
	sibling := shared[:2999] + "Z"
	// 三条记录 file/ip 各不相同，只能经 trace 令牌关联：前两条共享同一超长原值，第三条
	// 只与它们共享 2999 字节前缀。
	records := []pipeline.Record{
		m4515aHostileRecord(51, shared, "/www/one.php"),
		m4515aHostileRecord(52, shared, "/www/two.php"),
		m4515aHostileRecord(53, sibling, "/www/three.php"),
	}
	for i := range records {
		records[i].Event.Entities["ip"] = fmt.Sprintf("45.9.148.%d", 90+i)
		if err := p.Handle(context.Background(), records[i]); err != nil {
			t.Fatalf("Handle #%d: %v", i, err)
		}
	}
	if len(sink.created) != 2 || len(sink.appended) != 3 {
		t.Fatalf("chains=%d appended=%d, want 2 chains (shared trace stitched, sibling separate)",
			len(sink.created), len(sink.appended))
	}
}

// TestProcessorChainTraceTokenMatchesPersistedTraceKey 锁定 Handle 入口规范化的作用：关联器
// 的 trace 令牌必须恰好等于 events.trace_key 实际落库的值。由于规范化是幂等不动点，原值 K
// 与其规范化形式 N 落库后是同一个 trace_key，攻击链也必须把二者缝合为同一条链；若只在
// persistEvent 规范化，关联器会拿未规范化原值建令牌，造成“库里同 trace、链上两条”的不一致。
func TestProcessorChainTraceTokenMatchesPersistedTraceKey(t *testing.T) {
	store := &fakeStore{}
	sink := &fakeChainSink{}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, discardLog()).
		WithChains(chain.New(0), sink)
	original := m4515aIncompressible(3000)
	normalized := normalizePersistedTraceKey(original)
	first := m4515aHostileRecord(61, original, "/www/first.php")
	first.Event.Entities["ip"] = "45.9.148.91"
	second := m4515aHostileRecord(62, normalized, "/www/second.php")
	second.Event.Entities["ip"] = "45.9.148.92"
	for i, rec := range []pipeline.Record{first, second} {
		if err := p.Handle(context.Background(), rec); err != nil {
			t.Fatalf("Handle #%d: %v", i, err)
		}
	}
	if len(store.events) != 2 || store.events[0].TraceKey != store.events[1].TraceKey {
		t.Fatal("fixture must persist both events under the same trace_key")
	}
	if len(sink.created) != 1 || len(sink.appended) != 2 {
		t.Fatalf("chains=%d appended=%d, want one chain keyed by the persisted trace_key", len(sink.created), len(sink.appended))
	}
}

func TestProcessorChargesThreatIntelEnrichmentAgainstEntityBudget(t *testing.T) {
	store := &fakeStore{}
	prov := &fakeTIProvider{assess: threatintel.Assessment{Score: 90, Categories: []string{"c2"}, Country: "RU"}, ok: true}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, discardLog()).
		WithThreatIntel(threatintel.NewService(time.Hour, discardLog(), prov), 50)

	rec := sshBlockRecord("45.9.148.99")
	// 62 个合法条目：来源事件本身满足全部读侧预算，只有富化追加的 3 个键会越过 64 条上限。
	for i := 0; len(rec.Event.Entities) < storage.MaxFindingEntities-2; i++ {
		rec.Event.Entities[fmt.Sprintf("e%02d", i)] = strings.Repeat("v", 1000)
	}
	if !entitiesWithin(rec.Event.Entities, findingEntityLimits) {
		t.Fatal("fixture source entities must already fit the budget")
	}
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if prov.calls != 1 || len(store.findings) != 1 {
		t.Fatalf("intel calls=%d findings=%d", prov.calls, len(store.findings))
	}
	got := store.findings[0]
	if got.Severity != "critical" {
		t.Fatalf("severity=%q, enrichment must have run", got.Severity)
	}
	m4515aAssertFindingReadable(t, got)
	if len(got.Entities) != storage.MaxFindingEntities {
		t.Fatalf("entities=%d, want exactly %d after charging enrichment keys", len(got.Entities), storage.MaxFindingEntities)
	}
}

func TestProcessorNormalizesShortNULTraceKey(t *testing.T) {
	store := &fakeStore{}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, discardLog())
	rec := webshellRecord()
	rec.Event.Severity = "critical"
	rec.Event.TraceKey = "session:\x00abc"
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(store.events) != 1 {
		t.Fatalf("events=%d", len(store.events))
	}
	want := "session:\uFFFDabc" + m4515aDigestSuffix("session:\x00abc")
	if got := store.events[0].TraceKey; got != want {
		t.Fatalf("trace_key=%q, want %q", got, want)
	}
}
