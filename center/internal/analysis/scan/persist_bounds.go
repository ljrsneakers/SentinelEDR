package scan

// 落库投影的确定性规范化（M4.513a，D-42/D-04）。
//
// 采集器侧展示净化（第 378/399 条）只约束诚实 Agent；仍持合法 mTLS 证书的被攻陷
// Agent 可以直接发送 PostgreSQL 必然拒收或读侧必然整页失败的字段：超长 trace_key
// 使 ix_events_trace 报 54000，NUL 使 TEXT 报 22021、JSONB 报 22P05，超限 entity 或
// 文本使 Findings 列表/攻击链详情整页 fail-closed。HTTP ingest 不得为此整批拒收，
// 否则 Agent 会把 400 批次永久留在队首（D-02）；Consumer 对普通 Handler error 又没有
// 通用死信，确定性数据库失败会让事件永久留在 PEL（第 379 条）。
//
// 因此只在 Worker 构造落库行时做纯函数规范化：
//   - 合法输入（含诚实采集器的全部输出）逐字节原样返回，规范化对其是恒等映射；
//   - 越界值才被改写，且同一原值永远得到同一结果、对结果再规范化仍得到自身，
//     使 PEL 重投与幂等重放写出完全相同的行；
//   - 读侧整页 fail-closed 的预算一律引用 storage 常量，绝不放宽读侧（第 378/392 条）。
//
// 语义消费者（软件包/CMS 清单、站点清册、录像帧、AI 候选、租户规则、告警）继续读取
// 原始 Event：把 NUL 换成 U+FFFD 可能让原本失败关闭的清单身份变成“可见合法”，
// 因此规范化只作用于持久化投影本身。

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/storage"
)

const (
	// maxPersistedTraceKeyBytes 是 events.trace_key 的落库上限。ix_events_trace 为
	// (trace_key, created_at) B-tree，不可压缩的键约 2680 字节即触发 54000。诚实采集器
	// 展示路径上限 2048 字节，加最长固定前缀（如 "wordpress:"）约 2058 字节；证据 View
	// 以 trace_key = 前缀||路径 复核，若上限低于该值会让诚实长路径事件的证据失效。
	// 2304 既不改写任何诚实键，又为索引元组头与 created_at 保留约 380 字节余量。
	maxPersistedTraceKeyBytes = 2304
	// persistedTraceDigestMarker 分隔改写后 trace_key 的可读前缀与原值摘要。
	persistedTraceDigestMarker = "…sha256:"
	// persistedTextEllipsis 标记被截断的展示文本，与采集器侧截断惯例一致。
	persistedTextEllipsis = "…"

	// jsonObjectFixedCost 为对象的 "{}"；jsonEntryOverhead 为一组键值的两对引号、
	// ": " 与 ", " 分隔，取 PostgreSQL jsonb::text 输出与 encoding/json 两者的较大者。
	jsonObjectFixedCost = 2
	jsonEntryOverhead   = 8
	// maxNULScanDepth 远大于 Event.Data 已验证深度；超过时保守走编码路径。
	maxNULScanDepth = 64
)

// jsonNULEscape 是 encoding/json 对 NUL 的唯一编码形式；PostgreSQL JSONB 拒收它（22P05）。
var jsonNULEscape = []byte(`\u0000`)

// jsonReplacementEscape 是与 jsonNULEscape 等长的 U+FFFD 转义，便于原地改写。
var jsonReplacementEscape = []byte(`\ufffd`)

// entityLimits 描述一个 map[string]string JSONB 列的读侧预算。Findings 与攻击链时间线
// 数值相同，但各自引用自己的 storage 常量，避免一侧调整时另一侧被静默放宽。
type entityLimits struct {
	count      int
	keyBytes   int
	valueBytes int
	jsonBytes  int
}

var (
	findingEntityLimits = entityLimits{
		count:      storage.MaxFindingEntities,
		keyBytes:   storage.MaxFindingEntityKeyBytes,
		valueBytes: storage.MaxFindingEntityValueBytes,
		jsonBytes:  storage.MaxFindingEntitiesJSONBytes,
	}
	chainEntityLimits = entityLimits{
		count:      storage.MaxChainEntities,
		keyBytes:   storage.MaxChainEntityKeyBytes,
		valueBytes: storage.MaxChainEntityValueBytes,
		jsonBytes:  storage.MaxChainEntitiesJSONBytes,
	}
)

// normalizePersistedTraceKey 返回可写入 events.trace_key 且可被 B-tree 索引的键。
// 不超过上限、合法 UTF-8 且不含 NUL 的键原样返回；否则改写为
// "<可落库前缀>…sha256:<原值 SHA-256 十六进制>"，总长不超过上限。摘要覆盖原始字节，
// 使相同原值落到同一 trace（攻击链缝合不受影响），不同原值不会因截断或替换而合并。
func normalizePersistedTraceKey(key string) string {
	if len(key) <= maxPersistedTraceKeyBytes && textPersistable(key) {
		return key
	}
	sum := sha256.Sum256([]byte(key))
	suffix := persistedTraceDigestMarker + hex.EncodeToString(sum[:])
	return persistablePrefix(key, maxPersistedTraceKeyBytes-len(suffix)) + suffix
}

// boundPersistedFinding 把 Finding 行规范到 Findings 列表/详情的逐行读侧预算内：
// title 1..4096 字节、description 64 KiB、ai_summary 8 KiB，entities 的数量、键、值与
// JSON 文本总长。必须在情报富化之后、InsertFinding 之前调用，富化追加的键同样计费。
func boundPersistedFinding(row storage.FindingRow) storage.FindingRow {
	row.Title = boundedPersistText(row.Title, storage.MaxFindingTitleBytes)
	if row.Title == "" {
		// 读侧要求 title 非空；回退到与 findingTitle 一致、且恒为合法词表的事件类型。
		row.Title = storage.NormalizeEventType(row.Type)
	}
	row.Description = boundedPersistText(row.Description, storage.MaxFindingDescriptionBytes)
	row.AISummary = boundedPersistText(row.AISummary, storage.MaxFindingAISummaryBytes)
	row.Entities = boundedPersistEntities(row.Entities, findingEntityLimits)
	return row
}

// persistedEventData 返回原始事件的 JSONB 投影。除 NUL 外内容保持原样：events.data
// 是原始证据，只做 PostgreSQL 落库所必需的最小替换。
func persistedEventData(e model.Event) map[string]any {
	return jsonbSafeObject(eventData(e))
}

// jsonbSafeObject 把 JSON 字符串与键中的 NUL 替换为 U+FFFD。常见解码形状先做无分配
// 扫描，未发现 NUL 时原样返回；否则在 encoding/json 输出上逐个改写真实的 \u0000
// 转义并以 UseNumber 解回，数值字面量因而逐字保持。编码失败时原样返回，交由 Store
// 既有错误语义处理。替换后若出现重名键，按 encoding/json 排序后的后者为准，结果确定。
func jsonbSafeObject(data map[string]any) map[string]any {
	if !jsonMayContainNUL(data, 0) {
		return data
	}
	encoded, err := json.Marshal(data)
	if err != nil || !bytes.Contains(encoded, jsonNULEscape) {
		return data
	}
	replaceJSONNULEscapes(encoded)
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var safe map[string]any
	if err := decoder.Decode(&safe); err != nil {
		return data
	}
	return safe
}

// jsonMayContainNUL 对 JSON 解码可能产生的形状做保守判断；未知类型返回 true。
func jsonMayContainNUL(value any, depth int) bool {
	if depth > maxNULScanDepth {
		return true
	}
	switch typed := value.(type) {
	case nil, bool, float64, float32, int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64, json.Number:
		return false
	case string:
		return strings.IndexByte(typed, 0) >= 0
	case map[string]any:
		for key, item := range typed {
			if strings.IndexByte(key, 0) >= 0 || jsonMayContainNUL(item, depth+1) {
				return true
			}
		}
		return false
	case []any:
		for _, item := range typed {
			if jsonMayContainNUL(item, depth+1) {
				return true
			}
		}
		return false
	case map[string]string:
		for key, item := range typed {
			if strings.IndexByte(key, 0) >= 0 || strings.IndexByte(item, 0) >= 0 {
				return true
			}
		}
		return false
	case []string:
		for _, item := range typed {
			if strings.IndexByte(item, 0) >= 0 {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// replaceJSONNULEscapes 原地把合法 JSON 文本中的 \u0000 转义改写为等长的 \ufffd。
// 反斜杠只出现在字符串内部；每遇到一个转义就整体跳过被转义字符，故 `\\u0000`
// （转义反斜杠后跟字面 u0000）保持原样。
func replaceJSONNULEscapes(encoded []byte) {
	for i := 0; i < len(encoded); i++ {
		if encoded[i] != '\\' {
			continue
		}
		if bytes.HasPrefix(encoded[i:], jsonNULEscape) {
			copy(encoded[i:], jsonReplacementEscape)
		}
		i++
	}
}

// boundedPersistText 返回不超过 maxBytes 字节的可落库文本。
func boundedPersistText(value string, maxBytes int) string {
	text, _ := fitPersistText(value, maxBytes, -1)
	return text
}

// boundedPersistEntities 把 entity map 规范到 limits 内。全部合法时原样返回同一 map；
// 否则按原始键字节序处理：键经替换后为空或超长即丢弃，替换后重名保留先出现者；值按
// rune 截断到值上限与剩余 JSON 预算之内；数量达上限后的键丢弃。结果总是新 map，
// 调用方共享的来源事件 map 不被修改。
func boundedPersistEntities(entities map[string]string, limits entityLimits) map[string]string {
	if entitiesWithin(entities, limits) {
		return entities
	}
	keys := make([]string, 0, len(entities))
	for key := range entities {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	out := make(map[string]string, min(len(keys), limits.count))
	remaining := limits.jsonBytes - jsonObjectFixedCost
	for _, key := range keys {
		if len(out) == limits.count {
			break
		}
		if key == "" || len(key) > limits.keyBytes {
			continue
		}
		// 原始键已不超过上限，完整替换的成本有界。替换后超长的键直接丢弃而不截断，
		// 截断会制造与其它键的伪同一性。
		normalizedKey := persistableText(key)
		if len(normalizedKey) > limits.keyBytes {
			continue
		}
		if _, duplicate := out[normalizedKey]; duplicate {
			continue
		}
		keyCost := jsonStringCost(normalizedKey)
		valueBudget := remaining - jsonEntryOverhead - keyCost
		if valueBudget < 0 {
			continue
		}
		value, valueCost := fitPersistText(entities[key], limits.valueBytes, valueBudget)
		out[normalizedKey] = value
		remaining -= jsonEntryOverhead + keyCost + valueCost
	}
	return out
}

// entitiesWithin 判断 entity map 是否已满足全部预算，诚实采集器输出走此快速路径。
func entitiesWithin(entities map[string]string, limits entityLimits) bool {
	if len(entities) > limits.count {
		return false
	}
	used := jsonObjectFixedCost
	for key, value := range entities {
		if key == "" || len(key) > limits.keyBytes || len(value) > limits.valueBytes ||
			!textPersistable(key) || !textPersistable(value) {
			return false
		}
		used += jsonEntryOverhead + jsonStringCost(key) + jsonStringCost(value)
		if used > limits.jsonBytes {
			return false
		}
	}
	return true
}

// fitPersistText 返回同时满足字节上限 maxBytes 与 JSON 编码成本上限 maxCost（负数表示
// 不计成本）的可落库文本及其成本。合法且未超限的值原样返回；否则逐 rune 把非法字节
// 与 NUL 替换为 U+FFFD，越界时在 rune 边界截断并以 "…" 收尾。预算不足以容纳截断
// 标记时返回空串。工作量受预算约束，与输入总长无关。
func fitPersistText(value string, maxBytes, maxCost int) (string, int) {
	if len(value) <= maxBytes && textPersistable(value) {
		cost := jsonStringCost(value)
		if maxCost < 0 || cost <= maxCost {
			return value, cost
		}
	}
	var b strings.Builder
	cost := 0
	for _, r := range value {
		r = persistRune(r)
		size := utf8.RuneLen(r)
		runeCost := jsonRuneCost(r)
		if b.Len()+size > maxBytes || (maxCost >= 0 && cost+runeCost > maxCost) {
			return cutPersistText(b.String(), cost, maxBytes, maxCost)
		}
		b.WriteRune(r)
		cost += runeCost
	}
	return b.String(), cost
}

// cutPersistText 从合法前缀尾部按整 rune 回退，直到追加截断标记后仍满足两项预算。
func cutPersistText(prefix string, cost, maxBytes, maxCost int) (string, int) {
	ellipsisCost := jsonStringCost(persistedTextEllipsis)
	if maxBytes < len(persistedTextEllipsis) || (maxCost >= 0 && maxCost < ellipsisCost) {
		return "", 0
	}
	for len(prefix)+len(persistedTextEllipsis) > maxBytes ||
		(maxCost >= 0 && cost+ellipsisCost > maxCost) {
		r, size := utf8.DecodeLastRuneInString(prefix)
		prefix = prefix[:len(prefix)-size]
		cost -= jsonRuneCost(r)
	}
	return prefix + persistedTextEllipsis, cost + ellipsisCost
}

// persistablePrefix 返回不超过 maxBytes 字节、不带截断标记的可落库前缀。
func persistablePrefix(value string, maxBytes int) string {
	var b strings.Builder
	for _, r := range value {
		r = persistRune(r)
		if b.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// persistableText 返回逐 rune 替换后的完整文本，只用于已知有界的输入。
func persistableText(value string) string {
	if textPersistable(value) {
		return value
	}
	var b strings.Builder
	for _, r := range value {
		b.WriteRune(persistRune(r))
	}
	return b.String()
}

// textPersistable 判断文本能否原样写入 PostgreSQL TEXT/JSONB：须为合法 UTF-8 且不含 NUL。
func textPersistable(value string) bool {
	return utf8.ValidString(value) && strings.IndexByte(value, 0) < 0
}

// persistRune 把不可落库的 rune 映射为 U+FFFD。range 对每个非法字节产出宽度为 1 的
// utf8.RuneError，写回时成为合法的 U+FFFD；NUL 被 TEXT（22021）与 JSONB（22P05）拒收。
func persistRune(r rune) rune {
	if r == 0 {
		return utf8.RuneError
	}
	return r
}

// jsonStringCost 返回合法 UTF-8 文本在 JSON 字符串中的编码字节上界（不含两侧引号）。
func jsonStringCost(value string) int {
	cost := 0
	for _, r := range value {
		cost += jsonRuneCost(r)
	}
	return cost
}

// jsonRuneCost 取 encoding/json（默认 HTML 转义）与 PostgreSQL jsonb::text 输出两者中
// 较大的单字符编码长度：引号与反斜杠 2 字节；控制字符与 <、>、& 按 \u00XX 计 6 字节；
// U+2028/U+2029 被 encoding/json 转义为 6 字节；其余按 UTF-8 原样计。
func jsonRuneCost(r rune) int {
	switch {
	case r == '"' || r == '\\':
		return 2
	case r < 0x20 || r == '<' || r == '>' || r == '&' || r == '\u2028' || r == '\u2029':
		return 6
	default:
		return utf8.RuneLen(r)
	}
}
