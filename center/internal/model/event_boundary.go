package model

import (
	"encoding"
	"encoding/json"
	"math"
	"reflect"
	"strings"
)

const (
	// MaxEventDynamicBytes 覆盖 Agent 2 MiB 原始动态字节经 JSON base64 扩张后的合法值。
	MaxEventDynamicBytes = 3 << 20
	// MaxEventValues 限制单事件解码后的动态节点数量。
	MaxEventValues = 65_536
	// MaxEventDataDepth 限制 Data 成功值的递归深度。
	MaxEventDataDepth = 16
	// MaxEventScore 是 Agent 本地启发式分值的契约上限（见 Event.Score，取值 0-100）。
	// Score 是顶层 int、不在 Data 反射预算内，必须在此显式设界：越界值会一路直达
	// findings.score（INT4，无 CHECK）列，>2147483647 或 <-2147483648 触发 PostgreSQL
	// 22003 numeric_value_out_of_range，使该事件在消费者 PEL 因通用 handler error 无
	// 死信而被永久重投——单条 well-formed 事件即成为共享分析面的毒丸。
	MaxEventScore = 100
)

var (
	eventJSONMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	eventTextMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
)

type eventVisit struct {
	typ reflect.Type
	ptr uintptr
}

type eventBudget struct {
	bytes  int
	values int
	active map[eventVisit]struct{}
}

// ValidEventSuccessValue 对已解码 Event 的动态文本、节点、深度和可序列化形状统一计费。
// HTTP ingest 与 Redis Consumer 必须共用该入口，避免队列重放绕过边缘校验。
func ValidEventSuccessValue(event Event) bool {
	// Score 越界即判该事件不可信并拒收。HTTP ingest、producer 编码与 Redis 重放解码共用
	// 本入口，故一处收口三条路径，避免污染分值成为下游 findings.score 落库溢出的毒丸。
	if event.Score < 0 || event.Score > MaxEventScore {
		return false
	}
	budget := eventBudget{active: make(map[eventVisit]struct{})}
	for _, value := range []string{
		event.Type, event.Severity, event.Title, event.Message, event.TraceKey, event.SiteID,
	} {
		if !budget.addBytes(len(value)) {
			return false
		}
	}
	for key, value := range event.Entities {
		if !budget.addValue() || !budget.addBytes(len(key)) || !budget.addBytes(len(value)) {
			return false
		}
	}
	return budget.walk(reflect.ValueOf(event.Data), 0)
}

// JSONDepthWithin 在对象树分配前执行字符串感知的 JSON 结构深度预检。
// 完整语法仍由 encoding/json 判定。
func JSONDepthWithin(body []byte, maximum int) bool {
	if maximum <= 0 {
		return false
	}
	depth := 0
	inString := false
	escaped := false
	for _, value := range body {
		if inString {
			switch {
			case escaped:
				escaped = false
			case value == '\\':
				escaped = true
			case value == '"':
				inString = false
			}
			continue
		}
		switch value {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maximum {
				return false
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return !inString && depth == 0
}

func (b *eventBudget) addBytes(count int) bool {
	if count < 0 || count > MaxEventDynamicBytes-b.bytes {
		return false
	}
	b.bytes += count
	return true
}

func (b *eventBudget) addValue() bool {
	if b.values >= MaxEventValues {
		return false
	}
	b.values++
	return true
}

func (b *eventBudget) walk(value reflect.Value, depth int) bool {
	if depth > MaxEventDataDepth || !b.addValue() {
		return false
	}
	if !value.IsValid() {
		return true
	}
	if value.Kind() == reflect.Interface {
		if value.IsNil() {
			return true
		}
		return b.walk(value.Elem(), depth+1)
	}
	typ := value.Type()
	if typ.Implements(eventJSONMarshalerType) || typ.Implements(eventTextMarshalerType) ||
		(typ.Kind() != reflect.Pointer && (reflect.PointerTo(typ).Implements(eventJSONMarshalerType) ||
			reflect.PointerTo(typ).Implements(eventTextMarshalerType))) {
		return false
	}

	switch value.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return true
	case reflect.Float32, reflect.Float64:
		number := value.Float()
		return !math.IsNaN(number) && !math.IsInf(number, 0)
	case reflect.String:
		return b.addBytes(value.Len())
	case reflect.Map:
		if value.IsNil() {
			return true
		}
		if typ.Key().Kind() != reflect.String || !b.enter(typ, value.Pointer()) {
			return false
		}
		defer b.leave(typ, value.Pointer())
		iterator := value.MapRange()
		for iterator.Next() {
			if !b.addBytes(iterator.Key().Len()) || !b.walk(iterator.Value(), depth+1) {
				return false
			}
		}
		return true
	case reflect.Slice:
		if value.IsNil() {
			return true
		}
		if typ.Elem().Kind() == reflect.Uint8 {
			return b.addBytes(value.Len())
		}
		if !b.enter(typ, value.Pointer()) {
			return false
		}
		defer b.leave(typ, value.Pointer())
		for i := 0; i < value.Len(); i++ {
			if !b.walk(value.Index(i), depth+1) {
				return false
			}
		}
		return true
	case reflect.Array:
		for i := 0; i < value.Len(); i++ {
			if !b.walk(value.Index(i), depth+1) {
				return false
			}
		}
		return true
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			field := typ.Field(i)
			if !field.IsExported() || field.Tag.Get("json") == "-" {
				continue
			}
			name := strings.SplitN(field.Tag.Get("json"), ",", 2)[0]
			if name == "" {
				name = field.Name
			}
			if !b.addBytes(len(name)) || !b.walk(value.Field(i), depth+1) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (b *eventBudget) enter(typ reflect.Type, ptr uintptr) bool {
	visit := eventVisit{typ: typ, ptr: ptr}
	if _, exists := b.active[visit]; exists {
		return false
	}
	b.active[visit] = struct{}{}
	return true
}

func (b *eventBudget) leave(typ reflect.Type, ptr uintptr) {
	delete(b.active, eventVisit{typ: typ, ptr: ptr})
}
