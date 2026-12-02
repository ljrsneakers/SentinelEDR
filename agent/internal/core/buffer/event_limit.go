package buffer

import (
	"bytes"
	"encoding"
	"encoding/json"
	"io"
	"math"
	"reflect"
	"strings"

	"github.com/sentineledr/agent/internal/model"
)

const (
	maxEventInputBytes  = 2 << 20
	maxEventInputValues = 65_536
	maxEventInputDepth  = 16
	maxStoredJSONTokens = 2*maxEventInputValues + 32
	maxStoredJSONDepth  = maxEventInputDepth + 4
)

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	jsonNumberType    = reflect.TypeOf(json.Number(""))
)

type eventVisit struct {
	typ reflect.Type
	ptr uintptr
}

type eventBudget struct {
	bytes  int
	values int
	active map[eventVisit]struct{}
	// inexact records that encoding/json may write bytes the counters above do
	// not account for: the exported fields promoted from an unexported embedded
	// struct (skipped here), a ",string" field option (re-quotes the encoded
	// value), a json.Number (validated, may fail to encode) or a byte slice
	// whose element type has its own marshaler (encoded element by element).
	// It never changes whether the input is within budget; it only disables the
	// marshal-free fast path of storedEventUpperBound.
	inexact bool
}

// validEventInput bounds the work json.Marshal may perform before the encoded
// size check can run. Data accepts the ordinary JSON-shaped values emitted by
// collectors, plus value structs such as inventory components. Pointers,
// cycles, custom marshalers and unsupported kinds fail closed: their output or
// execution cost cannot be inferred from the reflected input shape.
func validEventInput(event model.Event) bool {
	_, ok := measureEventInput(event)
	return ok
}

// measureEventInput is validEventInput returning the counters it accumulated,
// so Admissible can bound the encoded size from the very walk Enqueue performs.
func measureEventInput(event model.Event) (eventBudget, bool) {
	b := eventBudget{active: make(map[eventVisit]struct{})}
	for _, value := range []string{
		string(event.Type), string(event.Severity), event.Title, event.Message,
		event.TraceKey, event.SiteID,
	} {
		if !b.addBytes(len(value)) {
			return b, false
		}
	}
	for key, value := range event.Entities {
		if !b.addValue() || !b.addBytes(len(key)) || !b.addBytes(len(value)) {
			return b, false
		}
	}
	return b, b.walk(reflect.ValueOf(event.Data), 0)
}

// validStoredEventJSON bounds JSON token count and nesting before unmarshaling
// a record recovered from disk. The byte slice is already capped by Dequeue;
// this pass prevents a compact but deeply nested or high-cardinality poison
// record from amplifying allocations in json.Unmarshal.
func validStoredEventJSON(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	depth := 0
	roots := 0
	for tokens := 0; ; tokens++ {
		if tokens >= maxStoredJSONTokens {
			return false
		}
		token, err := decoder.Token()
		if err == io.EOF {
			return roots == 1 && depth == 0
		}
		if err != nil {
			return false
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if depth == 0 {
					roots++
				}
				depth++
				if depth > maxStoredJSONDepth {
					return false
				}
			case '}', ']':
				depth--
				if depth < 0 {
					return false
				}
			}
		} else if depth == 0 {
			roots++
		}
		if roots > 1 {
			return false
		}
	}
}

func (b *eventBudget) addBytes(n int) bool {
	if n < 0 || n > maxEventInputBytes-b.bytes {
		return false
	}
	b.bytes += n
	return true
}

func (b *eventBudget) addValue() bool {
	if b.values >= maxEventInputValues {
		return false
	}
	b.values++
	return true
}

func (b *eventBudget) walk(value reflect.Value, depth int) bool {
	if depth > maxEventInputDepth || !b.addValue() {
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
	if typ.Implements(jsonMarshalerType) || typ.Implements(textMarshalerType) ||
		(typ.Kind() != reflect.Pointer && (reflect.PointerTo(typ).Implements(jsonMarshalerType) ||
			reflect.PointerTo(typ).Implements(textMarshalerType))) {
		return false
	}

	switch value.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return true
	case reflect.Float32, reflect.Float64:
		f := value.Float()
		return !math.IsNaN(f) && !math.IsInf(f, 0)
	case reflect.String:
		if typ == jsonNumberType {
			b.inexact = true
		}
		return b.addBytes(value.Len())
	case reflect.Map:
		if value.IsNil() {
			return true
		}
		if typ.Key().Kind() != reflect.String || !b.enter(typ, value.Pointer()) {
			return false
		}
		defer b.leave(typ, value.Pointer())
		iter := value.MapRange()
		for iter.Next() {
			if !b.addBytes(iter.Key().Len()) || !b.walk(iter.Value(), depth+1) {
				return false
			}
		}
		return true
	case reflect.Slice:
		if value.IsNil() {
			return true
		}
		if typ.Elem().Kind() == reflect.Uint8 {
			if elem := reflect.PointerTo(typ.Elem()); elem.Implements(jsonMarshalerType) || elem.Implements(textMarshalerType) {
				b.inexact = true
			}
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
				if field.Anonymous && !field.IsExported() {
					b.inexact = true
				}
				continue
			}
			tag := strings.SplitN(field.Tag.Get("json"), ",", 2)
			name := tag[0]
			if name == "" {
				name = field.Name
			}
			if len(tag) == 2 && strings.Contains(","+tag[1]+",", ",string,") {
				b.inexact = true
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
