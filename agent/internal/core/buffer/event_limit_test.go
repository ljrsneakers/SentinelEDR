package buffer

import (
	"math"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func TestValidStoredEventJSONRequiresOneBoundedDocument(t *testing.T) {
	if !validStoredEventJSON([]byte(`{"seq":1,"data":{"ok":true}}`)) {
		t.Fatal("valid stored event JSON was rejected")
	}
	deep := strings.Repeat("[", maxStoredJSONDepth+1) + "0" + strings.Repeat("]", maxStoredJSONDepth+1)
	many := "[" + strings.Repeat("0,", maxStoredJSONTokens) + "0]"
	for _, input := range []string{
		`{"seq":1} {"seq":2}`,
		deep,
		many,
		`{"seq":`,
	} {
		if validStoredEventJSON([]byte(input)) {
			t.Fatalf("invalid stored JSON accepted: prefix=%q", input[:min(len(input), 32)])
		}
	}
}

type eventShapeFixture struct {
	Name   string `json:"name"`
	Hidden string `json:"-"`
	local  chan int
}

func TestValidEventInputAcceptsCollectorJSONShapes(t *testing.T) {
	event := model.Event{
		Type:     model.EventOther,
		Severity: model.SevInfo,
		Title:    "bounded",
		Entities: map[string]string{"ip": "45.9.148.99"},
		Data: map[string]any{
			"nil":    nil,
			"bool":   true,
			"int":    int64(-1),
			"uint":   uint64(1),
			"float":  1.5,
			"string": "value",
			"bytes":  []byte("value"),
			"slice":  []any{"value", 1, false},
			"array":  [2]string{"a", "b"},
			"struct": eventShapeFixture{Name: "visible", Hidden: "ignored", local: make(chan int)},
		},
	}
	if !validEventInput(event) {
		t.Fatal("ordinary collector JSON shape was rejected")
	}
}

func TestValidEventInputRejectsUnboundedOrUnsupportedShapes(t *testing.T) {
	tooDeep := any("leaf")
	for i := 0; i <= maxEventInputDepth; i++ {
		tooDeep = []any{tooDeep}
	}
	tooMany := make([]any, maxEventInputValues+1)
	for i := range tooMany {
		tooMany[i] = true
	}
	value := "pointer"
	for _, tc := range []struct {
		name string
		data any
	}{
		{"nan", math.NaN()},
		{"positive infinity", math.Inf(1)},
		{"non-string map key", map[int]string{1: "value"}},
		{"pointer", &value},
		{"unsupported function", func() {}},
		{"excessive depth", tooDeep},
		{"excessive values", tooMany},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if validEventInput(model.Event{Data: map[string]any{"value": tc.data}}) {
				t.Fatal("unsafe event shape was accepted")
			}
		})
	}
}
