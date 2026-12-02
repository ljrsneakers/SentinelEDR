package ingest

import (
	"bytes"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type inboundEventFixture struct {
	Name   string `json:"name"`
	Hidden string `json:"-"`
	local  chan int
}

func TestValidInboundEventAcceptsBoundedJSONShapes(t *testing.T) {
	event := Event{
		Seq: 1, Type: "other", Severity: "info", Title: "bounded",
		Entities: map[string]string{"ip": "45.9.148.99"},
		Data: map[string]any{
			"nil": nil, "bool": true, "int": int64(-1), "uint": uint64(1),
			"float": 1.5, "string": "value", "bytes": []byte("value"),
			"slice": []any{"value", 1, false}, "array": [2]string{"a", "b"},
			"struct": inboundEventFixture{Name: "visible", Hidden: "ignored", local: make(chan int)},
		},
	}
	if !validInboundEvent(event) {
		t.Fatal("ordinary decoded event shape was rejected")
	}
	if !validInboundEvent(Event{Title: strings.Repeat("x", maxInboundEventBytes)}) {
		t.Fatal("exact dynamic-byte limit was rejected")
	}
	// Score 契约边界 0-100 两端都必须被接受（0=info、100=critical）。
	if !validInboundEvent(Event{Score: 0}) || !validInboundEvent(Event{Score: 100}) {
		t.Fatal("score at contract boundary (0 or 100) was rejected")
	}
}

func TestValidInboundEventRejectsUnsafeResourcesAndShapes(t *testing.T) {
	tooDeep := any("leaf")
	for i := 0; i <= maxInboundEventDepth; i++ {
		tooDeep = []any{tooDeep}
	}
	tooMany := make([]any, maxInboundEventValues+1)
	for i := range tooMany {
		tooMany[i] = true
	}
	value := "pointer"
	tests := []struct {
		name  string
		event Event
	}{
		{name: "oversized fixed text", event: Event{Title: strings.Repeat("x", maxInboundEventBytes+1)}},
		{name: "oversized entities", event: Event{Entities: map[string]string{"file": strings.Repeat("x", maxInboundEventBytes)}}},
		{name: "excessive depth", event: Event{Data: map[string]any{"value": tooDeep}}},
		{name: "excessive values", event: Event{Data: map[string]any{"value": tooMany}}},
		{name: "nan", event: Event{Data: map[string]any{"value": math.NaN()}}},
		{name: "infinity", event: Event{Data: map[string]any{"value": math.Inf(1)}}},
		{name: "non-string map", event: Event{Data: map[string]any{"value": map[int]string{1: "value"}}}},
		{name: "pointer", event: Event{Data: map[string]any{"value": &value}}},
		{name: "function", event: Event{Data: map[string]any{"value": func() {}}}},
		{name: "score above contract", event: Event{Score: 101}},
		{name: "score below zero", event: Event{Score: -1}},
		{name: "score int32 max overflows findings column", event: Event{Score: math.MaxInt32}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if validInboundEvent(test.event) {
				t.Fatal("unsafe event success value was accepted")
			}
		})
	}
}

func TestBatchEventResourceFailurePreservesWholeBatch(t *testing.T) {
	valid := Event{Seq: 1, Data: map[string]any{"value": "safe"}}
	invalid := Event{Seq: 2, Data: map[string]any{"value": strings.Repeat("x", maxInboundEventBytes+1)}}
	if maxSeq, ok := validBatchEvents([]Event{valid, invalid}); ok || maxSeq != 0 {
		t.Fatalf("mixed batch = %d,%v, want 0,false", maxSeq, ok)
	}
	if maxSeq, ok := validBatchEvents([]Event{valid}); !ok || maxSeq != 1 {
		t.Fatalf("valid retry = %d,%v, want 1,true", maxSeq, ok)
	}
}

func TestBatchEventRejectsOutOfRangeScorePoisonPill(t *testing.T) {
	// 复现毒丸载荷：一条 well-formed、severity=high、但 score 越界的事件必须在批量入口
	// 即被整批拒收，绝不允许其越过 ingest 落到 findings.score INT4 列触发 22003，进而在
	// 消费者 PEL 因通用 handler error 无死信而被永久重投、反复重跑整条分析管线。
	poison := Event{Seq: 1, Severity: "high", Title: "x", Score: math.MaxInt32}
	if maxSeq, ok := validBatchEvents([]Event{poison}); ok || maxSeq != 0 {
		t.Fatalf("out-of-range score batch = %d,%v, want 0,false", maxSeq, ok)
	}
	// 契约内分值（0-100）不受影响，正常放行。
	safe := Event{Seq: 1, Severity: "high", Title: "x", Score: 100}
	if maxSeq, ok := validBatchEvents([]Event{safe}); !ok || maxSeq != 1 {
		t.Fatalf("in-contract score batch = %d,%v, want 1,true", maxSeq, ok)
	}
}

func TestBatchRejectsExcessiveJSONDepthBeforeDependencies(t *testing.T) {
	prefix := `{"events":[{"seq":1,"data":{"value":`
	suffix := `}}]}`
	body := prefix + strings.Repeat("[", maxBatchJSONDepth) + `0` +
		strings.Repeat("]", maxBatchJSONDepth) + suffix
	if jsonDepthWithin([]byte(body), maxBatchJSONDepth) {
		t.Fatal("deep batch passed structural preflight")
	}
	var decoded BatchRequest
	if err := decodeJSONDocument([]byte(body), false, &decoded); err != nil {
		t.Fatalf("deep fixture must remain syntactically valid JSON: %v", err)
	}
	request := boundaryTLSRequest(t, "/api/v1/events:batch", BatchRequest{Events: []Event{{Seq: 1}}})
	request.Body = io.NopCloser(bytes.NewBufferString(body))
	request.ContentLength = int64(len(body))
	server := &Server{
		seqs: panicSeqTracker{}, sink: panicSink{},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: Config{MaxBatchByte: maxBatchRequestBytes},
	}
	response := httptest.NewRecorder()
	server.handleBatch(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("deep batch status=%d body=%q, want 400", response.Code, response.Body.String())
	}
}
