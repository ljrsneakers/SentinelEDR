package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/model"
)

func TestValidBatchEventsBoundsSequenceFacts(t *testing.T) {
	oversize := make([]Event, maxBatchEvents+1)
	for i := range oversize {
		oversize[i].Seq = uint64(i + 1)
	}
	tests := []struct {
		name    string
		events  []Event
		wantMax uint64
		valid   bool
	}{
		{name: "empty", events: nil},
		{name: "zero sequence", events: []Event{{Seq: 0}}},
		{name: "duplicate sequence", events: []Event{{Seq: 7}, {Seq: 7}}},
		{name: "database overflow sequence", events: []Event{{Seq: model.MaxEventSequence + 1}}},
		{name: "oversize", events: oversize},
		{name: "maximum database sequence", events: []Event{{Seq: model.MaxEventSequence}}, wantMax: model.MaxEventSequence, valid: true},
		{name: "unique out of order", events: []Event{{Seq: 9}, {Seq: 2}, {Seq: 7}}, wantMax: 9, valid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			maxSeq, valid := validBatchEvents(test.events)
			if valid != test.valid || maxSeq != test.wantMax {
				t.Fatalf("validBatchEvents() = %d,%v, want %d,%v", maxSeq, valid, test.wantMax, test.valid)
			}
		})
	}

	atLimit := make([]Event, maxBatchEvents)
	for i := range atLimit {
		atLimit[i].Seq = uint64(maxBatchEvents - i)
	}
	if maxSeq, valid := validBatchEvents(atLimit); !valid || maxSeq != maxBatchEvents {
		t.Fatalf("at-limit batch = %d,%v, want %d,true", maxSeq, valid, maxBatchEvents)
	}
}

func TestBatchRejectsInvalidSequenceFactsBeforeDependencies(t *testing.T) {
	server := &Server{
		seqs: panicSeqTracker{}, sink: panicSink{},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: Config{MaxBatchByte: maxBatchRequestBytes},
	}
	oversize := make([]Event, maxBatchEvents+1)
	for i := range oversize {
		oversize[i].Seq = uint64(i + 1)
	}
	for _, events := range [][]Event{
		nil,
		{{Seq: 0}},
		{{Seq: 1}, {Seq: 1}},
		{{Seq: model.MaxEventSequence + 1}},
		{{Seq: 1, Title: strings.Repeat("x", maxInboundEventBytes+1)}},
		oversize,
	} {
		response := httptest.NewRecorder()
		server.handleBatch(response, boundaryTLSRequest(t, "/api/v1/events:batch", BatchRequest{Events: events}))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("events=%+v status=%d, want 400", events, response.Code)
		}
	}
}

type blockingBatchSink struct {
	mu      sync.Mutex
	calls   int
	entered chan struct{}
	release chan struct{}
}

func (s *blockingBatchSink) Ingest(ctx context.Context, _ string, _ []Event) error {
	s.mu.Lock()
	s.calls++
	call := s.calls
	s.mu.Unlock()
	if call != 1 {
		return nil
	}
	close(s.entered)
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *blockingBatchSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func TestConcurrentSameAgentBatchIsSerializedBeforeSink(t *testing.T) {
	sink := &blockingBatchSink{entered: make(chan struct{}), release: make(chan struct{})}
	server := &Server{
		seqs: NewMemSeqTracker(), sink: sink,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: Config{MaxBatchByte: maxBatchRequestBytes},
	}
	firstRequest := boundaryTLSRequest(t, "/api/v1/events:batch", BatchRequest{Events: []Event{{Seq: 1}}})
	secondRequest := boundaryTLSRequest(t, "/api/v1/events:batch", BatchRequest{Events: []Event{{Seq: 1}}})

	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		server.handleBatch(first, firstRequest)
	}()
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("first request did not reach sink")
	}

	second := httptest.NewRecorder()
	secondStarted := make(chan struct{})
	secondDone := make(chan struct{})
	go func() {
		close(secondStarted)
		defer close(secondDone)
		server.handleBatch(second, secondRequest)
	}()
	<-secondStarted
	select {
	case <-secondDone:
		t.Fatal("same-agent request completed while the first sink call was pending")
	case <-time.After(50 * time.Millisecond):
	}
	if calls := sink.count(); calls != 1 {
		t.Fatalf("sink calls before release = %d, want 1", calls)
	}

	close(sink.release)
	for name, done := range map[string]<-chan struct{}{"first": firstDone, "second": secondDone} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s request did not complete", name)
		}
	}
	if first.Code != http.StatusOK || second.Code != http.StatusOK || sink.count() != 1 {
		t.Fatalf("statuses=%d,%d sink calls=%d", first.Code, second.Code, sink.count())
	}
	var firstResponse, secondResponse BatchResponse
	if err := json.Unmarshal(first.Body.Bytes(), &firstResponse); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(second.Body.Bytes(), &secondResponse); err != nil {
		t.Fatal(err)
	}
	if firstResponse.Accepted != 1 || secondResponse.Accepted != 0 ||
		firstResponse.AckedSeq != 1 || secondResponse.AckedSeq != 1 {
		t.Fatalf("responses=%+v,%+v", firstResponse, secondResponse)
	}
}

func TestCanceledBatchDoesNotRemainQueuedOnAgentGate(t *testing.T) {
	sink := &blockingBatchSink{entered: make(chan struct{}), release: make(chan struct{})}
	server := &Server{
		seqs: NewMemSeqTracker(), sink: sink,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: Config{MaxBatchByte: maxBatchRequestBytes},
	}
	firstRequest := boundaryTLSRequest(t, "/api/v1/events:batch", BatchRequest{Events: []Event{{Seq: 1}}})
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		server.handleBatch(httptest.NewRecorder(), firstRequest)
	}()
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("first request did not reach sink")
	}

	ctx, cancel := context.WithCancel(context.Background())
	secondRequest := boundaryTLSRequest(t, "/api/v1/events:batch", BatchRequest{Events: []Event{{Seq: 1}}}).WithContext(ctx)
	cancel()
	second := httptest.NewRecorder()
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		server.handleBatch(second, secondRequest)
	}()
	select {
	case <-secondDone:
	case <-time.After(time.Second):
		t.Fatal("canceled request remained queued on the agent gate")
	}
	if second.Code != http.StatusServiceUnavailable || sink.count() != 1 {
		t.Fatalf("canceled status=%d sink calls=%d", second.Code, sink.count())
	}

	close(sink.release)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first request did not complete")
	}
}

type atomicBatchSink struct {
	mu       sync.Mutex
	calls    int
	acked    uint64
	accepted int
	err      error
	panic    bool
}

func (*atomicBatchSink) Ingest(context.Context, string, []Event) error {
	panic("legacy sink path must not run for atomic acceptor")
}

func (s *atomicBatchSink) AcceptBatch(context.Context, string, []Event) (uint64, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.panic {
		panic("atomic acceptor secret")
	}
	return s.acked, s.accepted, s.err
}

func TestAtomicBatchAcceptorBypassesProcessTrackerAndGate(t *testing.T) {
	sink := &atomicBatchSink{acked: 9, accepted: 3}
	server := &Server{
		seqs: panicSeqTracker{}, sink: sink,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: Config{MaxBatchByte: maxBatchRequestBytes},
	}
	events := []Event{{Seq: 9}, {Seq: 2}, {Seq: 7}}
	response, completed := server.acceptBatch(context.Background(), "agent", events, 9)
	if !completed || response.AckedSeq != 9 || response.Accepted != 3 || sink.calls != 1 {
		t.Fatalf("atomic response=%+v completed=%v calls=%d", response, completed, sink.calls)
	}
}

func TestAtomicBatchAcceptorRejectsUntrustedCompletion(t *testing.T) {
	tests := []atomicBatchSink{
		{acked: 2, accepted: 1},
		{acked: 3, accepted: -1},
		{acked: 3, accepted: 4},
		{acked: 3, accepted: 1, err: errors.New("atomic store secret")},
		{panic: true},
	}
	for index := range tests {
		server := &Server{
			seqs: panicSeqTracker{}, sink: &tests[index],
			log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		response, completed := server.acceptBatch(context.Background(), "agent", []Event{{Seq: 1}, {Seq: 2}, {Seq: 3}}, 3)
		if completed || response != (BatchResponse{}) {
			t.Fatalf("case %d response=%+v completed=%v", index, response, completed)
		}
	}
}
