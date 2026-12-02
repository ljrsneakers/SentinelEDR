package buffer

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/sentineledr/agent/internal/model"
)

type panicEventMarshaler struct{}

func (panicEventMarshaler) MarshalJSON() ([]byte, error) {
	panic("sensitive-event-marshaler-sentinel")
}

func TestOpenRejectsExcessiveMaxEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buffer.db")
	if _, err := Open(Options{Path: path, MaxEntries: hardMaxEntries + 1}); !errors.Is(err, errBufferLimit) {
		t.Fatalf("Open error = %v, want safety limit", err)
	}
}

func TestOpenRejectsUnsafePathWithoutEcho(t *testing.T) {
	const secret = "secret-buffer-parent"
	parent := filepath.Join(t.TempDir(), secret)
	if err := os.WriteFile(parent, []byte("not-a-directory"), 0o600); err != nil {
		t.Fatalf("write parent fixture: %v", err)
	}
	_, err := Open(Options{Path: filepath.Join(parent, "buffer.db")})
	if !errors.Is(err, errBufferOpen) || strings.Contains(err.Error(), secret) {
		t.Fatalf("Open error = %q, want path-free open failure", err)
	}
	if _, err := Open(Options{Path: "relative-buffer.db"}); !errors.Is(err, errBufferOpen) {
		t.Fatalf("relative Open error = %v, want fixed open failure", err)
	}
}

func TestDequeueRejectsExcessiveLimitBeforeAllocation(t *testing.T) {
	b, _ := openTemp(t, 0)
	if _, err := b.Dequeue(hardMaxDequeue + 1); !errors.Is(err, errBufferLimit) {
		t.Fatalf("Dequeue error = %v, want safety limit", err)
	}
}

func TestEnqueueRejectsUnboundedInputBeforeMarshal(t *testing.T) {
	cycle := map[string]any{}
	cycle["self"] = cycle
	for _, tc := range []struct {
		name  string
		event model.Event
	}{
		{name: "oversized fixed text", event: model.Event{Title: strings.Repeat("x", maxEventInputBytes+1)}},
		{name: "cyclic data", event: model.Event{Data: cycle}},
		{name: "custom marshaler", event: model.Event{Data: map[string]any{"value": panicEventMarshaler{}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := openTemp(t, 0)
			if _, err := b.Enqueue(tc.event); !errors.Is(err, errEventLimit) {
				t.Fatalf("Enqueue error = %v, want event safety limit", err)
			}
			if b.Len() != 0 {
				t.Fatal("rejected event changed the durable queue")
			}
		})
	}
}

func TestEnqueueRejectsEncodedEventAboveCenterBodyLimit(t *testing.T) {
	b, _ := openTemp(t, 0)
	// A control byte expands to six JSON bytes. The reflected input stays below
	// the scan budget while its encoded form exceeds one complete batch body.
	event := model.Event{Message: strings.Repeat("\x01", maxStoredEventBytes/6+1)}
	if _, err := b.Enqueue(event); !errors.Is(err, errEventLimit) {
		t.Fatalf("Enqueue error = %v, want encoded event safety limit", err)
	}
	if b.Len() != 0 {
		t.Fatal("oversized encoded event changed the durable queue")
	}
}

func openTemp(t *testing.T, max int) (*Bolt, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "buffer.db")
	b, err := Open(Options{Path: path, MaxEntries: max})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b, path
}

func mustEnqueue(t *testing.T, b *Bolt, e model.Event) uint64 {
	t.Helper()
	seq, err := b.Enqueue(e)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	return seq
}

func replaceRawRecord(t *testing.T, b *Bolt, seq uint64, value []byte) {
	t.Helper()
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	if err := b.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketName).Put(itob(seq), value)
	}); err != nil {
		t.Fatalf("replace raw record: %v", err)
	}
}

func TestEnqueueStampsMonotonicSeq(t *testing.T) {
	b, _ := openTemp(t, 0)
	for i := 0; i < 3; i++ {
		seq, err := b.Enqueue(model.Event{Type: model.EventSSH, Title: "x"})
		if err != nil {
			t.Fatalf("enqueue: %v", err)
		}
		if seq != uint64(i+1) {
			t.Fatalf("enqueue %d returned seq %d, want %d", i, seq, i+1)
		}
	}
	evs, err := b.Dequeue(10)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	if len(evs) != 3 {
		t.Fatalf("got %d events, want 3", len(evs))
	}
	for i, e := range evs {
		if e.Seq != uint64(i+1) {
			t.Fatalf("event %d seq = %d, want %d", i, e.Seq, i+1)
		}
	}
}

func TestDequeueIsPeekAckRemoves(t *testing.T) {
	b, _ := openTemp(t, 0)
	mustEnqueue(t, b, model.Event{Title: "a"})
	mustEnqueue(t, b, model.Event{Title: "b"})

	first, _ := b.Dequeue(10)
	if len(first) != 2 {
		t.Fatalf("dequeue len = %d, want 2 (peek must not remove)", len(first))
	}
	// Peek again: still there.
	if again, _ := b.Dequeue(10); len(again) != 2 {
		t.Fatalf("second peek len = %d, want 2", len(again))
	}
	if err := b.Ack(first[0].Seq); err != nil {
		t.Fatalf("ack: %v", err)
	}
	rest, _ := b.Dequeue(10)
	if len(rest) != 1 || rest[0].Title != "b" {
		t.Fatalf("after ack got %+v, want single 'b'", rest)
	}
}

func TestDequeueDropsPoisonAndPreservesAuthoritativeSequence(t *testing.T) {
	oversized := bytes.Repeat([]byte("x"), maxStoredEventBytes+1)
	deep := strings.Repeat("[", maxStoredJSONDepth+1) + "0" + strings.Repeat("]", maxStoredJSONDepth+1)
	mismatched, err := json.Marshal(model.Event{Seq: 999, Title: "mismatch"})
	if err != nil {
		t.Fatalf("marshal mismatch fixture: %v", err)
	}
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"malformed json", []byte("{")},
		{"oversized legacy record", oversized},
		{"excessive json depth", []byte(deep)},
		{"embedded sequence mismatch", mismatched},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := openTemp(t, 0)
			mustEnqueue(t, b, model.Event{Title: "poison"})
			mustEnqueue(t, b, model.Event{Title: "healthy"})
			replaceRawRecord(t, b, 1, tc.value)

			events, err := b.Dequeue(10)
			if err != nil {
				t.Fatalf("Dequeue: %v", err)
			}
			if len(events) != 1 || events[0].Seq != 2 || events[0].Title != "healthy" {
				t.Fatalf("events after poison cleanup = %+v, want healthy seq 2", events)
			}
			if b.Len() != 1 || b.Dropped() != 1 {
				t.Fatalf("cleanup state Len/Dropped = %d/%d, want 1/1", b.Len(), b.Dropped())
			}
		})
	}
}

func TestDequeueBoundsPoisonCleanupWork(t *testing.T) {
	b, _ := openTemp(t, 0)
	total := maxDequeueInspected + 10
	b.writeMu.Lock()
	err := b.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(bucketName)
		for i := 1; i <= total; i++ {
			if err := bucket.Put(itob(uint64(i)), []byte("{")); err != nil {
				return err
			}
		}
		return nil
	})
	b.writeMu.Unlock()
	if err != nil {
		t.Fatalf("seed poison records: %v", err)
	}
	b.count.Store(int64(total))

	if events, err := b.Dequeue(1); err != nil || len(events) != 0 {
		t.Fatalf("first poison cleanup events=%d err=%v", len(events), err)
	}
	if b.Len() != 10 || b.Dropped() != maxDequeueInspected {
		t.Fatalf("bounded cleanup Len/Dropped = %d/%d, want 10/%d", b.Len(), b.Dropped(), maxDequeueInspected)
	}
	if events, err := b.Dequeue(1); err != nil || len(events) != 0 {
		t.Fatalf("second poison cleanup events=%d err=%v", len(events), err)
	}
	if b.Len() != 0 || b.Dropped() != uint64(total) {
		t.Fatalf("final cleanup Len/Dropped = %d/%d, want 0/%d", b.Len(), b.Dropped(), total)
	}
}

func TestPersistenceAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buffer.db")
	b, err := Open(Options{Path: path})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	mustEnqueue(t, b, model.Event{Title: "survive-1"})
	mustEnqueue(t, b, model.Event{Title: "survive-2"})
	_ = b.Close()

	b2, err := Open(Options{Path: path})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = b2.Close() }()
	evs, _ := b2.Dequeue(10)
	if len(evs) != 2 {
		t.Fatalf("after reopen got %d events, want 2", len(evs))
	}
	// The sequence must continue, not restart at 1 — this is what keeps the
	// center's per-agent idempotency key stable across agent restarts.
	seq := mustEnqueue(t, b2, model.Event{Title: "survive-3"})
	if seq != 3 {
		t.Fatalf("post-reopen seq = %d, want 3 (monotonic across restart)", seq)
	}
}

func setPersistentSequence(t *testing.T, path string, sequence uint64) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatalf("open raw database: %v", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketName).SetSequence(sequence)
	}); err != nil {
		_ = db.Close()
		t.Fatalf("set raw sequence: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close raw database: %v", err)
	}
}

func TestOpenRepairsSequenceBelowHighestDurableKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buffer.db")
	b, err := Open(Options{Path: path})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	mustEnqueue(t, b, model.Event{Title: "first"})
	mustEnqueue(t, b, model.Event{Title: "second"})
	if err := b.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	setPersistentSequence(t, path, 0)

	b, err = Open(Options{Path: path})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = b.Close() }()
	if seq := mustEnqueue(t, b, model.Event{Title: "third"}); seq != 3 {
		t.Fatalf("reconciled enqueue seq = %d, want 3", seq)
	}
	events, err := b.Dequeue(10)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	if len(events) != 3 || events[0].Title != "first" || events[1].Title != "second" || events[2].Title != "third" {
		t.Fatalf("events after sequence repair = %+v", events)
	}
}

func TestEnqueueRejectsRuntimeSequenceMismatch(t *testing.T) {
	b, _ := openTemp(t, 0)
	mustEnqueue(t, b, model.Event{Title: "first"})
	mustEnqueue(t, b, model.Event{Title: "second"})
	b.writeMu.Lock()
	err := b.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketName).SetSequence(0)
	})
	b.writeMu.Unlock()
	if err != nil {
		t.Fatalf("set runtime sequence: %v", err)
	}
	if _, err := b.Enqueue(model.Event{Title: "must-not-overwrite"}); !errors.Is(err, errSequenceState) {
		t.Fatalf("enqueue error = %v, want invalid sequence state", err)
	}
	events, err := b.Dequeue(10)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	if len(events) != 2 || events[0].Title != "first" || events[1].Title != "second" || b.Len() != 2 {
		t.Fatalf("queue changed after rejected sequence mismatch: len=%d events=%+v", b.Len(), events)
	}
}

func TestSequenceExhaustionPreservesExistingQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buffer.db")
	b, err := Open(Options{Path: path})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	setPersistentSequence(t, path, model.MaxEventSequence)

	b, err = Open(Options{Path: path})
	if err != nil {
		t.Fatalf("reopen exhausted queue: %v", err)
	}
	defer func() { _ = b.Close() }()
	if _, err := b.Enqueue(model.Event{Title: "must-not-wrap"}); !errors.Is(err, errSequenceExhausted) {
		t.Fatalf("enqueue error = %v, want sequence exhausted", err)
	}
	if b.Len() != 0 {
		t.Fatal("sequence exhaustion changed the durable queue")
	}
}

func TestOpenRejectsSequenceBeyondCenterRepresentation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buffer.db")
	b, err := Open(Options{Path: path})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	setPersistentSequence(t, path, model.MaxEventSequence+1)

	if reopened, err := Open(Options{Path: path}); !errors.Is(err, errSequenceExhausted) || reopened != nil {
		t.Fatalf("Open beyond Center representation = %v,%v, want nil sequence exhausted", reopened, err)
	}
}

func TestOpenAppliesReducedCapacityBeforeNewEnqueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buffer.db")
	b, err := Open(Options{Path: path, MaxEntries: 5})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < 5; i++ {
		mustEnqueue(t, b, model.Event{Title: "queued"})
	}
	if err := b.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	b, err = Open(Options{Path: path, MaxEntries: 2})
	if err != nil {
		t.Fatalf("reopen reduced capacity: %v", err)
	}
	defer func() { _ = b.Close() }()
	if b.Len() != 2 || b.Dropped() != 3 {
		t.Fatalf("startup Len/Dropped = %d/%d, want 2/3", b.Len(), b.Dropped())
	}
	events, err := b.Dequeue(10)
	if err != nil {
		t.Fatalf("dequeue: %v", err)
	}
	if len(events) != 2 || events[0].Seq != 4 || events[1].Seq != 5 {
		t.Fatalf("startup survivors = %+v, want seq 4 and 5", events)
	}
	if seq := mustEnqueue(t, b, model.Event{Title: "new"}); seq != 6 {
		t.Fatalf("post-eviction seq = %d, want 6", seq)
	}
}

func TestEvictionBoundsQueue(t *testing.T) {
	b, _ := openTemp(t, 5)
	for i := 0; i < 12; i++ {
		mustEnqueue(t, b, model.Event{Title: "e"})
	}
	if got := b.Len(); got != 5 {
		t.Fatalf("len = %d, want 5 (capped)", got)
	}
	if b.Dropped() != 7 {
		t.Fatalf("dropped = %d, want 7", b.Dropped())
	}
	// The survivors must be the newest (highest seqs): 8..12.
	evs, _ := b.Dequeue(10)
	if evs[0].Seq != 8 || evs[len(evs)-1].Seq != 12 {
		t.Fatalf("survivor seq range = [%d,%d], want [8,12]", evs[0].Seq, evs[len(evs)-1].Seq)
	}
}
