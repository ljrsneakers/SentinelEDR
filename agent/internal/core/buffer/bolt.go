package buffer

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/sentineledr/agent/internal/model"
)

var bucketName = []byte("events")

// Options configure the bolt-backed buffer.
type Options struct {
	// Path is the bbolt database file. Its directory is created if missing.
	Path string
	// MaxEntries caps buffered events; when exceeded the oldest are evicted so a
	// prolonged center outage cannot exhaust disk. 0 uses a sane default.
	MaxEntries int
}

// Bolt is a durable, restart-safe offline event queue backed by bbolt. Each
// event is stored under an 8-byte big-endian key equal to the bucket's
// monotonically increasing sequence, so:
//   - ordering is preserved (keys sort lexicographically == numerically),
//   - the sequence persists across restarts (bbolt persists NextSequence),
//     giving the center a stable idempotency key per agent, and
//   - Ack is an O(1) delete by sequence.
type Bolt struct {
	db         *bolt.DB
	maxEntries int
	// lastSeq is reconciled against both bbolt metadata and every persisted
	// 8-byte key during Open. writeMu protects it together with NextSequence so
	// stale or wrapped metadata can never overwrite or move behind a durable fact.
	lastSeq uint64
	// writeMu serializes the whole write path — the bbolt transaction *and* the
	// post-commit count adjustment — of Enqueue and Ack against each other. bbolt
	// already serializes the transaction bodies, but the count.Add calls happen
	// after the tx commits (see Enqueue/Ack) so a rollback never desyncs the
	// counter. Without this guard a committed-but-not-yet-decremented Ack leaves
	// count stale-HIGH, and a concurrent Enqueue's evictOldest (which reads count)
	// would over-evict an accepted-but-unshipped event while the queue is actually
	// below cap — silent evidence loss during post-outage recovery. Holding writeMu
	// across commit+adjust closes that window at O(1) cost (writers were already
	// serial). Dequeue (a read tx) and Len/Dropped (atomic loads) never take it.
	writeMu sync.Mutex
	count   atomic.Int64 // live entries; maintained in-memory for O(1) cap checks
	dropped atomic.Uint64
}

// ackCommitHook, when non-nil, runs between Ack's transaction commit and its
// count decrement. It exists solely so the race regression test can force the
// commit-vs-decrement interleaving that writeMu closes; it is always nil in
// production.
var ackCommitHook func()

// dequeueCommitHook is the poison-cleanup analogue of ackCommitHook: when
// non-nil it runs between Dequeue's poison-delete commit and its count
// decrement, both of which are held under writeMu. It lets the race regression
// test park a cleanup at that seam to prove a concurrent Enqueue blocks instead
// of over-evicting on a stale-high count. Always nil in production.
var dequeueCommitHook func()

const (
	defaultMaxEntries      = 200_000
	hardMaxEntries         = 1_000_000
	hardMaxDequeue         = 1_024
	maxBatchJSONBytes      = 8 << 20
	maxDequeueInspected    = 4_096
	maxDequeueInspectBytes = 16 << 20
	// A single stored event plus the {"events":[]} envelope must fit the
	// Center's default request-body boundary.
	maxStoredEventBytes = maxBatchJSONBytes - len(`{"events":[]}`)
)

var errBufferLimit = errors.New("buffer: safety limit exceeded")
var errEventLimit = errors.New("buffer: event safety limit exceeded")
var errSequenceState = errors.New("buffer: sequence state invalid")
var errSequenceExhausted = errors.New("buffer: sequence exhausted")
var errBufferOpen = errors.New("buffer: open failed")

// Open creates or opens the buffer at opts.Path.
func Open(opts Options) (*Bolt, error) {
	if opts.Path == "" {
		return nil, fmt.Errorf("buffer: path required")
	}
	if opts.MaxEntries > hardMaxEntries {
		return nil, errBufferLimit
	}
	max := opts.MaxEntries
	if max <= 0 {
		max = defaultMaxEntries
	}
	preparedPath, releasePath, err := prepareBufferPath(opts.Path)
	if err != nil {
		return nil, errBufferOpen
	}
	defer releasePath()
	db, err := bolt.Open(preparedPath, 0o600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return nil, errBufferOpen
	}
	var initial int
	var startupDropped int
	var lastSeq uint64
	if err := db.Update(func(tx *bolt.Tx) error {
		bkt, e := tx.CreateBucketIfNotExists(bucketName)
		if e != nil {
			return e
		}
		// Reconcile bbolt's sequence metadata with durable keys before the first
		// enqueue. A stale-low sequence would otherwise let Put overwrite an
		// unacknowledged event. The hard entry cap also bounds this startup scan.
		lastSeq = bkt.Sequence()
		cursor := bkt.Cursor()
		for key, _ := cursor.First(); key != nil; key, _ = cursor.Next() {
			initial++
			if initial > hardMaxEntries {
				return errBufferLimit
			}
			if len(key) == 8 {
				seq := binary.BigEndian.Uint64(key)
				if seq > lastSeq {
					lastSeq = seq
				}
			}
		}
		if lastSeq > model.MaxEventSequence {
			return errSequenceExhausted
		}
		if bkt.Sequence() != lastSeq {
			if err := bkt.SetSequence(lastSeq); err != nil {
				return err
			}
		}
		// A lower configured capacity takes effect on restart, before producers
		// can add more facts. These are ordinary oldest-first capacity evictions.
		for initial > max {
			key, _ := cursor.First()
			if key == nil {
				return errSequenceState
			}
			if err := bkt.Delete(key); err != nil {
				return err
			}
			initial--
			startupDropped++
		}
		return nil
	}); err != nil {
		_ = db.Close()
		if errors.Is(err, errBufferLimit) || errors.Is(err, errSequenceState) ||
			errors.Is(err, errSequenceExhausted) {
			return nil, err
		}
		return nil, errBufferOpen
	}
	b := &Bolt{db: db, maxEntries: max, lastSeq: lastSeq}
	b.count.Store(int64(initial))
	b.dropped.Store(uint64(startupDropped))
	return b, nil
}

// Enqueue durably appends e, stamping e.Seq with the persistent sequence used as
// the storage key and the center-side idempotency key, and returns that
// sequence. When the queue is over capacity the oldest entries are evicted (and
// counted) to bound disk usage.
func (b *Bolt) Enqueue(e model.Event) (uint64, error) {
	if !validEventInput(e) {
		return 0, errEventLimit
	}
	var seq uint64
	var evicted int
	// Hold writeMu across the tx and the post-commit count.Add so evictOldest
	// never observes a count left stale-HIGH by a concurrent, committed-but-not-
	// yet-decremented Ack (see the writeMu doc on Bolt).
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	err := b.db.Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket(bucketName)
		if b.lastSeq >= model.MaxEventSequence {
			return errSequenceExhausted
		}
		if bkt.Sequence() != b.lastSeq {
			return errSequenceState
		}
		s, err := bkt.NextSequence()
		if err != nil {
			return err
		}
		if s == 0 || s != b.lastSeq+1 {
			return errSequenceState
		}
		seq = s
		e.Seq = seq
		if e.Timestamp.IsZero() {
			e.Timestamp = time.Now()
		}
		val, err := encodeStoredEvent(e)
		if err != nil {
			return err
		}
		key := itob(seq)
		if bkt.Get(key) != nil || bkt.Bucket(key) != nil {
			return errSequenceState
		}
		if err := bkt.Put(key, val); err != nil {
			return err
		}
		evicted, err = b.evictOldest(bkt)
		return err
	})
	if err != nil {
		return 0, err
	}
	b.lastSeq = seq
	// Apply the net count delta only after the tx commits, so a rollback never
	// desyncs the in-memory counter.
	b.count.Add(int64(1 - evicted))
	b.dropped.Add(uint64(evicted))
	return seq, nil
}

// encodeStoredEvent is the persisted form of an event whose Seq and Timestamp
// are final, and the persisted-size half of the event budget: Enqueue stores
// exactly these bytes and Admissible applies the same check to the widest
// stamp, so the two cannot drift apart.
func encodeStoredEvent(e model.Event) ([]byte, error) {
	val, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("buffer: marshal: %w", err)
	}
	if len(val) > maxStoredEventBytes {
		return nil, errEventLimit
	}
	return val, nil
}

// evictOldest deletes the lowest-keyed entries while the live count (including
// the just-appended entry) exceeds the cap, returning how many it removed. It
// tracks the count locally rather than reading bkt.Stats().KeyN, which does not
// reflect the current transaction's still-dirty pages. Runs inside the caller's
// write transaction.
func (b *Bolt) evictOldest(bkt *bolt.Bucket) (int, error) {
	live := int(b.count.Load()) + 1 // + the entry just Put in this tx
	evicted := 0
	c := bkt.Cursor()
	for live > b.maxEntries {
		k, _ := c.First()
		if k == nil {
			break
		}
		if err := bkt.Delete(k); err != nil {
			return evicted, err
		}
		evicted++
		live--
	}
	return evicted, nil
}

// Dequeue returns up to n oldest valid events without removing those valid
// records (peek). Irrecoverable records are deleted transactionally and counted
// as dropped so they cannot permanently consume capacity or let an untrusted
// embedded Seq advance the Center cursor beyond the authoritative bbolt key.
func (b *Bolt) Dequeue(n int) ([]model.Event, error) {
	if n <= 0 {
		return nil, nil
	}
	if n > hardMaxDequeue {
		return nil, errBufferLimit
	}
	out := make([]model.Event, 0, n)
	var poisonKeys [][]byte
	err := b.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketName).Cursor()
		inspected := 0
		inspectedBytes := 0
		for k, v := c.First(); k != nil && len(out) < n && inspected < maxDequeueInspected; k, v = c.Next() {
			if inspected > 0 && len(v) > maxDequeueInspectBytes-inspectedBytes {
				break
			}
			inspected++
			inspectedBytes += len(v)
			valid := len(k) == 8 && len(v) <= maxStoredEventBytes && validStoredEventJSON(v)
			var e model.Event
			if valid {
				valid = json.Unmarshal(v, &e) == nil && validEventInput(e)
			}
			if valid {
				seq := binary.BigEndian.Uint64(k)
				valid = seq != 0 && e.Seq == seq
			}
			if !valid {
				// Cursor keys are transaction-scoped; freeze the identity for the
				// cleanup transaction that follows this read-only scan.
				poisonKeys = append(poisonKeys, append([]byte(nil), k...))
				continue
			}
			out = append(out, e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(poisonKeys) == 0 {
		return out, nil
	}

	// Keep the healthy hot path read-only. Only an actual poison record takes
	// the writer mutex and update transaction; this preserves concurrent event
	// ingestion during ordinary shipper peeks.
	removed := 0
	func() {
		b.writeMu.Lock()
		defer b.writeMu.Unlock()
		err = b.db.Update(func(tx *bolt.Tx) error {
			bucket := tx.Bucket(bucketName)
			for _, key := range poisonKeys {
				if bucket.Get(key) == nil {
					continue // concurrently acked or capacity-evicted
				}
				if err := bucket.Delete(key); err != nil {
					return err
				}
				removed++
			}
			return nil
		})
		if err != nil {
			return
		}
		if dequeueCommitHook != nil {
			dequeueCommitHook()
		}
		// Apply the count delta while still holding writeMu, exactly as Enqueue
		// and Ack do (see the writeMu doc on Bolt). Releasing the lock first would
		// leave count stale-HIGH by removed for the window before this decrement,
		// during which a concurrent Enqueue's evictOldest reads the inflated count
		// (live = count+1) and over-evicts an accepted-but-unshipped event below
		// cap — the M3.35a stale-high dataloss window, re-opened on the poison
		// path. The delta is still applied only after the tx commits, so a
		// rollback never desyncs the counter.
		b.count.Add(int64(-removed))
		b.dropped.Add(uint64(removed))
	}()
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Ack removes the events with the given sequence numbers after delivery. Only
// keys that actually existed decrement the live counter, so acking an
// already-evicted or duplicate seq is a safe no-op.
func (b *Bolt) Ack(seqs ...uint64) error {
	if len(seqs) == 0 {
		return nil
	}
	removed := 0
	// Hold writeMu across the tx and the post-commit count.Add so the interval in
	// which the keys are deleted but count is not yet decremented is never visible
	// to a concurrent Enqueue's evictOldest (see the writeMu doc on Bolt).
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	err := b.db.Update(func(tx *bolt.Tx) error {
		bkt := tx.Bucket(bucketName)
		for _, s := range seqs {
			k := itob(s)
			if bkt.Get(k) == nil {
				continue
			}
			if err := bkt.Delete(k); err != nil {
				return err
			}
			removed++
		}
		return nil
	})
	if err != nil {
		return err
	}
	if ackCommitHook != nil {
		ackCommitHook()
	}
	b.count.Add(int64(-removed))
	return nil
}

// Len returns the number of buffered events.
func (b *Bolt) Len() int { return int(b.count.Load()) }

// Dropped returns the cumulative count of events evicted due to capacity or
// removed because their persisted representation was irrecoverably invalid.
func (b *Bolt) Dropped() uint64 { return b.dropped.Load() }

// Close flushes and releases the store.
func (b *Bolt) Close() error { return b.db.Close() }

func itob(v uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return buf[:]
}
