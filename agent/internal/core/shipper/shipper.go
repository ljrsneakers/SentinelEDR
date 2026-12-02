// Package shipper couples the durable offline buffer with the center transport
// to give at-least-once, ordered, restart-safe delivery: collectors Enqueue,
// a flush loop drains the buffer to the center and Acks only what the center
// durably accepted. A center outage simply lets the buffer grow (bounded, with
// oldest-first eviction) until connectivity returns.
package shipper

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// Buffer is the durable queue the shipper drains (satisfied by buffer.Bolt).
type Buffer interface {
	Enqueue(e model.Event) (uint64, error)
	Dequeue(n int) ([]model.Event, error)
	Ack(seqs ...uint64) error
	Close() error
}

// Transport delivers a batch to the center (satisfied by transport.Client).
type Transport interface {
	Send(ctx context.Context, events []model.Event) error
	Close() error
}

// Config tunes the flush loop.
type Config struct {
	BatchSize    int           // max events per center round-trip
	Interval     time.Duration // flush cadence
	FlushTimeout time.Duration // bound on the final flush at shutdown
}

const hardMaxBatchSize = 1_024
const maxBatchRequestBytes = 8 << 20

func (c *Config) withDefaults() {
	if c.BatchSize <= 0 {
		c.BatchSize = 256
	} else if c.BatchSize > hardMaxBatchSize {
		// Production config validation rejects this value. Keep the package
		// boundary defensive for direct callers so Dequeue cannot be asked to
		// allocate attacker-sized capacity.
		c.BatchSize = hardMaxBatchSize
	}
	if c.Interval <= 0 {
		c.Interval = 2 * time.Second
	}
	if c.FlushTimeout <= 0 {
		c.FlushTimeout = 15 * time.Second
	}
}

// Shipper owns the buffer and transport and runs the flush loop.
type Shipper struct {
	buf Buffer
	tr  Transport
	log *slog.Logger
	cfg Config
}

var errDependencyFailed = errors.New("shipper dependency failed")

// New wires a shipper. It takes ownership of buf and tr (Close closes both).
func New(buf Buffer, tr Transport, log *slog.Logger, cfg Config) *Shipper {
	cfg.withDefaults()
	if log == nil {
		log = slog.Default()
	}
	return &Shipper{buf: buf, tr: tr, log: log, cfg: cfg}
}

// Enqueue durably buffers an event and returns its stamped sequence.
func (s *Shipper) Enqueue(e model.Event) (uint64, error) {
	seq, failed := callEnqueue(s.buf, e)
	if failed {
		return 0, errDependencyFailed
	}
	return seq, nil
}

// Run flushes on a ticker until ctx is cancelled. It does not flush on exit —
// the caller drives the final flush via Flush after collectors have stopped, so
// last-moment events reach the buffer first.
func (s *Shipper) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Flush(ctx)
		}
	}
}

// Flush drains the buffer to the center in batches until it empties or a send
// fails. Unsent events stay buffered for the next attempt; only center-confirmed
// events are Acked (removed), so a crash between send and ack merely reships a
// batch the center will dedup.
func (s *Shipper) Flush(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		batch, failed := callDequeue(s.buf, s.cfg.BatchSize)
		if failed {
			s.log.Error("buffer dequeue failed")
			return
		}
		if len(batch) == 0 {
			return
		}
		dequeued := len(batch)
		var failedToFit bool
		batch, failedToFit = boundedBatchPrefix(batch)
		if failedToFit || len(batch) == 0 {
			s.log.Error("buffer batch encoding failed")
			return
		}
		seqs := make([]uint64, len(batch))
		for i, e := range batch {
			seqs[i] = e.Seq
		}
		if callSend(s.tr, ctx, batch) {
			s.log.Warn("flush deferred; center unreachable", "buffered", len(batch))
			return // leave in buffer, retry next tick
		}
		if callAck(s.buf, seqs) {
			s.log.Error("buffer ack failed after send")
			return
		}
		s.log.Debug("batch shipped", "count", len(batch), "up_to_seq", seqs[len(seqs)-1])
		if len(batch) == dequeued && dequeued < s.cfg.BatchSize {
			return // buffer drained
		}
	}
}

// boundedBatchPrefix returns the largest non-empty prefix whose exact JSON
// envelope fits the Center's request-body cap. Only that prefix is sent and
// acknowledged; the remainder stays in the durable queue for the next loop.
// Marshal panic/error is synthetic because Data is dependency-controlled.
func boundedBatchPrefix(batch []model.Event) (prefix []model.Event, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			prefix = nil
			failed = true
		}
	}()
	size := len(`{"events":[]}`)
	for i := range batch {
		encoded, err := json.Marshal(batch[i])
		if err != nil {
			return nil, true
		}
		next := len(encoded)
		if i > 0 {
			next++ // comma between array elements
		}
		if next > maxBatchRequestBytes-size {
			if i == 0 {
				return nil, true
			}
			return batch[:i], false
		}
		size += next
	}
	return batch, false
}

// Shutdown performs a final bounded flush and releases the buffer and transport.
func (s *Shipper) Shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.FlushTimeout)
	s.Flush(ctx)
	cancel()
	if callTransportClose(s.tr) {
		s.log.Warn("transport close failed")
	}
	if callBufferClose(s.buf) {
		s.log.Warn("buffer close failed")
	}
}

// The following helpers isolate every injected Buffer/Transport method in the
// caller's goroutine. Errors and recovered values collapse to booleans so no
// dependency-controlled text can reach logs. Successful dequeue values are
// independently checked before they can drive network sends or acknowledgments.
func callEnqueue(buf Buffer, e model.Event) (seq uint64, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			seq = 0
			failed = true
		}
	}()
	var err error
	seq, err = buf.Enqueue(e)
	return seq, err != nil || seq == 0
}

func callDequeue(buf Buffer, limit int) (batch []model.Event, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			batch = nil
			failed = true
		}
	}()
	var err error
	batch, err = buf.Dequeue(limit)
	if err != nil || len(batch) > limit || !validDequeuedBatch(batch) {
		return nil, true
	}
	return batch, false
}

func validDequeuedBatch(batch []model.Event) bool {
	var previous uint64
	for i, event := range batch {
		if event.Seq == 0 || (i > 0 && event.Seq <= previous) {
			return false
		}
		previous = event.Seq
	}
	return true
}

func callSend(tr Transport, ctx context.Context, batch []model.Event) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return tr.Send(ctx, batch) != nil
}

func callAck(buf Buffer, seqs []uint64) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return buf.Ack(seqs...) != nil
}

func callTransportClose(tr Transport) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return tr.Close() != nil
}

func callBufferClose(buf Buffer) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return buf.Close() != nil
}
