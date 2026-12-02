// Package buffer is the durable offline event queue (bbolt-backed WAL) used
// when the center is unreachable, providing at-least-once delivery with
// resumable cursors. Concrete implementation lands in P1.2.
package buffer

import "github.com/sentineledr/agent/internal/model"

// Buffer persists events across restarts and network outages.
type Buffer interface {
	// Enqueue durably appends an event and returns the persistent sequence
	// number stamped onto it. That sequence is the center-side idempotency key,
	// so callers should log/correlate on it rather than any local counter.
	Enqueue(e model.Event) (uint64, error)
	// Dequeue returns up to n buffered events without removing them.
	Dequeue(n int) ([]model.Event, error)
	// Ack removes the events with the given sequence numbers after successful
	// delivery to the center.
	Ack(seqs ...uint64) error
	// Close flushes and releases the store.
	Close() error
}
