// Package collector defines the contract every telemetry source implements.
package collector

import (
	"context"
	"errors"

	"github.com/sentineledr/agent/internal/model"
)

var (
	// ErrQueueFull reports that the pipeline did not accept the event: the
	// producer's admission budget was exhausted, immediately for a non-blocking
	// source or after its bounded wait for a blocking one.
	ErrQueueFull = errors.New("event pipeline queue full")
	// ErrStopping reports that the pipeline is shutting down and did not accept
	// the event.
	ErrStopping = errors.New("event pipeline stopping")
	// ErrEventTooLarge reports that the event exceeds the offline buffer's event
	// budget, so the pipeline refused it before acceptance: it could never be
	// persisted. Unlike ErrQueueFull it is not backpressure and retrying the same
	// event cannot succeed; the producer must not commit, may continue with its
	// other events, and should offer a smaller event (an inventory producer
	// truncates its snapshot) or nothing.
	ErrEventTooLarge = errors.New("event exceeds pipeline event budget")
)

// Emit offers an event to the agent pipeline and reports whether it was
// accepted. A nil error means the event entered the in-memory pipeline queue;
// acceptance is not yet durability (the consumer persists it to the offline
// buffer afterwards).
//
// Producers must commit any state tied to an event (dedup key, baseline entry,
// inventory digest, rate-limit stamp) only after Emit returns nil. On a non-nil
// error a producer must not commit, should stop emitting for the rest of its
// current round, still finish its observation pass (including any pruning and
// size bounds), and retry on a later round. ErrEventTooLarge is the exception
// to stopping: it concerns only the rejected event, which is refused without
// waiting for or consuming queue capacity.
//
// Implementations must be safe for concurrent use; the agent's emit stamps a
// missing Timestamp and the consumer assigns Seq.
type Emit func(model.Event) error

// Collector produces security events until ctx is cancelled. Run should block
// for the lifetime of the collector and return nil on clean shutdown, or an
// error to have the supervisor restart it with backoff.
type Collector interface {
	Name() string
	Run(ctx context.Context, emit Emit) error
}
