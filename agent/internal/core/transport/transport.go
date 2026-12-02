// Package transport ships events to the center over an mTLS channel and pulls
// response commands back. Concrete gRPC implementation lands in P1.2; this file
// declares the contract the agent pipeline codes against.
package transport

import (
	"context"

	"github.com/sentineledr/agent/internal/model"
)

// Transport delivers events to the center. Implementations must be safe for
// concurrent Send and should surface delivery failures so the caller can fall
// back to the offline buffer.
type Transport interface {
	// Send delivers a batch of events. On error the caller enqueues to the
	// offline buffer for later retry.
	Send(ctx context.Context, events []model.Event) error
	// Close releases the connection.
	Close() error
}
