// Package mfapending runs the bounded maintenance loop that physically clears
// expired, unconfirmed TOTP material. Authorization expiry remains enforced by
// PostgreSQL even if this best-effort cleanup is delayed.
package mfapending

import (
	"context"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

// DefaultInterval bounds normal secret retention to roughly one minute beyond
// the database-authoritative ten-minute confirmation window when the loop is
// healthy. Each tick remains capped at storage.MFAPendingSweepBatch rows.
const DefaultInterval = time.Minute

type Loop struct {
	store    storage.MFAPendingSweeper
	interval time.Duration
	log      *slog.Logger
}

func New(store storage.MFAPendingSweeper, interval time.Duration, log *slog.Logger) *Loop {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if log == nil {
		log = slog.Default()
	}
	return &Loop{store: store, interval: interval, log: log}
}

// Run performs one bounded sweep at startup and then once per interval. A bad
// Store result only fails the current tick; authorization never depends on this
// loop because Confirm independently checks the PostgreSQL deadline.
func (l *Loop) Run(ctx context.Context) {
	l.log.Info("expired MFA pending sweep loop starting", "interval", l.interval.String(),
		"batch", storage.MFAPendingSweepBatch)
	l.sweepOnce(ctx)

	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			l.log.Info("expired MFA pending sweep loop stopped")
			return
		case <-ticker.C:
			l.sweepOnce(ctx)
		}
	}
}

func (l *Loop) sweepOnce(ctx context.Context) {
	if l.store == nil {
		return
	}
	cleared, failed := callSweep(l.store, ctx)
	if failed {
		if ctx.Err() == nil {
			l.log.Error("expired MFA pending sweep failed")
		}
		return
	}
	if cleared > 0 {
		l.log.Info("expired MFA pending sweep completed", "cleared", cleared)
		return
	}
	l.log.Debug("expired MFA pending sweep: nothing expired")
}

// callSweep treats the Store as an untrusted maintenance dependency. Errors,
// panics and impossible success counts collapse to one fixed failure category;
// the original value is never logged or returned to the loop.
func callSweep(store storage.MFAPendingSweeper, ctx context.Context) (cleared int64, failed bool) {
	defer func() {
		if recover() != nil {
			cleared = 0
			failed = true
		}
	}()
	cleared, err := store.SweepExpiredMFAPending(ctx)
	if err != nil || cleared < 0 || cleared > storage.MFAPendingSweepBatch {
		return 0, true
	}
	return cleared, false
}
