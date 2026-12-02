// Package alertdeliveryretention runs the bounded maintenance loop for the
// credential-free production alert-delivery history.
package alertdeliveryretention

import (
	"context"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const DefaultInterval = time.Minute

type Loop struct {
	store    storage.AlertDeliveryRetentionSweeper
	interval time.Duration
	log      *slog.Logger
}

func New(store storage.AlertDeliveryRetentionSweeper, interval time.Duration, log *slog.Logger) *Loop {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if log == nil {
		log = slog.Default()
	}
	return &Loop{store: store, interval: interval, log: log}
}

// Run sweeps once at startup and then at a fixed cadence. Store failures,
// panics, and impossible counts fail only the current tick and are never logged
// verbatim; alert dispatch and Redis ACK semantics do not depend on cleanup.
func (l *Loop) Run(ctx context.Context) {
	l.log.Info("alert delivery retention loop starting", "interval", l.interval.String(),
		"batch", storage.AlertDeliveryRetentionBatch,
		"per_org", storage.AlertDeliveryRetentionPerOrg)
	l.sweepOnce(ctx)

	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			l.log.Info("alert delivery retention loop stopped")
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
	deleted, failed := callSweep(l.store, ctx)
	if failed {
		if ctx.Err() == nil {
			l.log.Error("alert delivery retention sweep failed")
		}
		return
	}
	if deleted > 0 {
		l.log.Info("alert delivery retention sweep completed", "deleted", deleted)
		return
	}
	l.log.Debug("alert delivery retention sweep: nothing eligible")
}

func callSweep(store storage.AlertDeliveryRetentionSweeper, ctx context.Context) (deleted int64, failed bool) {
	defer func() {
		if recover() != nil {
			deleted = 0
			failed = true
		}
	}()
	deleted, err := store.SweepAlertDeliveryHistory(ctx)
	if err != nil || deleted < 0 || deleted > storage.AlertDeliveryRetentionBatch {
		return 0, true
	}
	return deleted, false
}
