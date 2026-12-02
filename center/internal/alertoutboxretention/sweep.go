// Package alertoutboxretention 通过 Worker 仅可执行的有界数据库函数，
// 清除已经过期的告警密文载荷。
package alertoutboxretention

import (
	"context"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const DefaultInterval = time.Minute

type Loop struct {
	store    storage.AlertDeliveryOutboxRetentionStore
	interval time.Duration
	log      *slog.Logger
}

func New(store storage.AlertDeliveryOutboxRetentionStore, interval time.Duration, log *slog.Logger) *Loop {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if log == nil {
		log = slog.Default()
	}
	return &Loop{store: store, interval: interval, log: log}
}

func (l *Loop) Run(ctx context.Context) {
	l.sweepOnce(ctx)
	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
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
			l.log.Error("alert delivery outbox sweep failed")
		}
		return
	}
	if deleted > 0 {
		l.log.Info("alert delivery outbox sweep completed", "deleted", deleted)
	}
}

func callSweep(store storage.AlertDeliveryOutboxRetentionStore, ctx context.Context) (
	deleted int64, failed bool,
) {
	defer func() {
		if recover() != nil {
			deleted = 0
			failed = true
		}
	}()
	deleted, err := store.SweepAlertDeliveryOutbox(ctx)
	if err != nil || deleted < 0 || deleted > 1000 {
		return 0, true
	}
	return deleted, false
}
