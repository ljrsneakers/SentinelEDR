package storage

import (
	"context"
	"fmt"
)

const (
	// AlertDeliveryRetentionBatch is the maximum work performed by one
	// database sweep. It is also the accepted upper bound for Store results.
	AlertDeliveryRetentionBatch int64 = 1000
	// AlertDeliveryRetentionPerOrg is the steady-state per-organization row
	// ceiling enforced by the database maintenance function.
	AlertDeliveryRetentionPerOrg int64 = 100000
)

// AlertDeliveryRetentionSweeper is the only deletion capability exposed to
// Worker. The database role has EXECUTE on a fixed function, not table DELETE.
type AlertDeliveryRetentionSweeper interface {
	SweepAlertDeliveryHistory(context.Context) (int64, error)
}

var _ AlertDeliveryRetentionSweeper = (*Postgres)(nil)

func (p *Postgres) SweepAlertDeliveryHistory(ctx context.Context) (int64, error) {
	var deleted int64
	if err := p.pool.QueryRow(ctx,
		`SELECT public.sentineledr_sweep_alert_delivery_history()`,
	).Scan(&deleted); err != nil {
		return 0, fmt.Errorf("storage: sweep alert delivery history: %w", err)
	}
	if deleted < 0 || deleted > AlertDeliveryRetentionBatch {
		return 0, fmt.Errorf("storage: invalid alert delivery retention result")
	}
	return deleted, nil
}
