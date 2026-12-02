package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ InventorySnapshotEventEvidenceReader = (*Postgres)(nil)

const inventorySnapshotEventEvidenceColumns = `event_id::text,created_at,kind,ecosystem,item_count,complete,fields_ok`

func scanInventorySnapshotEventEvidence(row pgx.Row) (InventorySnapshotEventEvidence, error) {
	var item InventorySnapshotEventEvidence
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Kind, &item.Ecosystem,
		&item.ItemCount, &item.Complete, &fieldsOK); err != nil {
		return InventorySnapshotEventEvidence{}, err
	}
	if !fieldsOK || ValidateInventorySnapshotEventEvidence(item) != nil {
		return InventorySnapshotEventEvidence{}, ErrInvalidInventorySnapshotEventEvidence
	}
	return item, nil
}

func (p *Postgres) GetInventorySnapshotEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (InventorySnapshotEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return InventorySnapshotEventEvidence{}, ErrInvalidInventorySnapshotEventEvidence
	}
	item, err := scanInventorySnapshotEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+inventorySnapshotEventEvidenceColumns+` FROM api_event_inventory_snapshot_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return InventorySnapshotEventEvidence{}, ErrNotFound
	default:
		return InventorySnapshotEventEvidence{}, fmt.Errorf("storage: get inventory snapshot event evidence: %w", err)
	}
}
