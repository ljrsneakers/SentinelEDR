package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ CMSCoreIntegrityEventEvidenceReader = (*Postgres)(nil)

const cmsCoreIntegrityEventEvidenceColumns = `event_id::text,created_at,product,version,issue,rule,category,
	attack_type,checksum_schema,file_path,truncated,fields_ok`

func scanCMSCoreIntegrityEventEvidence(row pgx.Row) (CMSCoreIntegrityEventEvidence, error) {
	var item CMSCoreIntegrityEventEvidence
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Product, &item.Version, &item.Issue, &item.Rule,
		&item.Category, &item.AttackType, &item.ChecksumSchema, &item.FilePath, &item.Truncated, &fieldsOK); err != nil {
		return CMSCoreIntegrityEventEvidence{}, err
	}
	if !fieldsOK || ValidateCMSCoreIntegrityEventEvidence(item) != nil {
		return CMSCoreIntegrityEventEvidence{}, ErrInvalidCMSCoreIntegrityEventEvidence
	}
	return item, nil
}

func (p *Postgres) GetCMSCoreIntegrityEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (CMSCoreIntegrityEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return CMSCoreIntegrityEventEvidence{}, ErrInvalidCMSCoreIntegrityEventEvidence
	}
	item, err := scanCMSCoreIntegrityEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+cmsCoreIntegrityEventEvidenceColumns+` FROM api_event_cms_core_integrity_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return CMSCoreIntegrityEventEvidence{}, ErrNotFound
	default:
		return CMSCoreIntegrityEventEvidence{}, fmt.Errorf("storage: get cms core integrity event evidence: %w", err)
	}
}
