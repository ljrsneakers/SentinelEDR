package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ WordPressIntegrityEventEvidenceReader = (*Postgres)(nil)

const wordPressIntegrityEventEvidenceColumns = `event_id::text,created_at,category,rule,attack_type,
	site_root,wordpress_version,artifact_path,basis,fields_ok`

func scanWordPressIntegrityEventEvidence(row pgx.Row) (WordPressIntegrityEventEvidence, error) {
	var item WordPressIntegrityEventEvidence
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Category, &item.Rule, &item.AttackType,
		&item.SiteRoot, &item.WordPressVersion, &item.ArtifactPath, &item.Basis, &fieldsOK); err != nil {
		return WordPressIntegrityEventEvidence{}, err
	}
	if !fieldsOK || ValidateWordPressIntegrityEventEvidence(item) != nil {
		return WordPressIntegrityEventEvidence{}, ErrInvalidWordPressIntegrityEventEvidence
	}
	return item, nil
}

func (p *Postgres) GetWordPressIntegrityEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (WordPressIntegrityEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return WordPressIntegrityEventEvidence{}, ErrInvalidWordPressIntegrityEventEvidence
	}
	item, err := scanWordPressIntegrityEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+wordPressIntegrityEventEvidenceColumns+` FROM api_event_wordpress_integrity_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return WordPressIntegrityEventEvidence{}, ErrNotFound
	default:
		return WordPressIntegrityEventEvidence{}, fmt.Errorf("storage: get wordpress integrity event evidence: %w", err)
	}
}
