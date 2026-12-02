package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ SecurityBaselineEventEvidenceReader = (*Postgres)(nil)

const securityBaselineEventEvidenceColumns = `event_id::text,created_at,category,rule,attack_type,service,target_path,mode,fields_ok`

func scanSecurityBaselineEventEvidence(row pgx.Row) (SecurityBaselineEventEvidence, error) {
	var item SecurityBaselineEventEvidence
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Category, &item.Rule, &item.AttackType,
		&item.Service, &item.TargetPath, &item.Mode, &fieldsOK); err != nil {
		return SecurityBaselineEventEvidence{}, err
	}
	if !fieldsOK || ValidateSecurityBaselineEventEvidence(item) != nil {
		return SecurityBaselineEventEvidence{}, ErrInvalidSecurityBaselineEventEvidence
	}
	return item, nil
}

func (p *Postgres) GetSecurityBaselineEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (SecurityBaselineEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return SecurityBaselineEventEvidence{}, ErrInvalidSecurityBaselineEventEvidence
	}
	item, err := scanSecurityBaselineEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+securityBaselineEventEvidenceColumns+` FROM api_event_security_baseline_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return SecurityBaselineEventEvidence{}, ErrNotFound
	default:
		return SecurityBaselineEventEvidence{}, fmt.Errorf("storage: get security baseline event evidence: %w", err)
	}
}
