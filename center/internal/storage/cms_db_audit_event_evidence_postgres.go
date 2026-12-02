package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ CMSDBAuditEventEvidenceReader = (*Postgres)(nil)

const cmsDBAuditEventEvidenceColumns = `event_id::text,created_at,kind,cms,classification,attack_type,
	site_root,matches_expected_set,account,role,enabled_text,plugin,fields_ok`

func scanCMSDBAuditEventEvidence(row pgx.Row) (CMSDBAuditEventEvidence, error) {
	var item CMSDBAuditEventEvidence
	var enabled string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Kind, &item.CMS, &item.Classification,
		&item.AttackType, &item.SiteRoot, &item.MatchesExpectedSet, &item.Account, &item.Role,
		&enabled, &item.Plugin, &fieldsOK); err != nil {
		return CMSDBAuditEventEvidence{}, err
	}
	if item.Kind == CMSDBAuditKindAccount {
		value := enabled == "true"
		if enabled != "true" && enabled != "false" {
			return CMSDBAuditEventEvidence{}, ErrInvalidCMSDBAuditEventEvidence
		}
		item.Enabled = &value
	} else if enabled != "" {
		return CMSDBAuditEventEvidence{}, ErrInvalidCMSDBAuditEventEvidence
	}
	if !fieldsOK || ValidateCMSDBAuditEventEvidence(item) != nil {
		return CMSDBAuditEventEvidence{}, ErrInvalidCMSDBAuditEventEvidence
	}
	return item, nil
}

func (p *Postgres) GetCMSDBAuditEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (CMSDBAuditEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return CMSDBAuditEventEvidence{}, ErrInvalidCMSDBAuditEventEvidence
	}
	item, err := scanCMSDBAuditEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+cmsDBAuditEventEvidenceColumns+` FROM api_event_cms_db_audit_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return CMSDBAuditEventEvidence{}, ErrNotFound
	default:
		return CMSDBAuditEventEvidence{}, fmt.Errorf("storage: get cms database audit event evidence: %w", err)
	}
}
