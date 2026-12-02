package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ EyouCMSIntegrityEventEvidenceReader = (*Postgres)(nil)

const eyouCMSIntegrityEventEvidenceColumns = `event_id::text,created_at,category,rule,attack_type,
	site_root,eyoucms_version,artifact_path,app_trace_enabled_text,fields_ok`

func scanEyouCMSIntegrityEventEvidence(row pgx.Row) (EyouCMSIntegrityEventEvidence, error) {
	var item EyouCMSIntegrityEventEvidence
	var appTraceEnabled string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Category, &item.Rule, &item.AttackType,
		&item.SiteRoot, &item.EyouCMSVersion, &item.ArtifactPath, &appTraceEnabled, &fieldsOK); err != nil {
		return EyouCMSIntegrityEventEvidence{}, err
	}
	if item.Rule == "ey_debug_enabled" {
		value := appTraceEnabled == "true"
		if appTraceEnabled != "true" && appTraceEnabled != "false" {
			return EyouCMSIntegrityEventEvidence{}, ErrInvalidEyouCMSIntegrityEventEvidence
		}
		item.AppTraceEnabled = &value
	} else if appTraceEnabled != "" {
		return EyouCMSIntegrityEventEvidence{}, ErrInvalidEyouCMSIntegrityEventEvidence
	}
	if !fieldsOK || ValidateEyouCMSIntegrityEventEvidence(item) != nil {
		return EyouCMSIntegrityEventEvidence{}, ErrInvalidEyouCMSIntegrityEventEvidence
	}
	return item, nil
}

func (p *Postgres) GetEyouCMSIntegrityEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (EyouCMSIntegrityEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return EyouCMSIntegrityEventEvidence{}, ErrInvalidEyouCMSIntegrityEventEvidence
	}
	item, err := scanEyouCMSIntegrityEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+eyouCMSIntegrityEventEvidenceColumns+` FROM api_event_eyoucms_integrity_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return EyouCMSIntegrityEventEvidence{}, ErrNotFound
	default:
		return EyouCMSIntegrityEventEvidence{}, fmt.Errorf("storage: get eyoucms integrity event evidence: %w", err)
	}
}
