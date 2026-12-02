package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ PrivilegeSurfaceEventEvidenceReader = (*Postgres)(nil)

const privilegeSurfaceEventEvidenceColumns = `event_id::text,created_at,category,rule,attack_type,target_path,mode,path_class,capabilities,subject_class,command_class,source_line,fields_ok`

func scanPrivilegeSurfaceEventEvidence(row pgx.Row) (PrivilegeSurfaceEventEvidence, error) {
	var item PrivilegeSurfaceEventEvidence
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Category, &item.Rule, &item.AttackType,
		&item.TargetPath, &item.Mode, &item.PathClass, &item.Capabilities, &item.SubjectClass,
		&item.CommandClass, &item.SourceLine, &fieldsOK); err != nil {
		return PrivilegeSurfaceEventEvidence{}, err
	}
	if !fieldsOK || ValidatePrivilegeSurfaceEventEvidence(item) != nil {
		return PrivilegeSurfaceEventEvidence{}, ErrInvalidPrivilegeSurfaceEventEvidence
	}
	return item, nil
}

func (p *Postgres) GetPrivilegeSurfaceEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (PrivilegeSurfaceEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return PrivilegeSurfaceEventEvidence{}, ErrInvalidPrivilegeSurfaceEventEvidence
	}
	item, err := scanPrivilegeSurfaceEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+privilegeSurfaceEventEvidenceColumns+` FROM api_event_privilege_surface_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return PrivilegeSurfaceEventEvidence{}, ErrNotFound
	default:
		return PrivilegeSurfaceEventEvidence{}, fmt.Errorf("storage: get privilege surface event evidence: %w", err)
	}
}
