package storage

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ SSHResidencyEventEvidenceReader = (*Postgres)(nil)

const sshResidencyEventEvidenceColumns = `event_id::text,created_at,category,rule,attack_type,technique,
	file_path,account,uid,key_count,mode,key_type,fingerprint,service,directive_fingerprint,fields_ok`

func scanSSHResidencyEventEvidence(row pgx.Row) (SSHResidencyEventEvidence, error) {
	var item SSHResidencyEventEvidence
	var uid, keyCount string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Category, &item.Rule, &item.AttackType, &item.Technique,
		&item.FilePath, &item.Account, &uid, &keyCount, &item.Mode, &item.KeyType, &item.Fingerprint,
		&item.Service, &item.DirectiveFingerprint, &fieldsOK); err != nil {
		return SSHResidencyEventEvidence{}, err
	}
	if !fieldsOK {
		return SSHResidencyEventEvidence{}, ErrInvalidSSHResidencyEventEvidence
	}
	if uid != "" {
		value, err := strconv.Atoi(uid)
		if err != nil {
			return SSHResidencyEventEvidence{}, ErrInvalidSSHResidencyEventEvidence
		}
		item.UID = &value
	}
	if keyCount != "" {
		value, err := strconv.Atoi(keyCount)
		if err != nil {
			return SSHResidencyEventEvidence{}, ErrInvalidSSHResidencyEventEvidence
		}
		item.KeyCount = &value
	}
	if ValidateSSHResidencyEventEvidence(item) != nil {
		return SSHResidencyEventEvidence{}, ErrInvalidSSHResidencyEventEvidence
	}
	return CloneSSHResidencyEventEvidence(item), nil
}

func (p *Postgres) GetSSHResidencyEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (SSHResidencyEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return SSHResidencyEventEvidence{}, ErrInvalidSSHResidencyEventEvidence
	}
	item, err := scanSSHResidencyEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+sshResidencyEventEvidenceColumns+` FROM api_event_ssh_residency_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return SSHResidencyEventEvidence{}, ErrNotFound
	default:
		return SSHResidencyEventEvidence{}, fmt.Errorf("storage: get ssh residency event evidence: %w", err)
	}
}
