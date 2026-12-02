package storage

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ SSHEventEvidenceReader = (*Postgres)(nil)

const sshEventEvidenceColumns = `event_id::text,created_at,kind,source_ip,auth_method,
	source_port,fail_count,window_seconds,invalid_user,recommendation,fields_ok`

func scanSSHEventEvidence(row pgx.Row) (SSHEventEvidence, error) {
	var item SSHEventEvidence
	var sourcePort, failCount, windowSeconds, invalidUser string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Kind, &item.SourceIP,
		&item.Method, &sourcePort, &failCount, &windowSeconds, &invalidUser,
		&item.Recommendation, &fieldsOK); err != nil {
		return SSHEventEvidence{}, err
	}
	if !fieldsOK {
		return SSHEventEvidence{}, ErrInvalidSSHEventEvidence
	}
	switch item.Kind {
	case SSHEventKindAcceptedLogin:
		port, err := strconv.Atoi(sourcePort)
		if err != nil {
			return SSHEventEvidence{}, ErrInvalidSSHEventEvidence
		}
		item.SourcePort = port
	case SSHEventKindBruteForce:
		count, countErr := strconv.Atoi(failCount)
		window, windowErr := strconv.ParseInt(windowSeconds, 10, 64)
		invalid, invalidErr := strconv.ParseBool(invalidUser)
		if countErr != nil || windowErr != nil || invalidErr != nil {
			return SSHEventEvidence{}, ErrInvalidSSHEventEvidence
		}
		item.FailCount = count
		item.WindowSeconds = window
		item.InvalidUser = &invalid
	default:
		return SSHEventEvidence{}, ErrInvalidSSHEventEvidence
	}
	if ValidateSSHEventEvidence(item) != nil {
		return SSHEventEvidence{}, ErrInvalidSSHEventEvidence
	}
	return item, nil
}

// GetSSHEventEvidence 只查询0052安全视图，并使用完整分区身份定位。
func (p *Postgres) GetSSHEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (SSHEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return SSHEventEvidence{}, ErrInvalidSSHEventEvidence
	}
	item, err := scanSSHEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+sshEventEvidenceColumns+` FROM api_event_ssh_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`,
		orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return SSHEventEvidence{}, ErrNotFound
	default:
		return SSHEventEvidence{}, fmt.Errorf("storage: get ssh event evidence: %w", err)
	}
}
