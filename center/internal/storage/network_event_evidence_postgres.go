package storage

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ NetworkEventEvidenceReader = (*Postgres)(nil)

const networkEventEvidenceColumns = `event_id::text,created_at,kind,rule_id,attack_type,
	protocol,local_ip,local_port,remote_ip,remote_port,connection_state,uid,pid,
	process_name,executable_path,fields_ok`

func scanNetworkEventEvidence(row pgx.Row) (NetworkEventEvidence, error) {
	var item NetworkEventEvidence
	var localPort, remotePort, uid, pid string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Kind, &item.Rule, &item.AttackType,
		&item.Protocol, &item.LocalIP, &localPort, &item.RemoteIP, &remotePort, &item.State,
		&uid, &pid, &item.ProcessName, &item.ExecutablePath, &fieldsOK); err != nil {
		return NetworkEventEvidence{}, err
	}
	if !fieldsOK {
		return NetworkEventEvidence{}, ErrInvalidNetworkEventEvidence
	}
	var err error
	item.LocalPort, err = strconv.Atoi(localPort)
	if err != nil {
		return NetworkEventEvidence{}, ErrInvalidNetworkEventEvidence
	}
	item.UID, err = strconv.ParseInt(uid, 10, 64)
	if err != nil {
		return NetworkEventEvidence{}, ErrInvalidNetworkEventEvidence
	}
	if pid != "" {
		item.PID, err = strconv.ParseInt(pid, 10, 64)
		if err != nil {
			return NetworkEventEvidence{}, ErrInvalidNetworkEventEvidence
		}
	}
	if item.Kind == NetworkEventKindOutbound {
		item.RemotePort, err = strconv.Atoi(remotePort)
		if err != nil {
			return NetworkEventEvidence{}, ErrInvalidNetworkEventEvidence
		}
	}
	evidence, ok := canonicalNetworkEvidence(item.Rule)
	if !ok {
		return NetworkEventEvidence{}, ErrInvalidNetworkEventEvidence
	}
	item.Evidence = evidence
	if ValidateNetworkEventEvidence(item) != nil {
		return NetworkEventEvidence{}, ErrInvalidNetworkEventEvidence
	}
	return item, nil
}

// GetNetworkEventEvidence 只查询0054安全视图，并使用完整分区身份定位。
func (p *Postgres) GetNetworkEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (NetworkEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return NetworkEventEvidence{}, ErrInvalidNetworkEventEvidence
	}
	item, err := scanNetworkEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+networkEventEvidenceColumns+` FROM api_event_network_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`,
		orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return NetworkEventEvidence{}, ErrNotFound
	default:
		return NetworkEventEvidence{}, fmt.Errorf("storage: get network event evidence: %w", err)
	}
}
