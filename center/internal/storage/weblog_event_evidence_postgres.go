package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ WebLogEventEvidenceReader = (*Postgres)(nil)

const webLogEventEvidenceColumns = `event_id::text,created_at,attack_type,matched_json,
	source_ip,http_method,http_status,response_bytes,log_time,fields_ok`

func scanWebLogEventEvidence(row pgx.Row) (WebLogEventEvidence, error) {
	var item WebLogEventEvidence
	var matchedJSON, status, responseBytes, logTime string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.AttackType, &matchedJSON,
		&item.SourceIP, &item.Method, &status, &responseBytes, &logTime, &fieldsOK); err != nil {
		return WebLogEventEvidence{}, err
	}
	// 非 IP 来源（unix:、主机名等）只作关联键，不得以 source_ip 名义展示。
	if !validCanonicalWebLogIP(item.SourceIP) {
		item.SourceIP = ""
	}
	if !fieldsOK || len(matchedJSON) > 256 || json.Unmarshal([]byte(matchedJSON), &item.Matched) != nil {
		return WebLogEventEvidence{}, ErrInvalidWebLogEventEvidence
	}
	var err error
	item.Status, err = strconv.Atoi(status)
	if err == nil {
		item.ResponseBytes, err = strconv.ParseInt(responseBytes, 10, 64)
	}
	if err == nil && logTime != "" {
		value, parseErr := time.Parse(time.RFC3339, logTime)
		err = parseErr
		if parseErr == nil {
			item.LogTime = &value
		}
	}
	if err != nil || ValidateWebLogEventEvidence(item) != nil {
		return WebLogEventEvidence{}, ErrInvalidWebLogEventEvidence
	}
	return CloneWebLogEventEvidence(item), nil
}

func (p *Postgres) GetWebLogEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (WebLogEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return WebLogEventEvidence{}, ErrInvalidWebLogEventEvidence
	}
	item, err := scanWebLogEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+webLogEventEvidenceColumns+` FROM api_event_weblog_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`,
		orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return WebLogEventEvidence{}, ErrNotFound
	default:
		return WebLogEventEvidence{}, fmt.Errorf("storage: get weblog event evidence: %w", err)
	}
}
