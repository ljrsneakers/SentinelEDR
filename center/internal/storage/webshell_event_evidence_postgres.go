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

var _ WebShellEventEvidenceReader = (*Postgres)(nil)

const webShellEventEvidenceColumns = `event_id::text,created_at,kind,attack_type,file_path,
	rule_ids_json,obfuscated,decoded_layers,scanned_bytes,match_count,fields_ok`

func scanWebShellEventEvidence(row pgx.Row) (WebShellEventEvidence, error) {
	var item WebShellEventEvidence
	var ruleIDsJSON, decodedLayers, scannedBytes, matchCount string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Kind, &item.AttackType, &item.FilePath,
		&ruleIDsJSON, &item.Obfuscated, &decodedLayers, &scannedBytes, &matchCount, &fieldsOK); err != nil {
		return WebShellEventEvidence{}, err
	}
	if !fieldsOK || len(ruleIDsJSON) > 2048 || json.Unmarshal([]byte(ruleIDsJSON), &item.RuleIDs) != nil {
		return WebShellEventEvidence{}, ErrInvalidWebShellEventEvidence
	}
	var err error
	item.DecodedLayers, err = strconv.Atoi(decodedLayers)
	if err == nil {
		item.ScannedBytes, err = strconv.ParseInt(scannedBytes, 10, 64)
	}
	if err == nil {
		item.MatchCount, err = strconv.Atoi(matchCount)
	}
	if err != nil || ValidateWebShellEventEvidence(item) != nil {
		return WebShellEventEvidence{}, ErrInvalidWebShellEventEvidence
	}
	return CloneWebShellEventEvidence(item), nil
}

// GetWebShellEventEvidence 只查询0057安全视图，并使用完整分区身份定位。
func (p *Postgres) GetWebShellEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (WebShellEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return WebShellEventEvidence{}, ErrInvalidWebShellEventEvidence
	}
	item, err := scanWebShellEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+webShellEventEvidenceColumns+` FROM api_event_webshell_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`,
		orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return WebShellEventEvidence{}, ErrNotFound
	default:
		return WebShellEventEvidence{}, fmt.Errorf("storage: get webshell event evidence: %w", err)
	}
}
