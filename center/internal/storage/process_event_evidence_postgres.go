package storage

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ ProcessEventEvidenceReader = (*Postgres)(nil)

const processEventEvidenceColumns = `event_id::text,created_at,rule_id,attack_type,process_name,
	pid,ppid,parent_process_name,uid,executable_path,process_state,has_cmdline,
	executable_deleted,rss_kb,fields_ok`

func scanProcessEventEvidence(row pgx.Row) (ProcessEventEvidence, error) {
	var item ProcessEventEvidence
	var pid, ppid, uid, hasCmdline, executableDeleted string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Rule, &item.AttackType,
		&item.ProcessName, &pid, &ppid, &item.ParentProcessName, &uid,
		&item.ExecutablePath, &item.State, &hasCmdline, &executableDeleted, &item.RSSKB,
		&fieldsOK); err != nil {
		return ProcessEventEvidence{}, err
	}
	if !fieldsOK {
		return ProcessEventEvidence{}, ErrInvalidProcessEventEvidence
	}
	parsedPID, pidErr := strconv.ParseInt(pid, 10, 64)
	parsedPPID, ppidErr := strconv.ParseInt(ppid, 10, 64)
	parsedUID, uidErr := strconv.ParseInt(uid, 10, 64)
	parsedHasCmdline, cmdlineErr := strconv.ParseBool(hasCmdline)
	parsedExecutableDeleted, deletedErr := strconv.ParseBool(executableDeleted)
	evidence, mapped := canonicalProcessEvidence(item.Rule)
	if pidErr != nil || ppidErr != nil || uidErr != nil || cmdlineErr != nil ||
		deletedErr != nil || !mapped {
		return ProcessEventEvidence{}, ErrInvalidProcessEventEvidence
	}
	item.PID = parsedPID
	item.PPID = parsedPPID
	item.UID = parsedUID
	item.HasCmdline = parsedHasCmdline
	item.ExecutableDeleted = parsedExecutableDeleted
	item.Evidence = evidence
	if ValidateProcessEventEvidence(item) != nil {
		return ProcessEventEvidence{}, ErrInvalidProcessEventEvidence
	}
	return item, nil
}

// GetProcessEventEvidence 只查询0053安全视图，并使用完整分区身份定位。
func (p *Postgres) GetProcessEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (ProcessEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return ProcessEventEvidence{}, ErrInvalidProcessEventEvidence
	}
	item, err := scanProcessEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+processEventEvidenceColumns+` FROM api_event_process_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`,
		orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return ProcessEventEvidence{}, ErrNotFound
	default:
		return ProcessEventEvidence{}, fmt.Errorf("storage: get process event evidence: %w", err)
	}
}
