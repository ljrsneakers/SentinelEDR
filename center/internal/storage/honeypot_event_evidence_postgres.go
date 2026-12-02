package storage

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ HoneypotEventEvidenceReader = (*Postgres)(nil)

const honeypotEventEvidenceColumns = `event_id::text,created_at,kind,decoy_count,
	unreadable_directory_count,carried_forward,rule,attack_type,decoy_kind,file_path,
	old_atime_unix,new_atime_unix,old_size_bytes,new_size_bytes,old_mtime_unix,new_mtime_unix,
	old_ctime_unix,new_ctime_unix,old_mode,new_mode,inode_changed,last_size_bytes,last_mtime_unix,fields_ok,
	max_entries,max_decoys`

func scanHoneypotEventEvidence(row pgx.Row) (HoneypotEventEvidence, error) {
	var item HoneypotEventEvidence
	var decoyCount, unreadableCount, carried string
	var oldATime, newATime, oldSize, newSize, oldMTime, newMTime string
	var oldCTime, newCTime, oldMode, newMode, lastSize, lastMTime string
	var maxEntries, maxDecoys string
	var inodeChanged, fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Kind, &decoyCount,
		&unreadableCount, &carried, &item.Rule, &item.AttackType, &item.DecoyKind, &item.FilePath,
		&oldATime, &newATime, &oldSize, &newSize, &oldMTime, &newMTime,
		&oldCTime, &newCTime, &oldMode, &newMode, &inodeChanged, &lastSize, &lastMTime, &fieldsOK,
		&maxEntries, &maxDecoys); err != nil {
		return HoneypotEventEvidence{}, err
	}
	if !fieldsOK {
		return HoneypotEventEvidence{}, ErrInvalidHoneypotEventEvidence
	}
	parseInt := func(raw string) (*int, error) {
		value, err := strconv.Atoi(raw)
		return &value, err
	}
	parseInt64 := func(raw string) (*int64, error) {
		value, err := strconv.ParseInt(raw, 10, 64)
		return &value, err
	}
	parseUint32 := func(raw string) (*uint32, error) {
		value, err := strconv.ParseUint(raw, 10, 32)
		converted := uint32(value)
		return &converted, err
	}
	var err error
	switch item.Kind {
	case HoneypotEventKindBaseline:
		item.DecoyCount, err = parseInt(decoyCount)
	case HoneypotEventKindVisibilityDegraded:
		item.UnreadableDirectoryCount, err = parseInt(unreadableCount)
		if err == nil {
			item.CarriedForward, err = parseInt(carried)
		}
	case HoneypotEventKindCapacityExceeded:
		item.MaxEntries, err = parseInt(maxEntries)
		if err == nil {
			item.MaxDecoys, err = parseInt(maxDecoys)
		}
	case HoneypotEventKindRead:
		item.OldATimeUnix, err = parseInt64(oldATime)
		if err == nil {
			item.NewATimeUnix, err = parseInt64(newATime)
		}
	case HoneypotEventKindModified:
		item.OldSizeBytes, err = parseInt64(oldSize)
		if err == nil {
			item.NewSizeBytes, err = parseInt64(newSize)
		}
		if err == nil {
			item.OldMTimeUnix, err = parseInt64(oldMTime)
		}
		if err == nil {
			item.NewMTimeUnix, err = parseInt64(newMTime)
		}
		if err == nil {
			item.OldCTimeUnix, err = parseInt64(oldCTime)
		}
		if err == nil {
			item.NewCTimeUnix, err = parseInt64(newCTime)
		}
		if err == nil {
			item.OldMode, err = parseUint32(oldMode)
		}
		if err == nil {
			item.NewMode, err = parseUint32(newMode)
		}
		item.InodeChanged = &inodeChanged
	case HoneypotEventKindDeleted:
		item.LastSizeBytes, err = parseInt64(lastSize)
		if err == nil {
			item.LastMTimeUnix, err = parseInt64(lastMTime)
		}
	case HoneypotEventKindIntruder:
		item.NewSizeBytes, err = parseInt64(newSize)
		if err == nil {
			item.NewMTimeUnix, err = parseInt64(newMTime)
		}
	default:
		err = ErrInvalidHoneypotEventEvidence
	}
	if err != nil || ValidateHoneypotEventEvidence(item) != nil {
		return HoneypotEventEvidence{}, ErrInvalidHoneypotEventEvidence
	}
	return item, nil
}

// GetHoneypotEventEvidence 只查询0056安全视图（0107 追加 capacity_exceeded 及其末尾两列），并使用完整分区身份定位。
func (p *Postgres) GetHoneypotEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (HoneypotEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return HoneypotEventEvidence{}, ErrInvalidHoneypotEventEvidence
	}
	item, err := scanHoneypotEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+honeypotEventEvidenceColumns+` FROM api_event_honeypot_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`,
		orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return HoneypotEventEvidence{}, ErrNotFound
	default:
		return HoneypotEventEvidence{}, fmt.Errorf("storage: get honeypot event evidence: %w", err)
	}
}
