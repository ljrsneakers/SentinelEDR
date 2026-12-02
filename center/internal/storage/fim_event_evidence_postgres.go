package storage

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ FIMEventEvidenceReader = (*Postgres)(nil)

const fimEventEvidenceColumns = `event_id::text,created_at,kind,file_count,operation,file_path,
	file_hash,previous_hash,hash_skipped,sensitive,size_bytes,file_mode,uid,gid,inode,mtime_unix,fields_ok`

func scanFIMEventEvidence(row pgx.Row) (FIMEventEvidence, error) {
	var item FIMEventEvidence
	var hash, previousHash string
	var hashSkipped, sensitive bool
	var fileCount, sizeBytes, mode, uid, gid, inode, mtime string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Kind, &fileCount, &item.Operation,
		&item.FilePath, &hash, &previousHash, &hashSkipped, &sensitive,
		&sizeBytes, &mode, &uid, &gid, &inode, &mtime, &fieldsOK); err != nil {
		return FIMEventEvidence{}, err
	}
	if !fieldsOK {
		return FIMEventEvidence{}, ErrInvalidFIMEventEvidence
	}
	var err error
	if item.Kind == FIMEventKindBaseline {
		var value int
		value, err = strconv.Atoi(fileCount)
		item.FileCount = &value
	} else {
		item.Hash = &hash
		item.HashSkipped = &hashSkipped
		item.Sensitive = &sensitive
		var sizeValue int64
		sizeValue, err = strconv.ParseInt(sizeBytes, 10, 64)
		item.SizeBytes = &sizeValue
		if err == nil {
			var value uint64
			value, err = strconv.ParseUint(mode, 10, 32)
			modeValue := uint32(value)
			item.Mode = &modeValue
		}
		if err == nil {
			var value uint64
			value, err = strconv.ParseUint(uid, 10, 32)
			uidValue := uint32(value)
			item.UID = &uidValue
		}
		if err == nil {
			var value uint64
			value, err = strconv.ParseUint(gid, 10, 32)
			gidValue := uint32(value)
			item.GID = &gidValue
		}
		if err == nil {
			_, err = strconv.ParseUint(inode, 10, 64)
			item.Inode = inode
		}
		if err == nil {
			var mtimeValue int64
			mtimeValue, err = strconv.ParseInt(mtime, 10, 64)
			item.MTimeUnix = &mtimeValue
		}
		if item.Operation == FIMOperationModified {
			item.PreviousHash = &previousHash
		}
	}
	if err != nil || ValidateFIMEventEvidence(item) != nil {
		return FIMEventEvidence{}, ErrInvalidFIMEventEvidence
	}
	return item, nil
}

// GetFIMEventEvidence 只查询0055安全视图，并使用完整分区身份定位。
func (p *Postgres) GetFIMEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (FIMEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return FIMEventEvidence{}, ErrInvalidFIMEventEvidence
	}
	item, err := scanFIMEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+fimEventEvidenceColumns+` FROM api_event_fim_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`,
		orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return FIMEventEvidence{}, ErrNotFound
	default:
		return FIMEventEvidence{}, fmt.Errorf("storage: get fim event evidence: %w", err)
	}
}
