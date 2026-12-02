package storage

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ PersistenceEventEvidenceReader = (*Postgres)(nil)

const persistenceEventEvidenceColumns = `event_id::text,created_at,category,rule,attack_type,
	file_path,account,line_number,signal,library_count,fields_ok`

func scanPersistenceEventEvidence(row pgx.Row) (PersistenceEventEvidence, error) {
	var item PersistenceEventEvidence
	var lineNumber, libraryCount string
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Category, &item.Rule, &item.AttackType,
		&item.FilePath, &item.Account, &lineNumber, &item.Signal, &libraryCount, &fieldsOK); err != nil {
		return PersistenceEventEvidence{}, err
	}
	if !fieldsOK {
		return PersistenceEventEvidence{}, ErrInvalidPersistenceEventEvidence
	}
	if lineNumber != "" {
		value, err := strconv.Atoi(lineNumber)
		if err != nil {
			return PersistenceEventEvidence{}, ErrInvalidPersistenceEventEvidence
		}
		item.LineNumber = &value
	}
	if libraryCount != "" {
		value, err := strconv.ParseInt(libraryCount, 10, 64)
		if err != nil {
			return PersistenceEventEvidence{}, ErrInvalidPersistenceEventEvidence
		}
		item.LibraryCount = &value
	}
	if ValidatePersistenceEventEvidence(item) != nil {
		return PersistenceEventEvidence{}, ErrInvalidPersistenceEventEvidence
	}
	return ClonePersistenceEventEvidence(item), nil
}

func (p *Postgres) GetPersistenceEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (PersistenceEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return PersistenceEventEvidence{}, ErrInvalidPersistenceEventEvidence
	}
	item, err := scanPersistenceEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+persistenceEventEvidenceColumns+` FROM api_event_persistence_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return PersistenceEventEvidence{}, ErrNotFound
	default:
		return PersistenceEventEvidence{}, fmt.Errorf("storage: get persistence event evidence: %w", err)
	}
}
