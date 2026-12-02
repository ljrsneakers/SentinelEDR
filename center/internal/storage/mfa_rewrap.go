package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

const MFARewrapBatch = 64

var ErrInvalidMFARewrapState = errors.New("storage: invalid mfa rewrap state")

type MFARewrapPhase int16

const (
	MFARewrapMismatch       MFARewrapPhase = 0
	MFARewrapPrepared       MFARewrapPhase = 1
	MFARewrapActivePrevious MFARewrapPhase = 2
)

type MFARewrapProgress struct {
	Phase                MFARewrapPhase
	PreviousTOTP         int64
	PreviousRecoverySets int64
}

type MFARewrapCandidate struct {
	OrgID      string
	UserID     string
	Ciphertext []byte
	Nonce      []byte
}

type MFARewrapInput struct {
	OrgID          string
	UserID         string
	OldCiphertext  []byte
	OldNonce       []byte
	SourceIdentity []byte
	NewCiphertext  []byte
	NewNonce       []byte
	TargetIdentity []byte
}

type MFARewrapStore interface {
	MFARewrapProgress(context.Context, string, []byte, []byte) (MFARewrapProgress, error)
	ListMFARewrapCandidates(context.Context, []byte, string, int) ([]MFARewrapCandidate, error)
	CASRewrapMFASecret(context.Context, MFARewrapInput) (bool, error)
}

func (p *Postgres) MFARewrapProgress(
	ctx context.Context, orgID string, targetIdentity, sourceIdentity []byte,
) (MFARewrapProgress, error) {
	if (orgID != "" && !ValidLoginUUID(orgID)) || len(targetIdentity) != 32 || len(sourceIdentity) != 32 ||
		bytes.Equal(targetIdentity, sourceIdentity) {
		return MFARewrapProgress{}, ErrInvalidMFARewrapState
	}
	var org any
	if orgID != "" {
		org = orgID
	}
	var raw int16
	var result MFARewrapProgress
	if err := p.pool.QueryRow(ctx, `SELECT phase,previous_totp,previous_recovery_sets
	      FROM public.sentineledr_mfa_rewrap_progress($1::uuid,$2::bytea,$3::bytea)`,
		org, targetIdentity, sourceIdentity).Scan(&raw, &result.PreviousTOTP, &result.PreviousRecoverySets); err != nil {
		return MFARewrapProgress{}, fmt.Errorf("storage: read mfa rewrap progress: %w", err)
	}
	result.Phase = MFARewrapPhase(raw)
	if result.Phase < MFARewrapMismatch || result.Phase > MFARewrapActivePrevious ||
		result.PreviousTOTP < 0 || result.PreviousTOTP > MaxLoginGeneration ||
		result.PreviousRecoverySets < 0 || result.PreviousRecoverySets > MaxLoginGeneration ||
		(result.Phase != MFARewrapActivePrevious &&
			(result.PreviousTOTP != 0 || result.PreviousRecoverySets != 0)) {
		return MFARewrapProgress{}, ErrInvalidMFARewrapState
	}
	return result, nil
}

func (p *Postgres) ListMFARewrapCandidates(
	ctx context.Context, sourceIdentity []byte, afterUserID string, limit int,
) ([]MFARewrapCandidate, error) {
	if len(sourceIdentity) != 32 || limit < 1 || limit > MFARewrapBatch ||
		(afterUserID != "" && !ValidLoginUUID(afterUserID)) {
		return nil, ErrInvalidMFARewrapState
	}
	var after any
	if afterUserID != "" {
		after = afterUserID
	}
	rows, err := p.pool.Query(ctx, `SELECT org_id::text,id::text,
	      CASE WHEN octet_length(mfa_secret_ciphertext)=36 THEN mfa_secret_ciphertext ELSE NULL END,
	      CASE WHEN octet_length(mfa_secret_nonce)=12 THEN mfa_secret_nonce ELSE NULL END,
	      octet_length(mfa_secret_ciphertext)=36 AND octet_length(mfa_secret_nonce)=12
	        AND octet_length(mfa_secret_key_identity)=32 AS fields_ok
	    FROM users
	    WHERE mfa_secret_key_identity=$1::bytea AND ($2::uuid IS NULL OR id>$2::uuid)
	    ORDER BY id LIMIT $3`, sourceIdentity, after, limit)
	if err != nil {
		return nil, fmt.Errorf("storage: list mfa rewrap candidates: %w", err)
	}
	defer rows.Close()
	result := make([]MFARewrapCandidate, 0, limit)
	previousID := afterUserID
	for rows.Next() {
		var item MFARewrapCandidate
		var fieldsOK bool
		if err := rows.Scan(&item.OrgID, &item.UserID, &item.Ciphertext, &item.Nonce, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: scan mfa rewrap candidate: %w", err)
		}
		if !fieldsOK || !ValidLoginUUID(item.OrgID) || !ValidLoginUUID(item.UserID) ||
			(previousID != "" && item.UserID <= previousID) || len(item.Ciphertext) != 36 || len(item.Nonce) != 12 {
			return nil, ErrInvalidMFARewrapState
		}
		previousID = item.UserID
		item.Ciphertext = bytes.Clone(item.Ciphertext)
		item.Nonce = bytes.Clone(item.Nonce)
		result = append(result, item)
		if len(result) > limit {
			return nil, ErrInvalidMFARewrapState
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate mfa rewrap candidates: %w", err)
	}
	return result, nil
}

var _ MFARewrapStore = (*Postgres)(nil)

func (p *Postgres) CASRewrapMFASecret(ctx context.Context, in MFARewrapInput) (bool, error) {
	if !ValidLoginUUID(in.OrgID) || !ValidLoginUUID(in.UserID) || len(in.OldCiphertext) != 36 ||
		len(in.OldNonce) != 12 || len(in.SourceIdentity) != 32 || len(in.NewCiphertext) != 36 ||
		len(in.NewNonce) != 12 || len(in.TargetIdentity) != 32 ||
		bytes.Equal(in.SourceIdentity, in.TargetIdentity) {
		return false, ErrInvalidMFARewrapState
	}
	var changed bool
	if err := p.pool.QueryRow(ctx, `SELECT public.sentineledr_rewrap_mfa_totp(
	      $1::uuid,$2::uuid,$3::bytea,$4::bytea,$5::bytea,$6::bytea,$7::bytea,$8::bytea)`,
		in.OrgID, in.UserID, in.OldCiphertext, in.OldNonce, in.SourceIdentity,
		in.NewCiphertext, in.NewNonce, in.TargetIdentity).Scan(&changed); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrInvalidMFARewrapState
		}
		return false, fmt.Errorf("storage: cas mfa rewrap: %w", err)
	}
	return changed, nil
}
