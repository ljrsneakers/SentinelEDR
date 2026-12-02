package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

func (p *Postgres) GetAlertChannelCredential(ctx context.Context, orgID, kind string, version int64) (AlertChannelCredential, error) {
	if !ValidLoginUUID(orgID) ||
		(kind != AlertChannelTelegram && kind != AlertChannelWebhook && kind != AlertChannelEmail) ||
		version < 0 || version > MaxAlertPolicyVersion {
		return AlertChannelCredential{}, ErrInvalidAlertChannelCredentialResult
	}
	var value AlertChannelCredential
	var fieldsOK bool
	err := p.pool.QueryRow(ctx, `SELECT org_id::text,kind,credentials_managed,
      CASE WHEN octet_length(credential_ciphertext)<=$4 THEN credential_ciphertext ELSE ''::bytea END,
      CASE WHEN octet_length(credential_nonce)<=$5 THEN credential_nonce ELSE ''::bytea END,
      version,updated_at,
      octet_length(credential_ciphertext)<=$4 AND octet_length(credential_nonce)<=$5
        AND ((octet_length(credential_ciphertext)=0 AND octet_length(credential_nonce)=0)
          OR (credentials_managed AND octet_length(credential_ciphertext)>0
            AND octet_length(credential_nonce)>0)) AS fields_ok
    FROM alert_channels WHERE org_id=$1::uuid AND kind=$2 AND managed_by_console
      AND ($3::bigint=0 OR version=$3)`, orgID, kind, version,
		MaxAlertCredentialCiphertext, MaxAlertCredentialNonceBytes).
		Scan(&value.OrgID, &value.Kind, &value.Managed, &value.Ciphertext, &value.Nonce,
			&value.Version, &value.UpdatedAt, &fieldsOK)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return AlertChannelCredential{}, ErrNotFound
	case err != nil:
		return AlertChannelCredential{}, fmt.Errorf("storage: get alert channel credential: %w", err)
	case !fieldsOK || ValidateAlertChannelCredential(value) != nil:
		return AlertChannelCredential{}, ErrInvalidAlertChannelCredentialResult
	default:
		return value, nil
	}
}

func (p *Postgres) UpdateAlertChannelCredential(ctx context.Context, in AlertChannelCredentialWrite) (AlertChannelCredential, error) {
	if validateAlertChannelCredentialWrite(in) != nil {
		return AlertChannelCredential{}, ErrInvalidAlertChannelCredentialResult
	}
	ciphertext := in.Ciphertext
	nonce := in.Nonce
	if len(ciphertext) == 0 {
		ciphertext = []byte{}
		nonce = []byte{}
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AlertChannelCredential{}, fmt.Errorf("storage: update alert channel credential: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := authorizeAlertChannelCredentialActor(ctx, tx, in.OrgID, in.ActorUserID); err != nil {
		return AlertChannelCredential{}, err
	}
	var previousSeverity string
	var previousEnabled bool
	err = tx.QueryRow(ctx, `SELECT min_severity::text,enabled FROM alert_channels
      WHERE org_id=$1::uuid AND kind=$2 AND managed_by_console AND version=$3 FOR UPDATE`,
		in.OrgID, in.Kind, in.ExpectedVersion).Scan(&previousSeverity, &previousEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertChannelCredential{}, ErrAlertChannelCredentialVersionConflict
	}
	if err != nil {
		return AlertChannelCredential{}, fmt.Errorf("storage: update alert channel credential: inspect: %w", err)
	}

	var result AlertChannelCredential
	err = tx.QueryRow(ctx, `UPDATE alert_channels SET credentials_managed=TRUE,
      credential_ciphertext=$4::bytea,credential_nonce=$5::bytea,
      version=version+1,updated_at=now()
    WHERE org_id=$1::uuid AND kind=$2 AND managed_by_console AND version=$3
    RETURNING org_id::text,kind,credentials_managed,credential_ciphertext,
      credential_nonce,version,updated_at`, in.OrgID, in.Kind, in.ExpectedVersion,
		ciphertext, nonce).Scan(&result.OrgID, &result.Kind, &result.Managed,
		&result.Ciphertext, &result.Nonce, &result.Version, &result.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AlertChannelCredential{}, ErrAlertChannelCredentialVersionConflict
	}
	if err != nil {
		return AlertChannelCredential{}, fmt.Errorf("storage: update alert channel credential: write: %w", err)
	}
	if ValidateAlertChannelCredential(result) != nil || result.Version != in.ExpectedVersion+1 {
		return AlertChannelCredential{}, ErrInvalidAlertChannelCredentialResult
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_logs
      (org_id,user_id,action,target_type,target_id,detail)
    SELECT $1::uuid,$2::uuid,'alert_policy.updated','alert_channel',id::text,
      jsonb_build_object('version',1,'kind',$3::text,'from_version',$4::bigint,
        'result_version',$5::bigint,'from_enabled',$6::boolean,'result_enabled',$6::boolean,
        'from_min_severity',$7::text,'result_min_severity',$7::text)
    FROM alert_channels WHERE org_id=$1::uuid AND kind=$3 AND managed_by_console`,
		in.OrgID, in.ActorUserID, in.Kind, in.ExpectedVersion, result.Version,
		previousEnabled, previousSeverity)
	if err != nil {
		return AlertChannelCredential{}, fmt.Errorf("storage: update alert channel credential: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AlertChannelCredential{}, fmt.Errorf("storage: update alert channel credential: commit: %w", err)
	}
	return result, nil
}

func authorizeAlertChannelCredentialActor(ctx context.Context, tx storeTx, orgID, actorUserID string) error {
	if !ValidLoginUUID(actorUserID) {
		return ErrAlertChannelCredentialActorUnauthorized
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text,263))`, orgID); err != nil {
		return fmt.Errorf("storage: alert channel credential actor: lock organization: %w", err)
	}
	var actorOK bool
	err := tx.QueryRow(ctx, `SELECT true FROM users
      WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL
        AND role IN ('owner','admin')`, actorUserID, orgID).Scan(&actorOK)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !actorOK {
		return ErrAlertChannelCredentialActorUnauthorized
	}
	if err != nil {
		return fmt.Errorf("storage: alert channel credential actor: authorize: %w", err)
	}
	return nil
}

var _ AlertChannelCredentialStore = (*Postgres)(nil)
