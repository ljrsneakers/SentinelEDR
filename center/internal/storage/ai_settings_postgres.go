package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ AISettingsStore = (*Postgres)(nil)

func (p *Postgres) GetAISettings(ctx context.Context, orgID string) (AISettings, error) {
	if !ValidLoginUUID(orgID) {
		return AISettings{}, ErrInvalidAISettings
	}
	var value AISettings
	var fieldsOK bool
	err := p.pool.QueryRow(ctx,
		`SELECT org_id::text, enabled, `+
			`CASE WHEN octet_length(provider) BETWEEN 1 AND $2 THEN provider ELSE '' END, `+
			`CASE WHEN octet_length(model) <= $3 THEN model ELSE '' END, `+
			`CASE WHEN octet_length(endpoint) <= $4 THEN endpoint ELSE '' END, `+
			`CASE WHEN octet_length(api_key_ciphertext) <= $5 THEN api_key_ciphertext ELSE ''::bytea END, `+
			`CASE WHEN octet_length(api_key_nonce) <= $6 THEN api_key_nonce ELSE ''::bytea END, version, updated_at, `+
			`octet_length(provider) BETWEEN 1 AND $2 AND octet_length(model) <= $3 `+
			`AND octet_length(endpoint) <= $4 AND octet_length(api_key_ciphertext) <= $5 `+
			`AND octet_length(api_key_nonce) <= $6 AND version BETWEEN 1 AND $7 AS fields_ok `+
			`FROM ai_settings WHERE org_id=$1::uuid`,
		orgID, MaxAIProviderBytes, MaxAIModelBytes, MaxAIEndpointBytes,
		MaxAIKeyCiphertext, MaxAIKeyNonceBytes, MaxAISettingsVersion,
	).Scan(&value.OrgID, &value.Enabled, &value.Provider, &value.Model, &value.Endpoint,
		&value.EncryptedAPIKey, &value.KeyNonce, &value.Version, &value.UpdatedAt, &fieldsOK)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return AISettings{}, ErrNotFound
	case err != nil:
		return AISettings{}, fmt.Errorf("storage: get ai settings: %w", err)
	case !fieldsOK || ValidateAISettings(value) != nil:
		return AISettings{}, ErrInvalidAISettings
	default:
		return value, nil
	}
}

func (p *Postgres) UpsertAISettings(ctx context.Context, in AISettingsWrite) (AISettings, error) {
	value := in.Settings
	value.UpdatedAt = time.Time{}
	value.Version = 0
	if ValidateAISettings(value) != nil || !ValidLoginUUID(in.ActorUserID) ||
		in.ExpectedVersion < 0 || in.ExpectedVersion >= MaxAISettingsVersion {
		return AISettings{}, ErrInvalidAISettings
	}
	// pgx encodes a nil []byte as SQL NULL. The schema intentionally keeps both
	// key columns NOT NULL and represents "no key" as an empty bytea pair, so a
	// clear (or the first disabled save) must freeze non-nil zero-length slices
	// before the INSERT side of ON CONFLICT is constraint-checked.
	ciphertext := value.EncryptedAPIKey
	nonce := value.KeyNonce
	if len(ciphertext) == 0 {
		ciphertext = []byte{}
		nonce = []byte{}
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return AISettings{}, fmt.Errorf("storage: upsert ai settings: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := authorizeAISettingsActor(ctx, tx, value.OrgID, in.ActorUserID); err != nil {
		return AISettings{}, err
	}

	var previousEnabled, previousHasAPIKey bool
	var previousProvider string
	if in.ExpectedVersion > 0 {
		err = tx.QueryRow(ctx, `SELECT enabled,provider,octet_length(api_key_ciphertext)>0
      FROM ai_settings WHERE org_id=$1::uuid AND version=$2 FOR UPDATE`,
			value.OrgID, in.ExpectedVersion).Scan(&previousEnabled, &previousProvider, &previousHasAPIKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return AISettings{}, ErrAISettingsVersionConflict
		}
		if err != nil {
			return AISettings{}, fmt.Errorf("storage: upsert ai settings: inspect current: %w", err)
		}
		if !validAIText(previousProvider, MaxAIProviderBytes, false) {
			return AISettings{}, ErrInvalidAISettings
		}
	}

	var result AISettings
	var row pgx.Row
	if in.ExpectedVersion == 0 {
		row = tx.QueryRow(ctx, `INSERT INTO ai_settings
      (org_id,enabled,provider,model,endpoint,api_key_ciphertext,api_key_nonce,version,updated_at)
      VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,1,now())
      RETURNING org_id::text,enabled,provider,model,endpoint,api_key_ciphertext,api_key_nonce,version,updated_at`,
			value.OrgID, value.Enabled, value.Provider, value.Model, value.Endpoint, ciphertext, nonce)
	} else {
		row = tx.QueryRow(ctx, `UPDATE ai_settings SET enabled=$3,provider=$4,model=$5,endpoint=$6,
        api_key_ciphertext=CASE WHEN $7 THEN $8::bytea ELSE api_key_ciphertext END,
        api_key_nonce=CASE WHEN $7 THEN $9::bytea ELSE api_key_nonce END,
        version=version+1,updated_at=now()
      WHERE org_id=$1::uuid AND version=$2
      RETURNING org_id::text,enabled,provider,model,endpoint,api_key_ciphertext,api_key_nonce,version,updated_at`,
			value.OrgID, in.ExpectedVersion, value.Enabled, value.Provider, value.Model, value.Endpoint,
			in.ReplaceAPIKey, ciphertext, nonce)
	}
	err = row.Scan(&result.OrgID, &result.Enabled, &result.Provider, &result.Model, &result.Endpoint,
		&result.EncryptedAPIKey, &result.KeyNonce, &result.Version, &result.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) || isUniqueViolation(err) {
		return AISettings{}, ErrAISettingsVersionConflict
	}
	if err != nil {
		return AISettings{}, fmt.Errorf("storage: upsert ai settings: write: %w", err)
	}
	if ValidateAISettings(result) != nil || result.Version != in.ExpectedVersion+1 ||
		result.OrgID != value.OrgID || result.Enabled != value.Enabled || result.Provider != value.Provider ||
		result.Model != value.Model || result.Endpoint != value.Endpoint {
		return AISettings{}, ErrInvalidAISettings
	}
	resultHasAPIKey := len(result.EncryptedAPIKey) > 0
	if in.ExpectedVersion == 0 {
		_, err = tx.Exec(ctx, `INSERT INTO audit_logs
      (org_id,user_id,action,target_type,target_id,detail)
      VALUES ($1::uuid,$2::uuid,'ai_setting.created','ai_setting',$1::text,
        jsonb_build_object('version',1,'result_version',$3::bigint,'result_enabled',$4::boolean,
          'result_provider',$5::text,'result_has_api_key',$6::boolean))`,
			value.OrgID, in.ActorUserID, result.Version, result.Enabled, result.Provider, resultHasAPIKey)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO audit_logs
      (org_id,user_id,action,target_type,target_id,detail)
      VALUES ($1::uuid,$2::uuid,'ai_setting.updated','ai_setting',$1::text,
        jsonb_build_object('version',1,'from_version',$3::bigint,'result_version',$4::bigint,
          'from_enabled',$5::boolean,'result_enabled',$6::boolean,'from_provider',$7::text,
          'result_provider',$8::text,'from_has_api_key',$9::boolean,'result_has_api_key',$10::boolean))`,
			value.OrgID, in.ActorUserID, in.ExpectedVersion, result.Version, previousEnabled,
			result.Enabled, previousProvider, result.Provider, previousHasAPIKey, resultHasAPIKey)
	}
	if err != nil {
		return AISettings{}, fmt.Errorf("storage: upsert ai settings: audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AISettings{}, fmt.Errorf("storage: upsert ai settings: commit: %w", err)
	}
	return result, nil
}

func authorizeAISettingsActor(ctx context.Context, tx storeTx, orgID, actorUserID string) error {
	if !ValidLoginUUID(actorUserID) {
		return ErrAISettingsActorUnauthorized
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text,263))`, orgID); err != nil {
		return fmt.Errorf("storage: ai settings actor: lock organization: %w", err)
	}
	var actorOK bool
	err := tx.QueryRow(ctx, `SELECT true FROM users
      WHERE id=$1::uuid AND org_id=$2::uuid AND is_active AND deleted_at IS NULL`,
		actorUserID, orgID).Scan(&actorOK)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !actorOK {
		return ErrAISettingsActorUnauthorized
	}
	if err != nil {
		return fmt.Errorf("storage: ai settings actor: authorize: %w", err)
	}
	return nil
}
