package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const maxEnrollmentTargetBatch = 64

// SeedEnrollmentTokens preserves the legacy unbound default-tenant bring-up
// path. New production installers use SeedEnrollmentTargets instead.
func (p *Postgres) SeedEnrollmentTokens(ctx context.Context, tokens []string) error {
	if _, err := p.pool.Exec(ctx,
		`INSERT INTO organizations (id, name) VALUES ($1, 'default') ON CONFLICT (id) DO NOTHING`,
		DefaultOrgID,
	); err != nil {
		return fmt.Errorf("storage: seed enrollment tokens: upsert org: %w", err)
	}
	seen := make(map[string]struct{}, len(tokens))
	for _, raw := range tokens {
		hash := enrollmentTokenHash(raw)
		if hash == "" {
			continue
		}
		if _, ok := seen[hash]; ok {
			continue
		}
		seen[hash] = struct{}{}
		if _, err := p.pool.Exec(ctx,
			`INSERT INTO api_tokens (org_id, name, token_hash, scopes)
			 VALUES ($1,$2,$3,ARRAY['enroll']::text[])
			 ON CONFLICT (token_hash) DO NOTHING`,
			DefaultOrgID, "enroll-env-"+hash[:12], hash,
		); err != nil {
			return fmt.Errorf("storage: seed enrollment tokens: insert hash: %w", err)
		}
	}
	return nil
}

// SeedEnrollmentTargets atomically pre-creates one enrolling Server and one
// host-bound token digest per package. No raw token is returned by PostgreSQL.
func (p *Postgres) SeedEnrollmentTargets(ctx context.Context, targets []EnrollmentTargetSeed) error {
	if len(targets) == 0 {
		return nil
	}
	if len(targets) > maxEnrollmentTargetBatch {
		return errors.New("storage: invalid enrollment targets")
	}
	type frozenTarget struct {
		hash, orgID, hostname, architecture string
		expiresAt                           time.Time
	}
	frozen := make([]frozenTarget, 0, len(targets))
	seenHash := make(map[string]struct{}, len(targets))
	seenHost := make(map[string]struct{}, len(targets))
	now := time.Now().UTC()
	for _, target := range targets {
		hash := enrollmentTokenHash(target.Token)
		orgID, orgOK := NormalizeLoginOrgID(target.OrgID)
		hostname, hostOK := NormalizeEnrollmentHostname(target.Hostname)
		architecture := strings.TrimSpace(target.Architecture)
		if hash == "" || !validGeneratedEnrollmentToken(target.Token) || !orgOK || !hostOK ||
			(architecture != "amd64" && architecture != "arm64") || target.ExpiresAt.IsZero() ||
			!target.ExpiresAt.After(now) || target.ExpiresAt.After(now.Add(7*24*time.Hour)) {
			return errors.New("storage: invalid enrollment targets")
		}
		hostKey := orgID + "\x00" + hostname
		if _, exists := seenHash[hash]; exists {
			return errors.New("storage: invalid enrollment targets")
		}
		if _, exists := seenHost[hostKey]; exists {
			return errors.New("storage: invalid enrollment targets")
		}
		seenHash[hash] = struct{}{}
		seenHost[hostKey] = struct{}{}
		frozen = append(frozen, frozenTarget{hash, orgID, hostname, architecture, target.ExpiresAt.UTC()})
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: seed enrollment targets: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, target := range frozen {
		var orgExists bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM organizations WHERE id=$1)`, target.orgID,
		).Scan(&orgExists); err != nil || !orgExists {
			if err != nil {
				return fmt.Errorf("storage: seed enrollment targets: organization: %w", err)
			}
			return errors.New("storage: invalid enrollment targets")
		}
		var serverID string
		if err := tx.QueryRow(ctx,
			`INSERT INTO servers(org_id,hostname,status) VALUES($1,$2,'enrolling') RETURNING id::text`,
			target.orgID, target.hostname,
		).Scan(&serverID); err != nil {
			return fmt.Errorf("storage: seed enrollment targets: server: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO api_tokens(org_id,name,token_hash,scopes,expires_at,
			 expected_hostname,target_server_id,target_architecture)
			 VALUES($1,$2,$3,ARRAY['enroll']::text[],$4,$5,$6,$7)`,
			target.orgID, "host-install-"+target.hash[:12], target.hash, target.expiresAt,
			target.hostname, serverID, target.architecture,
		); err != nil {
			return fmt.Errorf("storage: seed enrollment targets: token: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: seed enrollment targets: commit: %w", err)
	}
	return nil
}

// ClaimEnrollmentToken consumes a fresh token or replays the same durable
// claim for an exact retry from the same public key and hostname. A wrong host
// cannot burn a host-bound token because matching and UPDATE share one row lock.
func (p *Postgres) ClaimEnrollmentToken(ctx context.Context, raw, hostname, proposedAgentID, keyFingerprint string) (EnrollmentGrant, bool, error) {
	hash := enrollmentTokenHash(raw)
	canonicalHost, hostOK := NormalizeEnrollmentHostname(hostname)
	keyFingerprint = strings.ToLower(strings.TrimSpace(keyFingerprint))
	if hash == "" || !hostOK || !ValidLoginUUID(proposedAgentID) || !validSHA256Hex(keyFingerprint) {
		return EnrollmentGrant{}, false, nil
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return EnrollmentGrant{}, false, fmt.Errorf("storage: claim enrollment token: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var orgID, expectedHostname, targetServerID, redeemedAgentID, redeemedServerID, redeemedKey string
	var active, hasScope bool
	err = tx.QueryRow(ctx,
		`SELECT org_id::text,COALESCE(expected_hostname,''),COALESCE(target_server_id::text,''),
		        COALESCE(redeemed_agent_id::text,''),COALESCE(redeemed_server_id::text,''),
		        COALESCE(redeemed_key_fingerprint,''),
		        revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now()),
		        'enroll'=ANY(scopes)
		   FROM api_tokens WHERE token_hash=$1 FOR UPDATE`, hash,
	).Scan(&orgID, &expectedHostname, &targetServerID, &redeemedAgentID, &redeemedServerID,
		&redeemedKey, &active, &hasScope)
	if errors.Is(err, pgx.ErrNoRows) {
		return EnrollmentGrant{}, false, nil
	}
	if err != nil {
		return EnrollmentGrant{}, false, fmt.Errorf("storage: claim enrollment token: read: %w", err)
	}
	if !hasScope || (expectedHostname != "" && expectedHostname != canonicalHost) {
		return EnrollmentGrant{}, false, nil
	}

	grant := EnrollmentGrant{OrgID: orgID}
	switch {
	case active && redeemedAgentID == "":
		serverID := targetServerID
		if serverID == "" {
			if err := tx.QueryRow(ctx,
				`INSERT INTO servers(org_id,hostname,status) VALUES($1,$2,'enrolling') RETURNING id::text`,
				orgID, canonicalHost,
			).Scan(&serverID); err != nil {
				return EnrollmentGrant{}, false, fmt.Errorf("storage: claim enrollment token: server: %w", err)
			}
		} else {
			var targetOK bool
			if err := tx.QueryRow(ctx,
				`SELECT EXISTS(SELECT 1 FROM servers WHERE id=$1 AND org_id=$2
				 AND deleted_at IS NULL AND status='enrolling' AND hostname=$3)`,
				serverID, orgID, canonicalHost,
			).Scan(&targetOK); err != nil || !targetOK {
				if err != nil {
					return EnrollmentGrant{}, false, fmt.Errorf("storage: claim enrollment token: target: %w", err)
				}
				return EnrollmentGrant{}, false, nil
			}
		}
		if _, err := tx.Exec(ctx,
			`UPDATE api_tokens SET revoked_at=now(),redeemed_agent_id=$2,
			 redeemed_server_id=$3,redeemed_key_fingerprint=$4 WHERE token_hash=$1`,
			hash, proposedAgentID, serverID, keyFingerprint,
		); err != nil {
			return EnrollmentGrant{}, false, fmt.Errorf("storage: claim enrollment token: update: %w", err)
		}
		grant.AgentID, grant.ServerID = proposedAgentID, serverID
	case !active && redeemedAgentID != "" && redeemedServerID != "" && redeemedKey == keyFingerprint:
		var replayHost string
		if err := tx.QueryRow(ctx,
			`SELECT hostname FROM servers WHERE id=$1 AND org_id=$2 AND deleted_at IS NULL`,
			redeemedServerID, orgID,
		).Scan(&replayHost); err != nil || replayHost != canonicalHost {
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return EnrollmentGrant{}, false, fmt.Errorf("storage: claim enrollment token: replay: %w", err)
			}
			return EnrollmentGrant{}, false, nil
		}
		grant.AgentID, grant.ServerID, grant.Replayed = redeemedAgentID, redeemedServerID, true
	default:
		return EnrollmentGrant{}, false, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return EnrollmentGrant{}, false, fmt.Errorf("storage: claim enrollment token: commit: %w", err)
	}
	return grant, true, nil
}

// RedeemEnrollmentToken remains for old callers/tests; new ingest calls the
// identity-bearing ClaimEnrollmentToken path.
func (p *Postgres) RedeemEnrollmentToken(ctx context.Context, raw string) (bool, error) {
	hash := enrollmentTokenHash(raw)
	if hash == "" {
		return false, nil
	}
	var id string
	err := p.pool.QueryRow(ctx,
		`UPDATE api_tokens SET revoked_at=now() WHERE token_hash=$1 AND revoked_at IS NULL
		 AND (expires_at IS NULL OR expires_at>now()) AND 'enroll'=ANY(scopes) RETURNING id::text`,
		hash,
	).Scan(&id)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	default:
		return false, fmt.Errorf("storage: redeem enrollment token: %w", err)
	}
}

func NormalizeEnrollmentHostname(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || len(value) > 253 || strings.HasSuffix(value, ".") {
		return "", false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	return value, true
}

func enrollmentTokenHash(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func validGeneratedEnrollmentToken(raw string) bool {
	if raw != strings.TrimSpace(raw) || len(raw) != 43 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') &&
			(c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func validSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if (value[i] < '0' || value[i] > '9') && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}
	return true
}
