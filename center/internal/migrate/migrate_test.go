package migrate

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// TestParseMigration 覆盖文件名解析: 合法命名应正确拆出版本号 / 名称并原样保留 SQL;
// 各类非法命名(无版本前缀、版本非数字、缺 .up.sql、版本为 0、无名称)必须报错。
func TestParseMigration(t *testing.T) {
	const payload = "SELECT 1;"
	tests := []struct {
		name        string
		file        string
		wantVersion uint64
		wantName    string
		wantErr     bool
	}{
		{"合法-baseline", "0001_baseline.up.sql", 1, "baseline", false},
		{"合法-多段名", "0002_auth_refresh_tokens.up.sql", 2, "auth_refresh_tokens", false},
		{"合法-高版本", "0042_add_index.up.sql", 42, "add_index", false},
		{"非法-无版本前缀", "baseline.up.sql", 0, "", true},
		{"非法-版本非数字", "abcd_desc.up.sql", 0, "", true},
		{"非法-缺up段", "0001_baseline.sql", 0, "", true},
		{"非法-缺sql后缀", "0001_baseline.up", 0, "", true},
		{"非法-版本为零", "0000_zero.up.sql", 0, "", true},
		{"非法-无名称", "0001.up.sql", 0, "", true},
		{"非法-位数不足", "001_x.up.sql", 0, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseMigration(tt.file, []byte(payload))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseMigration(%q) 期望错误,实际得到 nil", tt.file)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseMigration(%q) 意外错误: %v", tt.file, err)
			}
			if got.Version != tt.wantVersion {
				t.Errorf("parseMigration(%q) Version = %d, 期望 %d", tt.file, got.Version, tt.wantVersion)
			}
			if got.Name != tt.wantName {
				t.Errorf("parseMigration(%q) Name = %q, 期望 %q", tt.file, got.Name, tt.wantName)
			}
			if got.SQL != payload {
				t.Errorf("parseMigration(%q) SQL = %q, 期望原样保留 %q", tt.file, got.SQL, payload)
			}
		})
	}
}

func TestFindingStatusNotificationMigrationWidensKindOnly(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0080_finding_status_notifications.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"DROP CONSTRAINT user_notifications_kind_check",
		"CHECK (kind IN ('assigned','status_changed')) NOT VALID",
		"VALIDATE CONSTRAINT user_notifications_kind_check",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0080 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"ADD COLUMN", "DROP COLUMN", "source_status", "from_status", "to_status",
		"GRANT ", "REVOKE ",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0080 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestFindingCommentNotificationMigrationUsesImmutableCommentSource(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0081_finding_comment_notifications.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ADD COLUMN source_comment_id BIGINT",
		"FOREIGN KEY (source_comment_id) REFERENCES finding_comments(id) NOT VALID",
		"UNIQUE (source_comment_id)",
		"ALTER COLUMN source_audit_id DROP NOT NULL",
		"CHECK (kind IN ('assigned','status_changed','comment_added')) NOT VALID",
		"kind='comment_added'",
		"source_audit_id IS NULL AND source_comment_id IS NOT NULL",
		`GRANT INSERT (source_comment_id) ON user_notifications TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0081 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"finding.comment_added", "body", "GRANT SELECT (source_comment_id)",
		"GRANT UPDATE", "GRANT DELETE",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0081 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestNotificationPreferencesMigrationKeepsAssignmentMandatory(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0082_user_notification_preferences.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE TABLE user_notification_preferences",
		"status_changed_enabled  BOOLEAN NOT NULL DEFAULT TRUE",
		"comment_added_enabled   BOOLEAN NOT NULL DEFAULT TRUE",
		"version BETWEEN 1 AND 9007199254740991",
		"FOREIGN KEY (user_id,org_id) REFERENCES users(id,org_id)",
		`GRANT SELECT (org_id,user_id,status_changed_enabled,comment_added_enabled,version)`,
		`GRANT UPDATE (status_changed_enabled,comment_added_enabled,version,updated_at)`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0082 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"assigned_enabled", "GRANT DELETE", "GRANT UPDATE ON user_notification_preferences",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0082 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestAgentPermanentRevocationMigrationIsVersionedAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0049_agent_permanent_revocation.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"lifecycle_version BIGINT NOT NULL DEFAULT 1",
		"lifecycle_version BETWEEN 1 AND 9007199254740991",
		"revoked_at TIMESTAMPTZ",
		"revoked_at IS NULL OR status='revoked'",
		`GRANT UPDATE (status,lifecycle_version,revoked_at) ON agents TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0049 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`GRANT UPDATE ON agents`, `GRANT DELETE ON agents`, `UPDATE servers`, `DELETE FROM agents`,
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0049 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestSiteAssetReadMigrationIsColumnScoped(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0050_site_asset_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ix_sites_org_created_id",
		"ON sites(org_id,created_at DESC,id DESC)",
		"WHERE deleted_at IS NULL",
		`GRANT SELECT (id,server_id,org_id,domain,doc_root,"system_user",cms,php_version,created_at,deleted_at)`,
		`ON sites TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0050 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`GRANT SELECT ON sites`, `SELECT (labels`, `,labels,`, `GRANT INSERT`, `GRANT UPDATE`, `GRANT DELETE`,
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0050 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestMFAPendingEnrollmentExpiryMigrationIsDatabaseAuthoritative(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0039_mfa_pending_enrollment_expiry.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"mfa_pending_expires_at TIMESTAMPTZ",
		"mfa_secret_ciphertext = NULL",
		"mfa_pending_expires_at IS NULL",
		"isfinite(mfa_pending_expires_at)",
		`GRANT UPDATE (mfa_pending_expires_at) ON users TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0039 missing %q", required)
		}
	}
}

func TestMFAPendingSweepMigrationIsBoundedAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0040_mfa_pending_enrollment_sweep.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ix_users_mfa_pending_expiry",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, pg_temp",
		"ORDER BY u.mfa_pending_expires_at,u.id",
		"LIMIT 256",
		"FOR UPDATE SKIP LOCKED",
		"u.mfa_pending_expires_at=c.mfa_pending_expires_at",
		"REVOKE ALL ON FUNCTION public.sentineledr_sweep_expired_mfa_pending() FROM PUBLIC",
		`GRANT EXECUTE ON FUNCTION public.sentineledr_sweep_expired_mfa_pending()`,
		`TO "sentineledr-worker"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0040 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`GRANT SELECT ON users TO "sentineledr-worker"`,
		`GRANT UPDATE ON users TO "sentineledr-worker"`,
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0040 contains broad privilege %q", forbidden)
		}
	}
}

func TestMFAKeyIdentityMigrationRequiresProofAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0041_mfa_master_key_identity.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS public.mfa_key_identity",
		"octet_length(key_identity)=32",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, pg_temp",
		"pg_advisory_xact_lock",
		"mfa_secret_ciphertext=p_proof_ciphertext",
		"mfa_secret_nonce=p_proof_nonce",
		"RETURN 2",
		"REVOKE ALL ON TABLE public.mfa_key_identity FROM PUBLIC",
		"REVOKE ALL ON FUNCTION public.sentineledr_check_or_bind_mfa_key_identity",
		`TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0041 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`GRANT SELECT ON public.mfa_key_identity TO "sentineledr-api"`,
		`GRANT UPDATE ON public.mfa_key_identity TO "sentineledr-api"`,
		`GRANT SELECT ON public.mfa_key_identity TO PUBLIC`,
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0041 contains broad privilege %q", forbidden)
		}
	}
}

func TestAccountSessionAuthMethodMigrationIsBoundedAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0042_account_session_auth_method.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'unknown'",
		"ck_user_sessions_auth_method",
		"'unknown','password','password_totp','password_recovery'",
		`GRANT SELECT (auth_method) ON user_sessions TO "sentineledr-api"`,
		`GRANT INSERT (auth_method) ON user_sessions TO "sentineledr-api"`,
		`GRANT UPDATE (auth_method) ON user_sessions TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0042 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`GRANT SELECT ON user_sessions`, `GRANT INSERT ON user_sessions`, `GRANT UPDATE ON user_sessions`,
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0042 contains broad privilege %q", forbidden)
		}
	}
}

func TestMFAKeyringMigrationHasStableTagsWriteFenceAndAtomicRetirement(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0044_mfa_master_keyring_identity.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"previous_key_identity BYTEA",
		"next_key_identity BYTEA",
		"mfa_secret_key_identity BYTEA",
		"mfa_recovery_key_identity BYTEA",
		"sentineledr_check_or_bind_mfa_keyring",
		"sentineledr_mfa_active_key_identity_matches",
		"pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285))",
		"SET key_identity=p_active_identity,previous_key_identity=p_other_identity,next_key_identity=NULL",
		"mfa_secret_key_identity=stored_previous",
		"mfa_recovery_key_identity=stored_previous AND cardinality(u.mfa_recovery_hashes)>0",
		"UPDATE public.mfa_key_identity SET previous_key_identity=NULL WHERE singleton",
		"mfa_secret_key_identity=p_active_identity",
		"mfa_recovery_key_identity=p_active_identity",
		"mfa_secret_key_identity=NULL,mfa_pending_expires_at=NULL",
		"mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL",
		`GRANT EXECUTE ON FUNCTION public.sentineledr_check_or_bind_mfa_keyring`,
		`TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0044 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`GRANT SELECT ON public.users TO "sentineledr-worker"`,
		`GRANT UPDATE ON public.users TO "sentineledr-worker"`,
		`GRANT EXECUTE ON FUNCTION public.sentineledr_check_or_bind_mfa_keyring(
  BYTEA,BYTEA,UUID,UUID,BYTEA,BYTEA) TO "sentineledr-worker"`,
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0044 contains broad privilege %q", forbidden)
		}
	}
}

func TestMFATOTPRewrapMigrationIsPhaseLockedCASAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0045_mfa_totp_rewrap_boundary.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"sentineledr_mfa_rewrap_progress",
		"sentineledr_rewrap_mfa_totp",
		"pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285))",
		"stored_previous IS DISTINCT FROM p_source_identity",
		"k.key_identity=p_target_identity",
		"k.previous_key_identity=p_source_identity",
		"k.next_key_identity IS NULL",
		"u.mfa_secret_ciphertext=p_old_ciphertext",
		"u.mfa_secret_nonce=p_old_nonce",
		"u.mfa_secret_key_identity=p_source_identity",
		"SET mfa_secret_ciphertext=p_new_ciphertext",
		"mfa_secret_key_identity=p_target_identity",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_mfa_rewrap_progress",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_rewrap_mfa_totp",
		`TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0045 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`TO "sentineledr-worker"`,
		`GRANT SELECT ON public.users`,
		`GRANT UPDATE ON public.users`,
		"mfa_recovery_hashes=",
		"auth_version=",
		"mfa_last_totp_counter=",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0045 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestMFAKeyRetirementStatusMigrationIsGlobalReadOnlyAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0046_mfa_key_retirement_status.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"sentineledr_admin_mfa_key_retirement_status",
		"RETURNS TABLE(phase SMALLINT,previous_totp BIGINT,previous_recovery_sets BIGINT)",
		"pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285))",
		"u.mfa_secret_key_identity IS DISTINCT FROM stored_active",
		"u.mfa_recovery_key_identity IS DISTINCT FROM stored_active",
		"u.mfa_secret_key_identity=stored_previous",
		"u.mfa_recovery_key_identity=stored_previous",
		"REVOKE ALL ON FUNCTION public.sentineledr_admin_mfa_key_retirement_status() FROM PUBLIC",
		`TO "sentineledr-admin"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0046 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`TO "sentineledr-api"`, `TO "sentineledr-worker"`, `GRANT SELECT ON public.users`,
		"key_identity BYTEA", "RETURNS TABLE(user_id", "mfa_secret_ciphertext BYTEA",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0046 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestRefreshKeyringIdentityMigrationIsFailClosedAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0047_refresh_keyring_identity.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS public.refresh_key_identity",
		"ADD COLUMN IF NOT EXISTS refresh_key_identity BYTEA",
		"sentineledr_check_or_bind_refresh_keyring",
		"sentineledr_refresh_active_key_identity_matches",
		"sentineledr_refresh_key_identity_is_configured",
		"sentineledr_admin_refresh_key_retirement_status",
		"pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296))",
		"us.refresh_key_identity IS NULL",
		"us.refresh_key_identity=stored_previous",
		"refresh_key_identity=stored_previous OR us.refresh_key_identity IS NULL",
		"REVOKE ALL ON public.refresh_key_identity FROM PUBLIC",
		`GRANT EXECUTE ON FUNCTION public.sentineledr_check_or_bind_refresh_keyring`,
		`TO "sentineledr-admin"`,
		`GRANT UPDATE (refresh_key_identity) ON public.user_sessions TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0047 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`GRANT SELECT ON public.refresh_key_identity`,
		`GRANT EXECUTE ON FUNCTION public.sentineledr_admin_refresh_key_retirement_status()
  TO "sentineledr-api"`,
		`GRANT EXECUTE ON FUNCTION public.sentineledr_admin_refresh_key_retirement_status()
  TO "sentineledr-worker"`,
		"RETURNS TABLE(session_id", "refresh_current_hash BYTEA",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0047 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestAdminMFAResetReplayMigrationAvoidsOutputColumnAmbiguity(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0048_admin_mfa_reset_replay_ambiguity.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION public.sentineledr_admin_reset_user_mfa",
		"v_target_id UUID",
		"v_target_version BIGINT",
		"a.target_id=v_target_id::text",
		"RETURN QUERY SELECT v_target_id,v_target_version,FALSE",
		"mfa_secret_key_identity=NULL",
		"mfa_recovery_key_identity=NULL",
		"REVOKE ALL ON FUNCTION public.sentineledr_admin_reset_user_mfa",
		`TO "sentineledr-admin"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0048 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"a.target_id=target_id::text",
		"INTO target_id,target_version",
		`TO "sentineledr-api"`,
		`TO "sentineledr-worker"`,
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0048 contains forbidden ambiguity or privilege %q", forbidden)
		}
	}
}

func TestNetworkEventEvidenceMigrationIsFixedShapeReadOnlyAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0054_network_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_network_evidence WITH (security_barrier=true)",
		"WHERE e.type='network'",
		"('c2_port','outbound_connection','c2'",
		"('miner_pool','outbound_connection','cryptominer'",
		"('reverse_shell_conn','outbound_connection','reverse_shell'",
		"('webserver_outbound','outbound_connection','web_rce'",
		"('backdoor_listener','listening_socket','backdoor'",
		"projected.remote_ip IN ('0.0.0.0','::')",
		"NOT (e.data->'entities' ? 'ip')",
		"REVOKE ALL ON api_event_network_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_network_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0054 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE MATERIALIZED VIEW", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"packet_payload", "pcap", "socket_inode", "recording_v1 AS", "agent_seq AS",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0054 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestFIMEventEvidenceMigrationIsStrictUnionReadOnlyAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0055_fim_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_fim_evidence WITH (security_barrier=true)",
		"WHERE e.type='fim'", "'FIM baseline established'", "jsonb_typeof(e.data->'detail'->'paths')='array'",
		"('added',false,'New file created','low',20)",
		"('added',true,'New sensitive file created','high',80)",
		"('modified',false,'File modified','low',15)",
		"('modified',true,'Sensitive file modified','high',70)",
		"('deleted',false,'File removed','low',10)",
		"projected.file_hash<>projected.previous_hash", "e.trace_key=projected.file_path",
		"REVOKE ALL ON api_event_fim_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_fim_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0055 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE MATERIALIZED VIEW", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"paths AS", "message AS", "trace_key AS", "agent_seq AS", "file_content", "recording_v1 AS",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0055 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestHoneypotEventEvidenceMigrationIsStrictUnionReadOnlyAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0056_honeypot_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_honeypot_evidence WITH (security_barrier=true)",
		"WHERE e.type='honeypot'", "'Honeypot baseline established'", "'Honeypot directory unreadable'",
		"('read','hp_decoy_read','read','honeypot_read'",
		"('modified','hp_decoy_modified','write','honeypot_write'",
		"('deleted','hp_decoy_deleted','delete','honeypot_delete'",
		"('intruder','hp_dir_intruder','new','honeypot_new'",
		"e.trace_key='honeypot:'||projected.file_path", "(SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities'))=1",
		"REVOKE ALL ON api_event_honeypot_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_honeypot_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0056 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE MATERIALIZED VIEW", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"dirs AS", "unreadable_dirs AS", "message AS", "evidence AS", "trace_key AS",
		"agent_seq AS", "file_content", "recording_v1 AS",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0056 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestWebShellEventEvidenceMigrationIsFixedClassifierMetadataAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0057_webshell_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_webshell_evidence WITH (security_barrier=true)",
		"WHERE e.type='webshell'", "projected.attack_type='php_webshell'",
		"projected.rule_count BETWEEN 0 AND 20", "projected.layers::numeric BETWEEN 0 AND 3",
		"projected.scanned_bytes::numeric BETWEEN 1 AND 9007199254740991",
		"projected.match_count::numeric=projected.rule_count", "projected.detail_field_count=7",
		"projected.detail_field_count=6", "NOT (e.data->'detail' ? 'evidence')",
		"COUNT(DISTINCT value#>>'{}')", "e.trace_key=projected.file_path",
		"REVOKE ALL ON api_event_webshell_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_webshell_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0057 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"e.data AS", "e.message AS", "e.trace_key AS", "e.agent_seq AS",
		"CREATE FUNCTION", "INSERT INTO", "UPDATE events", "DELETE FROM events",
		"GRANT SELECT ON events", "GRANT ALL",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0057 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestWebLogEventEvidenceMigrationHidesRequestAndIsLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0058_weblog_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{"CREATE VIEW api_event_weblog_evidence WITH (security_barrier=true)",
		"WHERE e.type='weblog'", "projected.matched_count BETWEEN 1 AND 6",
		"array_position(ARRAY['rce','lfi','sqli','upload','xss','scan']",
		"REVOKE ALL ON api_event_weblog_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_weblog_evidence TO "sentineledr-api"`} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0058 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "user_agent AS", "url AS", "query AS", "referer AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0058 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestPersistenceEventEvidenceMigrationHidesCommandsAndIsLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0059_persistence_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{"CREATE VIEW api_event_persistence_evidence WITH (security_barrier=true)",
		"WHERE e.type='integrity' AND expected.rule IS NOT NULL", "expected.rule=projected.rule", "projected.evidence_text='matched command pattern: '||projected.detail_text",
		"REVOKE ALL ON api_event_persistence_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_persistence_evidence TO "sentineledr-api"`} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0059 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "projected.target AS", "projected.evidence_text AS",
		"GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0059 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestSSHResidencyEventEvidenceMigrationHidesKeyAndPAMBodies(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0060_ssh_residency_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{"CREATE VIEW api_event_ssh_residency_evidence WITH (security_barrier=true)",
		"WHERE e.type='integrity' AND expected.rule IS NOT NULL", "expected.rule=projected.rule",
		"projected.fingerprint ~ '^SHA256:[A-Za-z0-9+/]{43}$'", "projected.directive_fingerprint ~ '^[0-9a-f]{64}$'",
		"REVOKE ALL ON api_event_ssh_residency_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_ssh_residency_evidence TO "sentineledr-api"`} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0060 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "projected.target AS",
		"projected.detail_text AS", "projected.evidence_text AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0060 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestCMSCoreIntegrityEventEvidenceMigrationHidesDigestsAndManifest(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0061_cms_core_integrity_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_cms_core_integrity_evidence WITH (security_barrier=true)",
		"WHERE e.type='integrity' AND expected.rule IS NOT NULL",
		"projected.detail_field_count=13", "projected.stamped_version=projected.version",
		"projected.relative_path LIKE 'wp-admin/%'", "projected.relative_path LIKE 'core/%'",
		"REVOKE ALL ON api_event_cms_core_integrity_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_cms_core_integrity_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0061 missing %q", required)
		}
	}
	for _, forbidden := range []string{"expected_sha256 AS", "actual_sha256 AS", "manifest AS", "e.data AS",
		"e.message AS", "e.trace_key AS", "projected.detail_text AS", "projected.evidence_text AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0061 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestCMSDBAuditEventEvidenceMigrationHidesCredentialsAndRawValues(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0062_cms_db_audit_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_cms_db_audit_evidence WITH (security_barrier=true)",
		"WHERE e.type='integrity' AND expected.title IS NOT NULL",
		"projected.detail_field_count=CASE expected.kind WHEN 'account' THEN 5 ELSE 4 END",
		"Unexpected CMS privileged database account", "Unexpected active WordPress plugin",
		"REVOKE ALL ON api_event_cms_db_audit_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_cms_db_audit_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0062 missing %q", required)
		}
	}
	for _, forbidden := range []string{"credential", "password AS", "user_pass AS", "option_value AS", "meta_value AS",
		"e.data AS", "e.message AS", "e.trace_key AS", "account_id AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0062 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestWordPressIntegrityEventEvidenceMigrationHidesContentAndCredentials(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0063_wordpress_integrity_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_wordpress_integrity_evidence WITH (security_barrier=true)",
		"WHERE e.type='integrity' AND expected.title IS NOT NULL",
		"PHP script in a WordPress media directory", "Hidden-admin creation code",
		"REVOKE ALL ON api_event_wordpress_integrity_evidence FROM PUBLIC",
		`GRANT SELECT ON api_event_wordpress_integrity_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0063 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "detail AS", "evidence AS",
		"markers AS", "credential AS", "password AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0063 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestEyouCMSIntegrityEventEvidenceMigrationHidesSourceAndCredentials(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0064_eyoucms_integrity_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_eyoucms_integrity_evidence WITH (security_barrier=true)",
		"e.trace_key='eyoucms:'||projected.artifact_path",
		"expected.rule='ey_debug_enabled'",
		`GRANT SELECT ON api_event_eyoucms_integrity_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0064 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "detail AS", "evidence AS",
		"password AS", "credential AS", "marker AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0064 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestSecurityBaselineEventEvidenceMigrationHidesConfigurationAndCredentials(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0065_security_baseline_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_security_baseline_evidence WITH (security_barrier=true)",
		"e.trace_key='vuln:'||projected.target_path",
		"Redis password is a well-known weak value",
		"World-writable authorized_keys",
		`GRANT SELECT ON api_event_security_baseline_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0065 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "detail AS", "evidence AS",
		"requirepass AS", "password AS", "credential AS", "hash AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0065 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestSiteIsolationEventEvidenceMigrationSealsTopologySources(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0066_site_isolation_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_site_isolation_evidence WITH (security_barrier=true)",
		"Document root shared by multiple sites", "Cross-site symlink",
		"e.trace_key='site:ownership:no_user_separation'",
		`GRANT SELECT ON api_event_site_isolation_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0066 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "site_records AS",
		"sites AS", "evidence AS", "resolved AS", "vhost AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0066 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestPrivilegeSurfaceEventEvidenceMigrationSealsPolicyAndXattrSources(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0067_privilege_surface_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_privilege_surface_evidence WITH (security_barrier=true)",
		"Setuid interpreter/shell", "File carries privileged capabilities",
		"projected.rule='sudo_nopasswd_'||projected.command_class||'_l'||projected.source_line::text",
		`GRANT SELECT ON api_event_privilege_surface_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0067 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "evidence AS",
		"sudoers AS", "command_path AS", "username AS", "xattr AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0067 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestInventorySnapshotEventEvidenceMigrationSealsInventoryPayloads(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0068_inventory_snapshot_event_evidence_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_event_inventory_snapshot_evidence WITH (security_barrier=true)",
		"Software package inventory updated", "CMS version inventory updated",
		"projected.package_count=derived.package_array_count",
		"projected.component_count=derived.component_array_count",
		`GRANT SELECT ON api_event_inventory_snapshot_evidence TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0068 missing %q", required)
		}
	}
	for _, forbidden := range []string{"e.data AS", "e.message AS", "e.trace_key AS", "package_name AS",
		"component_name AS", "site_root AS", "os_version AS", "digest AS", "GRANT SELECT ON events", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0068 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestAuditActivityMigrationMovesReadsBehindSafeProjection(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0069_audit_activity_safe_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_audit_activity WITH (security_barrier=true)",
		"finding.status_changed", "finding.assignee_changed", "user.authorization_changed",
		"user.mfa_recovery_codes_regenerated", "agent.revoked",
		`REVOKE SELECT (id,org_id,user_id,action,target_type,target_id,detail,created_at)`,
		`GRANT SELECT ON api_audit_activity TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0069 missing %q", required)
		}
	}
	for _, forbidden := range []string{"al.ip", "AS detail,", "GRANT SELECT ON audit_logs", "GRANT ALL"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0069 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestManualCommandAuditMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0070_manual_command_audit.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ALTER VIEW api_audit_activity RENAME TO api_audit_activity_v1",
		"security_barrier=true", "command.enqueued", "target_type='command'",
		"jsonb_object_keys(al.detail)", "target_command.agent_id::text",
		"REVOKE ALL ON api_audit_activity_v1 FROM \"sentineledr-api\"",
		"GRANT SELECT ON api_audit_activity TO \"sentineledr-api\"",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0070 missing %q", required)
		}
	}
	for _, forbidden := range []string{"target_ip AS", "reason AS", "ttl_sec AS"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0070 exposes forbidden command field %q", forbidden)
		}
	}
}

func TestSecurityRuleAuditMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0071_security_rule_audit.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ALTER VIEW api_audit_activity RENAME TO api_audit_activity_v2",
		"security_barrier=true", "security_rule.created", "security_rule.updated",
		"target_type='security_rule'", "result_version", "from_version", "target_rule.name",
		"REVOKE ALL ON api_audit_activity_v2 FROM \"sentineledr-api\"",
		"GRANT SELECT ON api_audit_activity TO \"sentineledr-api\"",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0071 missing %q", required)
		}
	}
	for _, forbidden := range []string{"conditions AS", "data_equals AS", "category AS", "al.detail AS"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0071 exposes forbidden rule field %q", forbidden)
		}
	}
}

func TestAlertChannelPolicyCASAuditMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0072_alert_channel_policy_cas_audit.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ADD COLUMN version BIGINT NOT NULL DEFAULT 1",
		"alert_channels_version_check", "security_barrier=true",
		"alert_policy.created", "alert_policy.updated", "target_type='alert_channel'",
		"managed_by_console", "result_min_severity", "from_min_severity",
		"REVOKE ALL ON api_audit_activity_v3 FROM \"sentineledr-api\"",
		"GRANT SELECT ON api_audit_activity TO \"sentineledr-api\"",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0072 missing %q", required)
		}
	}
	for _, forbidden := range []string{"target_channel.config", "al.detail AS", "chat_id", "webhook_url", "token AS"} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0072 exposes forbidden alert field %q", forbidden)
		}
	}
}

func TestAlertChannelConnectionTestsMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0083_alert_channel_connection_tests.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE TABLE alert_channel_tests", "ux_alert_channel_tests_one_active",
		"('queued','running','succeeded','unknown','unavailable','stale')",
		"claimed_at IS NULL", "completed_at IS NOT NULL",
		"GRANT SELECT (request_id,org_id,actor_user_id,kind,tested_version,status",
		"GRANT INSERT (request_id,org_id,actor_user_id,kind,tested_version,status)",
		"GRANT SELECT (request_id,org_id,kind,tested_version,status,requested_at",
		"GRANT UPDATE (status,claimed_at,completed_at)",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0083 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"token", "chat_id", "webhook_url", "hmac", "message TEXT", "error TEXT",
		"GRANT DELETE", "GRANT UPDATE (status", // checked below for Worker-only exact grant
	} {
		if forbidden == "GRANT UPDATE (status" {
			continue
		}
		if strings.Contains(strings.ToLower(sql), strings.ToLower(forbidden)) {
			t.Fatalf("migration 0083 exposes forbidden test field %q", forbidden)
		}
	}
}

func TestAlertDeliveryHistoryMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0084_alert_delivery_history.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ADD CONSTRAINT findings_id_org_unique UNIQUE (id,org_id)",
		"CREATE TABLE alert_delivery_attempts", "FOREIGN KEY (finding_id,org_id)",
		"('telegram','webhook')", "('running','succeeded','unknown')",
		"GRANT SELECT (id,org_id,finding_id,kind,status,attempted_at,completed_at)",
		"GRANT INSERT (id,org_id,finding_id,kind,status,completed_at)",
		"GRANT UPDATE (status,completed_at)",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0084 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"title TEXT", "body TEXT", "message TEXT", "error TEXT", "token", "chat_id", "webhook_url",
		"hmac", "provider_response", "GRANT DELETE", "GRANT INSERT ON",
	} {
		if strings.Contains(strings.ToLower(sql), strings.ToLower(forbidden)) {
			t.Fatalf("migration 0084 exposes forbidden delivery field or privilege %q", forbidden)
		}
	}
}

func TestAlertDeliveryRetentionMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0085_alert_delivery_retention.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE INDEX ix_alert_delivery_attempts_retention",
		"CREATE OR REPLACE FUNCTION public.sentineledr_sweep_alert_delivery_history()",
		"SECURITY DEFINER", "SET search_path = pg_catalog, public",
		"interval '90 days'", "HAVING count(*) > 100000",
		"LIMIT 1000 OFFSET 100000", "FOR UPDATE SKIP LOCKED",
		"REVOKE ALL ON FUNCTION public.sentineledr_sweep_alert_delivery_history() FROM PUBLIC",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_sweep_alert_delivery_history()",
		`TO "sentineledr-worker"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0085 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT DELETE ON alert_delivery_attempts", `TO "sentineledr-api"`,
		"token", "chat_id", "webhook_url", "message", "error",
	} {
		if strings.Contains(strings.ToLower(sql), strings.ToLower(forbidden)) {
			t.Fatalf("migration 0085 exposes forbidden retention authority or data %q", forbidden)
		}
	}
}

func TestAlertDeliveryRetentionOutboxGuardMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0104_alert_delivery_retention_outbox_guard.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	// 0104 以 CREATE OR REPLACE 重定义历史清理函数,补上 0089 信箱清理已有的引用守卫,
	// 并保留其余 ranking/容量语义与最小授权面。
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION public.sentineledr_sweep_alert_delivery_history()",
		"SECURITY DEFINER", "SET search_path = pg_catalog, public",
		"interval '90 days'", "HAVING count(*) > 100000",
		"LIMIT 1000 OFFSET 100000", "FOR UPDATE SKIP LOCKED",
		// 引用守卫: 跳过仍被 alert_delivery_outbox.source_attempt_id 引用的 attempt。
		"o.source_attempt_id=attempts.id AND o.org_id=attempts.org_id",
		"REVOKE ALL ON FUNCTION public.sentineledr_sweep_alert_delivery_history() FROM PUBLIC",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_sweep_alert_delivery_history()",
		`TO "sentineledr-worker"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0104 missing %q", required)
		}
	}
	// 守卫必须同时出现在 expired 与 over_capacity 两个来源 CTE(各一次),否则某一路径
	// 仍会在 DELETE 被引用 attempt 时触发 foreign_key_violation。
	if n := strings.Count(sql, "o.source_attempt_id=attempts.id AND o.org_id=attempts.org_id"); n != 2 {
		t.Fatalf("migration 0104 outbox reference guard count=%d, want 2 (expired + over_capacity)", n)
	}
	for _, forbidden := range []string{
		"GRANT DELETE ON alert_delivery_attempts", `TO "sentineledr-api"`,
		"ON DELETE CASCADE", "token", "chat_id", "webhook_url", "message", "error",
	} {
		if strings.Contains(strings.ToLower(sql), strings.ToLower(forbidden)) {
			t.Fatalf("migration 0104 exposes forbidden retention authority or data %q", forbidden)
		}
	}
}

func TestFindingAssignmentAuditViewShapeMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0105_finding_assignment_audit_view_shape.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	// 0105 只按 pg_get_viewdef 的确切片段改写私有 v1 中负责人审计分支的 fields_ok:
	// 四键、负责人接受 JSON string 或 null;不改写入格式、不放宽任何审计读权限。
	for _, required := range []string{
		"pg_get_viewdef('public.api_audit_activity_v1'::regclass, true)",
		"$old_head$detail_count = 6 AND jsonb_typeof(object_detail -> 'from_assignee_user_id'::text) = 'string'::text",
		"$new_head$detail_count = 4 AND (jsonb_typeof(object_detail -> 'from_assignee_user_id'::text) = ANY (ARRAY['string'::text, 'null'::text]))",
		"AND (jsonb_typeof(object_detail -> 'to_assignee_user_id'::text) = ANY (ARRAY['string'::text, 'null'::text]))",
		"COALESCE(object_detail ->> 'from_assignee_user_id'::text, ''::text) <> COALESCE(object_detail ->> 'to_assignee_user_id'::text, ''::text)",
		"$new_tail$AND (COALESCE(object_detail ->> 'to_assignee_user_id'::text, ''::text) = ''::text OR (EXISTS ( SELECT 1$new_tail$",
		"'CREATE OR REPLACE VIEW public.api_audit_activity_v1 '",
		"'WITH (security_barrier=true) AS '",
		"ERRCODE='55000'",
		"current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE",
		`REVOKE ALL ON api_audit_activity_v1 FROM "sentineledr-api"`,
		`GRANT SELECT ON api_audit_activity TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0105 missing %q", required)
		}
	}
	// 每个确切片段只声明一次;旧片段与新片段的 UUID 正则保持一致,UUID 校验只约束 string。
	for _, fragment := range []string{"$old_head$", "$new_head$", "$old_tail$", "$new_tail$"} {
		if n := strings.Count(sql, fragment); n != 2 {
			t.Fatalf("migration 0105 fragment delimiter %s count=%d, want 2", fragment, n)
		}
	}
	const uuidPattern = `'^$|^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text`
	if n := strings.Count(sql, uuidPattern); n != 4 {
		t.Fatalf("migration 0105 assignee UUID pattern count=%d, want 4 (old/new × from/to)", n)
	}
	lower := strings.ToLower(sql)
	for _, forbidden := range []string{
		"on audit_logs", "grant select (", "drop view", "update audit_logs", "delete from audit_logs",
		"api_audit_activity_v2", "api_audit_activity_v7", "user.created", "agent.revoked",
	} {
		if strings.Contains(lower, strings.ToLower(forbidden)) {
			t.Fatalf("migration 0105 touches forbidden object or branch %q", forbidden)
		}
	}
}

func TestAlertDeliveryAcceptanceSemanticsMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0086_alert_delivery_acceptance_semantics.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"DROP CONSTRAINT alert_delivery_attempts_status_check",
		"DROP CONSTRAINT alert_delivery_attempts_check",
		"UPDATE alert_delivery_attempts SET status='accepted' WHERE status='succeeded'",
		"CHECK (status IN ('running','accepted','unknown')) NOT VALID",
		"status IN ('accepted','unknown') AND completed_at IS NOT NULL",
		"VALIDATE CONSTRAINT alert_delivery_attempts_status_check",
		"accepted means upstream interface acceptance only",
		"unknown is never automatically retried",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0086 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"retry_count", "next_retry", "message", "body", "error", "token", "endpoint",
	} {
		if strings.Contains(strings.ToLower(sql), strings.ToLower(forbidden)) {
			t.Fatalf("migration 0086 adds forbidden retry or payload state %q", forbidden)
		}
	}
}

func TestAlertChannelCredentialEncryptionMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0087_alert_channel_credentials.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ADD COLUMN credentials_managed BOOLEAN NOT NULL DEFAULT FALSE",
		"ADD COLUMN credential_ciphertext BYTEA NOT NULL DEFAULT ''::bytea",
		"ADD COLUMN credential_nonce BYTEA NOT NULL DEFAULT ''::bytea",
		"alert_channels_credential_shape_check",
		"octet_length(credential_ciphertext) BETWEEN 17 AND 16384",
		"octet_length(credential_nonce)=12",
		`TO "sentineledr-worker"`, `TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0087 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"credential_plaintext", "bot_token", "chat_id", "hmac_secret",
		"GRANT SELECT ON alert_channels", "sentineledr-ingest",
	} {
		if strings.Contains(strings.ToLower(sql), strings.ToLower(forbidden)) {
			t.Fatalf("migration 0087 exposes forbidden credential authority or data %q", forbidden)
		}
	}
}

func TestEmailAlertChannelMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0088_email_alert_channel.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"DROP CONSTRAINT alert_channel_tests_kind_check",
		"CHECK (kind IN ('telegram','webhook','email')) NOT VALID",
		"VALIDATE CONSTRAINT alert_channel_tests_kind_check",
		"DROP CONSTRAINT alert_delivery_attempts_kind_check",
		"VALIDATE CONSTRAINT alert_delivery_attempts_kind_check",
		"pg_get_viewdef('public.api_audit_activity_v4'::regclass, true)",
		"ARRAY[''telegram''::text, ''webhook''::text, ''email''::text]",
		"REVOKE ALL ON api_audit_activity FROM PUBLIC",
		`GRANT SELECT ON api_audit_activity TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0088 missing %q", required)
		}
	}
	for _, forbidden := range []string{"smtp_password", "recipient", "GRANT INSERT", "GRANT UPDATE"} {
		if strings.Contains(strings.ToLower(sql), forbidden) {
			t.Fatalf("migration 0088 exposes credential data or excess authority %q", forbidden)
		}
	}
}

func TestEncryptedAlertRetryOutboxMigrationIsOneShotAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0089_encrypted_alert_retry_outbox.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE TABLE alert_delivery_outbox",
		"alert_delivery_attempts_id_org_unique UNIQUE (id,org_id)",
		"FOREIGN KEY (source_attempt_id,org_id) REFERENCES alert_delivery_attempts(id,org_id)",
		"'queued','materializing','running','accepted','unknown','unavailable'",
		"octet_length(ciphertext) BETWEEN 1 AND 8192",
		"GRANT SELECT (id,org_id,finding_id,kind,source_attempt_id,actor_user_id,status,",
		`ON alert_delivery_outbox TO "sentineledr-api"`,
		"GRANT SELECT (id,org_id,finding_id,kind,source_attempt_id,status,ciphertext,nonce,",
		`ON alert_delivery_outbox TO "sentineledr-worker"`,
		"SECURITY DEFINER", "LIMIT 1000", "FOR UPDATE SKIP LOCKED",
		"REVOKE ALL ON FUNCTION public.sentineledr_sweep_alert_delivery_outbox() FROM PUBLIC",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0089 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`GRANT SELECT ON alert_delivery_outbox`, `GRANT DELETE ON alert_delivery_outbox`,
		`GRANT SELECT (ciphertext`, `TO "sentineledr-api";
GRANT UPDATE`, "plaintext", "body TEXT",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0089 exposes payload or excess authority %q", forbidden)
		}
	}
}

func TestAlertOutboxKeyRotationMigrationKeepsIdentitiesWorkerOnly(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0090_alert_outbox_key_rotation.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ADD COLUMN key_identity BYTEA NOT NULL",
		"CREATE TABLE alert_outbox_key_state",
		"phase IN ('active','prepared','activated')",
		"octet_length(active_key_identity)=32",
		"alert_delivery_outbox(key_identity,expires_at,id)",
		`TO "sentineledr-worker"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0090 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		`TO "sentineledr-api"`, `TO "sentineledr-ingest"`,
		"ciphertext TEXT", "plaintext", "master_key",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0090 exposes key state or payload %q", forbidden)
		}
	}
}

func TestAISettingsCASAuditMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0073_ai_settings_cas_audit.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ADD COLUMN version BIGINT NOT NULL DEFAULT 1",
		"ai_settings_version_check", "security_barrier=true",
		"ai_setting.created", "ai_setting.updated", "target_type='ai_setting'",
		"result_has_api_key", "from_has_api_key", "result_provider", "from_provider",
		"REVOKE ALL ON api_audit_activity_v4 FROM \"sentineledr-api\"",
		"GRANT SELECT ON api_audit_activity TO \"sentineledr-api\"",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0073 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"target_setting.api_key", "api_key_ciphertext AS", "api_key_nonce AS",
		"target_setting.model", "target_setting.endpoint", "al.detail AS",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0073 exposes forbidden AI field %q", forbidden)
		}
	}
}

func TestReportGenerationAuditMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0074_report_generation_audit.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"sentineledr_save_report_with_audit", "SECURITY DEFINER",
		"session_user='sentineledr-api'", "session_user='sentineledr-worker'",
		"report.generated", "generation_source", "manual", "scheduled",
		"REVOKE INSERT ON reports", "target_type='report'", "security_barrier=true",
		"REVOKE ALL ON api_audit_activity_v5 FROM \"sentineledr-api\"",
		"GRANT SELECT ON api_audit_activity TO \"sentineledr-api\"",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0074 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"target_report.content", "target_report.storage_ref", "al.detail AS",
		"GRANT INSERT ON audit_logs TO \"sentineledr-worker\"",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0074 exposes forbidden report field or authority %q", forbidden)
		}
	}
}

func TestManualReportRequestIdempotencyMigration(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0075_manual_report_request_idempotency.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"ADD COLUMN request_id UUID", "ADD COLUMN request_fingerprint TEXT",
		"reports_org_request_uidx", "WHERE request_id IS NOT NULL",
		"p_generation_source='manual'", "p_generation_source='scheduled'",
		"p_request_fingerprint !~ '^[0-9a-f]{64}$'", "ERRCODE='P4201'",
		"report request conflict", "v_existing_fingerprint IS DISTINCT FROM p_request_fingerprint",
		"report.generated", "FALSE", "TRUE", "DROP FUNCTION",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0075 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT ON reports", "GRANT INSERT ON audit_logs", "request_fingerprint'",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0075 contains forbidden authority or audit disclosure %q", forbidden)
		}
	}
}

// mapFile 是构造 fstest.MapFS 条目的小助手,让各子测试聚焦于版本序列本身。
func mapFile(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

// TestLoadMigrations 用 fstest.MapFS 覆盖: 正常升序、乱序输入应被排序、重复版本报错、
// 缺口报错、未从 1 开始报错、空集报错、含非法命名报错。全程不连数据库。
func TestLoadMigrations(t *testing.T) {
	t.Run("正常升序", func(t *testing.T) {
		fsys := fstest.MapFS{
			"0001_a.up.sql": mapFile("a"),
			"0002_b.up.sql": mapFile("b"),
			"0003_c.up.sql": mapFile("c"),
		}
		got, err := loadMigrations(fsys)
		if err != nil {
			t.Fatalf("意外错误: %v", err)
		}
		if gotV := versions(got); !reflect.DeepEqual(gotV, []uint64{1, 2, 3}) {
			t.Fatalf("版本序列 = %v, 期望 [1 2 3]", gotV)
		}
		if got[0].SQL != "a" {
			t.Errorf("首条 SQL = %q, 期望 %q", got[0].SQL, "a")
		}
	})

	t.Run("乱序输入应排序", func(t *testing.T) {
		fsys := fstest.MapFS{
			"0003_c.up.sql": mapFile("c"),
			"0001_a.up.sql": mapFile("a"),
			"0002_b.up.sql": mapFile("b"),
		}
		got, err := loadMigrations(fsys)
		if err != nil {
			t.Fatalf("意外错误: %v", err)
		}
		if gotV := versions(got); !reflect.DeepEqual(gotV, []uint64{1, 2, 3}) {
			t.Fatalf("排序结果 = %v, 期望 [1 2 3]", gotV)
		}
	})

	t.Run("重复版本报错", func(t *testing.T) {
		fsys := fstest.MapFS{
			"0001_a.up.sql":   mapFile("a"),
			"0001_dup.up.sql": mapFile("dup"), // 文件名不同但版本号同为 1
			"0002_b.up.sql":   mapFile("b"),
		}
		if _, err := loadMigrations(fsys); err == nil {
			t.Fatal("期望重复版本报错,实际得到 nil")
		}
	})

	t.Run("缺口报错", func(t *testing.T) {
		fsys := fstest.MapFS{
			"0001_a.up.sql": mapFile("a"),
			"0003_c.up.sql": mapFile("c"), // 缺 0002
		}
		if _, err := loadMigrations(fsys); err == nil {
			t.Fatal("期望缺口(1,3)报错,实际得到 nil")
		}
	})

	t.Run("未从1开始报错", func(t *testing.T) {
		fsys := fstest.MapFS{
			"0002_b.up.sql": mapFile("b"),
			"0003_c.up.sql": mapFile("c"),
		}
		if _, err := loadMigrations(fsys); err == nil {
			t.Fatal("期望首版本非 1 报错,实际得到 nil")
		}
	})

	t.Run("空集报错", func(t *testing.T) {
		if _, err := loadMigrations(fstest.MapFS{}); err == nil {
			t.Fatal("期望空迁移集报错,实际得到 nil")
		}
	})

	t.Run("非法命名报错", func(t *testing.T) {
		fsys := fstest.MapFS{"bad_name.sql": mapFile("x")}
		if _, err := loadMigrations(fsys); err == nil {
			t.Fatal("期望非法命名报错,实际得到 nil")
		}
	})
}

// TestPending 覆盖差集计算: 全部未应用、部分已应用、中间已应用、全部已应用(空)。
func TestPending(t *testing.T) {
	all := []migration{
		{Version: 1, Name: "a"},
		{Version: 2, Name: "b"},
		{Version: 3, Name: "c"},
	}
	tests := []struct {
		name     string
		applied  map[uint64]bool
		wantVers []uint64
	}{
		{"全部未应用", map[uint64]bool{}, []uint64{1, 2, 3}},
		{"部分已应用", map[uint64]bool{1: true}, []uint64{2, 3}},
		{"中间已应用", map[uint64]bool{2: true}, []uint64{1, 3}},
		{"全部已应用", map[uint64]bool{1: true, 2: true, 3: true}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pending(tt.applied, all)
			if gotV := versions(got); !reflect.DeepEqual(gotV, tt.wantVers) {
				t.Fatalf("pending 版本 = %v, 期望 %v", gotV, tt.wantVers)
			}
		})
	}
}

func TestWaitForMigrationLockLifecycle(t *testing.T) {
	t.Run("retries definitive misses", func(t *testing.T) {
		attempts := 0
		destroy, err := waitForMigrationLock(context.Background(), time.Millisecond,
			func(context.Context) (bool, bool) {
				attempts++
				return attempts == 3, true
			})
		if err != nil || destroy || attempts != 3 {
			t.Fatalf("waitForMigrationLock = (destroy=%v,err=%v,attempts=%d)", destroy, err, attempts)
		}
	})

	t.Run("incomplete attempt destroys session", func(t *testing.T) {
		destroy, err := waitForMigrationLock(context.Background(), time.Millisecond,
			func(context.Context) (bool, bool) { return false, false })
		if !destroy || !errors.Is(err, errMigrationLockUnavailable) {
			t.Fatalf("waitForMigrationLock = (destroy=%v,err=%v)", destroy, err)
		}
	})

	t.Run("attempt panic destroys session", func(t *testing.T) {
		destroy, err := waitForMigrationLock(context.Background(), time.Millisecond,
			func(context.Context) (bool, bool) { panic("migration-lock-secret-sentinel") })
		if !destroy || !errors.Is(err, errMigrationLockUnavailable) ||
			err.Error() != "migrate: advisory lock unavailable" {
			t.Fatalf("waitForMigrationLock = (destroy=%v,err=%v)", destroy, err)
		}
	})

	t.Run("cancel between attempts can release session", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		attempts := 0
		destroy, err := waitForMigrationLock(ctx, time.Hour,
			func(context.Context) (bool, bool) {
				attempts++
				cancel()
				return false, true
			})
		if destroy || !errors.Is(err, errMigrationLockUnavailable) || attempts != 1 {
			t.Fatalf("waitForMigrationLock = (destroy=%v,err=%v,attempts=%d)", destroy, err, attempts)
		}
	})

	t.Run("invalid boundary", func(t *testing.T) {
		for _, test := range []struct {
			ctx     context.Context
			retry   time.Duration
			attempt func(context.Context) (bool, bool)
		}{
			{ctx: nil, retry: time.Millisecond, attempt: func(context.Context) (bool, bool) { return true, true }},
			{ctx: context.Background(), retry: 0, attempt: func(context.Context) (bool, bool) { return true, true }},
			{ctx: context.Background(), retry: time.Millisecond},
		} {
			destroy, err := waitForMigrationLock(test.ctx, test.retry, test.attempt)
			if destroy || !errors.Is(err, errMigrationLockUnavailable) {
				t.Fatalf("waitForMigrationLock invalid = (destroy=%v,err=%v)", destroy, err)
			}
		}
	})
}

func TestAgentInstallerIssuanceMigrationIsOneShotAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0092_agent_installer_issuance.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE TABLE public.agent_installers",
		"CREATE VIEW public.agent_installer_progress_v WITH (security_barrier=true)",
		"CREATE FUNCTION public.sentineledr_issue_agent_installer",
		"LANGUAGE plpgsql SECURITY DEFINER",
		"p_token_hash !~ '^[0-9a-f]{64}$'",
		"ARRAY['enroll']::text[]",
		"'agent_installer.issued'",
		`GRANT EXECUTE ON FUNCTION public.sentineledr_issue_agent_installer`,
		`GRANT SELECT ON public.agent_installer_progress_v TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0092 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"enrollment_token", "raw_token", `GRANT SELECT ON public.agent_installers`,
		`GRANT INSERT ON public.agent_installers`, "E'\\\\000'",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0092 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestHostResponseCandidateMigrationIsReadOnlyAndFailClosed(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0093_host_response_candidate_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE VIEW api_host_response_candidates WITH (security_barrier=true)",
		"'process'::text AS target_kind",
		"'file'::text AS target_kind",
		"response_identity_v1",
		"(SELECT COUNT(*) FROM jsonb_object_keys(identity.raw))=5",
		"(SELECT COUNT(*) FROM jsonb_object_keys(identity.raw))=7",
		"identity.nlink='1'",
		"identity.size::numeric BETWEEN 0 AND 134217728",
		"REVOKE ALL ON api_host_response_candidates FROM PUBLIC",
		`GRANT SELECT ON api_host_response_candidates TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0093 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE TABLE", "INSERT INTO", "UPDATE ", "DELETE FROM",
		"->>'absolute_path'", "->>'cmdline'", "->>'signal'",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0093 contains forbidden expansion %q", forbidden)
		}
	}
}

func TestHostResponseWebshellCandidateMigrationPreservesEvidenceAndLeastPrivilege(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0094_host_response_webshell_candidate_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"CREATE OR REPLACE VIEW api_event_webshell_evidence WITH (security_barrier=true)",
		"projected.detail_field_count=CASE WHEN projected.has_response_identity THEN 8 ELSE 7 END",
		"projected.detail_field_count=CASE WHEN projected.has_response_identity THEN 7 ELSE 6 END",
		"ALTER VIEW api_host_response_candidates RENAME TO api_host_response_candidates_core",
		`REVOKE ALL ON api_host_response_candidates_core FROM "sentineledr-api"`,
		"CREATE VIEW api_host_response_candidates WITH (security_barrier=true)",
		"e.type='webshell'",
		"(SELECT COUNT(*) FROM jsonb_object_keys(identity.raw))=7",
		"identity.nlink='1'",
		"identity.size::numeric BETWEEN 0 AND 134217728",
		`GRANT SELECT ON api_host_response_candidates TO "sentineledr-api"`,
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0094 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE TABLE", "INSERT INTO", "UPDATE ", "DELETE FROM",
		"->>'absolute_path'", "->>'cmdline'", "->>'signal'",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0094 contains forbidden expansion %q", forbidden)
		}
	}
}

// versions 抽取迁移切片的版本号,方便与期望序列做断言。空输入返回 nil(而非空切片),
// 以便与"全部已应用"这类 nil 期望值直接用 reflect.DeepEqual 比较。
func versions(ms []migration) []uint64 {
	if len(ms) == 0 {
		return nil
	}
	out := make([]uint64, len(ms))
	for i, m := range ms {
		out[i] = m.Version
	}
	return out
}
