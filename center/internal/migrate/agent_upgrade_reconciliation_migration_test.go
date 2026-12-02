package migrate

import (
	"strings"
	"testing"
)

func TestAgentUpgradeReconciliationMigrationsKeepFencesAndNarrowAuthority(t *testing.T) {
	schemaRaw, err := migrationsFS.ReadFile("sql/0102_agent_upgrade_reconciliation_schema.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	protocolRaw, err := migrationsFS.ReadFile("sql/0103_agent_upgrade_reconciliation_protocol.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	schema, protocol := string(schemaRaw), string(protocolRaw)
	for _, required := range []string{
		"reconcile_required", "execution_unknown", "cancelled_before_switch",
		"claim_epoch BIGINT NOT NULL DEFAULT 0", "reconcile_required_at TIMESTAMPTZ",
		"agent_upgrade_reconciliation_observations", "state_from_version",
		"UNIQUE(job_id,claim_epoch,evidence_sha256)",
	} {
		if !strings.Contains(schema, required) {
			t.Fatalf("migration 0102 missing %q", required)
		}
	}
	for _, required := range []string{
		"pg_advisory_xact_lock(hashtextextended(p_agent_id::text,329))",
		"sentineledr_mark_agent_upgrade_reconcile_required",
		"sentineledr_record_agent_upgrade_observation",
		"sentineledr_finalize_agent_upgrade_reconciliation",
		"v_job.claim_epoch<>p_claim_epoch", "r.sha256=p_release_sha256",
		"c.sha256=p_config_sha256", "p_state_claim_epoch=p_claim_epoch",
		"p_state_from_version=v_job.from_version",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_mark_agent_upgrade_reconcile_required",
		"TO \"sentineledr-api\"", "TO \"sentineledr-ingest\"",
	} {
		if !strings.Contains(protocol, required) {
			t.Fatalf("migration 0103 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT UPDATE", "GRANT DELETE", "GRANT INSERT ON agent_upgrade_reconciliation_observations",
		"TO \"sentineledr-worker\"", "http://", "https://", "private_key",
		"command_output", "error_detail", "absolute_path",
	} {
		if strings.Contains(schema+protocol, forbidden) {
			t.Fatalf("reconciliation migration contains forbidden expansion %q", forbidden)
		}
	}
}
