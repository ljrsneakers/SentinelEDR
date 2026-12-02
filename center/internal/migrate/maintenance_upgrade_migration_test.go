package migrate

import (
	"strings"
	"testing"
)

func TestMaintenanceUpgradeMigrationKeepsFixedTargetAndNarrowAuthority(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0101_agent_maintenance_upgrades.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, required := range []string{
		"tool='quarantinekeyctl'",
		"sentineledr_guard_agent_control_job_insert",
		"pg_advisory_xact_lock(hashtextextended(NEW.agent_id::text,329))",
		"execution_unknown",
		"sentineledr_claim_agent_maintenance_upgrade",
		"sentineledr_ack_agent_maintenance_upgrade",
		"(p_status='staged' AND v_job.status='delivered')",
		"(p_status='activated' AND v_job.status='staged')",
		"(p_status='succeeded' AND v_job.status='activated')",
		"REVOKE ALL ON FUNCTION public.sentineledr_claim_agent_maintenance_upgrade",
		"REVOKE ALL ON FUNCTION public.sentineledr_ack_agent_maintenance_upgrade",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_claim_agent_maintenance_upgrade",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_ack_agent_maintenance_upgrade",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("migration 0101 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT UPDATE",
		"GRANT DELETE",
		"http://",
		"https://",
		"shell",
		"command_output",
		"error_detail",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatalf("migration 0101 contains forbidden expansion %q", forbidden)
		}
	}
}
