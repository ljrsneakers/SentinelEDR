package migrate

import (
	"strings"
	"testing"
)

func TestHostResponseTransitionAuditMigrationCoversDeliveryAndExpiryOnly(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0097_host_response_transition_audit.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, fragment := range []string{
		"CREATE FUNCTION public.sentineledr_audit_host_response_transition()",
		"AFTER UPDATE OF status ON public.host_response_jobs",
		"NEW.status IN ('delivered','expired')",
		"'host_response.'||NEW.status::text",
		"REVOKE ALL ON FUNCTION public.sentineledr_audit_host_response_transition() FROM PUBLIC",
	} {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("migration missing %q", fragment)
		}
	}
	for _, fragment := range []string{"absolute_path", "pid", "file_sha256", "detail_text", "GRANT EXECUTE"} {
		if strings.Contains(sql, fragment) {
			t.Fatalf("migration contains forbidden audit field or authority %q", fragment)
		}
	}
}
