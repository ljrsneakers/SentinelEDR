package migrate

import (
	"strings"
	"testing"
)

func TestHostResponseMigrationKeepsSplitFunctionAuthority(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0095_host_response_jobs.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	required := []string{
		"CREATE TABLE public.host_response_jobs",
		"CREATE UNIQUE INDEX ux_host_response_agent_active",
		"CREATE FUNCTION public.sentineledr_prepare_host_response",
		"CREATE FUNCTION public.sentineledr_approve_host_response",
		"CREATE FUNCTION public.sentineledr_claim_host_response",
		"CREATE FUNCTION public.sentineledr_ack_host_response",
		"REVOKE ALL ON TABLE public.host_response_jobs FROM PUBLIC",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_prepare_host_response",
		"TO \"sentineledr-api\"",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_claim_host_response(UUID)",
		"TO \"sentineledr-ingest\"",
		"SET search_path = pg_catalog, pg_temp",
	}
	for _, fragment := range required {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("migration missing %q", fragment)
		}
	}
	forbidden := []string{
		"GRANT SELECT ON public.host_response_jobs",
		"GRANT INSERT ON public.host_response_jobs",
		"GRANT UPDATE ON public.host_response_jobs",
		"TO \"sentineledr-worker\"",
		"INSERT INTO public.agent_commands",
		"target_ip",
		"reason",
		"shell",
	}
	for _, fragment := range forbidden {
		if strings.Contains(sql, fragment) {
			t.Fatalf("migration contains forbidden authority or field %q", fragment)
		}
	}
}
