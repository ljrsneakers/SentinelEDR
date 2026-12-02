package migrate

import (
	"strings"
	"testing"
)

func TestHostResponseManagementMigrationRequiresExactHostnameAndNarrowReads(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0098_host_response_management_read.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, fragment := range []string{
		"REVOKE ALL ON public.api_host_response_candidates FROM \"sentineledr-api\"",
		"CREATE FUNCTION public.sentineledr_get_host_response_candidate",
		"CREATE FUNCTION public.sentineledr_get_host_response(",
		"DROP FUNCTION public.sentineledr_approve_host_response(UUID,UUID,UUID)",
		"p_confirm_hostname TEXT",
		"FOR UPDATE OF j,s",
		"v_hostname<>p_confirm_hostname",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_approve_host_response(UUID,UUID,UUID,TEXT)",
		"SET search_path = pg_catalog, pg_temp",
	} {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("migration missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		"GRANT SELECT ON public.api_host_response_candidates",
		"RETURNS SETOF public.host_response_jobs",
		"relative_path TEXT",
		"pid TEXT",
		"file_sha256 TEXT",
	} {
		if strings.Contains(sql, fragment) {
			t.Fatalf("migration exposes forbidden management field or authority %q", fragment)
		}
	}
}
