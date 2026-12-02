package migrate

import (
	"strings"
	"testing"
)

func TestHostResponseRestoreMigrationsKeepSourceAndAuthorityNarrow(t *testing.T) {
	actionRaw, err := migrationsFS.ReadFile("sql/0099_host_response_restore_action.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(actionRaw), "ALTER TYPE public.host_response_action ADD VALUE 'restore_file'") {
		t.Fatal("restore enum value must commit in its own migration")
	}
	raw, err := migrationsFS.ReadFile("sql/0100_host_response_restore_jobs.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, fragment := range []string{
		"ADD COLUMN quarantine_request_id UUID",
		"FOREIGN KEY (quarantine_request_id,org_id)",
		"CREATE UNIQUE INDEX ux_host_response_restore_source",
		"CREATE FUNCTION public.sentineledr_prepare_host_restore",
		"q.action='quarantine_file' AND q.status='succeeded'",
		"'restore_file','file',v_source.root_id,v_source.id,false",
		"GRANT EXECUTE ON FUNCTION public.sentineledr_prepare_host_restore(UUID,UUID,UUID,UUID,INTEGER)",
		"REVOKE ALL ON TABLE public.host_response_jobs",
		"source_request_id UUID",
		"restore_request_id UUID",
		"SET search_path = pg_catalog, pg_temp",
	} {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("restore migration missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		"GRANT SELECT ON public.host_response_jobs",
		"p_relative_path",
		"p_file_sha256",
		"p_root_id",
	} {
		if strings.Contains(sql, fragment) {
			t.Fatalf("restore migration exposes forbidden input or authority %q", fragment)
		}
	}
}
