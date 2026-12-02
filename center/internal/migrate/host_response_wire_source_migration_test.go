package migrate

import (
	"strings"
	"testing"
)

func TestHostResponseWireSourceMigrationAddsStableUUIDWithoutAuthority(t *testing.T) {
	raw, err := migrationsFS.ReadFile("sql/0096_host_response_wire_source.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	for _, fragment := range []string{
		"ADD COLUMN wire_source_id UUID NOT NULL DEFAULT gen_random_uuid()",
		"ADD CONSTRAINT ux_host_response_wire_source UNIQUE (wire_source_id)",
		"REVOKE ALL ON TABLE public.host_response_jobs FROM PUBLIC",
	} {
		if !strings.Contains(sql, fragment) {
			t.Fatalf("migration missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"agent_commands",
	} {
		if strings.Contains(sql, fragment) {
			t.Fatalf("migration contains forbidden authority %q", fragment)
		}
	}
}
