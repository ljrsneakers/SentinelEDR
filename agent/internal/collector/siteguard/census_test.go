package siteguard

// census_test.go covers the M3.7b enrichment of the one-shot inventory finding:
// beyond the human-facing domain list, inventoryFinding must carry the full
// structured site census under Data["site_records"] (domain / doc_root / source,
// plus system_user / php_version when known) and that census must survive the
// Finding -> Event shaping in event() so the center can ingest it. Only isolation-
// relevant, non-secret fields may travel.
//
// Helpers are prefixed "cen" and functions TestCollector_Census* so this file
// never collides at package scope with the sibling test files (own*/vhp*/dis*/
// aud*) or the owner file's sg* helpers.

import (
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// cenRecords extracts the structured census slice from a Data bag, failing the
// test if it is missing or the wrong shape.
func cenRecords(t *testing.T, data map[string]any) []map[string]any {
	t.Helper()
	raw, ok := data["site_records"]
	if !ok {
		t.Fatalf("Data has no site_records key (%+v)", data)
	}
	recs, ok := raw.([]map[string]any)
	if !ok {
		t.Fatalf("site_records = %T, want []map[string]any", raw)
	}
	return recs
}

// cenFindByRoot returns the census record whose doc_root equals root, or nil.
func cenFindByRoot(recs []map[string]any, root string) map[string]any {
	for _, r := range recs {
		if dr, _ := r["doc_root"].(string); dr == root {
			return r
		}
	}
	return nil
}

// TestCollector_CensusRecordsShape asserts inventoryFinding emits one census
// record per site with the isolation-relevant fields, that optional fields are
// present only when known, and that the legacy site_count/sites telemetry is
// preserved for backward compatibility.
func TestCollector_CensusRecordsShape(t *testing.T) {
	c := New(Config{}, nil)

	sites := []Site{
		// Fully-populated site: owner + php version known.
		{Domain: "a.com", DocRoot: "/www/wwwroot/a.com", SystemUser: "www", PHPVersion: "8.1", Source: "nginx"},
		// Ownership unresolved and no php: system_user/php_version must be OMITTED,
		// not emitted empty. Domain intentionally blank to prove the raw value is
		// carried (the center defaults it to doc_root, the agent does not).
		{Domain: "", DocRoot: "/www/wwwroot/b.com", Source: "root"},
	}

	f := c.inventoryFinding(sites)

	if f.Category != catInventory {
		t.Fatalf("inventory category = %q, want %q", f.Category, catInventory)
	}
	if f.Severity != model.SevInfo {
		t.Fatalf("inventory severity = %v, want Info", f.Severity)
	}

	// Legacy telemetry preserved.
	if got, _ := f.Data["site_count"].(int); got != 2 {
		t.Errorf("site_count = %v, want 2", f.Data["site_count"])
	}
	if _, ok := f.Data["sites"].([]string); !ok {
		t.Errorf("sites should remain a []string, got %T", f.Data["sites"])
	}

	recs := cenRecords(t, f.Data)
	if len(recs) != 2 {
		t.Fatalf("census records = %d, want 2", len(recs))
	}

	// Site A: every field present and exact.
	a := cenFindByRoot(recs, "/www/wwwroot/a.com")
	if a == nil {
		t.Fatalf("no census record for a.com (%+v)", recs)
	}
	for k, want := range map[string]string{
		"domain":      "a.com",
		"doc_root":    "/www/wwwroot/a.com",
		"source":      "nginx",
		"system_user": "www",
		"php_version": "8.1",
	} {
		if got, _ := a[k].(string); got != want {
			t.Errorf("a.com record[%q] = %q, want %q", k, got, want)
		}
	}

	// Site B: mandatory fields present (raw empty domain carried), optional fields
	// omitted entirely rather than emitted as "".
	b := cenFindByRoot(recs, "/www/wwwroot/b.com")
	if b == nil {
		t.Fatalf("no census record for b.com (%+v)", recs)
	}
	if got, _ := b["domain"].(string); got != "" {
		t.Errorf("b.com raw domain = %q, want empty", got)
	}
	if got, _ := b["source"].(string); got != "root" {
		t.Errorf("b.com source = %q, want root", got)
	}
	if _, present := b["system_user"]; present {
		t.Errorf("b.com should omit system_user when owner is unresolved (%+v)", b)
	}
	if _, present := b["php_version"]; present {
		t.Errorf("b.com should omit php_version when unknown (%+v)", b)
	}

	// No secret-bearing fields must ever leak into the census.
	for _, r := range recs {
		for _, banned := range []string{"password", "passwd", "hash", "secret", "token", "uid"} {
			if _, present := r[banned]; present {
				t.Errorf("census record leaks forbidden field %q: %+v", banned, r)
			}
		}
	}
}

// TestCollector_CensusSurvivesEventShaping asserts the structured census is
// carried through event() into Event.Data unchanged, so the center actually
// receives it. event() merges Finding.Data without clobbering, so site_records,
// site_count and sites must all appear on the emitted inventory event, which is
// itself an EventVuln carrying category=="inventory".
func TestCollector_CensusSurvivesEventShaping(t *testing.T) {
	c := New(Config{}, nil)

	sites := []Site{
		{Domain: "a.com", DocRoot: "/www/wwwroot/a.com", SystemUser: "www", Source: "nginx"},
	}

	e := c.event(c.inventoryFinding(sites))

	if e.Type != model.EventVuln {
		t.Errorf("inventory event type = %s, want %s", e.Type, model.EventVuln)
	}
	if cat, _ := e.Data["category"].(string); cat != catInventory {
		t.Errorf("event category = %q, want %q", cat, catInventory)
	}

	recs := cenRecords(t, e.Data)
	if len(recs) != 1 {
		t.Fatalf("event census records = %d, want 1", len(recs))
	}
	if dr, _ := recs[0]["doc_root"].(string); dr != "/www/wwwroot/a.com" {
		t.Errorf("event census doc_root = %q, want /www/wwwroot/a.com", dr)
	}
	if got, _ := e.Data["site_count"].(int); got != 1 {
		t.Errorf("event site_count = %v, want 1", e.Data["site_count"])
	}
}
