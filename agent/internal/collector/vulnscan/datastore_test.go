package vulnscan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// dsIndexByID indexes findings by their rule ID for convenient lookup. It also
// asserts the invariants every datastore finding must satisfy.
func dsIndexByID(t *testing.T, findings []Finding) map[string]Finding {
	t.Helper()
	byID := make(map[string]Finding, len(findings))
	for _, f := range findings {
		if f.Category != "datastore" {
			t.Errorf("finding %q has Category %q, want \"datastore\"", f.ID, f.Category)
		}
		if f.Title == "" {
			t.Errorf("finding %q has empty Title", f.ID)
		}
		if f.Target == "" {
			t.Errorf("finding %q has empty Target", f.ID)
		}
		byID[f.ID] = f
	}
	return byID
}

// dsWriteConf writes content to root/rel, creating parent directories.
func dsWriteConf(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir %q: %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %q: %v", p, err)
	}
}

const dsRedisRel = "etc/redis/redis.conf"
const dsMySQLRel = "etc/mysql/my.cnf"

func TestDatastore_RedisExposedNoAuth(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel, "bind 0.0.0.0\nprotected-mode yes\n")

	byID := dsIndexByID(t, checkDatastores(root))

	f, ok := byID["redis_no_auth_exposed"]
	if !ok {
		t.Fatalf("expected redis_no_auth_exposed, got findings: %v", byID)
	}
	if f.Severity != model.SevCritical {
		t.Errorf("redis_no_auth_exposed severity = %q, want %q", f.Severity, model.SevCritical)
	}
}

func TestDatastore_RedisHardened(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel,
		"requirepass S0meStr0ngPass!\nbind 127.0.0.1 -::1\nprotected-mode yes\n")

	findings := checkDatastores(root)
	dsIndexByID(t, findings) // still assert invariants on whatever comes back
	if len(findings) != 0 {
		t.Fatalf("hardened redis should yield no findings, got %d: %v", len(findings), findings)
	}
}

func TestDatastore_RedisProtectedModeOff(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel,
		"requirepass S0meStr0ngPass!\nbind 127.0.0.1\nprotected-mode no\n")

	byID := dsIndexByID(t, checkDatastores(root))

	f, ok := byID["redis_protected_mode_off"]
	if !ok {
		t.Fatalf("expected redis_protected_mode_off, got findings: %v", byID)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("redis_protected_mode_off severity = %q, want %q", f.Severity, model.SevHigh)
	}
	if _, bad := byID["redis_no_auth_exposed"]; bad {
		t.Errorf("redis_no_auth_exposed must not fire when requirepass is set")
	}
}

func TestDatastore_RedisNoAuthLocal(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel, "bind 127.0.0.1\nprotected-mode yes\n")

	byID := dsIndexByID(t, checkDatastores(root))

	f, ok := byID["redis_no_auth_local"]
	if !ok {
		t.Fatalf("expected redis_no_auth_local, got findings: %v", byID)
	}
	if f.Severity != model.SevMedium {
		t.Errorf("redis_no_auth_local severity = %q, want %q", f.Severity, model.SevMedium)
	}
	if _, bad := byID["redis_no_auth_exposed"]; bad {
		t.Errorf("loopback-only redis must not be reported as exposed")
	}
}

func TestDatastore_RedisWeakPassword(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel,
		"requirepass foobared\nbind 127.0.0.1\nprotected-mode yes\n")

	byID := dsIndexByID(t, checkDatastores(root))

	f, ok := byID["redis_weak_password"]
	if !ok {
		t.Fatalf("expected redis_weak_password, got findings: %v", byID)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("redis_weak_password severity = %q, want %q", f.Severity, model.SevHigh)
	}
	if strings.Contains(f.Evidence, "foobared") {
		t.Errorf("evidence must not echo the password, got %q", f.Evidence)
	}
}

func TestDatastore_RedisMissingBind(t *testing.T) {
	root := t.TempDir()
	// No bind directive at all => treated as exposed; no requirepass.
	dsWriteConf(t, root, dsRedisRel, "protected-mode yes\n# no bind here\n")

	byID := dsIndexByID(t, checkDatastores(root))

	if _, ok := byID["redis_no_auth_exposed"]; !ok {
		t.Fatalf("absent bind + no auth must fire redis_no_auth_exposed, got: %v", byID)
	}
}

func TestDatastore_MySQLSkipGrantTables(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel, "[mysqld]\nskip-grant-tables\n")

	byID := dsIndexByID(t, checkDatastores(root))

	f, ok := byID["mysql_skip_grant_tables"]
	if !ok {
		t.Fatalf("expected mysql_skip_grant_tables, got findings: %v", byID)
	}
	if f.Severity != model.SevCritical {
		t.Errorf("mysql_skip_grant_tables severity = %q, want %q", f.Severity, model.SevCritical)
	}
}

func TestDatastore_MySQLBindAll(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel, "[mysqld]\nbind-address = 0.0.0.0\n")

	byID := dsIndexByID(t, checkDatastores(root))

	f, ok := byID["mysql_bind_all"]
	if !ok {
		t.Fatalf("expected mysql_bind_all, got findings: %v", byID)
	}
	if f.Severity != model.SevMedium {
		t.Errorf("mysql_bind_all severity = %q, want %q", f.Severity, model.SevMedium)
	}
}

func TestDatastore_NoConfig(t *testing.T) {
	root := t.TempDir()
	if findings := checkDatastores(root); findings != nil {
		t.Fatalf("empty root should yield nil, got %v", findings)
	}
}

func TestDatastore_MySQLUnderscoreOptionNames(t *testing.T) {
	// mysqld treats '_' and '-' as interchangeable in option names, so the
	// underscore spellings must trigger the same rules as the dash spellings.
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel,
		"[mysqld]\nskip_grant_tables\nbind_address = 0.0.0.0\nlocal_infile = 1\n")

	byID := dsIndexByID(t, checkDatastores(root))
	for _, id := range []string{"mysql_skip_grant_tables", "mysql_bind_all", "mysql_local_infile"} {
		if _, ok := byID[id]; !ok {
			t.Errorf("underscore option form should trigger %s, got: %v", id, byID)
		}
	}
}

func TestDatastore_MySQLLocalInfileBareFlag(t *testing.T) {
	// A value-less `local-infile` line is a valid my.cnf option-file form: mysqld
	// reads it as --local-infile and enables the boolean sysvar, identical to
	// `local-infile=1`. The parser routes the no-'=' line to conf.flags, so M3
	// must read the flag map (like M1's skip-grant-tables) or it misses a genuinely
	// enabled LOAD DATA LOCAL vector.
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel, "[mysqld]\nlocal-infile\n")
	if _, ok := dsIndexByID(t, checkDatastores(root))["mysql_local_infile"]; !ok {
		t.Fatalf("bare `local-infile` flag should fire mysql_local_infile")
	}

	// The underscore bare spelling must behave identically (key canonicalization).
	root2 := t.TempDir()
	dsWriteConf(t, root2, dsMySQLRel, "[mysqld]\nlocal_infile\n")
	if _, ok := dsIndexByID(t, checkDatastores(root2))["mysql_local_infile"]; !ok {
		t.Fatalf("bare `local_infile` flag should fire mysql_local_infile")
	}

	// A config that never mentions local-infile must stay silent (no spurious flag).
	root3 := t.TempDir()
	dsWriteConf(t, root3, dsMySQLRel, "[mysqld]\nbind-address = 127.0.0.1\n")
	if _, ok := dsIndexByID(t, checkDatastores(root3))["mysql_local_infile"]; ok {
		t.Fatalf("absent local-infile must not fire mysql_local_infile")
	}
}

func TestDatastore_MySQLInlineComment(t *testing.T) {
	// mysqld strips an unquoted end-of-line '#' comment before reading the value,
	// so a trailing comment must not hide an exposed bind-address...
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel, "[mysqld]\nbind-address = 0.0.0.0 # public listener\n")
	if _, ok := dsIndexByID(t, checkDatastores(root))["mysql_bind_all"]; !ok {
		t.Fatalf("inline-commented bind-address = 0.0.0.0 should still fire mysql_bind_all")
	}

	// ...and a genuinely loopback bind with a trailing comment must stay silent.
	root2 := t.TempDir()
	dsWriteConf(t, root2, dsMySQLRel, "[mysqld]\nbind-address = 127.0.0.1 # localhost only\n")
	if _, ok := dsIndexByID(t, checkDatastores(root2))["mysql_bind_all"]; ok {
		t.Fatalf("loopback bind-address must not fire mysql_bind_all even with a comment")
	}
}

func TestDatastore_MySQLIncludedirStub(t *testing.T) {
	// Debian/Ubuntu ship /etc/mysql/my.cnf as an !includedir stub; the real
	// [mysqld] settings live in mysql.conf.d. The scanner must follow the
	// includedir to see them, else the exposed bind is missed entirely.
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel, "# managed stub\n!includedir /etc/mysql/mysql.conf.d/\n")
	dsWriteConf(t, root, "etc/mysql/mysql.conf.d/mysqld.cnf", "[mysqld]\nbind-address = 0.0.0.0\n")

	byID := dsIndexByID(t, checkDatastores(root))
	f, ok := byID["mysql_bind_all"]
	if !ok {
		t.Fatalf("bind-address in an !includedir drop-in should fire mysql_bind_all, got: %v", byID)
	}
	// Target stays anchored at the base my.cnf entry point.
	if !strings.HasSuffix(filepath.ToSlash(f.Target), "etc/mysql/my.cnf") {
		t.Errorf("Target = %q, want it anchored at the base my.cnf", f.Target)
	}
}

func TestDatastore_MySQLParseCanonical(t *testing.T) {
	// Direct unit check of the parser: dsParseMySQL canonicalizes '_' to '-' in
	// option names and strips an unquoted end-of-line '#' comment from the value,
	// both matching mysqld's own option-file handling.
	conf := dsParseMySQL("[mysqld]\nbind_address = 0.0.0.0 # note\nskip_grant_tables\n")

	if got := conf.values["bind-address"]; got != "0.0.0.0" {
		t.Errorf("bind-address value = %q, want \"0.0.0.0\" (canonicalized key, comment stripped)", got)
	}
	if !conf.flags["skip-grant-tables"] {
		t.Errorf("skip_grant_tables flag should canonicalize to skip-grant-tables")
	}
}

func TestDatastore_RedisExposedRoutableBind(t *testing.T) {
	// A no-auth redis bound to a routable/LAN address is network-reachable, so it
	// is a critical exposure — not the "loopback only" medium a whitespace-blind
	// check would emit.
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel, "bind 45.9.148.99\nprotected-mode yes\n")

	byID := dsIndexByID(t, checkDatastores(root))
	f, ok := byID["redis_no_auth_exposed"]
	if !ok {
		t.Fatalf("routable bind + no auth must fire redis_no_auth_exposed, got: %v", byID)
	}
	if f.Severity != model.SevCritical {
		t.Errorf("severity = %q, want %q", f.Severity, model.SevCritical)
	}
	if _, bad := byID["redis_no_auth_local"]; bad {
		t.Errorf("a routable bind must not be mislabeled loopback-only")
	}
}

func TestDatastore_RedisLoopbackBindStaysLocal(t *testing.T) {
	// The default `bind 127.0.0.1 -::1` (loopback plus the optional-bind marker)
	// must NOT be treated as exposed: a no-auth server there stays the loopback
	// medium, not the critical exposure. Guards the new bind check against a
	// false positive on the stock default.
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel, "bind 127.0.0.1 -::1\nprotected-mode yes\n")

	byID := dsIndexByID(t, checkDatastores(root))
	if _, bad := byID["redis_no_auth_exposed"]; bad {
		t.Fatalf("loopback default bind must not fire redis_no_auth_exposed")
	}
	if _, ok := byID["redis_no_auth_local"]; !ok {
		t.Fatalf("loopback default bind + no auth should fire redis_no_auth_local, got: %v", byID)
	}
}

// TestRedisBindExposedWildcardForms exercises dsRedisBindExposed directly across
// every documented all-interfaces spelling. redis' own config recognises two
// wildcards — `*` (all IPv4) and `::*` (all IPv6) — and each may carry the
// leading '-' optional-bind marker, as in the shipped default `bind * -::*`.
// Before the fix the '-' was stripped only inside the ParseIP branch, so `-*`,
// `::*` and `-::*` slipped past the `tok == "*"` check and were mis-scored as NOT
// exposed. Loopback forms (with or without the marker) and malformed tokens must
// stay non-exposed so a stock host is never mislabeled and a garbage line can
// never manufacture a critical finding.
func TestRedisBindExposedWildcardForms(t *testing.T) {
	cases := []struct {
		tok  string
		want bool
	}{
		{"*", true},            // all-IPv4 wildcard
		{"::*", true},          // all-IPv6 wildcard (was a false negative)
		{"-*", true},           // optional all-IPv4 wildcard (was a false negative)
		{"-::*", true},         // optional all-IPv6 wildcard, the default's IPv6 half
		{"0.0.0.0", true},      // explicit all-IPv4 address
		{"::", true},           // explicit all-IPv6 address
		{"45.9.148.99", true},  // routable public address
		{"192.168.1.10", true}, // LAN address
		{"127.0.0.1", false},   // IPv4 loopback
		{"127.0.0.5", false},   // anywhere in 127.0.0.0/8 is loopback
		{"::1", false},         // IPv6 loopback
		{"-::1", false},        // optional IPv6 loopback, the default's second token
		{"-127.0.0.1", false},  // optional IPv4 loopback
		{"nonsense", false},    // malformed token stays conservatively non-exposed
		{"", false},            // empty token
		{"-", false},           // bare optional-bind marker
	}
	for _, c := range cases {
		if got := dsRedisBindExposed(c.tok); got != c.want {
			t.Errorf("dsRedisBindExposed(%q) = %v, want %v", c.tok, got, c.want)
		}
	}
}

// TestDatastore_RedisIPv6WildcardExposed proves the end-to-end effect of the
// wildcard fix: a no-auth redis whose sole bind token is the all-IPv6 wildcard
// `::*` is network-reachable and must be the critical redis_no_auth_exposed — not
// the loopback-only medium it was mis-scored as when `::*` evaded the bind check.
func TestDatastore_RedisIPv6WildcardExposed(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel, "bind ::*\nprotected-mode yes\n")

	byID := dsIndexByID(t, checkDatastores(root))
	f, ok := byID["redis_no_auth_exposed"]
	if !ok {
		t.Fatalf("all-IPv6 wildcard bind + no auth must fire redis_no_auth_exposed, got: %v", byID)
	}
	if f.Severity != model.SevCritical {
		t.Errorf("severity = %q, want %q", f.Severity, model.SevCritical)
	}
	if _, bad := byID["redis_no_auth_local"]; bad {
		t.Errorf("an all-interfaces IPv6 bind must not be mislabeled loopback-only")
	}
}

func TestDatastore_RedisSingleQuotedWeakPassword(t *testing.T) {
	// redis-server strips single quotes too, so a single-quoted weak password is
	// just as weak as an unquoted one — and must be detected without echoing it.
	root := t.TempDir()
	dsWriteConf(t, root, dsRedisRel,
		"requirepass 'foobared'\nbind 127.0.0.1\nprotected-mode yes\n")

	byID := dsIndexByID(t, checkDatastores(root))
	f, ok := byID["redis_weak_password"]
	if !ok {
		t.Fatalf("single-quoted weak password should fire redis_weak_password, got: %v", byID)
	}
	if strings.Contains(f.Evidence, "foobared") {
		t.Errorf("evidence must not echo the password, got %q", f.Evidence)
	}
}

// TestMySQLIncludeAccumulationBounded proves the include builder never grows its
// path list past the read budget, even when a single !includedir directory holds
// far more .cnf files than dsLoadMySQL will ever read. Before the cap moved into
// the builder, the whole directory (here 306 names) was accumulated first and
// only trimmed in the read loop — a crafted my.cnf could balloon that slice to
// gigabytes. The builder now stops at the budget and reports the scan incomplete.
func TestMySQLIncludeAccumulationBounded(t *testing.T) {
	root := t.TempDir()
	const total = dsMySQLMaxIncludeFiles + 50
	for i := 0; i < total; i++ {
		dsWriteConf(t, root, fmt.Sprintf("etc/mysql/big.d/z%04d.cnf", i), "[mysqld]\n")
	}
	files, complete := dsMySQLIncludeFilesComplete(root, "!includedir /etc/mysql/big.d/\n")
	if len(files) != dsMySQLMaxIncludeFiles {
		t.Fatalf("accumulated %d include files, want the builder capped at %d", len(files), dsMySQLMaxIncludeFiles)
	}
	if complete {
		t.Errorf("truncating enumeration at the include budget must mark the scan incomplete")
	}
}

// TestMySQLIncludePackedDirectivesBounded models the finding's own trigger: a
// my.cnf packed with many !includedir lines. Even across hundreds of distinct
// directories the accumulated list stays within the budget, so the per-tick
// memory footprint cannot be amplified by directive count.
func TestMySQLIncludePackedDirectivesBounded(t *testing.T) {
	root := t.TempDir()
	var b strings.Builder
	const dirs = dsMySQLMaxIncludeFiles + 40
	for i := 0; i < dirs; i++ {
		dsWriteConf(t, root, fmt.Sprintf("etc/mysql/d%04d/one.cnf", i), "[mysqld]\n")
		fmt.Fprintf(&b, "!includedir /etc/mysql/d%04d/\n", i)
	}
	files, complete := dsMySQLIncludeFilesComplete(root, b.String())
	if len(files) > dsMySQLMaxIncludeFiles {
		t.Fatalf("accumulated %d include files from packed directives, want <= %d", len(files), dsMySQLMaxIncludeFiles)
	}
	if complete {
		t.Errorf("packed directives exceeding the budget must mark the scan incomplete")
	}
}

// TestMySQLIncludedirRepeatDeduplicated proves a directory named by a repeated
// !includedir directive is scanned exactly once: the resulting path list holds
// each drop-in a single time rather than once per repeat. This bounds both the
// path list and the directory-read syscalls a crafted my.cnf can provoke.
func TestMySQLIncludedirRepeatDeduplicated(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"a.cnf", "b.cnf", "c.cnf"} {
		dsWriteConf(t, root, "etc/mysql/conf.d/"+n, "[mysqld]\n")
	}
	line := "!includedir /etc/mysql/conf.d/\n"
	files, complete := dsMySQLIncludeFilesComplete(root, strings.Repeat(line, 8))
	if len(files) != 3 {
		t.Fatalf("repeated !includedir accumulated %d files, want 3 (dir read once)", len(files))
	}
	if !complete {
		t.Errorf("a small deduplicated includedir must stay complete, got incomplete")
	}
}

// TestMySQLIncludeNormalLayoutUnaffected guards the common Debian/Ubuntu layout:
// a single !includedir with a handful of drop-ins is enumerated fully and stays
// complete — the new cap and dedup must not perturb an ordinary host.
func TestMySQLIncludeNormalLayoutUnaffected(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"mysqld.cnf", "mysqld_safe.cnf", "z-custom.cnf"} {
		dsWriteConf(t, root, "etc/mysql/mysql.conf.d/"+n, "[mysqld]\n")
	}
	files, complete := dsMySQLIncludeFilesComplete(root, "!includedir /etc/mysql/mysql.conf.d/\n")
	if len(files) != 3 || !complete {
		t.Fatalf("normal includedir layout: files=%d complete=%v, want 3/true", len(files), complete)
	}
}

// TestDatastore_RedisDirectivesLastWins locks in redis-server's
// last-occurrence-wins config semantics (M4.443a). redis applies directives
// top-to-bottom and a repeated requirepass / bind / protected-mode overwrites the
// earlier value, so a config hardened near the top and loosened below RUNS
// loosened and must be scored on its effective (last) state — and, symmetrically,
// one loosened at the top and tightened below runs hardened and must not fire. A
// first-wins reader would score the top line in both directions (a false negative
// then a false positive).
func TestDatastore_RedisDirectivesLastWins(t *testing.T) {
	t.Run("hardened then loosened is scored exposed", func(t *testing.T) {
		root := t.TempDir()
		// Safe at the top, re-loosened at the bottom — redis runs loosened.
		dsWriteConf(t, root, dsRedisRel,
			"requirepass S0meStr0ngPass!\nbind 127.0.0.1\nprotected-mode yes\n"+
				"requirepass \"\"\nbind 0.0.0.0\nprotected-mode no\n")

		byID := dsIndexByID(t, checkDatastores(root))
		if f, ok := byID["redis_no_auth_exposed"]; !ok {
			t.Fatalf("last-wins loosening must yield redis_no_auth_exposed, got: %v", byID)
		} else if f.Severity != model.SevCritical {
			t.Errorf("redis_no_auth_exposed severity = %q, want %q", f.Severity, model.SevCritical)
		}
		if _, ok := byID["redis_protected_mode_off"]; !ok {
			t.Errorf("last-wins protected-mode no must yield redis_protected_mode_off, got: %v", byID)
		}
	})

	t.Run("loosened then hardened is scored safe", func(t *testing.T) {
		root := t.TempDir()
		// Loose at the top, tightened at the bottom — redis runs hardened, so a
		// first-wins reader's exposed/protected-mode-off findings would be FPs.
		dsWriteConf(t, root, dsRedisRel,
			"requirepass \"\"\nbind 0.0.0.0\nprotected-mode no\n"+
				"requirepass S0meStr0ngPass!\nbind 127.0.0.1\nprotected-mode yes\n")

		findings := checkDatastores(root)
		byID := dsIndexByID(t, findings)
		if _, ok := byID["redis_no_auth_exposed"]; ok {
			t.Errorf("last-wins hardening must NOT yield redis_no_auth_exposed: %v", findings)
		}
		if _, ok := byID["redis_protected_mode_off"]; ok {
			t.Errorf("last-wins hardening must NOT yield redis_protected_mode_off: %v", findings)
		}
	})
}

// TestDatastore_MySQLBindLastWins locks in mysqld's last-occurrence-wins option
// semantics for a single file (M4.444a): a bind-address hardened to loopback at
// the top and re-bound to all interfaces below runs exposed and must be scored on
// its effective (last) value. A first-wins reader would keep the safe top line.
func TestDatastore_MySQLBindLastWins(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel,
		"[mysqld]\nbind-address = 127.0.0.1\nbind-address = 0.0.0.0\n")

	if _, ok := dsIndexByID(t, checkDatastores(root))["mysql_bind_all"]; !ok {
		t.Fatalf("last bind-address (0.0.0.0) must yield mysql_bind_all")
	}
}

// TestDatastore_MySQLBindLastWinsSafe is the mirror: loose at the top, tightened
// below — mysqld runs loopback-only, so a first-wins reader's mysql_bind_all
// would be a false positive.
func TestDatastore_MySQLBindLastWinsSafe(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel,
		"[mysqld]\nbind-address = 0.0.0.0\nbind-address = 127.0.0.1\n")

	if _, ok := dsIndexByID(t, checkDatastores(root))["mysql_bind_all"]; ok {
		t.Fatalf("last bind-address (127.0.0.1) must NOT yield mysql_bind_all")
	}
}

// TestDatastore_MySQLDropInOverridesBase proves the base-then-includes feed order
// under last-wins (M4.444a): a conf.d drop-in that re-binds all interfaces
// overrides a safe base bind-address, matching mysqld for the stock !includedir
// layout. This is the real-world FN the fix closes — a scanner that let the base
// win would miss the exposed drop-in.
func TestDatastore_MySQLDropInOverridesBase(t *testing.T) {
	root := t.TempDir()
	dsWriteConf(t, root, dsMySQLRel,
		"[mysqld]\nbind-address = 127.0.0.1\n!includedir /etc/mysql/mysql.conf.d/\n")
	dsWriteConf(t, root, "etc/mysql/mysql.conf.d/99-expose.cnf",
		"[mysqld]\nbind-address = 0.0.0.0\n")

	if _, ok := dsIndexByID(t, checkDatastores(root))["mysql_bind_all"]; !ok {
		t.Fatalf("drop-in bind-address 0.0.0.0 must override base and yield mysql_bind_all")
	}
}

// TestDatastore_MySQLBindAddressForms locks in the bind-address value forms the
// earlier exact-match switch missed (M4.445a). mysqld strips surrounding quotes,
// accepts a comma-separated address list (8.0.13+), and treats *, 0.0.0.0 and ::
// as all-interfaces wildcards. The all-interfaces-only semantics are preserved: a
// specific LAN/routable bind stays intentional and unflagged.
func TestDatastore_MySQLBindAddressForms(t *testing.T) {
	exposed := []string{
		`bind-address = "0.0.0.0"`,         // quoted wildcard
		`bind-address = '::'`,              // single-quoted IPv6 wildcard
		`bind-address = 127.0.0.1,0.0.0.0`, // multi-value list, one wildcard
		`bind-address = *`,                 // bare star
		`bind-address = 127.0.0.1, ::`,     // multi-value with spaces + IPv6 wildcard
	}
	for _, line := range exposed {
		t.Run("exposed/"+line, func(t *testing.T) {
			root := t.TempDir()
			dsWriteConf(t, root, dsMySQLRel, "[mysqld]\n"+line+"\n")
			if _, ok := dsIndexByID(t, checkDatastores(root))["mysql_bind_all"]; !ok {
				t.Fatalf("bind-address %q must yield mysql_bind_all", line)
			}
		})
	}

	safe := []string{
		`bind-address = 127.0.0.1`,     // loopback
		`bind-address = "127.0.0.1"`,   // quoted loopback
		`bind-address = 192.168.1.10`,  // specific LAN bind: intentional, not all-interfaces
		`bind-address = 127.0.0.1,::1`, // loopback list (v4+v6)
	}
	for _, line := range safe {
		t.Run("safe/"+line, func(t *testing.T) {
			root := t.TempDir()
			dsWriteConf(t, root, dsMySQLRel, "[mysqld]\n"+line+"\n")
			if _, ok := dsIndexByID(t, checkDatastores(root))["mysql_bind_all"]; ok {
				t.Fatalf("bind-address %q must NOT yield mysql_bind_all", line)
			}
		})
	}
}
