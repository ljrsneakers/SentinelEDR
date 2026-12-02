package privesc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func sudoTestWrite(t *testing.T, root, absolute, content string) {
	t.Helper()
	parts, ok := sudoPathParts(absolute)
	if !ok {
		t.Fatalf("invalid fixture path %q", absolute)
	}
	file := filepath.Join(append([]string{root}, parts...)...)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0o440); err != nil {
		t.Fatal(err)
	}
}

func TestSudoParseGrantConservativeHighConfidenceSubset(t *testing.T) {
	aliases := sudoAliasSet{
		commands: map[string][]string{
			"ROOT_SHELL": {"/usr/bin/id", "/bin/bash"},
			"NESTED":     {"ROOT_SHELL"},
			"BROAD":      {"/usr/bin/id", "ALL"},
			"NEGATED":    {"ALL", "!ALL", "/usr/bin/id"},
			"CYCLE_A":    {"CYCLE_B"},
			"CYCLE_B":    {"CYCLE_A"},
		},
		users: map[string][]string{
			"ROOT_ONLY": {"root"}, "OPERATORS": {"root", "alice"}, "NEGATED_USER": {"root", "!alice"},
		},
		runas: map[string][]string{
			"ROOT_RUNAS": {"root"}, "APP_RUNAS": {"www-data"}, "NO_ROOT": {"ALL", "!root"},
		},
	}
	tests := []struct {
		name  string
		line  string
		class string
	}{
		{name: "password required default admin", line: `%sudo ALL=(ALL:ALL) ALL`},
		{name: "root subject", line: `root ALL=(ALL) NOPASSWD: ALL`},
		{name: "repeated root subject", line: `root, root ALL=(ALL) NOPASSWD: ALL`},
		{name: "numeric root subject", line: `\#0 ALL=(ALL) NOPASSWD: ALL`},
		{name: "root-only user alias", line: `ROOT_ONLY ALL=(ALL) NOPASSWD: ALL`},
		{name: "negated user alias", line: `NEGATED_USER ALL=(ALL) NOPASSWD: ALL`},
		{name: "non-root runas", line: `alice ALL=(daemon) NOPASSWD: ALL`},
		{name: "non-root runas alias", line: `alice ALL=(APP_RUNAS) NOPASSWD: ALL`},
		{name: "runas alias excludes root", line: `alice ALL=(NO_ROOT) NOPASSWD: ALL`},
		{name: "restricted host", line: `alice WEBHOST=(root) NOPASSWD: ALL`},
		{name: "safe command", line: `alice ALL=(root) NOPASSWD: /usr/bin/id`},
		{name: "restricted shell arguments", line: `alice ALL=(root) NOPASSWD: /bin/bash /opt/fixed-script`},
		{name: "explicit no-args file writer", line: `alice ALL=(root) NOPASSWD: /usr/bin/cp ""`},
		{name: "passwd resets tag", line: `alice ALL=(root) NOPASSWD: /usr/bin/id, PASSWD: /bin/bash`},
		{name: "mixed tags skipped conservatively", line: `alice ALL=(root) PASSWD: /usr/bin/id, NOPASSWD: /bin/bash`},
		{name: "same command counter tag", line: `alice ALL=(root) NOPASSWD: /bin/bash, PASSWD: /bin/bash`},
		{name: "negated dangerous command", line: `alice ALL=(root) NOPASSWD: !/bin/bash`},
		{name: "negation after broad command", line: `alice ALL=(root) NOPASSWD: ALL, !ALL, /usr/bin/id`},
		{name: "negated command alias", line: `alice ALL=(root) NOPASSWD: NEGATED`},
		{name: "alias cycle", line: `alice ALL=(root) NOPASSWD: CYCLE_A`},
		{name: "escaped argument glob", line: `alice ALL=(root) NOPASSWD: /bin/bash \*`},
		{name: "interpreter prefix impostor", line: `alice ALL=(root) NOPASSWD: /usr/bin/python-helper *`},
		{name: "all", line: `alice ALL=(root) NOPASSWD: ALL`, class: "all"},
		{name: "default runas root", line: `alice ALL=NOPASSWD: ALL`, class: "all"},
		{name: "non-root user alias", line: `OPERATORS ALL=(ROOT_RUNAS) NOPASSWD: ALL`, class: "all"},
		{name: "group shell", line: `%ops ALL=(ALL:ALL) NOPASSWD: /bin/bash`, class: "shell"},
		{name: "versioned interpreter wildcard", line: `alice ALL=(root) NOPASSWD: /usr/bin/python3.12 *`, class: "interpreter"},
		{name: "no-argument shell", line: `alice ALL=(root) NOPASSWD: /bin/bash ""`, class: "shell"},
		{name: "persistent tag", line: `alice ALL=(root) NOPASSWD: /usr/bin/id, /usr/bin/vim`, class: "editor"},
		{name: "nested alias", line: `alice ALL=(root) NOPASSWD: NESTED`, class: "shell"},
		{name: "alias all priority", line: `alice ALL=(root) NOPASSWD: BROAD`, class: "all"},
		{name: "line all priority", line: `alice ALL=(root) NOPASSWD: /bin/bash, ALL`, class: "all"},
		{name: "digest", line: `alice ALL=(root) NOPASSWD: sha256:abcdef /bin/bash`, class: "shell"},
		{name: "command directory", line: `alice ALL=(root) NOPASSWD: /usr/local/bin/`, class: "directory"},
		{name: "command path glob", line: `alice ALL=(root) NOPASSWD: /usr/bin/*`, class: "command_glob"},
		{name: "unrestricted file writer", line: `alice ALL=(root) NOPASSWD: /usr/bin/tee`, class: "file_write"},
		// uid/gid literals: "#0" denotes root, "#<n>" a user; these are real grants.
		{name: "numeric non-root subject", line: `#1000 ALL=(ALL) NOPASSWD: ALL`, class: "all"},
		{name: "numeric runas root user", line: `alice ALL=(#0) NOPASSWD: ALL`, class: "all"},
		{name: "numeric runas root uid and gid", line: `alice ALL=(#0:#0) NOPASSWD: ALL`, class: "all"},
		{name: "numeric root subject not escalation", line: `#0 ALL=(ALL) NOPASSWD: ALL`},
		// An empty runas user runs as the invoking user (with an optional group), not root.
		{name: "empty runas user group only", line: `alice ALL=(:staff) NOPASSWD: ALL`},
		{name: "empty runas user", line: `alice ALL=() NOPASSWD: ALL`},
		{name: "group-root runas is invoking user", line: `alice ALL=(:root) NOPASSWD: ALL`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			grant, ok := sudoParseGrant("/etc/sudoers", sudoLogicalLine{text: tt.line, line: 7}, aliases)
			if ok != (tt.class != "") {
				t.Fatalf("grant=%#v ok=%v", grant, ok)
			}
			if ok && (grant.commandClass != tt.class || grant.line != 7) {
				t.Fatalf("grant=%#v", grant)
			}
		})
	}
}

func TestSudoUidLiteralGrantsSurviveCommentStripping(t *testing.T) {
	// A "#<digit>" token is a uid/gid literal, not a comment. These grants must
	// survive comment stripping in the full audit pipeline (sudoLogicalLines →
	// sudoStripComment → sudoParseGrant) and be classified correctly.
	cases := []struct {
		name     string
		policy   string
		wantFire bool
	}{
		{"numeric non-root subject", `#1000 ALL=(ALL) NOPASSWD: ALL`, true},
		{"numeric runas root user", `alice ALL=(#0) NOPASSWD: ALL`, true},
		{"numeric runas root uid and gid", `alice ALL=(#0:#0) NOPASSWD: ALL`, true},
		{"numeric root subject is not escalation", `#0 ALL=(ALL) NOPASSWD: ALL`, false},
		// A genuine comment (whitespace or non-digit after '#') is still stripped.
		{"leading comment still stripped", "# alice ALL=(ALL) NOPASSWD: ALL", false},
		{"hash non-digit still comment", "#alice ALL=(ALL) NOPASSWD: ALL", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			sudoTestWrite(t, root, "/etc/sudoers", tc.policy+"\n")
			findings := sudoAudit(root)
			if tc.wantFire && len(findings) == 0 {
				t.Fatalf("expected a passwordless-root finding for %q, got none", tc.policy)
			}
			if !tc.wantFire && len(findings) != 0 {
				t.Fatalf("expected no finding for %q, got %#v", tc.policy, findings)
			}
		})
	}
}

func TestSudoEmptyRunasUserIsNotRoot(t *testing.T) {
	// An empty runas user list — "()" or "(:group)" — runs the command as the
	// invoking user (optionally with a different group), never as root, so none
	// of these is a root escalation and none may be reported.
	for _, policy := range []string{
		`alice ALL=(:staff) NOPASSWD: ALL`,
		`alice ALL=() NOPASSWD: ALL`,
		`alice ALL=(:root) NOPASSWD: ALL`,
		`%devs ALL=(:docker) NOPASSWD: /usr/bin/vim`,
	} {
		root := t.TempDir()
		sudoTestWrite(t, root, "/etc/sudoers", policy+"\n")
		if findings := sudoAudit(root); len(findings) != 0 {
			t.Fatalf("empty/group-only runas must not be reported as root: policy=%q findings=%#v", policy, findings)
		}
	}
	// Control: an explicit "(root)" runas is still detected, proving the empty-user
	// guard did not over-suppress real root grants.
	root := t.TempDir()
	sudoTestWrite(t, root, "/etc/sudoers", "alice ALL=(root) NOPASSWD: ALL\n")
	if findings := sudoAudit(root); len(findings) != 1 {
		t.Fatalf("explicit (root) runas must still fire, got %#v", findings)
	}
}

func TestSudoAuditRequiresExplicitRootWithCustomRunAsDefault(t *testing.T) {
	root := t.TempDir()
	sudoTestWrite(t, root, "/etc/sudoers", `Defaults runas_default=daemon
implicit ALL=NOPASSWD: ALL
explicit ALL=(root) NOPASSWD: /bin/bash
`)
	findings := sudoAudit(root)
	if len(findings) != 1 || findings[0].Data["command_class"] != "shell" {
		t.Fatalf("findings=%#v", findings)
	}
}

func TestSudoLogicalLinesCommentsAndContinuation(t *testing.T) {
	data := []byte("# alice ALL=(root) NOPASSWD: ALL\n" +
		"Cmnd_Alias ROOT_SHELL = /usr/bin/id, \\\n" +
		"  /bin/bash # trailing comment\n" +
		"alice ALL=(root) NOPASSWD: ROOT_SHELL\n")
	lines := sudoLogicalLines(data)
	if len(lines) != 2 || lines[0].line != 2 || !strings.Contains(lines[0].text, "/bin/bash") || lines[1].line != 4 {
		t.Fatalf("lines=%#v", lines)
	}
	name, commands, ok := sudoParseCommandAlias(lines[0].text)
	if !ok || name != "ROOT_SHELL" || len(commands) != 2 {
		t.Fatalf("name=%q commands=%#v ok=%v", name, commands, ok)
	}
}

func TestSudoAuditIncludesAliasesAndNeverLeaksRawPolicy(t *testing.T) {
	root := t.TempDir()
	sudoTestWrite(t, root, "/etc/sudoers", `Defaults env_reset
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
Cmnd_Alias ROOT_SHELL = /usr/bin/id, /bin/bash
@include /etc/sudoers.extra # direct files may contain a dot
@includedir /etc/sudoers.d
`)
	sudoTestWrite(t, root, "/etc/sudoers.extra", `deploy-user ALL=(root) NOPASSWD: ROOT_SHELL`)
	sudoTestWrite(t, root, "/etc/sudoers.d/10-cloud", `super-secret-user ALL=(ALL) NOPASSWD: /usr/bin/python3 *--token=must-not-leak*`)
	sudoTestWrite(t, root, "/etc/sudoers.d/20-all", `ops ALL=(ALL:ALL) NOPASSWD: /usr/bin/id, ALL`)
	sudoTestWrite(t, root, "/etc/sudoers.d/ignored.conf", `ignored ALL=(ALL) NOPASSWD: ALL`)
	sudoTestWrite(t, root, "/etc/sudoers.d/backup~", `ignored ALL=(ALL) NOPASSWD: ALL`)

	findings := sudoAudit(root)
	if len(findings) != 3 {
		t.Fatalf("findings=%#v", findings)
	}
	byTarget := make(map[string]Finding, len(findings))
	for _, finding := range findings {
		byTarget[finding.Target] = finding
		if finding.Category != catSudo || finding.AttackType != attackSudoEscalation {
			t.Fatalf("finding=%#v", finding)
		}
	}
	if byTarget["/etc/sudoers.extra"].Data["command_class"] != "shell" ||
		byTarget["/etc/sudoers.d/10-cloud"].Data["command_class"] != "interpreter" ||
		byTarget["/etc/sudoers.d/20-all"].Severity != model.SevCritical {
		t.Fatalf("byTarget=%#v", byTarget)
	}

	c := New(Config{Roots: []string{t.TempDir()}, SystemRoot: root}, nil)
	var events []model.Event
	c.scan(func(event model.Event) error { events = append(events, event); return nil })
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("events=%d", len(events))
	}
	for _, secret := range []string{"deploy-user", "super-secret-user", "must-not-leak", "ROOT_SHELL", "/bin/bash", "python3"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("event leaked raw sudo policy token %q: %s", secret, encoded)
		}
	}
}

func TestSudoAuditRejectsSymlinkedInclude(t *testing.T) {
	root := t.TempDir()
	sudoTestWrite(t, root, "/etc/sudoers", `@include /etc/sudoers.link`)
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte(`secret-user ALL=(ALL) NOPASSWD: ALL`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "etc", "sudoers.link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if findings := sudoAudit(root); len(findings) != 0 {
		t.Fatalf("findings=%#v", findings)
	}
	if _, complete := sudoAuditComplete(root); complete {
		t.Fatal("rejected explicit include reported complete")
	}
}

func TestSudoAuditRejectsSymlinkedIncludeDirectory(t *testing.T) {
	root := t.TempDir()
	sudoTestWrite(t, root, "/etc/sudoers", `@includedir /etc/sudoers.d`)
	external := filepath.Join(t.TempDir(), "sudoers.d")
	if err := os.MkdirAll(external, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(external, "outside"), []byte(`secret-user ALL=(ALL) NOPASSWD: ALL`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "etc", "sudoers.d")
	if err := os.Symlink(external, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if findings := sudoAudit(root); len(findings) != 0 {
		t.Fatalf("findings=%#v", findings)
	}
}

func TestSudoAuditBoundsIncludeCycles(t *testing.T) {
	root := t.TempDir()
	sudoTestWrite(t, root, "/etc/sudoers", "@include /etc/one\n")
	sudoTestWrite(t, root, "/etc/one", "@include /etc/two\n")
	sudoTestWrite(t, root, "/etc/two", "@include /etc/one\nalice ALL=(root) NOPASSWD: ALL\n")
	findings := sudoAudit(root)
	if len(findings) != 1 || findings[0].Target != "/etc/two" {
		t.Fatalf("findings=%#v", findings)
	}
}

func TestSudoAuditMissingMainIsCompleteEmpty(t *testing.T) {
	findings, complete := sudoAuditComplete(t.TempDir())
	if !complete || len(findings) != 0 {
		t.Fatalf("missing main sudoers: complete=%v findings=%#v", complete, findings)
	}
}

func TestSudoAuditOversizedIncludeIsIncompleteButReportsMain(t *testing.T) {
	root := t.TempDir()
	sudoTestWrite(t, root, "/etc/sudoers", "ops ALL=(root) NOPASSWD: ALL\n@include /etc/oversized\n")
	sudoTestWrite(t, root, "/etc/oversized", strings.Repeat("x", sudoMaxFileBytes+1))
	findings, complete := sudoAuditComplete(root)
	if complete {
		t.Fatal("oversized explicit include reported complete")
	}
	if len(findings) != 1 || findings[0].Target != "/etc/sudoers" {
		t.Fatalf("main finding was lost from partial audit: %#v", findings)
	}
}

func TestSudoPathPartsRejectsEscapes(t *testing.T) {
	for _, value := range []string{"", "/", "etc/sudoers", "/etc/../secret", "/etc\\sudoers", "/etc/sudoers\x00x"} {
		if _, ok := sudoPathParts(value); ok {
			t.Errorf("accepted %q", value)
		}
	}
}
