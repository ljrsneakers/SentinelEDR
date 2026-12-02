package vulnscan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// permWrite creates a file (including parent dirs) under root at rel and chmods
// it to the exact mode. It fails the test on any I/O error.
func permWrite(t *testing.T, root, rel string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("mkdir for %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte("x"), 0644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", rel, err)
	}
	return path
}

// permIndex maps findings by (ID + "\x00" + Target) for precise lookups.
func permIndex(findings []Finding) map[string]Finding {
	idx := make(map[string]Finding, len(findings))
	for _, f := range findings {
		idx[f.ID+"\x00"+f.Target] = f
	}
	return idx
}

// permFind returns the finding for the given ID and Target, or ok=false.
func permFind(findings []Finding, id, target string) (Finding, bool) {
	f, ok := permIndex(findings)[id+"\x00"+target]
	return f, ok
}

// permAssertCommon checks invariants that must hold for every finding.
func permAssertCommon(t *testing.T, findings []Finding) {
	t.Helper()
	for _, f := range findings {
		if f.Category != "perms" {
			t.Errorf("finding %s has Category %q, want perms", f.ID, f.Category)
		}
		if f.Title == "" {
			t.Errorf("finding %s has empty Title", f.ID)
		}
		if f.Target == "" {
			t.Errorf("finding %s has empty Target", f.ID)
		}
	}
}

func TestPerms_ShadowWorldAccessible(t *testing.T) {
	root := t.TempDir()
	target := permWrite(t, root, "etc/shadow", 0644)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	f, ok := permFind(findings, "shadow_world_accessible", target)
	if !ok {
		t.Fatalf("expected shadow_world_accessible for %s", target)
	}
	if f.Severity != model.SevCritical {
		t.Errorf("shadow severity = %q, want %q", f.Severity, model.SevCritical)
	}

	// A second run with a safe mode must not flag it.
	if err := os.Chmod(target, 0640); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, ok := permFind(checkPerms(root), "shadow_world_accessible", target); ok {
		t.Errorf("shadow 0640 should not be flagged")
	}
}

func TestPerms_PasswdWorldWritable(t *testing.T) {
	root := t.TempDir()
	target := permWrite(t, root, "etc/passwd", 0666)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	f, ok := permFind(findings, "passwd_world_writable", target)
	if !ok {
		t.Fatalf("expected passwd_world_writable for %s", target)
	}
	if f.Severity != model.SevCritical {
		t.Errorf("passwd severity = %q, want %q", f.Severity, model.SevCritical)
	}

	// world-readable (0644) is normal for passwd and must not be flagged.
	if err := os.Chmod(target, 0644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, ok := permFind(checkPerms(root), "passwd_world_writable", target); ok {
		t.Errorf("passwd 0644 should not be flagged")
	}
}

func TestPerms_SudoersWorldAccessible(t *testing.T) {
	root := t.TempDir()
	target := permWrite(t, root, "etc/sudoers", 0444)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	f, ok := permFind(findings, "sudoers_world_accessible", target)
	if !ok {
		t.Fatalf("expected sudoers_world_accessible for %s", target)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("sudoers severity = %q, want %q", f.Severity, model.SevHigh)
	}

	// Normal 0440 must not be flagged.
	if err := os.Chmod(target, 0440); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, ok := permFind(checkPerms(root), "sudoers_world_accessible", target); ok {
		t.Errorf("sudoers 0440 should not be flagged")
	}
}

func TestPerms_CrontabWorldWritable(t *testing.T) {
	root := t.TempDir()
	target := permWrite(t, root, "etc/crontab", 0662)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	f, ok := permFind(findings, "crontab_world_writable", target)
	if !ok {
		t.Fatalf("expected crontab_world_writable for %s", target)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("crontab severity = %q, want %q", f.Severity, model.SevHigh)
	}
}

func TestPerms_CronDFileWorldWritable(t *testing.T) {
	root := t.TempDir()
	target := permWrite(t, root, "etc/cron.d/evil", 0666)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	f, ok := permFind(findings, "crontab_world_writable", target)
	if !ok {
		t.Fatalf("expected crontab_world_writable for %s", target)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("cron.d file severity = %q, want %q", f.Severity, model.SevHigh)
	}
}

func TestPerms_SSHHostKeyExposed(t *testing.T) {
	root := t.TempDir()
	rsaKey := permWrite(t, root, "etc/ssh/ssh_host_rsa_key", 0644)
	pubKey := permWrite(t, root, "etc/ssh/ssh_host_rsa_key.pub", 0644)
	edKey := permWrite(t, root, "etc/ssh/ssh_host_ed25519_key", 0640)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	f, ok := permFind(findings, "ssh_host_key_exposed", rsaKey)
	if !ok {
		t.Fatalf("expected ssh_host_key_exposed for %s", rsaKey)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("host key severity = %q, want %q", f.Severity, model.SevHigh)
	}

	// The .pub file must not be flagged.
	if _, ok := permFind(findings, "ssh_host_key_exposed", pubKey); ok {
		t.Errorf(".pub file should not be flagged")
	}
	// group-read only (0640) must not be flagged.
	if _, ok := permFind(findings, "ssh_host_key_exposed", edKey); ok {
		t.Errorf("host key 0640 should not be flagged")
	}

	// 0600 must not be flagged either.
	if err := os.Chmod(edKey, 0600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, ok := permFind(checkPerms(root), "ssh_host_key_exposed", edKey); ok {
		t.Errorf("host key 0600 should not be flagged")
	}
}

func TestPerms_AuthorizedKeysWorldWritable(t *testing.T) {
	root := t.TempDir()
	rootKeys := permWrite(t, root, "root/.ssh/authorized_keys", 0662)
	aliceKeys := permWrite(t, root, "home/alice/.ssh/authorized_keys", 0600)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	f, ok := permFind(findings, "authorized_keys_world_writable", rootKeys)
	if !ok {
		t.Fatalf("expected authorized_keys_world_writable for %s", rootKeys)
	}
	if f.Severity != model.SevHigh {
		t.Errorf("authorized_keys severity = %q, want %q", f.Severity, model.SevHigh)
	}

	// alice's 0600 file must not be flagged.
	if _, ok := permFind(findings, "authorized_keys_world_writable", aliceKeys); ok {
		t.Errorf("authorized_keys 0600 should not be flagged")
	}
}

func TestPerms_EmptyRootReturnsNil(t *testing.T) {
	root := t.TempDir()
	if findings := checkPerms(root); findings != nil {
		t.Errorf("empty root should return nil, got %d findings", len(findings))
	}
}

func TestPerms_ShadowBackupWorldAccessible(t *testing.T) {
	// The shadow-/gshadow- backups (auto-created by passwd/pwconv/usermod) hold
	// the same password hashes as the primaries, so a world-readable backup is
	// just as exposing and must be flagged. 0644 carries the world-read bit on
	// Linux; on Windows the file reports the world bits regardless, so this
	// positive assertion holds on both platforms.
	root := t.TempDir()
	shadowBak := permWrite(t, root, "etc/shadow-", 0644)
	gshadowBak := permWrite(t, root, "etc/gshadow-", 0644)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	if _, ok := permFind(findings, "shadow_world_accessible", shadowBak); !ok {
		t.Errorf("world-accessible etc/shadow- backup should be flagged")
	}
	if _, ok := permFind(findings, "shadow_world_accessible", gshadowBak); !ok {
		t.Errorf("world-accessible etc/gshadow- backup should be flagged")
	}
}

func TestPerms_SudoersDFileWorldAccessible(t *testing.T) {
	// A world-writable drop-in in /etc/sudoers.d carries the same authority as
	// /etc/sudoers itself and must be flagged (mirrors the /etc/cron.d walk).
	// 0666 is world-writable on Linux and reports the world bits on Windows too.
	root := t.TempDir()
	target := permWrite(t, root, "etc/sudoers.d/90-cloud-init-users", 0666)

	findings := checkPerms(root)
	permAssertCommon(t, findings)

	f, ok := permFind(findings, "sudoers_world_accessible", target)
	if !ok {
		t.Fatalf("world-accessible /etc/sudoers.d drop-in should be flagged")
	}
	if f.Severity != model.SevHigh {
		t.Errorf("sudoers.d severity = %q, want %q", f.Severity, model.SevHigh)
	}
}
