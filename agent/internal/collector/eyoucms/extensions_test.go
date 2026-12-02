package eyoucms

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

// extWriteFile creates path (and any parent dirs) with content, failing the test on
// any I/O error.
func extWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// extIDSet reduces findings to the set of rule IDs present.
func extIDSet(findings []Finding) map[string]bool {
	ids := map[string]bool{}
	for _, f := range findings {
		ids[f.ID] = true
	}
	return ids
}

// extTargetsFor returns the Targets of every finding with the given rule ID, in
// order.
func extTargetsFor(findings []Finding, id string) []string {
	var targets []string
	for _, f := range findings {
		if f.ID == id {
			targets = append(targets, f.Target)
		}
	}
	return targets
}

func TestExtensions_WeappBackdoor(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "weapp", "foo", "bar.php")
	clean := filepath.Join(dir, "weapp", "clean", "ok.php")
	extWriteFile(t, bad, "<?php eval($_GET['c']);")
	extWriteFile(t, clean, "<?php echo 'hello world'; function ok(){ return 1; }")

	findings := checkExtensions(Site{Root: dir})
	targets := extTargetsFor(findings, "ey_weapp_backdoor")
	if len(targets) != 1 || targets[0] != bad {
		t.Fatalf("expected only %s flagged as ey_weapp_backdoor, got %v", bad, targets)
	}
}

func TestExtensions_WeappDataAndPluginsDirs(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "data", "weapp", "pay", "hook.php")
	plugin := filepath.Join(dir, "application", "plugins", "guest", "shell.php")
	extWriteFile(t, pkg, "<?php system($_POST['x']);")
	extWriteFile(t, plugin, "<?php assert(base64_decode($_REQUEST['q']));")

	findings := checkExtensions(Site{Root: dir})
	targets := extTargetsFor(findings, "ey_weapp_backdoor")
	if len(targets) != 2 {
		t.Fatalf("expected 2 ey_weapp_backdoor findings, got %v", targets)
	}
}

func TestExtensions_RuntimeBackdoor(t *testing.T) {
	dir := t.TempDir()
	poison := filepath.Join(dir, "data", "runtime", "temp", "poison.php")
	extWriteFile(t, poison, "<?php @system($_REQUEST['cmd']); ?>")

	findings := checkExtensions(Site{Root: dir})
	targets := extTargetsFor(findings, "ey_runtime_backdoor")
	if len(targets) != 1 || targets[0] != poison {
		t.Fatalf("expected %s flagged as ey_runtime_backdoor, got %v", poison, targets)
	}
}

func TestExtensions_HookInjection(t *testing.T) {
	dir := t.TempDir()
	tags := filepath.Join(dir, "application", "tags.php")
	common := filepath.Join(dir, "application", "common.php")
	extWriteFile(t, tags, "<?php system($_POST['x']);")
	extWriteFile(t, common, "<?php\n// site helpers\nfunction site_name(){ return 'demo'; }")

	findings := checkExtensions(Site{Root: dir})
	targets := extTargetsFor(findings, "ey_app_hook_injection")
	if len(targets) != 1 || targets[0] != tags {
		t.Fatalf("expected only %s flagged as ey_app_hook_injection, got %v", tags, targets)
	}
}

func TestExtensions_ExtendFunctionHook(t *testing.T) {
	dir := t.TempDir()
	fn := filepath.Join(dir, "extend", "function.php")
	extWriteFile(t, fn, "<?php eval(gzinflate(base64_decode($_COOKIE['z'])));")

	findings := checkExtensions(Site{Root: dir})
	if !extIDSet(findings)["ey_app_hook_injection"] {
		t.Fatalf("expected ey_app_hook_injection for extend/function.php, got %v", extIDSet(findings))
	}
}

func TestExtensions_TemplatePHP(t *testing.T) {
	dir := t.TempDir()
	inj := filepath.Join(dir, "template", "pc", "index.htm")
	normal := filepath.Join(dir, "template", "pc", "list.htm")
	extWriteFile(t, inj, "<?php assert(base64_decode($_REQUEST['q'])); ?>")
	extWriteFile(t, normal, "{eyou:arclist typeid='1' limit='10'}{$field.title}{/eyou:arclist}")

	findings := checkExtensions(Site{Root: dir})
	targets := extTargetsFor(findings, "ey_template_php")
	if len(targets) != 1 || targets[0] != inj {
		t.Fatalf("expected only %s flagged as ey_template_php, got %v", inj, targets)
	}
}

// A template that trips a content marker but has NO PHP open tag must not be
// flagged — the both-conditions gate keeps ordinary tag markup safe.
func TestExtensions_TemplateNoPHPOpenNotFlagged(t *testing.T) {
	dir := t.TempDir()
	tmpl := filepath.Join(dir, "template", "pc", "safe.html")
	// Mentions eval/$_GET as plain text but has no <?php / <?= open tag.
	extWriteFile(t, tmpl, "<p>Do not use eval($_GET) in templates.</p>")

	findings := checkExtensions(Site{Root: dir})
	if extIDSet(findings)["ey_template_php"] {
		t.Fatalf("template without a PHP open tag must not be flagged, got %v", findings)
	}
}

func TestExtensions_EmptyHost(t *testing.T) {
	dir := t.TempDir()
	if findings := checkExtensions(Site{Root: dir}); len(findings) != 0 {
		t.Fatalf("expected no findings on empty host, got %d: %v", len(findings), findings)
	}
}

func TestExtensions_NonExistentRoot(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "no", "such", "install")
	if findings := checkExtensions(Site{Root: root}); len(findings) != 0 {
		t.Fatalf("expected no findings on a missing root, got %v", findings)
	}
}

// Verify the shared Finding shape produced by extFinding for a representative hit.
func TestExtensions_FindingShape(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "weapp", "x", "b.php")
	extWriteFile(t, bad, "<?php eval($_GET['c']);")

	findings := checkExtensions(Site{Root: dir})
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %v", len(findings), findings)
	}
	f := findings[0]
	if f.ID != "ey_weapp_backdoor" {
		t.Fatalf("ID = %q, want ey_weapp_backdoor", f.ID)
	}
	if f.Category != "extension" {
		t.Fatalf("Category = %q, want extension", f.Category)
	}
	if f.Severity != model.SevCritical {
		t.Fatalf("Severity = %v, want SevCritical", f.Severity)
	}
	if f.AttackType != "backdoor" {
		t.Fatalf("AttackType = %q, want backdoor", f.AttackType)
	}
	if f.Target != bad {
		t.Fatalf("Target = %q, want %q", f.Target, bad)
	}
	if f.Entities["file"] != bad {
		t.Fatalf("Entities[file] = %q, want %q", f.Entities["file"], bad)
	}
	if f.Evidence == "" {
		t.Fatalf("Evidence should be non-empty")
	}
}

// Ordering: the four rule classes must appear in the documented deterministic order
// (plugin dirs, runtime, hooks, templates).
func TestExtensions_DeterministicOrder(t *testing.T) {
	dir := t.TempDir()
	extWriteFile(t, filepath.Join(dir, "weapp", "a.php"), "<?php eval($_GET['c']);")
	extWriteFile(t, filepath.Join(dir, "data", "runtime", "temp", "r.php"), "<?php system($_REQUEST['c']);")
	extWriteFile(t, filepath.Join(dir, "application", "tags.php"), "<?php system($_POST['x']);")
	extWriteFile(t, filepath.Join(dir, "template", "pc", "i.htm"), "<?php assert(base64_decode($_REQUEST['q']));")

	findings := checkExtensions(Site{Root: dir})
	want := []string{
		"ey_weapp_backdoor",
		"ey_runtime_backdoor",
		"ey_app_hook_injection",
		"ey_template_php",
	}
	if len(findings) != len(want) {
		t.Fatalf("expected %d findings, got %d: %v", len(want), len(findings), findings)
	}
	for i, id := range want {
		if findings[i].ID != id {
			t.Fatalf("finding[%d].ID = %q, want %q (order %v)", i, findings[i].ID, id, want)
		}
	}
}
