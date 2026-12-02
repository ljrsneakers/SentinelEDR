package eyoucms

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func requireLinuxWeappInventoryTest(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("CMS instance keys intentionally use canonical Linux paths")
	}
}

func writeWeappTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEyouCMSWeappInventoryReadsOnlyOfficialLiteralMetadata(t *testing.T) {
	requireLinuxWeappInventoryTest(t)
	root := t.TempDir()
	writeWeappTestFile(t, filepath.Join(root, "weapp", "Demo0001", "config.php"), `<?php
// 'code' => 'CommentTrap', 'version' => 'secret-comment-version'
return array(
    'code' => 'Demo0001',
    'name' => 'Sensitive Customer Plugin Name',
    'version' => 'v1.2.3',
    'description' => 'must-not-leak'
);
`)

	components, complete := inventoryEyouCMSWeapps([]Site{{Root: root}}, true)
	if !complete || len(components) != 1 || components[0].Name != "demo0001" ||
		components[0].Version != "v1.2.3" || components[0].Kind != "plugin" ||
		components[0].InstanceKey != root || components[0].SiteRoot != root {
		t.Fatalf("components=%#v complete=%v", components, complete)
	}

	c := New(Config{}, nil)
	var events []model.Event
	emit := func(event model.Event) error { events = append(events, event); return nil }
	c.emitWeappInventory([]Site{{Root: root}}, true, emit)
	c.emitWeappInventory([]Site{{Root: root}}, true, emit)
	if len(events) != 1 || events[0].Data["component_count"] != 1 || events[0].Data["complete"] != true {
		t.Fatalf("events=%#v", events)
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"Sensitive Customer Plugin Name", "must-not-leak", "secret-comment-version"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("inventory leaked non-contract config value %q: %s", secret, encoded)
		}
	}
}

func TestParseWeappConfigRejectsDynamicOrAmbiguousMetadata(t *testing.T) {
	tests := []struct {
		name    string
		content string
		ok      bool
	}{
		{name: "double quoted literals", content: `<?php return array("code" => "Demo0001", "version" => "v2.0.0");`, ok: true},
		{name: "missing version", content: `<?php return array('code' => 'Demo0001');`},
		{name: "variable version", content: `<?php return array('code' => 'Demo0001', 'version' => $version);`},
		{name: "interpolated version", content: `<?php return array('code' => 'Demo0001', 'version' => "v$build");`},
		{name: "escaped version", content: `<?php return array('code' => 'Demo0001', 'version' => 'v1\x2e0');`},
		{name: "conflicting code", content: `<?php return array('code' => 'Demo0001', 'code' => 'Demo0002', 'version' => 'v1');`},
		{name: "not returned array", content: `<?php $config = array('code' => 'Demo0001', 'version' => 'v1');`},
		{name: "metadata outside returned array", content: `<?php return array('name' => 'Demo'); $x = array('code' => 'Demo0001', 'version' => 'v2.0.0');`},
		{name: "concatenated version", content: `<?php return array('code' => 'Demo0001', 'version' => 'v2'.'.0');`},
		{name: "array expression", content: `<?php return array('code' => 'Demo0001', 'version' => 'v2.0.0') + $other;`},
		{name: "unterminated comment", content: `<?php return array('code' => 'Demo0001', /*`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, version, ok := parseWeappConfig([]byte(tt.content))
			if ok != tt.ok {
				t.Fatalf("code=%q version=%q ok=%v", code, version, ok)
			}
			if ok && (code != "Demo0001" || version != "v2.0.0") {
				t.Fatalf("code=%q version=%q", code, version)
			}
		})
	}
}

func TestEyouCMSWeappInventoryFailsClosedOnInvalidMetadata(t *testing.T) {
	requireLinuxWeappInventoryTest(t)
	root := t.TempDir()
	writeWeappTestFile(t, filepath.Join(root, "weapp", "MissingVersion", "config.php"),
		`<?php return array('code' => 'MissingVersion');`)
	writeWeappTestFile(t, filepath.Join(root, "weapp", "WrongCode", "config.php"),
		`<?php return array('code' => 'OtherCode', 'version' => 'v1');`)
	writeWeappTestFile(t, filepath.Join(root, "weapp", "Dynamic", "config.php"),
		`<?php return array('code' => 'Dynamic', 'version' => $version);`)
	if err := os.MkdirAll(filepath.Join(root, "weapp", "NoConfig"), 0o755); err != nil {
		t.Fatal(err)
	}

	components, complete := inventoryEyouCMSWeapps([]Site{{Root: root}}, true)
	if complete || len(components) != 0 {
		t.Fatalf("components=%#v complete=%v", components, complete)
	}
}

func TestEyouCMSWeappInventoryRejectsIntermediateDirectorySymlink(t *testing.T) {
	requireLinuxWeappInventoryTest(t)
	root := t.TempDir()
	external := filepath.Join(t.TempDir(), "weapp")
	writeWeappTestFile(t, filepath.Join(external, "Outside", "config.php"),
		`<?php return array('code' => 'Outside', 'version' => 'secret-version');`)
	if err := os.Symlink(external, filepath.Join(root, "weapp")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	components, complete := inventoryEyouCMSWeapps([]Site{{Root: root}}, true)
	if complete || len(components) != 0 {
		t.Fatalf("components=%#v complete=%v", components, complete)
	}
}

func TestEyouCMSWeappInventoryRejectsSymlinkedConfig(t *testing.T) {
	requireLinuxWeappInventoryTest(t)
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "config.php")
	writeWeappTestFile(t, target, `<?php return array('code' => 'Linked', 'version' => 'secret-version');`)
	pluginDir := filepath.Join(root, "weapp", "Linked")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(pluginDir, "config.php")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	components, complete := inventoryEyouCMSWeapps([]Site{{Root: root}}, true)
	if complete || len(components) != 0 {
		t.Fatalf("components=%#v complete=%v", components, complete)
	}
}

func TestReadBoundedWeappDirectoryMarksOverflowIncomplete(t *testing.T) {
	requireLinuxWeappInventoryTest(t)
	root := t.TempDir()
	for _, name := range []string{"One", "Two", "Three"} {
		if err := os.MkdirAll(filepath.Join(root, "weapp", name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	entries, exists, complete := readBoundedWeappDirectory(root, "weapp", 2)
	if !exists || complete || len(entries) != 2 {
		t.Fatalf("entries=%#v exists=%v complete=%v", entries, exists, complete)
	}
}
