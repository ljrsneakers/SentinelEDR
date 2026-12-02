package wordpress

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/collector/cmsinventory"
	"github.com/sentineledr/agent/internal/model"
)

func requireLinuxInventoryTest(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("CMS instance keys intentionally use canonical Linux paths")
	}
}

func TestWordPressExtensionInventoryReadsOnlyStandardHeaders(t *testing.T) {
	requireLinuxInventoryTest(t)
	root := t.TempDir()
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "plugins", "wordfence", "wordfence.php"), `<?php
/*
Plugin Name: Secret Customer Plugin Name
Version: 8.0.3
*/
$database_password = "must-not-leak";
`)
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "plugins", "hello.php"), `<?php
/* Plugin Name: Hello Dolly
 * Version: 1.7.2 */
`)
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "plugins", "ignored.php"), strings.Repeat(" ", wpHeaderBytes)+"Plugin Name: Too Late\nVersion: 9.9.9")
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "mu-plugins", "security-loader.php"), "<?php\nPlugin Name: Security Loader\nVersion: 2.4\n")
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "themes", "twentytwentysix", "style.css"), `/*
Theme Name: Private Branded Theme
Version: 1.2
*/
`)
	entries, exists, directoryComplete := readBoundedDirectory(root, "wp-content/plugins", maxPluginEntriesPerSite)
	if !exists || !directoryComplete || len(entries) != 3 {
		t.Fatalf("plugin directory entries=%d exists=%v complete=%v", len(entries), exists, directoryComplete)
	}
	name, version, state := readWordPressHeaders(root, "wp-content/plugins/hello.php", "Plugin Name", "Version")
	if state != wpOpenOK || name != "Hello Dolly" || version != "1.7.2" {
		t.Fatalf("single plugin headers name=%q version=%q state=%v", name, version, state)
	}
	probe := cmsinventory.Component{Name: "hello", Version: version, Kind: "plugin", InstanceKey: root, SiteRoot: root}
	if !cmsinventory.ValidComponent(probe) {
		t.Fatalf("valid plugin probe rejected: %#v", probe)
	}

	plugins, complete := inventoryWordPressPlugins([]Site{{Root: root}}, true)
	if !complete || len(plugins) != 3 || plugins[0].Name != "hello" || plugins[1].Name != "wordfence" ||
		plugins[1].Version != "8.0.3" || plugins[2].Name != "security-loader" {
		t.Fatalf("plugins=%#v complete=%v", plugins, complete)
	}
	themes, complete := inventoryWordPressThemes([]Site{{Root: root}}, true)
	if !complete || len(themes) != 1 || themes[0].Name != "twentytwentysix" || themes[0].Version != "1.2" {
		t.Fatalf("themes=%#v complete=%v", themes, complete)
	}

	c := New(Config{}, nil)
	var events []model.Event
	c.emitExtensionInventories([]Site{{Root: root}}, true, func(event model.Event) error { events = append(events, event); return nil })
	c.emitExtensionInventories([]Site{{Root: root}}, true, func(event model.Event) error { events = append(events, event); return nil })
	if len(events) != 2 {
		t.Fatalf("events=%d, want one plugin and one theme snapshot", len(events))
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"Secret Customer Plugin Name", "Private Branded Theme", "must-not-leak"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("inventory leaked non-contract header/content %q: %s", secret, encoded)
		}
	}
}

func TestWordPressExtensionInventoryFailsClosedOnAmbiguity(t *testing.T) {
	requireLinuxInventoryTest(t)
	root := t.TempDir()
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "plugins", "ambiguous", "a.php"), "<?php\nPlugin Name: A\nVersion: 1.0\n")
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "plugins", "ambiguous", "b.php"), "<?php\nPlugin Name: B\nVersion: 2.0\n")
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "plugins", "versionless", "versionless.php"), "<?php\nPlugin Name: No Version\n")
	coreTestWriteFile(t, filepath.Join(root, "wp-content", "themes", "versionless", "style.css"), "Theme Name: No Version\n")

	plugins, pluginsComplete := inventoryWordPressPlugins([]Site{{Root: root}}, true)
	if pluginsComplete || len(plugins) != 0 {
		t.Fatalf("plugins=%#v complete=%v", plugins, pluginsComplete)
	}
	themes, themesComplete := inventoryWordPressThemes([]Site{{Root: root}}, true)
	if themesComplete || len(themes) != 0 {
		t.Fatalf("themes=%#v complete=%v", themes, themesComplete)
	}
}

func TestWordPressExtensionInventoryRejectsSymlinkedMetadata(t *testing.T) {
	requireLinuxInventoryTest(t)
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "plugin.php")
	coreTestWriteFile(t, target, "<?php\nPlugin Name: Linked\nVersion: 1.0\n")
	pluginDir := filepath.Join(root, "wp-content", "plugins", "linked")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(pluginDir, "linked.php")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	plugins, complete := inventoryWordPressPlugins([]Site{{Root: root}}, true)
	if complete || len(plugins) != 0 {
		t.Fatalf("plugins=%#v complete=%v", plugins, complete)
	}
}

func TestWordPressExtensionInventoryRejectsIntermediateDirectorySymlink(t *testing.T) {
	requireLinuxInventoryTest(t)
	root := t.TempDir()
	external := filepath.Join(t.TempDir(), "plugins")
	coreTestWriteFile(t, filepath.Join(external, "outside", "outside.php"), "<?php\nPlugin Name: Outside\nVersion: secret-version\n")
	if err := os.MkdirAll(filepath.Join(root, "wp-content"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(root, "wp-content", "plugins")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	plugins, complete := inventoryWordPressPlugins([]Site{{Root: root}}, true)
	if complete || len(plugins) != 0 {
		t.Fatalf("plugins=%#v complete=%v", plugins, complete)
	}
}
