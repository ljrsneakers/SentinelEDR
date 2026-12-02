package wordpress

import (
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/collector/cmsinventory"
	"github.com/sentineledr/agent/internal/model"
)

// TestPluginInventoryDropsInvisibleHeaderVersions is the end-to-end M4.504a
// regression: a site-writable plugin header whose Version carries a tab, an
// inner space or an invisible rune used to ride into the multi-site snapshot,
// where Center rejected the whole ecosystem and the evidence view failed
// closed. Such a plugin must now be dropped with the census marked incomplete
// while every healthy plugin is still reported.
func TestPluginInventoryDropsInvisibleHeaderVersions(t *testing.T) {
	requireLinuxInventoryTest(t)
	root := t.TempDir()
	plugin := func(slug, version string) {
		coreTestWriteFile(t, filepath.Join(root, "wp-content", "plugins", slug, slug+".php"),
			"<?php\n/* Plugin Name: "+slug+"\nVersion: "+version+"\n*/\n")
	}
	plugin("healthy", "1.2.3")
	plugin("tabbed", "1.0\t2")
	plugin("spaced", "2.0 beta")
	plugin("deleted", "3.0\x7f")
	plugin("nbsp", "4.0"+string(rune(0x00a0))+"x")
	plugin("zerowidth", "5.0"+string(rune(0x200b))+"x")

	components, complete := inventoryWordPressPlugins([]Site{{Root: root}}, true)
	if complete {
		t.Fatal("census with dropped plugins still claims complete=true")
	}
	if len(components) != 1 || components[0].Name != "healthy" || components[0].Version != "1.2.3" {
		t.Fatalf("components = %#v, want only the healthy plugin", components)
	}

	c := New(Config{}, nil)
	var events []model.Event
	c.emitExtensionInventories([]Site{{Root: root}}, true, func(event model.Event) error { events = append(events, event); return nil })
	for _, event := range events {
		if event.Data["ecosystem"] != cmsinventory.WordPressPluginEcosystem {
			continue
		}
		emitted, ok := event.Data["components"].([]cmsinventory.Component)
		if !ok || len(emitted) != 1 || event.Data["complete"] != false {
			t.Fatalf("plugin snapshot = %#v", event.Data)
		}
		return
	}
	t.Fatal("plugin snapshot was not emitted")
}
