package wordpress

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func TestEmitInventoryVersionFactsAndSuppressesUnchanged(t *testing.T) {
	c := New(Config{}, nil)
	var events []model.Event
	emit := func(event model.Event) error { events = append(events, event); return nil }
	sites := []Site{{Root: "/www/b", Version: "6.8.1"}, {Root: "/www/a", Version: ""}}
	c.emitInventory(sites, true, emit)
	c.emitInventory(sites, true, emit)
	if len(events) != 1 {
		t.Fatalf("events=%d", len(events))
	}
	if events[0].Data["attack_type"] != "cms_inventory" || events[0].Data["complete"] != false ||
		events[0].Data["component_count"] != 1 {
		t.Fatalf("data=%#v", events[0].Data)
	}
}

func TestDiscoverSitesSymlinkMakesClosureIncomplete(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "linked-site")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	sites, complete := DiscoverSites([]string{root}, 64)
	if len(sites) != 0 || complete {
		t.Fatalf("sites=%#v complete=%v", sites, complete)
	}
}
