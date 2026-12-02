package eyoucms

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/model"
)

func TestEmitInventoryVersionFactsAndDiscoveryCompleteness(t *testing.T) {
	c := New(Config{}, nil)
	var events []model.Event
	c.emitInventory([]Site{{Root: "/www/a", Version: "1.6.7"}}, false, func(event model.Event) error {
		events = append(events, event)
		return nil
	})
	if len(events) != 1 || events[0].Data["complete"] != false || events[0].Data["component_count"] != 1 {
		t.Fatalf("events=%#v", events)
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
