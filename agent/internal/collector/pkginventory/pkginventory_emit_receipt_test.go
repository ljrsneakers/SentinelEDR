package pkginventory

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: the inventory digest is recorded only after the pipeline accepts
// the snapshot, so a rejected census is re-sent on the next scan instead of
// being suppressed until the package set changes.
func TestScanRejectedSnapshotIsResentNextScan(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=debian\nVERSION_ID=12\n")
	mustWrite(t, filepath.Join(root, "var", "lib", "dpkg", "status"),
		"Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1\n")
	c := New(Config{Root: root, MaxPackages: 10}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	for _, rejection := range []error{collector.ErrQueueFull, collector.ErrStopping} {
		offers := 0
		c.scan(context.Background(), func(model.Event) error { offers++; return rejection })
		if offers != 1 || c.lastDigest != "" {
			t.Fatalf("%v: offers=%d lastDigest=%q, want one offer and no committed digest", rejection, offers, c.lastDigest)
		}
	}

	var accepted []model.Event
	c.scan(context.Background(), func(e model.Event) error { accepted = append(accepted, e); return nil })
	if len(accepted) != 1 || c.lastDigest == "" {
		t.Fatalf("retry accepted=%d lastDigest=%q, want the snapshot and a committed digest", len(accepted), c.lastDigest)
	}
	committed := c.lastDigest

	again := 0
	c.scan(context.Background(), func(model.Event) error { again++; return nil })
	if again != 0 {
		t.Fatalf("unchanged inventory re-sent %d times after acceptance", again)
	}

	// A changed inventory that is rejected keeps the previous digest, so the
	// change is offered again rather than lost.
	mustWrite(t, filepath.Join(root, "var", "lib", "dpkg", "status"),
		"Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-1\n")
	c.scan(context.Background(), func(model.Event) error { return collector.ErrQueueFull })
	if c.lastDigest != committed {
		t.Fatal("rejected changed inventory advanced the digest")
	}
	changed := 0
	c.scan(context.Background(), func(model.Event) error { changed++; return nil })
	if changed != 1 || c.lastDigest == committed {
		t.Fatalf("changed inventory offers=%d, want re-sent once and digest advanced", changed)
	}
}
