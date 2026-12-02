package cmsdbaudit

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/model"
)

// M4.517a: the committed set per target is (previous ∩ observed) ∪ accepted.
// A rejected item is offered again next scan; a vanished one is still pruned.

type receiptEmitter struct {
	limit    int
	err      error
	offers   int
	accepted []model.Event
}

func (r *receiptEmitter) emit(e model.Event) error {
	r.offers++
	if r.limit >= 0 && len(r.accepted) >= r.limit {
		return r.err
	}
	r.accepted = append(r.accepted, e)
	return nil
}

func receiptTarget(root string) target {
	return target{CMS: "wordpress", SiteRoot: root}
}

func receiptCommitted(c *Collector, tg target) []string {
	keys := make([]string, 0, len(c.seen[targetKey(tg)]))
	for k := range c.seen[targetKey(tg)] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func receiptAccount(id int64, name string) account {
	return account{ID: id, Name: name, Role: "administrator", Enabled: true}
}

func TestEmitSnapshotCommitsPreviousObservedPlusAccepted(t *testing.T) {
	c := newWithAudit(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	tg := receiptTarget("/www/wwwroot/receipt.test")
	a1, a2, a3 := receiptAccount(1, "one"), receiptAccount(2, "two"), receiptAccount(3, "three")
	keyA := func(a account) string {
		return "account|" + strconv.FormatInt(a.ID, 10) + "|" + a.Name + "|administrator|true"
	}

	// Round 1: two of three accounts accepted, the plugin is never offered.
	first := &receiptEmitter{limit: 2, err: collector.ErrQueueFull}
	if c.emitSnapshot(tg, snapshot{Accounts: []account{a1, a2, a3}, ActivePlugins: []string{"p1/p1.php"}}, first.emit, true) {
		t.Fatal("rejected snapshot reported delivery")
	}
	if first.offers != 3 {
		t.Fatalf("offers=%d, want 3 (stop after the first rejection)", first.offers)
	}
	if got := receiptCommitted(c, tg); strings.Join(got, ",") != strings.Join([]string{keyA(a1), keyA(a2)}, ",") {
		t.Fatalf("committed %v, want only the 2 accepted accounts", got)
	}

	// Round 2: a1 vanished, a3 and the plugin are new to the committed set, p2
	// appears; one acceptance (a3) then a rejection (p1).
	second := &receiptEmitter{limit: 1, err: collector.ErrStopping}
	if c.emitSnapshot(tg, snapshot{Accounts: []account{a2, a3}, ActivePlugins: []string{"p1/p1.php", "p2/p2.php"}}, second.emit, true) {
		t.Fatal("rejected snapshot reported delivery")
	}
	if second.offers != 2 {
		t.Fatalf("offers=%d, want a3 then p1 only", second.offers)
	}
	want := []string{keyA(a3), keyA(a2)}
	sort.Strings(want)
	if got := receiptCommitted(c, tg); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("committed %v, want (prev ∩ observed) ∪ accepted = %v", got, want)
	}

	// Round 3: everything accepted; only the two plugins are offered.
	third := &receiptEmitter{limit: -1}
	if !c.emitSnapshot(tg, snapshot{Accounts: []account{a2, a3}, ActivePlugins: []string{"p1/p1.php", "p2/p2.php"}}, third.emit, true) {
		t.Fatal("healthy snapshot reported failure")
	}
	if len(third.accepted) != 2 || third.accepted[0].Data["plugin"] != "p1/p1.php" || third.accepted[1].Data["plugin"] != "p2/p2.php" {
		t.Fatalf("round 3 accepted %+v, want only the two plugins", third.accepted)
	}
	if got := len(c.seen[targetKey(tg)]); got != 4 {
		t.Fatalf("committed %d items, want 4", got)
	}
}

// TestEmitSnapshotDeferredDeliveryStillPrunes: entering with deliver=false
// offers nothing but still recomputes the committed set, dropping a vanished
// item and keeping a still-observed one.
func TestEmitSnapshotDeferredDeliveryStillPrunes(t *testing.T) {
	c := newWithAudit(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	tg := receiptTarget("/www/wwwroot/deferred.test")
	a1, a2 := receiptAccount(1, "one"), receiptAccount(2, "two")
	all := &receiptEmitter{limit: -1}
	c.emitSnapshot(tg, snapshot{Accounts: []account{a1, a2}}, all.emit, true)

	none := &receiptEmitter{limit: -1}
	if c.emitSnapshot(tg, snapshot{Accounts: []account{a2, receiptAccount(3, "three")}}, none.emit, false) {
		t.Fatal("deferred delivery reported success")
	}
	if none.offers != 0 {
		t.Fatalf("deferred delivery offered %d events", none.offers)
	}
	got := receiptCommitted(c, tg)
	if len(got) != 1 || !strings.Contains(got[0], "|two|") {
		t.Fatalf("committed %v, want only the still-observed account", got)
	}
}

// TestScanRejectionStopsLaterTargetsButKeepsTrackingThem drives scan with two
// targets: the first rejection stops offering for the rest of the scan,
// including the second target, which is re-offered next scan.
func TestScanRejectionStopsLaterTargetsButKeepsTrackingThem(t *testing.T) {
	first := writeCredential(t, credentialDocument{
		CMS: "wordpress", SiteRoot: "/www/wwwroot/first.test", Socket: "/run/mysqld/mysqld.sock",
		Database: "db1", Username: "audit", Password: "receipt-secret-1", TablePrefix: "wp_",
	})
	second := writeCredential(t, credentialDocument{
		CMS: "wordpress", SiteRoot: "/www/wwwroot/second.test", Socket: "/run/mysqld/mysqld.sock",
		Database: "db2", Username: "audit", Password: "receipt-secret-2", TablePrefix: "wp_",
	})
	audit := func(context.Context, target) (snapshot, error) {
		return snapshot{Accounts: []account{receiptAccount(1, "admin"), receiptAccount(2, "editor")}}, nil
	}
	c := newWithAudit(Config{CredentialFiles: []string{first, second}}, slog.New(slog.NewTextHandler(io.Discard, nil)), audit)

	scan1 := &receiptEmitter{limit: 1, err: collector.ErrQueueFull}
	c.scan(context.Background(), scan1.emit)
	if scan1.offers != 2 || len(scan1.accepted) != 1 {
		t.Fatalf("scan 1 offers=%d accepted=%d, want 2/1 and nothing offered for the second target", scan1.offers, len(scan1.accepted))
	}
	scan2 := &receiptEmitter{limit: -1}
	c.scan(context.Background(), scan2.emit)
	if len(scan2.accepted) != 3 {
		t.Fatalf("scan 2 accepted %d, want the 3 unsent items", len(scan2.accepted))
	}
	for _, e := range scan2.accepted {
		if e.TraceKey == scan1.accepted[0].TraceKey {
			t.Fatalf("accepted item re-offered: %s", e.TraceKey)
		}
	}
	scan3 := &receiptEmitter{limit: -1}
	c.scan(context.Background(), scan3.emit)
	if scan3.offers != 0 {
		t.Fatalf("converged scan offered %d", scan3.offers)
	}
}
