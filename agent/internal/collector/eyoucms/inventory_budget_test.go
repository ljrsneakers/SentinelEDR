package eyoucms

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentineledr/agent/internal/collector"
	"github.com/sentineledr/agent/internal/collector/cmsinventory"
	"github.com/sentineledr/agent/internal/core/buffer"
	"github.com/sentineledr/agent/internal/model"
)

// budgetPipelineEmit mimics the agent pipeline's D-46 pre-check: it refuses
// what the buffer would refuse and records what it accepts.
func budgetPipelineEmit(events *[]model.Event) collector.Emit {
	return func(event model.Event) error {
		if !buffer.Admissible(event) {
			return collector.ErrEventTooLarge
		}
		*events = append(*events, event)
		return nil
	}
}

func budgetEventComponents(t *testing.T, event model.Event) []cmsinventory.Component {
	t.Helper()
	components, ok := event.Data["components"].([]cmsinventory.Component)
	if !ok {
		t.Fatalf("components = %T", event.Data["components"])
	}
	return components
}

func budgetComponentKey(c cmsinventory.Component) string { return c.InstanceKey + "\x00" + c.Name }

func budgetWeappSnapshot(root string, n int, version func(int) string) cmsinventory.Snapshot {
	components := make([]cmsinventory.Component, n)
	for i := range components {
		components[i] = cmsinventory.Component{
			Name: fmt.Sprintf("w%04d", i), Version: version(i), Kind: "plugin", InstanceKey: root, SiteRoot: root,
		}
	}
	return cmsinventory.Snapshot{Ecosystem: cmsinventory.EyouCMSWeappEcosystem, Components: components, Complete: true}
}

func budgetAssertCheapestKept(t *testing.T, all, kept []cmsinventory.Component) {
	t.Helper()
	keptKeys := make(map[string]bool, len(kept))
	maxKept := 0
	for _, c := range kept {
		keptKeys[budgetComponentKey(c)] = true
		maxKept = max(maxKept, inventoryComponentCost(c))
	}
	for _, c := range all {
		if !keptKeys[budgetComponentKey(c)] && inventoryComponentCost(c) < maxKept {
			t.Fatalf("dropped %s (cost %d) while keeping cost %d", c.Name, inventoryComponentCost(c), maxKept)
		}
	}
}

func TestInventoryOfferUnderBudgetIsUnchanged(t *testing.T) {
	snapshot := budgetWeappSnapshot("/www/a", 3, func(i int) string { return fmt.Sprintf("v1.%d", i) })
	_, wantDigest, err := cmsinventory.Event(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	got, digest, err := inventoryOffer(snapshot)
	if err != nil || digest != wantDigest || got.Data["complete"] != true || got.Data["component_count"] != 3 {
		t.Fatalf("offer = %v %q complete=%v count=%v", err, digest, got.Data["complete"], got.Data["component_count"])
	}
}

// TestInventoryBudgetFilesystem4096Weapps is the EyouCMS form of D-46: four
// sites at the 1024-weapp per-site cap (the same 4096 components as 2048
// WordPress plugins plus 2048 mu-plugins) with long site-writable versions.
func TestInventoryBudgetFilesystem4096Weapps(t *testing.T) {
	requireLinuxWeappInventoryTest(t)
	long := "v1." + strings.Repeat("9", 497)
	sites := make([]Site, 4)
	for s := range sites {
		sites[s].Root = t.TempDir()
		for i := 0; i < maxWeappEntriesPerSite; i++ {
			version := long
			if s == 3 && i >= maxWeappEntriesPerSite-16 { // last site, last names
				version = fmt.Sprintf("v1.0.%d", i)
			}
			code := fmt.Sprintf("W%d%04d", s, i)
			writeWeappTestFile(t, filepath.Join(sites[s].Root, "weapp", code, "config.php"),
				"<?php\nreturn array(\n    'code' => '"+code+"',\n    'version' => '"+version+"',\n);\n")
		}
	}
	weapps, complete := inventoryEyouCMSWeapps(sites, true)
	if len(weapps) != 4096 {
		t.Fatalf("inventoried %d weapps (complete=%v), want 4096", len(weapps), complete)
	}
	full, _, err := cmsinventory.Event(cmsinventory.Snapshot{Ecosystem: cmsinventory.EyouCMSWeappEcosystem, Components: weapps, Complete: complete})
	if err != nil || buffer.Admissible(full) {
		t.Fatalf("fixture does not exceed the buffer budget (err=%v)", err)
	}

	c := New(Config{}, nil)
	var events []model.Event
	emit := budgetPipelineEmit(&events)
	if !c.emitWeappInventory(sites, true, emit) || len(events) != 1 {
		t.Fatalf("weapp inventory not delivered (%d events)", len(events))
	}
	kept := budgetEventComponents(t, events[0])
	t.Logf("kept %d of %d weapps", len(kept), len(weapps))
	if events[0].Data["complete"] != false || len(kept) == 0 || len(kept) >= len(weapps) {
		t.Fatalf("offered complete=%v components=%d", events[0].Data["complete"], len(kept))
	}
	cheap := 0
	for _, component := range kept {
		if len(component.Version) < 16 {
			cheap++
		}
	}
	if cheap != 16 {
		t.Fatalf("kept %d of 16 cheap weapps from the last-discovered site", cheap)
	}
	budgetAssertCheapestKept(t, weapps, kept)
	if c.inventoryDigests[cmsinventory.EyouCMSWeappEcosystem] != events[0].Data["digest"] {
		t.Fatal("recorded digest is not the digest of the accepted snapshot")
	}
	c.emitWeappInventory(sites, true, emit)
	if len(events) != 1 {
		t.Fatal("unchanged oversized inventory was offered again")
	}
}

// TestInventoryBudgetPathologicalLongNames: maximum-length names, versions of
// '<' and a 1 KiB root of '&' make the encoded limit bind first.
func TestInventoryBudgetPathologicalLongNames(t *testing.T) {
	root := "/" + strings.Repeat("&", cmsinventory.MaxInstanceKeyBytes-1)
	snapshot := budgetWeappSnapshot(root, cmsinventory.MaxExtensionComponents, func(int) string {
		return strings.Repeat("<", cmsinventory.MaxVersionBytes)
	})
	for i := range snapshot.Components {
		snapshot.Components[i].Name = fmt.Sprintf("w%04d", i) + strings.Repeat("a", cmsinventory.MaxComponentNameBytes-5)
		if !cmsinventory.ValidComponent(snapshot.Components[i]) {
			t.Fatal("fixture component is invalid")
		}
	}
	event, digest, err := inventoryOffer(snapshot)
	if err != nil || !buffer.Admissible(event) || event.Data["complete"] != false || digest != event.Data["digest"] {
		t.Fatalf("offer err=%v complete=%v", err, event.Data["complete"])
	}
	kept := budgetEventComponents(t, event)
	ordered := inventoryBudgetOrder(snapshot.Components)
	next, _, err := cmsinventory.Event(cmsinventory.Snapshot{Ecosystem: snapshot.Ecosystem, Components: ordered[:len(kept)+1]})
	if err != nil || buffer.Admissible(next) {
		t.Fatalf("offer with %d components is not the largest admissible subset", len(kept))
	}
	budgetAssertCheapestKept(t, snapshot.Components, kept)
}

func budgetOversizedSnapshot() cmsinventory.Snapshot {
	return budgetWeappSnapshot("/www/wwwroot/site", cmsinventory.MaxExtensionComponents, func(i int) string {
		if i < 8 {
			return "v1.0"
		}
		return "v2." + strings.Repeat("7", 450+i%50)
	})
}

// TestInventoryBudgetDigestCommittedOnlyAfterAcceptance mirrors the WordPress
// case: rejections never record the digest; acceptance does, once.
func TestInventoryBudgetDigestCommittedOnlyAfterAcceptance(t *testing.T) {
	snapshot := budgetOversizedSnapshot()
	c := New(Config{}, nil)
	var offered []model.Event
	results := []error{collector.ErrQueueFull, collector.ErrEventTooLarge, nil}
	emit := func(event model.Event) error {
		offered = append(offered, event)
		err := results[0]
		results = results[1:]
		return err
	}
	if c.emitVersionSnapshot(snapshot, emit) {
		t.Fatal("queue-full rejection did not end the round")
	}
	if !c.emitVersionSnapshot(snapshot, emit) {
		t.Fatal("ErrEventTooLarge refusal ended the round")
	}
	if _, committed := c.inventoryDigests[snapshot.Ecosystem]; committed {
		t.Fatal("digest committed for a rejected snapshot")
	}
	if !c.emitVersionSnapshot(snapshot, emit) || c.inventoryDigests[snapshot.Ecosystem] != offered[2].Data["digest"] {
		t.Fatal("accepted snapshot digest was not committed")
	}
	c.emitVersionSnapshot(snapshot, emit)
	if len(offered) != 3 || !buffer.Admissible(offered[2]) {
		t.Fatalf("unchanged inventory offered %d times, want 3", len(offered))
	}
}

// TestInventoryBudgetTailChanges mirrors the WordPress case.
func TestInventoryBudgetTailChanges(t *testing.T) {
	snapshot := budgetOversizedSnapshot()
	shuffled := append([]cmsinventory.Component(nil), snapshot.Components...)
	rand.New(rand.NewSource(46)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	_, a, errA := inventoryOffer(snapshot)
	_, b, errB := inventoryOffer(cmsinventory.Snapshot{Ecosystem: snapshot.Ecosystem, Components: shuffled, Complete: true})
	if errA != nil || errB != nil || a != b {
		t.Fatal("offered subset depends on discovery order")
	}

	c := New(Config{}, nil)
	var events []model.Event
	emit := budgetPipelineEmit(&events)
	c.emitVersionSnapshot(snapshot, emit)
	keptKeys := make(map[string]bool)
	for _, component := range budgetEventComponents(t, events[0]) {
		keptKeys[budgetComponentKey(component)] = true
	}
	dropped := -1
	for i := len(snapshot.Components) - 1; i >= 0 && dropped < 0; i-- {
		if !keptKeys[budgetComponentKey(snapshot.Components[i])] {
			dropped = i
		}
	}
	if dropped < 0 {
		t.Fatal("fixture dropped nothing")
	}
	snapshot.Components[dropped].Version = "v3." + strings.Repeat("8", len(snapshot.Components[dropped].Version)-3)
	c.emitVersionSnapshot(snapshot, emit)
	if len(events) != 1 {
		t.Fatal("change confined to the dropped tail resent an identical snapshot")
	}
	snapshot.Components[dropped].Version = "v0.9"
	c.emitVersionSnapshot(snapshot, emit)
	if len(events) != 2 {
		t.Fatal("dropped weapp that now fits was not offered")
	}
	found := false
	for _, component := range budgetEventComponents(t, events[1]) {
		found = found || (component.Name == snapshot.Components[dropped].Name && component.Version == "v0.9")
	}
	if !found {
		t.Fatal("new offer does not carry the now-cheap weapp")
	}
}

// TestEmitFindingsSkipsOnlyOversizedFinding mirrors the WordPress case.
func TestEmitFindingsSkipsOnlyOversizedFinding(t *testing.T) {
	findings := []Finding{
		{ID: "r", Target: "/www/a/one.php", Title: "one", Severity: model.SevHigh},
		{ID: "r", Target: "/www/a/two.php", Title: "two", Severity: model.SevHigh},
	}
	c := New(Config{}, nil)
	calls := 0
	delivered := c.emitFindings(findings, func(model.Event) error {
		calls++
		if calls == 1 {
			return collector.ErrEventTooLarge
		}
		return nil
	})
	if !delivered || calls != 2 || c.seen[dedupKey(findings[0])] || !c.seen[dedupKey(findings[1])] {
		t.Fatalf("delivered=%v calls=%d", delivered, calls)
	}
}
