package wordpress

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

// budgetPluginSnapshot builds a complete plugin census of n components on one
// site whose versions come from version(i).
func budgetPluginSnapshot(root string, n int, version func(int) string) cmsinventory.Snapshot {
	components := make([]cmsinventory.Component, n)
	for i := range components {
		components[i] = cmsinventory.Component{
			Name: fmt.Sprintf("p%04d", i), Version: version(i), Kind: "plugin", InstanceKey: root, SiteRoot: root,
		}
	}
	return cmsinventory.Snapshot{Ecosystem: cmsinventory.WordPressPluginEcosystem, Components: components, Complete: true}
}

// budgetAssertCheapestKept checks that the kept subset is a prefix of budget
// order: no dropped component is cheaper than a kept one.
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
	snapshot := budgetPluginSnapshot("/www/a", 3, func(i int) string { return fmt.Sprintf("1.%d", i) })
	want, wantDigest, err := cmsinventory.Event(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	got, digest, err := inventoryOffer(snapshot)
	if err != nil || digest != wantDigest || got.Data["complete"] != true || got.Data["component_count"] != 3 ||
		got.Message != want.Message {
		t.Fatalf("offer = %v %q complete=%v count=%v", err, digest, got.Data["complete"], got.Data["component_count"])
	}
}

// TestInventoryBudgetFilesystem2048PluginsAnd2048MUPlugins reproduces D-46:
// one site with 2048 plugins and 2048 mu-plugins whose site-writable versions
// are long. The full snapshot exceeds the buffer budget, so the offered one is
// the cheapest admissible subset, marked incomplete, and its digest is
// recorded only after acceptance and not offered again while unchanged.
func TestInventoryBudgetFilesystem2048PluginsAnd2048MUPlugins(t *testing.T) {
	requireLinuxInventoryTest(t)
	root := t.TempDir()
	long := "1." + strings.Repeat("9", 498)
	for i := 0; i < 2048; i++ {
		// The cheap plugins sort last by name, so a positional order would
		// drop them first.
		name, version := fmt.Sprintf("p%04d.php", i), long
		if i < 16 {
			name, version = fmt.Sprintf("z%04d.php", i), fmt.Sprintf("1.0.%d", i)
		}
		coreTestWriteFile(t, filepath.Join(root, "wp-content", "plugins", name),
			"<?php\n/*\nPlugin Name: P\nVersion: "+version+"\n*/\n")
		coreTestWriteFile(t, filepath.Join(root, "wp-content", "mu-plugins", fmt.Sprintf("m%04d.php", i)),
			"<?php\n/*\nPlugin Name: M\nVersion: "+long+"\n*/\n")
	}
	plugins, _ := inventoryWordPressPlugins([]Site{{Root: root}}, true)
	if len(plugins) != 4096 {
		t.Fatalf("inventoried %d plugins, want 4096", len(plugins))
	}
	full, _, err := cmsinventory.Event(cmsinventory.Snapshot{Ecosystem: cmsinventory.WordPressPluginEcosystem, Components: plugins})
	if err != nil || buffer.Admissible(full) {
		t.Fatalf("fixture does not exceed the buffer budget (err=%v)", err)
	}

	c := New(Config{}, nil)
	var events []model.Event
	emit := budgetPipelineEmit(&events)
	if !c.emitExtensionInventories([]Site{{Root: root}}, true, emit) {
		t.Fatal("inventory delivery reported a rejection")
	}
	if len(events) != 2 || events[0].Data["ecosystem"] != cmsinventory.WordPressPluginEcosystem {
		t.Fatalf("events = %d, want plugin and theme snapshots", len(events))
	}
	offered := events[0]
	kept := budgetEventComponents(t, offered)
	if offered.Data["complete"] != false || len(kept) == 0 || len(kept) >= len(plugins) ||
		offered.Data["component_count"] != len(kept) {
		t.Fatalf("offered complete=%v components=%d", offered.Data["complete"], len(kept))
	}
	t.Logf("kept %d of %d plugins", len(kept), len(plugins))
	cheap := 0
	for _, component := range kept {
		if len(component.Version) < 16 {
			cheap++
		}
	}
	if cheap != 16 {
		t.Fatalf("kept %d of 16 cheap plugins", cheap)
	}
	budgetAssertCheapestKept(t, plugins, kept)
	if c.inventoryDigests[cmsinventory.WordPressPluginEcosystem] != offered.Data["digest"] {
		t.Fatal("recorded digest is not the digest of the accepted snapshot")
	}
	c.emitExtensionInventories([]Site{{Root: root}}, true, emit)
	if len(events) != 2 {
		t.Fatalf("unchanged oversized inventory was offered again (%d events)", len(events))
	}
}

// TestInventoryBudgetPathologicalLongNames uses maximum-length slugs, versions
// made of '<' (six encoded bytes each) and a 1 KiB root of '&': the encoded
// limit binds well before the raw one. The offer is admissible and maximal.
func TestInventoryBudgetPathologicalLongNames(t *testing.T) {
	root := "/" + strings.Repeat("&", cmsinventory.MaxInstanceKeyBytes-1)
	snapshot := budgetPluginSnapshot(root, cmsinventory.MaxExtensionComponents, func(int) string {
		return strings.Repeat("<", cmsinventory.MaxVersionBytes)
	})
	for i := range snapshot.Components {
		snapshot.Components[i].Name = fmt.Sprintf("p%04d", i) + strings.Repeat("a", cmsinventory.MaxComponentNameBytes-5)
		if !cmsinventory.ValidComponent(snapshot.Components[i]) {
			t.Fatal("fixture component is invalid")
		}
	}
	event, digest, err := inventoryOffer(snapshot)
	if err != nil || !buffer.Admissible(event) || event.Data["complete"] != false {
		t.Fatalf("offer err=%v admissible=%v complete=%v", err, buffer.Admissible(event), event.Data["complete"])
	}
	kept := budgetEventComponents(t, event)
	t.Logf("kept %d of %d pathological components", len(kept), len(snapshot.Components))
	ordered := inventoryBudgetOrder(snapshot.Components)
	next, _, err := cmsinventory.Event(cmsinventory.Snapshot{
		Ecosystem: snapshot.Ecosystem, Components: ordered[:len(kept)+1],
	})
	if err != nil || buffer.Admissible(next) {
		t.Fatalf("offer with %d components is not the largest admissible subset", len(kept))
	}
	budgetAssertCheapestKept(t, snapshot.Components, kept)
	if digest != event.Data["digest"] {
		t.Fatal("offer digest does not identify the offered event")
	}
}

// TestInventoryOfferIsIndependentOfDiscoveryOrder: the kept subset, and so the
// digest, is a function of the inventory content only.
func TestInventoryOfferIsIndependentOfDiscoveryOrder(t *testing.T) {
	snapshot := budgetOversizedSnapshot()
	_, digest, err := inventoryOffer(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	shuffled := append([]cmsinventory.Component(nil), snapshot.Components...)
	rand.New(rand.NewSource(46)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	_, shuffledDigest, err := inventoryOffer(cmsinventory.Snapshot{Ecosystem: snapshot.Ecosystem, Components: shuffled, Complete: true})
	if err != nil || shuffledDigest != digest {
		t.Fatal("offered subset depends on discovery order")
	}
}

// budgetOversizedSnapshot exceeds the raw budget through long versions; the
// first eight components are cheap and the rest cycle through 50 lengths.
func budgetOversizedSnapshot() cmsinventory.Snapshot {
	return budgetPluginSnapshot("/www/wwwroot/site", cmsinventory.MaxExtensionComponents, func(i int) string {
		if i < 8 {
			return "1.0"
		}
		return "2." + strings.Repeat("7", 450+i%50)
	})
}

// TestInventoryBudgetDigestCommittedOnlyAfterAcceptance: a backpressure
// rejection ends the round and an ErrEventTooLarge refusal does not, but
// neither records the digest; only an accepted offer does, after which the
// unchanged inventory is not offered again.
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
	if !buffer.Admissible(offered[2]) || offered[0].Data["digest"] != offered[2].Data["digest"] {
		t.Fatal("retries did not offer the same admissible snapshot")
	}
	c.emitVersionSnapshot(snapshot, emit)
	if len(offered) != 3 {
		t.Fatalf("unchanged inventory offered %d times, want 3", len(offered))
	}
}

// TestInventoryBudgetTailChanges: a change confined to dropped components does
// not resend the identical offer, while a change that alters the kept subset
// (here a dropped plugin becoming cheap) produces a new offer that carries it.
func TestInventoryBudgetTailChanges(t *testing.T) {
	snapshot := budgetOversizedSnapshot()
	c := New(Config{}, nil)
	var events []model.Event
	emit := budgetPipelineEmit(&events)
	c.emitVersionSnapshot(snapshot, emit)
	if len(events) != 1 {
		t.Fatalf("events = %d", len(events))
	}
	keptKeys := make(map[string]bool)
	for _, component := range budgetEventComponents(t, events[0]) {
		keptKeys[budgetComponentKey(component)] = true
	}
	dropped := -1
	for i := len(snapshot.Components) - 1; i >= 0; i-- {
		if !keptKeys[budgetComponentKey(snapshot.Components[i])] {
			dropped = i
			break
		}
	}
	if dropped < 0 {
		t.Fatal("fixture dropped nothing")
	}

	snapshot.Components[dropped].Version = "3." + strings.Repeat("8", len(snapshot.Components[dropped].Version)-2)
	c.emitVersionSnapshot(snapshot, emit)
	if len(events) != 1 {
		t.Fatal("change confined to the dropped tail resent an identical snapshot")
	}

	snapshot.Components[dropped].Version = "0.9"
	c.emitVersionSnapshot(snapshot, emit)
	if len(events) != 2 {
		t.Fatal("dropped plugin that now fits was not offered")
	}
	found := false
	for _, component := range budgetEventComponents(t, events[1]) {
		found = found || (component.Name == snapshot.Components[dropped].Name && component.Version == "0.9")
	}
	if !found || events[1].Data["complete"] != false {
		t.Fatal("new offer does not carry the now-cheap plugin")
	}
}

// TestEmitFindingsSkipsOnlyOversizedFinding: an ErrEventTooLarge refusal
// skips that finding (never committed) and the pass continues, while a
// backpressure rejection still ends the round's emission.
func TestEmitFindingsSkipsOnlyOversizedFinding(t *testing.T) {
	findings := []Finding{
		{ID: "r", Target: "/www/a/one.php", Title: "one", Severity: model.SevHigh},
		{ID: "r", Target: "/www/a/two.php", Title: "two", Severity: model.SevHigh},
		{ID: "r", Target: "/www/a/three.php", Title: "three", Severity: model.SevHigh},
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
	if !delivered || calls != 3 || c.seen[dedupKey(findings[0])] || !c.seen[dedupKey(findings[2])] {
		t.Fatalf("delivered=%v calls=%d seen=%v", delivered, calls, c.seen)
	}

	c = New(Config{}, nil)
	calls = 0
	delivered = c.emitFindings(findings, func(model.Event) error {
		calls++
		return collector.ErrQueueFull
	})
	if delivered || calls != 1 || len(c.seen) != 0 {
		t.Fatalf("queue-full: delivered=%v calls=%d", delivered, calls)
	}
}

// TestEmitExtensionInventoriesContinuesAfterOversizedRefusal: a refused plugin
// snapshot leaves its digest uncommitted and does not hold back the theme one.
func TestEmitExtensionInventoriesContinuesAfterOversizedRefusal(t *testing.T) {
	c := New(Config{}, nil)
	var offered []string
	emit := func(event model.Event) error {
		ecosystem, _ := event.Data["ecosystem"].(string)
		offered = append(offered, ecosystem)
		if ecosystem == cmsinventory.WordPressPluginEcosystem {
			return collector.ErrEventTooLarge
		}
		return nil
	}
	if !c.emitExtensionInventories([]Site{{Root: t.TempDir()}}, true, emit) {
		t.Fatal("oversized refusal ended the round")
	}
	if len(offered) != 2 || offered[1] != cmsinventory.WordPressThemeEcosystem {
		t.Fatalf("offered = %q", offered)
	}
	if _, committed := c.inventoryDigests[cmsinventory.WordPressPluginEcosystem]; committed {
		t.Fatal("refused plugin snapshot digest was committed")
	}
	if c.inventoryDigests[cmsinventory.WordPressThemeEcosystem] == "" {
		t.Fatal("accepted theme snapshot digest was not committed")
	}
}
