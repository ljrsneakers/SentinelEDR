package scan

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/triage"
	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

const (
	ssSiteAID     = "14300000-0000-4000-8000-000000000011"
	ssSiteBID     = "14300000-0000-4000-8000-000000000012"
	ssSiteOtherID = "14300000-0000-4000-8000-000000000013"
)

func ssSiteIDForRoot(root string) string {
	switch root {
	case "/www/wwwroot/a.com", "/www/a":
		return ssSiteAID
	case "/www/wwwroot/b.com", "/www/b":
		return ssSiteBID
	default:
		return ssSiteOtherID
	}
}

// siteFakeStore is an in-memory store implementing BOTH storage.EventStore and
// storage.SiteStore, so a single instance can back a site-stamping Processor
// (NewProcessor(...).WithSites(store)). It records what the processor persists
// (events/findings) and what site-census work it performs (censuses/upsertN),
// and models the census→roots lifecycle: UpsertCensus rebuilds a server's roots
// so a later ListSiteRoots reload sees them and stamping starts to resolve.
//
// The mutex guards every field: Handle runs single-threaded in these tests, but
// keeping it makes the fake safe under `go test -race`.
type siteFakeStore struct {
	mu         sync.Mutex
	events     []storage.EventRow
	findings   []storage.FindingRow
	censuses   [][]storage.SiteInput
	roots      map[string][]storage.SiteRoot
	upsertN    int64
	listN      int64
	nextEvent  int64
	upsertErr  error
	listErr    error
	upsertPan  any
	listPan    any
	idempotent bool
	eventBySeq map[uint64]storage.EventWriteResult
	failFindN  int
	eventCalls int
	siteFailN  int
	eventErr   error
	nullErr    error
	serverID   string
}

// newSiteFakeStore returns a ready store with the roots map initialized.
func newSiteFakeStore() *siteFakeStore {
	return &siteFakeStore{
		roots:      make(map[string][]storage.SiteRoot),
		eventBySeq: make(map[uint64]storage.EventWriteResult),
	}
}

// Compile-time proof the fake satisfies both surfaces the stamping Processor needs.
var (
	_ storage.EventStore = (*siteFakeStore)(nil)
	_ storage.SiteStore  = (*siteFakeStore)(nil)
)

// --- storage.EventStore ---

func (s *siteFakeStore) ResolveAgent(_ context.Context, agentID string) (storage.AgentRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.serverID != "" {
		return storage.AgentRef{OrgID: storage.DefaultOrgID, ServerID: s.serverID}, nil
	}
	return storage.AgentRef{OrgID: storage.DefaultOrgID, ServerID: "srv-" + agentID}, nil
}

func (s *siteFakeStore) InsertEvent(_ context.Context, row storage.EventRow) (storage.EventWriteResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eventCalls++
	if s.eventErr != nil {
		return storage.EventWriteResult{}, s.eventErr
	}
	if row.SiteID == "" && s.nullErr != nil {
		return storage.EventWriteResult{}, s.nullErr
	}
	// 真实 Store 在幂等 key 已存在时先返回历史冻结事实，绝不按当前 Site
	// 重新执行首写 lineage 检查。
	if s.idempotent {
		if result, ok := s.eventBySeq[row.AgentSeq]; ok {
			return result, nil
		}
	}
	if row.SiteID == "" {
		if row.SiteMatchKind != storage.EventSiteMatchNone || row.SiteMatchValue != "" {
			return storage.EventWriteResult{}, storage.ErrInvalidEventSiteLineage
		}
	} else {
		switch row.SiteMatchKind {
		case storage.EventSiteMatchID:
			if row.SiteMatchValue != "" {
				return storage.EventWriteResult{}, storage.ErrInvalidEventSiteLineage
			}
		case storage.EventSiteMatchPath:
			if !strings.HasPrefix(row.SiteMatchValue, "/") {
				return storage.EventWriteResult{}, storage.ErrInvalidEventSiteLineage
			}
		case storage.EventSiteMatchDomain:
			if row.SiteMatchValue == "" || row.SiteMatchValue != strings.ToLower(row.SiteMatchValue) {
				return storage.EventWriteResult{}, storage.ErrInvalidEventSiteLineage
			}
		default:
			return storage.EventWriteResult{}, storage.ErrInvalidEventSiteLineage
		}
	}
	if row.SiteID != "" && s.siteFailN > 0 {
		s.siteFailN--
		return storage.EventWriteResult{}, storage.ErrInvalidEventSiteLineage
	}
	s.nextEvent++
	s.events = append(s.events, row)
	result := storage.EventWriteResult{ID: s.nextEvent, Inserted: true, SiteID: row.SiteID}
	if s.idempotent {
		replay := result
		replay.Inserted = false
		s.eventBySeq[row.AgentSeq] = replay
	}
	return result, nil
}

func (s *siteFakeStore) InsertFinding(_ context.Context, row storage.FindingRow) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failFindN > 0 {
		s.failFindN--
		return "", false, storage.ErrInvalidFindingLineage
	}
	s.findings = append(s.findings, row)
	return "finding-1", true, nil
}

// --- storage.SiteStore ---

func (s *siteFakeStore) UpsertCensus(_ context.Context, orgID, serverID string, sites []storage.SiteInput) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsertN++
	if s.upsertPan != nil {
		panic(s.upsertPan)
	}
	if s.upsertErr != nil {
		return s.upsertErr
	}
	s.censuses = append(s.censuses, sites)
	// Rebuild this server's roots so a subsequent ListSiteRoots reload lets the
	// resolver stamp events whose file lies under one of these doc_roots.
	rebuilt := make([]storage.SiteRoot, 0, len(sites))
	for _, si := range sites {
		domain := si.Domain
		if domain == "" {
			domain = si.DocRoot
		}
		rebuilt = append(rebuilt, storage.SiteRoot{SiteID: ssSiteIDForRoot(si.DocRoot), DocRoot: si.DocRoot, Domain: domain})
	}
	s.roots[serverID] = rebuilt
	return nil
}

func (s *siteFakeStore) ListSiteRoots(_ context.Context, _, serverID string) ([]storage.SiteRoot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listN++
	if s.listPan != nil {
		panic(s.listPan)
	}
	if s.listErr != nil {
		return nil, s.listErr
	}
	src := s.roots[serverID]
	out := make([]storage.SiteRoot, len(src)) // nil-safe: empty slice, never nil
	copy(out, src)
	return out, nil
}

// --- mutex-guarded getters/seeders for the tests ---

func (s *siteFakeStore) seedRoots(serverID string, roots []storage.SiteRoot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	frozen := storage.CloneSiteRoots(roots)
	for i := range frozen {
		if frozen[i].Domain == "" {
			frozen[i].Domain = frozen[i].DocRoot
		}
	}
	s.roots[serverID] = frozen
}

func (s *siteFakeStore) eventCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

func (s *siteFakeStore) eventCallCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.eventCalls
}

func (s *siteFakeStore) listCount() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listN
}

func (s *siteFakeStore) eventAt(i int) storage.EventRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.events[i]
}

func (s *siteFakeStore) findingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.findings)
}

func (s *siteFakeStore) findingAt(i int) storage.FindingRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findings[i]
}

func (s *siteFakeStore) upsertCount() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.upsertN
}

func (s *siteFakeStore) censusAt(i int) []storage.SiteInput {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.censuses[i]
}

// ssWebshellRecord builds a high-severity webshell event for agentID whose "file"
// entity is file. High severity makes it actionable, so a finding is built too.
func ssWebshellRecord(agentID, file string) pipeline.Record {
	return pipeline.Record{
		AgentID: agentID,
		Event: model.Event{
			Seq:      1,
			Type:     "webshell",
			Severity: "high",
			Score:    80,
			Title:    "eval",
			Entities: map[string]string{"file": file},
		},
	}
}

// ssInventoryRecord builds a siteguard INVENTORY event for agentID. records is
// the raw Data["site_records"] payload; it must be []any of map[string]any to
// mimic a JSON-decoded body (that is what parseSiteCensus expects).
func ssInventoryRecord(agentID string, records []any) pipeline.Record {
	return pipeline.Record{
		AgentID: agentID,
		Event: model.Event{
			Seq:  1,
			Type: "vuln",
			Data: map[string]any{
				"category":     "inventory",
				"site_records": records,
			},
		},
	}
}

// ssSiteProc builds a persistence-only processor with site stamping enabled,
// backed by the given fake for BOTH the event store and the site store.
func ssSiteProc(store *siteFakeStore) *Processor {
	return NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil).WithSites(store)
}

// Scenario 1: a file under a known doc_root stamps both the event and its finding.
func TestProcessorStampsEventAndFindingUnderKnownRoot(t *testing.T) {
	store := newSiteFakeStore()
	store.seedRoots("srv-agent-7", []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com"}})
	p := ssSiteProc(store)

	rec := ssWebshellRecord("agent-7", "/www/wwwroot/a.com/shell.php")
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if store.eventCount() != 1 {
		t.Fatalf("events persisted = %d, want 1", store.eventCount())
	}
	if got := store.eventAt(0).SiteID; got != ssSiteAID {
		t.Fatalf("event SiteID = %q, want %s", got, ssSiteAID)
	}
	if got := store.eventAt(0); got.SiteMatchKind != storage.EventSiteMatchPath || got.SiteMatchValue != "/www/wwwroot/a.com" {
		t.Fatalf("event Site match proof = (%d,%q), want path root", got.SiteMatchKind, got.SiteMatchValue)
	}
	if store.findingCount() != 1 {
		t.Fatalf("findings persisted = %d, want 1 (high severity is actionable)", store.findingCount())
	}
	if got := store.findingAt(0).SiteID; got != ssSiteAID {
		t.Fatalf("finding SiteID = %q, want %s", got, ssSiteAID)
	}
}

func TestProcessorInvalidCurrentSiteDowngradesWholeEventToUnattributed(t *testing.T) {
	store := newSiteFakeStore()
	store.seedRoots("srv-agent-stale", []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com"}})
	store.siteFailN = 1
	p := ssSiteProc(store)

	rec := ssWebshellRecord("agent-stale", "/www/wwwroot/a.com/shell.php")
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if got := store.eventCallCount(); got != 2 {
		t.Fatalf("InsertEvent calls = %d, want one failed site write plus one NULL retry", got)
	}
	if got := store.eventCount(); got != 1 {
		t.Fatalf("events persisted = %d, want 1", got)
	}
	if got := store.eventAt(0).SiteID; got != "" {
		t.Fatalf("event SiteID = %q, want empty after stale-site downgrade", got)
	}
	if got := store.eventAt(0); got.SiteMatchKind != storage.EventSiteMatchNone || got.SiteMatchValue != "" {
		t.Fatalf("downgraded event retained Site proof = (%d,%q)", got.SiteMatchKind, got.SiteMatchValue)
	}
	if _, exists := store.eventAt(0).Data["site_id"]; exists {
		t.Fatal("stale site_id remained in persisted event JSON")
	}
	if got := store.findingAt(0).SiteID; got != "" {
		t.Fatalf("finding SiteID = %q, want empty after stale-site downgrade", got)
	}
	p.siteMu.Lock()
	loaded := p.siteLoaded["srv-agent-stale"]
	p.siteMu.Unlock()
	if loaded {
		t.Fatal("stale-site downgrade left roots marked loaded")
	}
}

func TestProcessorStaleSiteDirtyReloadsBeforeNextEvent(t *testing.T) {
	tests := []struct {
		name        string
		secondRoots []storage.SiteRoot
		wantSite    string
	}{
		{name: "site removed", secondRoots: []storage.SiteRoot{}, wantSite: ""},
		{
			name: "site replaced",
			secondRoots: []storage.SiteRoot{{
				SiteID: ssSiteBID, DocRoot: "/www/wwwroot/a.com", Domain: "b.example",
			}},
			wantSite: ssSiteBID,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := newSiteFakeStore()
			serverID := "srv-agent-dirty"
			store.seedRoots(serverID, []storage.SiteRoot{{
				SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com", Domain: "a.example",
			}})
			store.siteFailN = 1
			processor := ssSiteProc(store)

			first := ssWebshellRecord("agent-dirty", "/www/wwwroot/a.com/first.php")
			if err := processor.Handle(context.Background(), first); err != nil {
				t.Fatalf("first Handle: %v", err)
			}
			store.seedRoots(serverID, test.secondRoots)
			second := ssWebshellRecord("agent-dirty", "/www/wwwroot/a.com/second.php")
			second.Event.Seq = 2
			if err := processor.Handle(context.Background(), second); err != nil {
				t.Fatalf("second Handle: %v", err)
			}

			if got := store.listCount(); got != 2 {
				t.Fatalf("ListSiteRoots calls = %d, want initial load plus dirty reload", got)
			}
			if got := store.eventCallCount(); got != 3 {
				t.Fatalf("InsertEvent calls = %d, want failed first Site + NULL retry + one reloaded write", got)
			}
			if got := store.eventAt(1).SiteID; got != test.wantSite {
				t.Fatalf("second event SiteID = %q, want %q", got, test.wantSite)
			}
			processor.siteMu.Lock()
			loaded := processor.siteLoaded[serverID]
			processor.siteMu.Unlock()
			if !loaded {
				t.Fatal("successful dirty reload did not restore loaded state")
			}
		})
	}
}

func TestProcessorStaleSiteDirtyKeepsRetryingAfterReloadFailure(t *testing.T) {
	store := newSiteFakeStore()
	serverID := "srv-agent-dirty-retry"
	store.seedRoots(serverID, []storage.SiteRoot{{
		SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com", Domain: "a.example",
	}})
	store.siteFailN = 2
	processor := ssSiteProc(store)

	first := ssWebshellRecord("agent-dirty-retry", "/www/wwwroot/a.com/first.php")
	if err := processor.Handle(context.Background(), first); err != nil {
		t.Fatalf("first Handle: %v", err)
	}
	store.mu.Lock()
	store.listErr = errors.New("site reload unavailable")
	store.mu.Unlock()
	second := ssWebshellRecord("agent-dirty-retry", "/www/wwwroot/a.com/second.php")
	second.Event.Seq = 2
	if err := processor.Handle(context.Background(), second); err != nil {
		t.Fatalf("second Handle: %v", err)
	}
	if got := store.eventAt(1).SiteID; got != "" {
		t.Fatalf("second event SiteID = %q, want NULL downgrade from preserved stale resolver", got)
	}
	processor.siteMu.Lock()
	loaded := processor.siteLoaded[serverID]
	processor.siteMu.Unlock()
	if loaded {
		t.Fatal("failed dirty reload marked roots loaded")
	}

	store.mu.Lock()
	store.listErr = nil
	store.mu.Unlock()
	store.seedRoots(serverID, []storage.SiteRoot{{
		SiteID: ssSiteBID, DocRoot: "/www/wwwroot/a.com", Domain: "b.example",
	}})
	third := ssWebshellRecord("agent-dirty-retry", "/www/wwwroot/a.com/third.php")
	third.Event.Seq = 3
	if err := processor.Handle(context.Background(), third); err != nil {
		t.Fatalf("third Handle: %v", err)
	}
	if got := store.listCount(); got != 3 {
		t.Fatalf("ListSiteRoots calls = %d, want initial load, failed reload, healthy retry", got)
	}
	if got := store.eventCallCount(); got != 5 {
		t.Fatalf("InsertEvent calls = %d, want two downgraded pairs plus one healthy write", got)
	}
	if got := store.eventAt(2).SiteID; got != ssSiteBID {
		t.Fatalf("third event SiteID = %q, want refreshed %q", got, ssSiteBID)
	}
}

func TestProcessorDoesNotDowngradeOrdinaryEventStoreFailure(t *testing.T) {
	store := newSiteFakeStore()
	store.seedRoots("srv-agent-db", []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com"}})
	store.eventErr = errors.New("database unavailable sentinel")
	p := ssSiteProc(store)

	err := p.Handle(context.Background(), ssWebshellRecord("agent-db", "/www/wwwroot/a.com/shell.php"))
	if err == nil {
		t.Fatal("Handle error = nil, want ordinary Store failure for PEL retry")
	}
	if got := store.eventCallCount(); got != 1 {
		t.Fatalf("InsertEvent calls = %d, want no NULL retry for ordinary failure", got)
	}
	if got := store.eventCount(); got != 0 {
		t.Fatalf("events persisted = %d, want 0", got)
	}
	p.siteMu.Lock()
	loaded := p.siteLoaded["srv-agent-db"]
	p.siteMu.Unlock()
	if !loaded {
		t.Fatal("ordinary Store failure incorrectly marked site roots dirty")
	}
	store.eventErr = nil
	retry := ssWebshellRecord("agent-db", "/www/wwwroot/a.com/retry.php")
	retry.Event.Seq = 2
	if err := p.Handle(context.Background(), retry); err != nil {
		t.Fatalf("healthy retry: %v", err)
	}
	if got := store.listCount(); got != 1 {
		t.Fatalf("ListSiteRoots calls = %d, want ordinary failure to keep loaded cache", got)
	}
}

func TestProcessorFailedNullRetryDoesNotChangeLoadedState(t *testing.T) {
	store := newSiteFakeStore()
	serverID := "srv-agent-null-failure"
	store.seedRoots(serverID, []storage.SiteRoot{{
		SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com", Domain: "a.example",
	}})
	store.siteFailN = 1
	store.nullErr = errors.New("NULL retry unavailable")
	processor := ssSiteProc(store)

	err := processor.Handle(context.Background(), ssWebshellRecord("agent-null-failure", "/www/wwwroot/a.com/shell.php"))
	if err == nil {
		t.Fatal("Handle error = nil, want failed NULL retry to remain pending")
	}
	processor.siteMu.Lock()
	loaded := processor.siteLoaded[serverID]
	processor.siteMu.Unlock()
	if !loaded {
		t.Fatal("failed NULL retry changed cache completion state")
	}
	if got := store.eventCallCount(); got != 2 {
		t.Fatalf("InsertEvent calls = %d, want Site failure plus one failed NULL retry", got)
	}
}

func TestProcessorEventReplayDoesNotMarkSiteRootsDirty(t *testing.T) {
	store := newSiteFakeStore()
	store.idempotent = true
	serverID := "srv-agent-replay-clean"
	store.seedRoots(serverID, []storage.SiteRoot{{
		SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com", Domain: "a.example",
	}})
	processor := ssSiteProc(store)
	rec := ssWebshellRecord("agent-replay-clean", "/www/wwwroot/a.com/shell.php")

	if _, inserted, siteID, err := processor.persistEvent(context.Background(), rec); err != nil || !inserted || siteID != ssSiteAID {
		t.Fatalf("first persistEvent = (inserted=%v, site=%q, err=%v)", inserted, siteID, err)
	}
	store.siteFailN = 1 // 若重放错误执行首写 Site 检查，就会触发固定失败。
	if _, inserted, siteID, err := processor.persistEvent(context.Background(), rec); err != nil || inserted || siteID != ssSiteAID {
		t.Fatalf("replay persistEvent = (inserted=%v, site=%q, err=%v)", inserted, siteID, err)
	}
	processor.siteMu.Lock()
	loaded := processor.siteLoaded[serverID]
	processor.siteMu.Unlock()
	if !loaded {
		t.Fatal("historical Event replay incorrectly marked current roots dirty")
	}
	if got := store.listCount(); got != 1 {
		t.Fatalf("ListSiteRoots calls = %d, want replay to reuse loaded roots", got)
	}
}

// Scenario 2: a file that lies under no known doc_root leaves the stamp empty.
func TestProcessorStampNoMatchIsEmpty(t *testing.T) {
	store := newSiteFakeStore()
	store.seedRoots("srv-agent-7", []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com"}})
	p := ssSiteProc(store)

	rec := ssWebshellRecord("agent-7", "/var/www/elsewhere/x.php")
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if store.eventCount() != 1 {
		t.Fatalf("events persisted = %d, want 1", store.eventCount())
	}
	if got := store.eventAt(0).SiteID; got != "" {
		t.Fatalf("event SiteID = %q, want empty (no matching root)", got)
	}
	// A finding is still built (high severity); if so, its stamp must be empty too.
	if store.findingCount() > 0 {
		if got := store.findingAt(0).SiteID; got != "" {
			t.Fatalf("finding SiteID = %q, want empty (no matching root)", got)
		}
	}
}

// Scenario 3:路径归属必须覆盖 Agent 对同服务器其它站点的显式声明。
func TestProcessorStampPrefersOwnedFilePathOverAgentSiteID(t *testing.T) {
	store := newSiteFakeStore()
	store.seedRoots("srv-agent-7", []storage.SiteRoot{
		{SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com"},
		{SiteID: ssSiteBID, DocRoot: "/www/wwwroot/b.com"},
	})
	p := ssSiteProc(store)

	rec := ssWebshellRecord("agent-7", "/www/wwwroot/a.com/shell.php")
	rec.Event.SiteID = ssSiteBID
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if store.eventCount() != 1 {
		t.Fatalf("events persisted = %d, want 1", store.eventCount())
	}
	if got := store.eventAt(0).SiteID; got != ssSiteAID {
		t.Fatalf("event SiteID = %q, want path-owned %s", got, ssSiteAID)
	}
	if got := store.findingAt(0).SiteID; got != ssSiteAID {
		t.Fatalf("finding SiteID = %q, want path-owned %s", got, ssSiteAID)
	}
	if got := store.eventAt(0).Data["site_id"]; got != ssSiteAID {
		t.Fatalf("event data site_id = %v, want sanitized %s", got, ssSiteAID)
	}
}

func TestProcessorStampAllowsOnlyServerOwnedExplicitSiteID(t *testing.T) {
	store := newSiteFakeStore()
	store.seedRoots("srv-agent-7", []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com", Domain: "a.example"}})
	store.seedRoots("srv-agent-8", []storage.SiteRoot{{SiteID: ssSiteOtherID, DocRoot: "/www/wwwroot/other.com"}})
	p := ssSiteProc(store)

	owned := ssWebshellRecord("agent-7", "")
	owned.Event.SiteID = ssSiteAID
	if err := p.Handle(context.Background(), owned); err != nil {
		t.Fatalf("owned Handle: %v", err)
	}
	if got := store.eventAt(0).SiteID; got != ssSiteAID {
		t.Fatalf("owned event SiteID = %q, want %s", got, ssSiteAID)
	}
	if got := store.eventAt(0); got.SiteMatchKind != storage.EventSiteMatchID || got.SiteMatchValue != "" {
		t.Fatalf("owned event proof = (%d,%q), want ID proof", got.SiteMatchKind, got.SiteMatchValue)
	}
	domain := ssWebshellRecord("agent-7", "")
	domain.Event.Seq = 2
	domain.Event.SiteID = "A.EXAMPLE"
	if err := p.Handle(context.Background(), domain); err != nil {
		t.Fatalf("domain Handle: %v", err)
	}
	if got := store.eventAt(1).SiteID; got != ssSiteAID {
		t.Fatalf("domain event SiteID = %q, want canonical %s", got, ssSiteAID)
	}
	if got := store.eventAt(1); got.SiteMatchKind != storage.EventSiteMatchDomain || got.SiteMatchValue != "a.example" {
		t.Fatalf("domain event proof = (%d,%q), want normalized domain", got.SiteMatchKind, got.SiteMatchValue)
	}

	forged := ssWebshellRecord("agent-7", "")
	forged.Event.Seq = 3
	forged.Event.SiteID = ssSiteOtherID
	if err := p.Handle(context.Background(), forged); err != nil {
		t.Fatalf("forged Handle: %v", err)
	}
	if got := store.eventAt(2).SiteID; got != "" {
		t.Fatalf("cross-server event SiteID = %q, want empty", got)
	}
	if got := store.findingAt(2).SiteID; got != "" {
		t.Fatalf("cross-server finding SiteID = %q, want empty", got)
	}
	if _, exists := store.eventAt(2).Data["site_id"]; exists {
		t.Fatal("cross-server site_id remained in persisted event data")
	}
}

// Scenario 4: an inventory event ingests the census and reloads the resolver,
// so a subsequent event for the same server is stamped end-to-end.
func TestProcessorCensusIngestEnablesLaterStamping(t *testing.T) {
	store := newSiteFakeStore()
	p := ssSiteProc(store)

	// 4a) INVENTORY event: site_records is []any of map[string]any (JSON-decode shape).
	records := []any{
		map[string]any{
			"doc_root":    "/www/wwwroot/b.com",
			"domain":      "b.com",
			"system_user": "www",
		},
	}
	if err := p.Handle(context.Background(), ssInventoryRecord("agent-9", records)); err != nil {
		t.Fatalf("Handle inventory: %v", err)
	}
	if store.upsertCount() != 1 {
		t.Fatalf("upsertN = %d, want 1 (inventory ingested once)", store.upsertCount())
	}
	census := store.censusAt(0)
	if len(census) != 1 {
		t.Fatalf("census records = %d, want 1", len(census))
	}
	if got := census[0].DocRoot; got != "/www/wwwroot/b.com" {
		t.Fatalf("census[0].DocRoot = %q, want /www/wwwroot/b.com", got)
	}

	// 4b) Weakness event for the SAME agent (server srv-agent-9): now stamped,
	// because UpsertCensus populated roots and ingestCensus reloaded the resolver.
	weak := pipeline.Record{
		AgentID: "agent-9",
		Event: model.Event{
			Seq:      2,
			Type:     "vuln",
			Severity: "high",
			Entities: map[string]string{"file": "/www/wwwroot/b.com/uploads/x.php"},
		},
	}
	if err := p.Handle(context.Background(), weak); err != nil {
		t.Fatalf("Handle weakness: %v", err)
	}
	if store.eventCount() < 2 {
		t.Fatalf("events persisted = %d, want >= 2", store.eventCount())
	}
	if got := store.eventAt(1).SiteID; got != ssSiteBID {
		t.Fatalf("weakness event SiteID = %q, want %s", got, ssSiteBID)
	}
}

// Scenario 5: without WithSites, stamping and census ingestion are both off.
func TestProcessorStampDisabledWithoutWithSites(t *testing.T) {
	store := newSiteFakeStore()
	store.seedRoots("srv-agent-7", []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/wwwroot/a.com"}})
	// No .WithSites(store): the same fake backs only the event store here.
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)

	rec := ssWebshellRecord("agent-7", "/www/wwwroot/a.com/shell.php")
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if store.eventCount() != 1 {
		t.Fatalf("events persisted = %d, want 1", store.eventCount())
	}
	if got := store.eventAt(0).SiteID; got != "" {
		t.Fatalf("event SiteID = %q, want empty (stamping disabled)", got)
	}
	if store.upsertCount() != 0 {
		t.Fatalf("upsertN = %d, want 0 (census never ingested with WithSites off)", store.upsertCount())
	}
}

func TestProcessorSiteStoreFailuresAreSyntheticAndBestEffort(t *testing.T) {
	const secret = "sensitive-site-store-sentinel"
	for _, tc := range []struct {
		name      string
		operation string
		panicV    any
		err       error
	}{
		{name: "list error", operation: "list", err: errors.New(secret)},
		{name: "list panic", operation: "list", panicV: secret},
		{name: "upsert error", operation: "upsert", err: errors.New(secret)},
		{name: "upsert panic", operation: "upsert", panicV: secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newSiteFakeStore()
			switch tc.operation {
			case "list":
				store.listErr, store.listPan = tc.err, tc.panicV
			case "upsert":
				store.upsertErr, store.upsertPan = tc.err, tc.panicV
			}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, logger).WithSites(store)

			var rec pipeline.Record
			if tc.operation == "list" {
				rec = ssWebshellRecord("agent-failure", "/www/example/shell.php")
			} else {
				rec = ssInventoryRecord("agent-failure", []any{map[string]any{
					"doc_root": "/www/example", "domain": "example.test", "system_user": "www",
				}})
			}
			if err := processor.Handle(context.Background(), rec); err != nil {
				t.Fatalf("站点归属失败不应阻断事件处理: %v", err)
			}
			if store.eventCount() != 1 {
				t.Fatalf("events=%d, want 1", store.eventCount())
			}
			if tc.operation == "list" && store.findingCount() != 1 {
				t.Fatalf("findings=%d, want 1", store.findingCount())
			}
			got := logs.String()
			wantClass := "site roots load failed"
			if tc.operation == "upsert" {
				wantClass = "site census upsert failed"
			}
			if !strings.Contains(got, wantClass) {
				t.Fatalf("缺少合成失败类别 %q: %s", wantClass, got)
			}
			if strings.Contains(got, secret) {
				t.Fatalf("SiteStore 失败值泄漏到日志: %s", got)
			}
		})
	}
}

func TestProcessorInvalidSiteRootSuccessPreservesResolverAndRetries(t *testing.T) {
	store := newSiteFakeStore()
	serverID := "srv-agent-retry"
	store.seedRoots(serverID, []storage.SiteRoot{
		{SiteID: ssSiteAID, DocRoot: "/www/new", Domain: "new.example"},
		{SiteID: "invalid-success-id", DocRoot: "/www/bad", Domain: "bad.example"},
	})
	processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, slog.Default()).WithSites(store)
	// 模拟上次完整加载的 resolver；坏成功值不得把它替换为空或标记 loaded。
	processor.resolver.Set(serverID, []srRoot{{siteID: ssSiteOtherID, docRoot: "/www/old", domain: "old.example"}})

	first := ssWebshellRecord("agent-retry", "/www/old/shell.php")
	if err := processor.Handle(context.Background(), first); err != nil {
		t.Fatalf("first Handle: %v", err)
	}
	if got := store.eventAt(0).SiteID; got != ssSiteOtherID {
		t.Fatalf("old resolver was replaced after invalid success: %q", got)
	}
	processor.siteMu.Lock()
	loaded := processor.siteLoaded[serverID]
	processor.siteMu.Unlock()
	if loaded {
		t.Fatal("invalid success marked server loaded")
	}

	store.seedRoots(serverID, []storage.SiteRoot{{SiteID: ssSiteBID, DocRoot: "/www/new", Domain: "new.example"}})
	second := ssWebshellRecord("agent-retry", "/www/new/shell.php")
	if err := processor.Handle(context.Background(), second); err != nil {
		t.Fatalf("second Handle: %v", err)
	}
	if got := store.eventAt(1).SiteID; got != ssSiteBID {
		t.Fatalf("retry did not publish healthy roots: %q", got)
	}
	if got := store.listCount(); got != 2 {
		t.Fatalf("ListSiteRoots calls=%d, want 2", got)
	}
}

func TestProcessorSiteLineageFailurePreservesResolverAndRetries(t *testing.T) {
	store := newSiteFakeStore()
	serverID := "srv-agent-lineage-retry"
	store.seedRoots(serverID, []storage.SiteRoot{{SiteID: ssSiteBID, DocRoot: "/www/new", Domain: "new.example"}})
	store.mu.Lock()
	store.listErr = storage.ErrInvalidSiteLineage
	store.mu.Unlock()
	processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, slog.Default()).WithSites(store)
	processor.resolver.Set(serverID, []srRoot{{siteID: ssSiteOtherID, docRoot: "/www/old", domain: "old.example"}})

	first := ssWebshellRecord("agent-lineage-retry", "/www/old/shell.php")
	if err := processor.Handle(context.Background(), first); err != nil {
		t.Fatalf("first Handle: %v", err)
	}
	if got := store.eventAt(0).SiteID; got != ssSiteOtherID {
		t.Fatalf("lineage failure replaced last-known-good resolver: %q", got)
	}
	processor.siteMu.Lock()
	loaded := processor.siteLoaded[serverID]
	processor.siteMu.Unlock()
	if loaded {
		t.Fatal("lineage failure marked server loaded")
	}

	store.mu.Lock()
	store.listErr = nil
	store.mu.Unlock()
	second := ssWebshellRecord("agent-lineage-retry", "/www/new/shell.php")
	if err := processor.Handle(context.Background(), second); err != nil {
		t.Fatalf("second Handle: %v", err)
	}
	if got := store.eventAt(1).SiteID; got != ssSiteBID {
		t.Fatalf("healthy retry did not replace resolver: %q", got)
	}
	if got := store.listCount(); got != 2 {
		t.Fatalf("ListSiteRoots calls=%d, want 2", got)
	}
}

func TestProcessorEventReplayUsesPersistedSiteAfterResolverChanges(t *testing.T) {
	tests := []struct {
		name        string
		firstRoots  []storage.SiteRoot
		secondRoots []storage.SiteRoot
		firstPath   string
		secondPath  string
		wantSite    string
	}{
		{
			name:        "site remapped",
			firstRoots:  []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/app", Domain: "a.example"}},
			secondRoots: []storage.SiteRoot{{SiteID: ssSiteBID, DocRoot: "/www/app", Domain: "b.example"}},
			firstPath:   "/www/app/shell.php",
			secondPath:  "/www/app/shell.php",
			wantSite:    ssSiteAID,
		},
		{
			name:        "site removed",
			firstRoots:  []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/app", Domain: "a.example"}},
			secondRoots: []storage.SiteRoot{},
			firstPath:   "/www/app/shell.php",
			secondPath:  "/www/app/shell.php",
			wantSite:    ssSiteAID,
		},
		{
			name:        "previously unattributed",
			firstRoots:  []storage.SiteRoot{},
			secondRoots: []storage.SiteRoot{{SiteID: ssSiteAID, DocRoot: "/www/app", Domain: "a.example"}},
			firstPath:   "/outside/shell.php",
			secondPath:  "/www/app/shell.php",
			wantSite:    "",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := newSiteFakeStore()
			store.idempotent = true
			store.failFindN = 1
			serverID := "srv-agent-replay"
			store.seedRoots(serverID, test.firstRoots)
			processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, slog.Default()).WithSites(store)

			first := ssWebshellRecord("agent-replay", test.firstPath)
			first.Event.Severity = "high"
			if err := processor.Handle(context.Background(), first); !errors.Is(err, storage.ErrInvalidFindingLineage) {
				t.Fatalf("first Handle error = %v, want compensatable finding failure", err)
			}
			if got := store.eventAt(0).SiteID; got != test.wantSite {
				t.Fatalf("first event site = %q, want %q", got, test.wantSite)
			}

			store.seedRoots(serverID, test.secondRoots)
			processor.loadSiteRoots(context.Background(), storage.DefaultOrgID, serverID)
			second := ssWebshellRecord("agent-replay", test.secondPath)
			second.Event.Severity = "high"
			if err := processor.Handle(context.Background(), second); err != nil {
				t.Fatalf("replay Handle: %v", err)
			}
			if got := store.eventCount(); got != 1 {
				t.Fatalf("event rows = %d, want one durable original", got)
			}
			if got := store.findingCount(); got != 1 {
				t.Fatalf("finding rows = %d, want compensated finding", got)
			}
			store.mu.Lock()
			findingSite := store.findings[0].SiteID
			store.mu.Unlock()
			if findingSite != test.wantSite {
				t.Fatalf("compensated finding site = %q, want frozen %q", findingSite, test.wantSite)
			}
		})
	}
}

func TestProcessorRejectsPartialSiteCensusWithoutUpsert(t *testing.T) {
	store := newSiteFakeStore()
	processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, slog.Default()).WithSites(store)
	rec := ssInventoryRecord("agent-partial", []any{
		map[string]any{"doc_root": "/www/good", "domain": "good.example"},
		map[string]any{"doc_root": 42, "domain": "bad.example"},
	})
	if err := processor.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if got := store.eventCount(); got != 1 {
		t.Fatalf("events=%d, want persisted raw event", got)
	}
	if got := store.upsertCount(); got != 0 {
		t.Fatalf("partial census upserts=%d, want 0", got)
	}
}
