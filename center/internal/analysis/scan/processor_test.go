package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/alerting/dedup"
	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/triage"
	"github.com/sentineledr/center/internal/analysis/vuln"
	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

const testProcessorServerID = "99999999-9999-4999-8999-999999999999"

// fakeStore is an in-memory storage.EventStore recording what the processor
// persists, with injectable failures.
type fakeStore struct {
	mu             sync.Mutex
	resolveN       int
	resolveDelay   time.Duration // set once before the concurrent phase; widens the miss window
	resolveErr     error
	resolveRef     *storage.AgentRef
	events         []storage.EventRow
	findings       []storage.FindingRow
	nextEvent      int64
	failEvent      error
	failFind       error
	duplicateEvent bool
	duplicateSite  string
	duplicateFind  bool
	eventResult    *storage.EventWriteResult
}

type fakeVulnerabilityMatcher struct {
	matches []vuln.Match
	covered bool
	got     vuln.Snapshot
	panicV  any
	calls   int
}

type wrappedVulnerabilityMatcher struct {
	vulnerabilityMatcher
}

func (f *fakeVulnerabilityMatcher) Match(snapshot vuln.Snapshot) ([]vuln.Match, bool) {
	f.calls++
	f.got = snapshot
	if f.panicV != nil {
		panic(f.panicV)
	}
	return f.matches, f.covered
}

type fakeVulnerabilityStore struct {
	orgID, serverID, source string
	complete                bool
	facts                   []storage.VulnerabilityFactInput
	err                     error
	result                  storage.VulnerabilityReplaceResult
	calls                   int
}

func (f *fakeVulnerabilityStore) ReplaceVulnerabilities(_ context.Context, orgID, serverID, source string, complete bool, facts []storage.VulnerabilityFactInput) (storage.VulnerabilityReplaceResult, error) {
	f.calls++
	f.orgID, f.serverID, f.source, f.complete = orgID, serverID, source, complete
	f.facts = append([]storage.VulnerabilityFactInput(nil), facts...)
	return f.result, f.err
}

func (s *fakeStore) ResolveAgent(_ context.Context, agentID string) (storage.AgentRef, error) {
	// resolveDelay is written only at construction (never during the concurrent
	// phase), so this lock-free read is race-free. The delay lets many goroutines
	// pile into an in-flight resolve, which singleflight must collapse into one call.
	if s.resolveDelay > 0 {
		time.Sleep(s.resolveDelay)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resolveN++
	if s.resolveErr != nil {
		return storage.AgentRef{}, s.resolveErr
	}
	if s.resolveRef != nil {
		return *s.resolveRef, nil
	}
	return storage.AgentRef{OrgID: storage.DefaultOrgID, ServerID: testProcessorServerID}, nil
}

func (s *fakeStore) InsertEvent(_ context.Context, row storage.EventRow) (storage.EventWriteResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failEvent != nil {
		return storage.EventWriteResult{}, s.failEvent
	}
	if s.eventResult != nil {
		return *s.eventResult, nil
	}
	if s.duplicateEvent {
		return storage.EventWriteResult{ID: 41, SiteID: s.duplicateSite}, nil
	}
	s.nextEvent++
	s.events = append(s.events, row)
	return storage.EventWriteResult{ID: s.nextEvent, Inserted: true, SiteID: row.SiteID}, nil
}

func (s *fakeStore) InsertFinding(_ context.Context, row storage.FindingRow) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failFind != nil {
		return "", false, s.failFind
	}
	if s.duplicateFind {
		return "91000000-0000-4000-8000-000000000004", false, nil
	}
	s.findings = append(s.findings, row)
	return testResponderFindingID, true, nil
}

// fakeProvider returns canned JSON and records the last user prompt.
type fakeProvider struct {
	reply    string
	err      error
	panicVal any
	lastUser string
}

func (f *fakeProvider) Name() string  { return "fake" }
func (f *fakeProvider) Model() string { return "fake-1" }
func (f *fakeProvider) Complete(_ context.Context, _, user string) (string, error) {
	f.lastUser = user
	if f.panicVal != nil {
		panic(f.panicVal)
	}
	return f.reply, f.err
}

// captureAlerter records delivered alert text.
type captureAlerter struct{ sent []string }

func (c *captureAlerter) Send(_ context.Context, text string) error {
	c.sent = append(c.sent, text)
	return nil
}

func TestFormatAlertEscapesUntrustedMarkdownFields(t *testing.T) {
	rec := pipeline.Record{AgentID: "agent*[admin]", Event: model.Event{Seq: 7}}
	finding := ai.Finding{FilePath: "/tmp/`break`\\payload.php"}
	result := ai.Result{
		RiskLevel:   ai.RiskCritical,
		AttackType:  "webshell*[operator]",
		Confidence:  95,
		Summary:     "[click](https://evil.invalid) *urgent*",
		Remediation: "run _unsafe_ `command`",
	}

	got := formatAlert(rec, finding, result)
	for _, raw := range []string{
		"webshell*[operator]",
		"agent*[admin]",
		"`break`",
		"[click](https://evil.invalid)",
		"*urgent*",
		"_unsafe_",
		"`command`",
	} {
		if strings.Contains(got, raw) {
			t.Fatalf("untrusted Markdown %q survived:\n%s", raw, got)
		}
	}
	for _, fixed := range []string{"*SentinelEDR*", "*type:*", "*file:*", "*confidence:*", "_fix:_"} {
		if !strings.Contains(got, fixed) {
			t.Fatalf("fixed template formatting %q was lost:\n%s", fixed, got)
		}
	}
}

func TestFormatAlertFitsTelegramLimitAndPreservesUTF8(t *testing.T) {
	rec := pipeline.Record{
		AgentID: strings.Repeat(`agent\*[界]`, 200),
		Event:   model.Event{Seq: ^uint64(0)},
	}
	finding := ai.Finding{FilePath: strings.Repeat(`/very\*long/[界]/path`, 500)}
	result := ai.Result{
		RiskLevel:   ai.RiskCritical,
		AttackType:  strings.Repeat(`web\*[shell]`, 100),
		Confidence:  100,
		Summary:     strings.Repeat(`summary\*_[界] `, 500),
		Remediation: strings.Repeat(`fix\*_[界] `, 1000),
	}

	got := formatAlert(rec, finding, result)
	if len(got) > maxTelegramAlertBytes {
		t.Fatalf("alert bytes = %d, exceeds Telegram safe limit", len(got))
	}
	if !utf8.ValidString(got) {
		t.Fatal("alert truncation broke UTF-8")
	}
	for _, fixed := range []string{"*SentinelEDR*", "CRITICAL", "*agent:*", "*seq:*", "*confidence:*"} {
		if !strings.Contains(got, fixed) {
			t.Fatalf("bounded alert lost core field %q:\n%s", fixed, got)
		}
	}
}

func TestAlertKeyIsStableBoundedAndIdentitySensitive(t *testing.T) {
	finding := ai.Finding{FilePath: "/var/www/site/index.php"}
	result := ai.Result{AttackType: "webshell"}
	first := pipeline.Record{
		AgentID: "agent-7",
		Event: model.Event{
			Type:     "weblog",
			SiteID:   "site-1",
			Entities: map[string]string{"ip": "45.9.148.99", "user": "alice"},
		},
	}
	second := first
	second.Event.Entities = map[string]string{"user": "alice", "ip": "45.9.148.99"}

	got := alertKey(storage.AlertChannelTelegram, first, finding, result)
	if want := alertKey(storage.AlertChannelTelegram, second, finding, result); got != want {
		t.Fatalf("map insertion order changed alert key: %q != %q", got, want)
	}
	if len(got) != len("v2:")+sha256.Size*2 {
		t.Fatalf("alert key length = %d, want %d", len(got), len("v2:")+sha256.Size*2)
	}
	second.Event.Entities["ip"] = "8.8.8.8"
	if got == alertKey(storage.AlertChannelTelegram, second, finding, result) {
		t.Fatal("different source IPs produced the same alert key")
	}
	if got == alertKey(storage.AlertChannelWebhook, first, finding, result) {
		t.Fatal("different alert routes produced the same alert key")
	}

	first.Event.Entities["payload"] = strings.Repeat("secret-sentinel", 100_000)
	bounded := alertKey(storage.AlertChannelTelegram, first, finding, result)
	if len(bounded) != len(got) || strings.Contains(bounded, "secret-sentinel") {
		t.Fatalf("untrusted entity leaked into bounded alert key: len=%d key=%q", len(bounded), bounded)
	}
}

type failingAlerter struct {
	calls int
	err   error
}

func (f *failingAlerter) Send(_ context.Context, _ string) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	return errors.New("provider unavailable")
}

type failOnceAlerter struct {
	calls int
	sent  []string
}

type blockingFailFirstAlerter struct {
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	calls   int
	sent    int
}

type blockingAlerter struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockingAlerter) Send(_ context.Context, _ string) error {
	close(b.started)
	<-b.release
	return errors.New("blocked route failed")
}

type signalingAlerter struct {
	called chan struct{}
}

func (s *signalingAlerter) Send(_ context.Context, _ string) error {
	close(s.called)
	return nil
}

type panicAlerter struct {
	mu    sync.Mutex
	calls int
}

func (p *panicAlerter) Send(_ context.Context, _ string) error {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	panic("sensitive-provider-panic-sentinel")
}

func (b *blockingFailFirstAlerter) Send(_ context.Context, _ string) error {
	b.mu.Lock()
	b.calls++
	call := b.calls
	b.mu.Unlock()
	if call == 1 {
		close(b.started)
		<-b.release
		return errors.New("delayed provider failure")
	}
	b.mu.Lock()
	b.sent++
	b.mu.Unlock()
	return nil
}

func (f *failOnceAlerter) Send(_ context.Context, text string) error {
	f.calls++
	if f.calls == 1 {
		return errors.New("temporary provider failure")
	}
	f.sent = append(f.sent, text)
	return nil
}

func packageInventoryRecord() pipeline.Record {
	return pipeline.Record{
		AgentID: "agent-inventory",
		Event: model.Event{
			Seq:      77,
			Type:     "vuln",
			Severity: "info",
			Data: map[string]any{
				"attack_type": "package_inventory", "schema_version": 1,
				"ecosystem": "Debian:12", "complete": true,
				"packages": []any{map[string]any{"name": "openssl", "version": "3.0.1"}},
			},
		},
	}
}

func cmsInventoryRecord() pipeline.Record {
	return pipeline.Record{
		AgentID: "agent-cms",
		Event: model.Event{
			Seq: 78, Type: "vuln", Severity: "info",
			Data: map[string]any{
				"attack_type": "cms_inventory", "schema_version": 1,
				"ecosystem": vuln.WordPressCoreEcosystem, "complete": true,
				"components": []any{map[string]any{
					"name": "wordpress", "version": "6.7.1", "kind": "core",
					"instance_key": "/www/example", "site_root": "/www/example",
				}},
			},
		},
	}
}

func wordpressPluginInventoryRecord() pipeline.Record {
	record := cmsInventoryRecord()
	record.Event.Data = map[string]any{
		"attack_type": "cms_inventory", "schema_version": 1,
		"ecosystem": vuln.WordPressPluginEcosystem, "complete": true,
		"components": []any{map[string]any{
			"name": "wordfence", "version": "8.0.3", "kind": "plugin",
			"instance_key": "/www/example", "site_root": "/www/example",
		}},
	}
	return record
}

func eyouCMSWeappInventoryRecord() pipeline.Record {
	record := cmsInventoryRecord()
	record.Event.Data = map[string]any{
		"attack_type": "cms_inventory", "schema_version": 1,
		"ecosystem": vuln.EyouCMSWeappEcosystem, "complete": true,
		"components": []any{map[string]any{
			"name": "demo0001", "version": "v1.2.3", "kind": "plugin",
			"instance_key": "/www/example", "site_root": "/www/example",
		}},
	}
	return record
}

func TestPackageInventoryUpdatesFactsAfterRawPersistence(t *testing.T) {
	events := &fakeStore{}
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "DSA-1", CVE: "CVE-2026-1", Component: "openssl",
		Version: "3.0.1", FixedVersion: "3.0.2", Severity: "high", Summary: "issue",
	}}}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if len(events.events) != 1 || facts.calls != 1 {
		t.Fatalf("events=%d facts.calls=%d", len(events.events), facts.calls)
	}
	if facts.orgID != storage.DefaultOrgID || facts.serverID != testProcessorServerID || facts.source != "osv" || facts.complete {
		t.Fatalf("fact scope: %#v", facts)
	}
	if len(facts.facts) != 1 || facts.facts[0].AdvisoryID != "DSA-1" || matcher.got.Ecosystem != "Debian:12" {
		t.Fatalf("facts=%#v snapshot=%#v", facts.facts, matcher.got)
	}
}

func TestInventoryInvisibleIdentityPreservesFactsWithoutMatcher(t *testing.T) {
	tests := []struct {
		name   string
		record pipeline.Record
	}{
		{
			name: "system package name",
			record: func() pipeline.Record {
				record := packageInventoryRecord()
				record.Event.Data["packages"] = []any{map[string]any{"name": "open\u200bssl", "version": "3.0.1"}}
				return record
			}(),
		},
		{
			name: "system package version",
			record: func() pipeline.Record {
				record := packageInventoryRecord()
				record.Event.Data["packages"] = []any{map[string]any{"name": "openssl", "version": "3.0\u00a01"}}
				return record
			}(),
		},
		{
			name: "system ecosystem",
			record: func() pipeline.Record {
				record := packageInventoryRecord()
				record.Event.Data["ecosystem"] = "Debian:\u200b12"
				return record
			}(),
		},
		{
			name: "CMS version",
			record: func() pipeline.Record {
				record := cmsInventoryRecord()
				record.Event.Data["components"] = []any{map[string]any{
					"name": "wordpress", "version": "6.7\u202e.1", "kind": "core",
					"instance_key": "/www/example", "site_root": "/www/example",
				}}
				return record
			}(),
		},
		{
			name: "CMS site root",
			record: func() pipeline.Record {
				record := cmsInventoryRecord()
				record.Event.Data["components"] = []any{
					map[string]any{
						"name": "wordpress", "version": "6.7.1", "kind": "core",
						"instance_key": "/www/good", "site_root": "/www/good",
					},
					map[string]any{
						"name": "wordpress", "version": "6.7.1", "kind": "core",
						"instance_key": "/www/secret\u200broot", "site_root": "/www/secret\u200broot",
					},
				}
				return record
			}(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events := &fakeStore{}
			matcher := &fakeVulnerabilityMatcher{covered: true}
			facts := &fakeVulnerabilityStore{}
			processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
			if err := processor.Handle(context.Background(), tt.record); err != nil {
				t.Fatal(err)
			}
			if len(events.events) != 1 || matcher.calls != 0 || facts.calls != 0 {
				t.Fatalf("events/matcher/store=%d/%d/%d, want 1/0/0", len(events.events), matcher.calls, facts.calls)
			}
		})
	}
}

func TestInvisibleInventoryEcosystemDoesNotBlockFollowingHealthySnapshot(t *testing.T) {
	events := &fakeStore{}
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "DSA-1", Component: "openssl", Version: "3.0.1", Severity: "high",
	}}}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)

	bad := packageInventoryRecord()
	bad.Event.Data["ecosystem"] = "Debian:\u200b12"
	if err := processor.Handle(context.Background(), bad); err != nil {
		t.Fatal(err)
	}
	if len(events.events) != 1 || matcher.calls != 0 || facts.calls != 0 {
		t.Fatalf("after bad events/matcher/store=%d/%d/%d, want 1/0/0", len(events.events), matcher.calls, facts.calls)
	}

	good := packageInventoryRecord()
	good.Event.Seq++
	if err := processor.Handle(context.Background(), good); err != nil {
		t.Fatal(err)
	}
	if len(events.events) != 2 || matcher.calls != 1 || facts.calls != 1 {
		t.Fatalf("after good events/matcher/store=%d/%d/%d, want 2/1/1", len(events.events), matcher.calls, facts.calls)
	}
}

func TestPackageInventoryAcceptsRuneBoundaryTruncatedFeedSummary(t *testing.T) {
	dir := t.TempDir()
	records := []map[string]any{{
		"id": "DSA-UTF8-1", "summary": strings.Repeat("a", 1023) + "界tail",
		"affected": []map[string]any{{
			"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
			"versions": []string{"3.0.1"},
		}},
	}}
	payload, err := json.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := vuln.NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	events := &fakeStore{}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(feed, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if facts.calls != 1 || len(facts.facts) != 1 {
		t.Fatalf("fact calls/items=%d/%d, want 1/1", facts.calls, len(facts.facts))
	}
	if !facts.complete {
		t.Fatal("validated Directory manifest must authorize complete package replacement")
	}
	if got := facts.facts[0].Summary; got != strings.Repeat("a", 1023) || len(got) > 1024 || !utf8.ValidString(got) {
		t.Fatalf("summary bytes=%d valid=%v", len(got), utf8.ValidString(got))
	}

	wrappedFacts := &fakeVulnerabilityStore{}
	wrapped := &wrappedVulnerabilityMatcher{vulnerabilityMatcher: feed}
	processor = NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(wrapped, wrappedFacts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if wrappedFacts.calls != 1 || wrappedFacts.complete {
		t.Fatalf("wrapped Directory closure=%v calls=%d, want additive-only call", wrappedFacts.complete, wrappedFacts.calls)
	}
}

func TestPackageInventoryDirectoryMatchesSemanticDebianExactVersionBeforeClosure(t *testing.T) {
	dir := t.TempDir()
	payload, err := json.Marshal(map[string]any{
		"id": "DSA-SEMANTIC-EXACT-1",
		"affected": []any{map[string]any{
			"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
			"versions": []string{"0:3.00.1-0"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := vuln.NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	events := &fakeStore{}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(feed, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if len(events.events) != 1 || facts.calls != 1 || len(facts.facts) != 1 {
		t.Fatalf("events/fact calls/items=%d/%d/%d, want 1/1/1", len(events.events), facts.calls, len(facts.facts))
	}
	if !facts.complete {
		t.Fatal("semantic exact match must remain present before authoritative closure")
	}
	if got := facts.facts[0]; got.AdvisoryID != "DSA-SEMANTIC-EXACT-1" || got.Version != "3.0.1" {
		t.Fatalf("fact=%#v", got)
	}
}

func TestPackageInventoryAcceptsFrozenSafeFeedMetadata(t *testing.T) {
	for _, authoritative := range []bool{false, true} {
		mode := "additive"
		if authoritative {
			mode = "authoritative"
		}
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			longCVE := "CVE-" + strings.Repeat("1", 125)
			payload, err := json.Marshal(map[string]any{
				"id": longCVE, "summary": "bad\x00summary-secret",
				"aliases": []string{"CVE-2026-1", "bad\nsecret", "safe-alias"},
				"affected": []any{map[string]any{
					"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
					"versions": []string{"3.0.1"},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "feed.json"), payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if authoritative {
				manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
				if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			feed, err := vuln.NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}

			facts := &fakeVulnerabilityStore{}
			processor := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(feed, facts)
			if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
				t.Fatal(err)
			}
			if facts.calls != 1 || facts.complete != authoritative || len(facts.facts) != 1 {
				t.Fatalf("calls/complete/facts=%d/%v/%d", facts.calls, facts.complete, len(facts.facts))
			}
			fact := facts.facts[0]
			if fact.Summary != "" || fact.CVE != "CVE-2026-1" ||
				strings.Join(fact.Aliases, ",") != "CVE-2026-1,safe-alias" {
				t.Fatalf("persisted metadata=%#v", fact)
			}
		})
	}
}

func TestPackageInventoryKeepsAdditiveMatchWithUnsafeRangeFixedVersion(t *testing.T) {
	dir := t.TempDir()
	payload, err := json.Marshal(map[string]any{
		"id": "DSA-UNSAFE-FIXED-1",
		"affected": []any{map[string]any{
			"package": map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
			"ranges": []any{map[string]any{
				"type": "ECOSYSTEM",
				"events": []any{
					map[string]any{"introduced": "0"},
					map[string]any{"fixed": "3.0.2\x00secret"},
				},
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := vuln.NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	events := &fakeStore{}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(feed, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if len(events.events) != 1 || facts.calls != 1 || facts.complete || len(facts.facts) != 1 {
		t.Fatalf("events/calls/complete/facts=%d/%d/%v/%d, want 1/1/false/1",
			len(events.events), facts.calls, facts.complete, len(facts.facts))
	}
	if got := facts.facts[0].FixedVersion; got != "" {
		t.Fatalf("fixed_version=%q, want empty degraded suggestion", got)
	}
}

func TestPackageInventoryPersistsOnlyUnionSafeFixedVersion(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"DSA-UNION-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.2"}]}],"database_specific":{"severity":"low"}},{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"3.0.0"},{"fixed":"3.0.3"}]}],"severity":[{"type":"CVSS_V3","score":"2.0"},{"type":"CVSS_V3","score":"8.0"}]}]}`)
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := vuln.NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(feed, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if facts.calls != 1 || !facts.complete || len(facts.facts) != 1 {
		t.Fatalf("calls/complete/facts=%d/%v/%d, want 1/true/1", facts.calls, facts.complete, len(facts.facts))
	}
	if got := facts.facts[0].FixedVersion; got != "3.0.3" {
		t.Fatalf("fixed_version=%q, want union-safe 3.0.3", got)
	}
	if got := facts.facts[0].Severity; got != "high" {
		t.Fatalf("severity=%q, want highest matching affected severity high", got)
	}
}

func TestPackageInventoryPersistsOneAggregatedInstalledVersionFact(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"id":"DSA-MULTI-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"severity":[{"score":"3.0"}],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]},{"package":{"ecosystem":"Debian:12","name":"openssl"},"severity":[{"score":"9.8"}],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.5"},{"fixed":"3.0"}]}]}]}`)
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := vuln.NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	recording := packageInventoryRecord()
	recording.Event.Data["packages"] = []any{
		map[string]any{"name": "openssl", "version": "2.5"},
		map[string]any{"name": "openssl", "version": "1.0"},
		map[string]any{"name": "openssl", "version": "1.6"},
	}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(feed, facts)
	if err := processor.Handle(context.Background(), recording); err != nil {
		t.Fatal(err)
	}
	if facts.calls != 1 || !facts.complete || len(facts.facts) != 1 {
		t.Fatalf("calls/complete/facts=%d/%v/%d, want 1/true/1", facts.calls, facts.complete, len(facts.facts))
	}
	fact := facts.facts[0]
	if fact.Version != "1.6" || fact.Severity != "critical" || fact.FixedVersion != "3.0" {
		t.Fatalf("aggregated fact=%#v", fact)
	}
}

func TestPackageInventoryPersistsStableBoundedAliases(t *testing.T) {
	dir := t.TempDir()
	aliases := make([]string, 0, 41)
	for i := 39; i >= 0; i-- {
		aliases = append(aliases, fmt.Sprintf("ZZZ-%02d", i))
	}
	aliases = append(aliases, "CVE-2026-0001")
	payload, err := json.Marshal(map[string]any{
		"id":      "DSA-ALIASES-1",
		"aliases": aliases,
		"affected": []any{map[string]any{
			"package":  map[string]any{"ecosystem": "Debian:12", "name": "openssl"},
			"versions": []string{"3.0.1"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed.json"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	feed, err := vuln.NewDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(feed, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if facts.calls != 1 || !facts.complete || len(facts.facts) != 1 {
		t.Fatalf("calls/complete/facts=%d/%v/%d, want 1/true/1", facts.calls, facts.complete, len(facts.facts))
	}
	fact := facts.facts[0]
	if fact.CVE != "CVE-2026-0001" || len(fact.Aliases) != 32 || fact.Aliases[0] != "CVE-2026-0001" || fact.Aliases[31] != "ZZZ-30" {
		t.Fatalf("CVE/aliases=%q/%q", fact.CVE, fact.Aliases)
	}
}

func TestPackageInventoryDirectoryClosureRequiresManifestAndCompleteInventory(t *testing.T) {
	tests := []struct {
		name             string
		packageName      string
		manifest         bool
		snapshotComplete bool
		wantFacts        int
		wantComplete     bool
	}{
		{name: "manifest and complete inventory", packageName: "openssl", manifest: true, snapshotComplete: true, wantFacts: 1, wantComplete: true},
		{name: "manifest can authorize empty close", packageName: "curl", manifest: true, snapshotComplete: true, wantComplete: true},
		{name: "incomplete inventory remains additive", packageName: "openssl", manifest: true, wantFacts: 1},
		{name: "missing manifest remains additive", packageName: "openssl", snapshotComplete: true, wantFacts: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			record := fmt.Sprintf(`{"id":"DSA-AUTH-1","affected":[{"package":{"ecosystem":"Debian:12","name":%q},"versions":["3.0.1"]}]}`, test.packageName)
			if err := os.WriteFile(filepath.Join(dir, "feed.json"), []byte(record), 0o600); err != nil {
				t.Fatal(err)
			}
			if test.manifest {
				manifest := []byte(`{"schema_version":1,"record_count":1,"complete_ecosystems":["Debian:12"]}`)
				if err := os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			feed, err := vuln.NewDirectory(dir)
			if err != nil {
				t.Fatal(err)
			}

			recording := packageInventoryRecord()
			recording.Event.Data["complete"] = test.snapshotComplete
			facts := &fakeVulnerabilityStore{}
			processor := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(feed, facts)
			if err := processor.Handle(context.Background(), recording); err != nil {
				t.Fatal(err)
			}
			if facts.calls != 1 || len(facts.facts) != test.wantFacts || facts.complete != test.wantComplete {
				t.Fatalf("calls/facts/complete=%d/%d/%v, want 1/%d/%v", facts.calls, len(facts.facts), facts.complete, test.wantFacts, test.wantComplete)
			}
		})
	}
}

func TestPackageInventoryRejectsInvalidDebianVersionBeforeMatcher(t *testing.T) {
	for _, version := range []string{"alpha1", "1_0", ":1", "1.0-"} {
		t.Run(version, func(t *testing.T) {
			recording := packageInventoryRecord()
			recording.Event.Data["complete"] = true
			recording.Event.Data["packages"] = []any{
				map[string]any{"name": "openssl", "version": version},
			}
			matcher := &fakeVulnerabilityMatcher{covered: true}
			facts := &fakeVulnerabilityStore{}
			events := &fakeStore{}
			processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
			if err := processor.Handle(context.Background(), recording); err != nil {
				t.Fatal(err)
			}
			if len(events.events) != 1 || matcher.calls != 0 || facts.calls != 0 {
				t.Fatalf("events/matcher/store=%d/%d/%d, want 1/0/0", len(events.events), matcher.calls, facts.calls)
			}
		})
	}
}

func TestPackageInventoryRejectsInvalidRPMVersionBeforeMatcher(t *testing.T) {
	for _, version := range []string{"1/0-1", "x:1", "1.0-", "1-2-3"} {
		t.Run(version, func(t *testing.T) {
			recording := packageInventoryRecord()
			recording.Event.Data["ecosystem"] = "Rocky Linux:9"
			recording.Event.Data["complete"] = true
			recording.Event.Data["packages"] = []any{
				map[string]any{"name": "openssl", "version": version},
			}
			matcher := &fakeVulnerabilityMatcher{covered: true}
			facts := &fakeVulnerabilityStore{}
			events := &fakeStore{}
			processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
			if err := processor.Handle(context.Background(), recording); err != nil {
				t.Fatal(err)
			}
			if len(events.events) != 1 || matcher.calls != 0 || facts.calls != 0 {
				t.Fatalf("events/matcher/store=%d/%d/%d, want 1/0/0", len(events.events), matcher.calls, facts.calls)
			}
		})
	}
}

func TestPackageInventoryRejectsInvalidRPMPackageBeforeMatcher(t *testing.T) {
	for _, name := range []string{".openssl", "bad..name", "bad/name", "bad=name", "包名"} {
		t.Run(name, func(t *testing.T) {
			recording := packageInventoryRecord()
			recording.Event.Data["ecosystem"] = "Rocky Linux:9"
			recording.Event.Data["complete"] = true
			recording.Event.Data["packages"] = []any{
				map[string]any{"name": name, "version": "1.0-1"},
			}
			matcher := &fakeVulnerabilityMatcher{covered: true}
			facts := &fakeVulnerabilityStore{}
			events := &fakeStore{}
			processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
			if err := processor.Handle(context.Background(), recording); err != nil {
				t.Fatal(err)
			}
			if len(events.events) != 1 || matcher.calls != 0 || facts.calls != 0 {
				t.Fatalf("events/matcher/store=%d/%d/%d, want 1/0/0", len(events.events), matcher.calls, facts.calls)
			}
		})
	}
}

func TestPackageInventoryRetriesFactFailureAndSkipsUncoveredFeed(t *testing.T) {
	events := &fakeStore{duplicateEvent: true}
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "DSA-1", Component: "openssl", Version: "3.0.1", Severity: "high",
	}}}
	facts := &fakeVulnerabilityStore{err: errors.New("db unavailable")}
	processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err == nil {
		t.Fatal("fact persistence failure must be returned for stream retry")
	}
	if facts.calls != 1 {
		t.Fatalf("facts.calls=%d, duplicate raw event must still compensate facts", facts.calls)
	}

	matcher.covered = false
	matcher.matches = nil
	facts.err = nil
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if facts.calls != 1 {
		t.Fatalf("facts.calls=%d, uncovered ecosystem must preserve existing facts", facts.calls)
	}
}

func TestPackageInventoryFactBoundaryPreservesOldFactsAndDoesNotTrustStoreSentinel(t *testing.T) {
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "DSA-1", Component: "openssl", Version: "3.0.1", Severity: "high",
	}}}

	invalidRef := storage.AgentRef{OrgID: storage.DefaultOrgID, ServerID: "invalid-server"}
	events := &fakeStore{resolveRef: &invalidRef}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatalf("deterministic local facts must preserve old facts and ACK: %v", err)
	}
	if facts.calls != 0 {
		t.Fatalf("facts.calls=%d, want zero", facts.calls)
	}

	events = &fakeStore{}
	facts = &fakeVulnerabilityStore{err: storage.ErrInvalidVulnerabilityFacts}
	processor = NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err == nil {
		t.Fatal("untrusted Store sentinel after local validation must remain retryable")
	}
	if facts.calls != 1 {
		t.Fatalf("facts.calls=%d, want one", facts.calls)
	}
}

func TestPackageInventoryDuplicateFactIdentityPreservesOldFactsAndACKs(t *testing.T) {
	const secret = "duplicate-fact-secret-sentinel"
	base := vuln.Match{
		Source: "osv", AdvisoryID: "DSA-1", Component: "openssl", Version: "3.0.1", Severity: "high",
	}
	conflict := base
	conflict.Severity = "critical"
	conflict.Summary = secret
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{base, conflict}}
	facts := &fakeVulnerabilityStore{}
	var logs bytes.Buffer
	processor := NewProcessor(nil, nil, nil, "", &fakeStore{},
		slog.New(slog.NewTextHandler(&logs, nil))).WithVulnerabilities(matcher, facts)

	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatalf("duplicate deterministic facts must preserve old facts and ACK: %v", err)
	}
	if facts.calls != 0 {
		t.Fatalf("facts.calls=%d, want zero", facts.calls)
	}
	if got := logs.String(); !strings.Contains(got, "软件包漏洞事实不合法，保留既有漏洞事实") || strings.Contains(got, secret) {
		t.Fatalf("logs=%q", got)
	}
}

func TestPackageInventoryNonCanonicalFactIsAckedBeforeStore(t *testing.T) {
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "DSA-1", Component: "openssl", Version: "3.0.1", Severity: " HIGH ",
	}}}
	events := &fakeStore{}
	facts := &fakeVulnerabilityStore{}
	var logs bytes.Buffer
	processor := NewProcessor(nil, nil, nil, "", events, slog.New(slog.NewTextHandler(&logs, nil))).
		WithVulnerabilities(matcher, facts)
	if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
		t.Fatalf("deterministic facts must preserve old facts and ACK: %v", err)
	}
	if facts.calls != 0 || !strings.Contains(logs.String(), "软件包漏洞事实不合法，保留既有漏洞事实") {
		t.Fatalf("calls=%d logs=%q", facts.calls, logs.String())
	}
}

func TestVulnerabilityMatcherFailuresPreserveFactsWithoutRetryOrLeak(t *testing.T) {
	const secret = "sensitive-vulnerability-matcher-sentinel"
	invalidUTF8 := vuln.Match{
		Source: "osv", AdvisoryID: "DSA-\xff", Component: "openssl", Version: "3.0.1",
		Severity: "high", Summary: "issue",
	}
	valid := vuln.Match{
		Source: "osv", AdvisoryID: "DSA-VALID", Component: "openssl", Version: "3.0.1",
		Severity: "high", Summary: "issue",
	}
	foreign := vuln.Match{
		Source: "osv", AdvisoryID: "DSA-FOREIGN", Component: "not-in-snapshot", Version: "1",
		Severity: "high", Summary: secret,
	}
	tooMany := make([]vuln.Match, maxVulnerabilityMatches+1)
	for i := range tooMany {
		tooMany[i] = vuln.Match{
			Source: "osv", AdvisoryID: fmt.Sprintf("DSA-%d", i), Component: "openssl",
			Version: "3.0.1", Severity: "high",
		}
	}
	expensive := make([]vuln.Match, maxVulnerabilityMatches)
	expensiveAliases := make([]string, 8)
	for i := range expensiveAliases {
		expensiveAliases[i] = strings.Repeat(string(rune('a'+i)), maxVulnerabilityAlias)
	}
	for i := range expensive {
		expensive[i] = vuln.Match{
			Source: "osv", AdvisoryID: fmt.Sprintf("DSA-COST-%d", i), Component: "openssl",
			Version: "3.0.1", Severity: "high", Summary: strings.Repeat("s", maxVulnerabilitySummary),
			Aliases: expensiveAliases,
		}
	}
	for _, tc := range []struct {
		name    string
		panicV  any
		matches []vuln.Match
		class   string
	}{
		{name: "panic", panicV: secret, class: "本地漏洞匹配失败，保留既有漏洞事实"},
		{name: "invalid utf8 after valid match", matches: []vuln.Match{valid, invalidUTF8}, class: "本地漏洞匹配结果不合法，保留既有漏洞事实"},
		{name: "foreign component", matches: []vuln.Match{foreign}, class: "本地漏洞匹配结果不合法，保留既有漏洞事实"},
		{name: "too many", matches: tooMany, class: "本地漏洞匹配结果不合法，保留既有漏洞事实"},
		{name: "aggregate cost", matches: expensive, class: "本地漏洞匹配结果不合法，保留既有漏洞事实"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := &fakeStore{}
			matcher := &fakeVulnerabilityMatcher{covered: true, matches: tc.matches, panicV: tc.panicV}
			facts := &fakeVulnerabilityStore{}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			processor := NewProcessor(nil, nil, nil, "", events, logger).WithVulnerabilities(matcher, facts)

			if err := processor.Handle(context.Background(), packageInventoryRecord()); err != nil {
				t.Fatalf("Matcher 失败不应重投已落库清单: %v", err)
			}
			if len(events.events) != 1 || facts.calls != 0 {
				t.Fatalf("events=%d fact calls=%d, want 1/0", len(events.events), facts.calls)
			}
			got := logs.String()
			if !strings.Contains(got, tc.class) || strings.Contains(got, secret) {
				t.Fatalf("Matcher 失败日志未合成化: %s", got)
			}
		})
	}
}

func TestVulnerabilityMatcherTextRequiresValidUTF8(t *testing.T) {
	valid := "中文🙂"
	invalid := "bad\xfftext"
	if !boundedSafeText(valid, 1, len(valid)) {
		t.Fatal("valid UTF-8 text was rejected")
	}
	if boundedSafeText(invalid, 1, len(invalid)) {
		t.Fatal("invalid UTF-8 text was accepted")
	}

	base := vuln.Match{
		Source: "osv", AdvisoryID: "DSA-1", CVE: "CVE-2026-1", Component: "wordpress",
		Version: "6.7.1", FixedVersion: "6.7.2", Severity: "high", Summary: "issue",
		Kind: "core", InstanceKey: "/www/example", SiteRoot: "/www/example",
		Aliases: []string{"CVE-2026-1"},
	}
	tests := map[string]func(*vuln.Match){
		"advisory":      func(match *vuln.Match) { match.AdvisoryID = invalid },
		"component":     func(match *vuln.Match) { match.Component = invalid },
		"version":       func(match *vuln.Match) { match.Version = invalid },
		"cve":           func(match *vuln.Match) { match.CVE = invalid },
		"fixed version": func(match *vuln.Match) { match.FixedVersion = invalid },
		"summary":       func(match *vuln.Match) { match.Summary = invalid },
		"kind":          func(match *vuln.Match) { match.Kind = invalid },
		"instance key":  func(match *vuln.Match) { match.InstanceKey = invalid },
		"site root":     func(match *vuln.Match) { match.SiteRoot = invalid },
		"alias":         func(match *vuln.Match) { match.Aliases[0] = invalid },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			match := base
			match.Aliases = append([]string(nil), base.Aliases...)
			mutate(&match)
			if validVulnerabilityMatchFields(match) {
				t.Fatal("invalid UTF-8 matcher field was accepted")
			}
		})
	}
}

func TestNormalizeVulnerabilityMatchesUsesAggregateByteBudget(t *testing.T) {
	snapshot := vuln.Snapshot{Packages: []vuln.Package{{
		Name: "wordpress", Version: "6.7.1", Kind: "core",
		InstanceKey: "/www/example", SiteRoot: "/www/example",
	}}}
	base := vuln.Match{
		Source: "osv", AdvisoryID: "WP-1", Component: "wordpress", Version: "6.7.1",
		Severity: "high", Summary: "中文🙂", Kind: "core",
		InstanceKey: "/www/example", SiteRoot: "/www/example", Aliases: []string{"CVE-2026-1"},
	}
	cost, valid := vulnerabilityMatchCost(base)
	if !valid {
		t.Fatal("valid match cost was rejected")
	}
	got, ok := normalizeVulnerabilityMatchesWithBudget(snapshot, []vuln.Match{base}, cost)
	if !ok || len(got) != 1 {
		t.Fatalf("exact budget rejected: ok=%v matches=%d", ok, len(got))
	}
	if _, ok := normalizeVulnerabilityMatchesWithBudget(snapshot, []vuln.Match{base}, cost-1); ok {
		t.Fatal("budget overflow by one byte was accepted")
	}

	second := base
	second.AdvisoryID = "WP-2"
	secondCost, valid := vulnerabilityMatchCost(second)
	if !valid {
		t.Fatal("second valid match cost was rejected")
	}
	if normalized, ok := normalizeVulnerabilityMatchesWithBudget(
		snapshot, []vuln.Match{base, second}, cost+secondCost-1,
	); ok || normalized != nil {
		t.Fatal("bad final match returned a successful prefix")
	}

	base.Aliases[0] = "MUTATED"
	if got[0].Aliases[0] != "CVE-2026-1" {
		t.Fatal("normalized aliases retained matcher-owned backing storage")
	}

	compact := make([]vuln.Match, maxVulnerabilityMatches)
	for i := range compact {
		compact[i] = base
		compact[i].AdvisoryID = fmt.Sprintf("WP-COMPACT-%d", i)
		compact[i].Summary = ""
		compact[i].Aliases = nil
	}
	if normalized, ok := normalizeVulnerabilityMatches(snapshot, compact); !ok || len(normalized) != maxVulnerabilityMatches {
		t.Fatalf("compact maximum batch rejected: ok=%v matches=%d", ok, len(normalized))
	}
}

func TestCMSVulnerabilityMatcherInvalidUTF8PreservesFacts(t *testing.T) {
	const secret = "bad\xffalias"
	events := &fakeStore{}
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "WP-1", Component: "wordpress", Version: "6.7.1",
		Severity: "critical", Kind: "core", InstanceKey: "/www/example", SiteRoot: "/www/example",
		Aliases: []string{secret},
	}}}
	facts := &fakeVulnerabilityStore{}
	var logs bytes.Buffer
	processor := NewProcessor(nil, nil, nil, "", events, slog.New(slog.NewTextHandler(&logs, nil))).
		WithVulnerabilities(matcher, facts)

	if err := processor.Handle(context.Background(), cmsInventoryRecord()); err != nil {
		t.Fatalf("invalid matcher success must preserve facts and ACK: %v", err)
	}
	if len(events.events) != 1 || facts.calls != 0 {
		t.Fatalf("events=%d fact calls=%d, want 1/0", len(events.events), facts.calls)
	}
	if got := logs.String(); !strings.Contains(got, "本地漏洞匹配结果不合法，保留既有漏洞事实") || strings.Contains(got, secret) {
		t.Fatalf("invalid UTF-8 matcher diagnostic was unsafe: %q", got)
	}
}

func TestCMSVulnerabilityDuplicateFactIdentityPreservesOldFactsAndACKs(t *testing.T) {
	const secret = "duplicate-cms-fact-secret-sentinel"
	base := vuln.Match{
		Source: "osv", AdvisoryID: "WP-1", Component: "wordpress", Version: "6.7.1",
		Severity: "high", Kind: "core", InstanceKey: "/www/example", SiteRoot: "/www/example",
	}
	conflict := base
	conflict.Severity = "critical"
	conflict.Summary = secret
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{base, conflict}}
	facts := &fakeVulnerabilityStore{}
	var logs bytes.Buffer
	processor := NewProcessor(nil, nil, nil, "", &fakeStore{},
		slog.New(slog.NewTextHandler(&logs, nil))).WithVulnerabilities(matcher, facts)

	if err := processor.Handle(context.Background(), cmsInventoryRecord()); err != nil {
		t.Fatalf("duplicate CMS facts must preserve old facts and ACK: %v", err)
	}
	if facts.calls != 0 {
		t.Fatalf("facts.calls=%d, want zero", facts.calls)
	}
	if got := logs.String(); !strings.Contains(got, "CMS 漏洞事实不合法，保留既有漏洞事实") || strings.Contains(got, secret) {
		t.Fatalf("logs=%q", got)
	}
}

type secretJSONValue struct{ secret string }

func (s secretJSONValue) MarshalJSON() ([]byte, error) {
	return nil, errors.New(s.secret)
}

func TestInvalidVulnerabilitySnapshotLogIsSynthetic(t *testing.T) {
	const secret = "sensitive-vulnerability-parse-sentinel"
	events := &fakeStore{}
	matcher := &fakeVulnerabilityMatcher{}
	facts := &fakeVulnerabilityStore{}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	processor := NewProcessor(nil, nil, nil, "", events, logger).WithVulnerabilities(matcher, facts)
	record := packageInventoryRecord()
	record.Event.Data["untrusted"] = secretJSONValue{secret: secret}

	if err := processor.Handle(context.Background(), record); err != nil {
		t.Fatalf("坏快照应安全跳过: %v", err)
	}
	if len(events.events) != 1 || facts.calls != 0 {
		t.Fatalf("events=%d fact calls=%d, want 1/0", len(events.events), facts.calls)
	}
	got := logs.String()
	if !strings.Contains(got, "软件包清单不合法，跳过漏洞匹配") || strings.Contains(got, secret) {
		t.Fatalf("快照解析错误泄漏: %s", got)
	}
}

func TestInvalidDebianPackageGrammarPreservesFactsAndACKs(t *testing.T) {
	events := &fakeStore{}
	matcher := &fakeVulnerabilityMatcher{covered: true}
	facts := &fakeVulnerabilityStore{}
	var logs bytes.Buffer
	processor := NewProcessor(nil, nil, nil, "", events, slog.New(slog.NewTextHandler(&logs, nil))).
		WithVulnerabilities(matcher, facts)
	record := packageInventoryRecord()
	record.Event.Data["packages"] = []any{map[string]any{"name": "OpenSSL", "version": "3.0.1"}}

	if err := processor.Handle(context.Background(), record); err != nil {
		t.Fatalf("invalid package grammar must preserve facts and ACK: %v", err)
	}
	if len(events.events) != 1 || matcher.calls != 0 || facts.calls != 0 {
		t.Fatalf("events=%d matcher=%d facts=%d, want 1/0/0", len(events.events), matcher.calls, facts.calls)
	}
	if got := logs.String(); !strings.Contains(got, "软件包清单不合法，跳过漏洞匹配") || strings.Contains(got, "OpenSSL") {
		t.Fatalf("invalid package diagnostic was unsafe: %q", got)
	}
}

func TestCMSInventoryUsesPerEcosystemSourceAndInstanceIdentity(t *testing.T) {
	events := &fakeStore{}
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "WP-1", CVE: "CVE-2026-9", Component: "wordpress",
		Version: "6.7.1", FixedVersion: "6.7.2", Severity: "critical", Summary: "issue",
		Kind: "core", InstanceKey: "/www/example", SiteRoot: "/www/example",
	}}}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", events, nil).WithVulnerabilities(matcher, facts)
	if err := processor.Handle(context.Background(), cmsInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if facts.calls != 1 || facts.source != "osv-cms:wordpress-core" || facts.complete {
		t.Fatalf("fact scope = %#v", facts)
	}
	if len(facts.facts) != 1 || facts.facts[0].Category != "web" ||
		facts.facts[0].InstanceKey != "/www/example" || facts.facts[0].Component != "wordpress" {
		t.Fatalf("facts = %#v", facts.facts)
	}
	if matcher.got.Ecosystem != vuln.WordPressCoreEcosystem || len(matcher.got.Packages) != 1 {
		t.Fatalf("snapshot = %#v", matcher.got)
	}
}

func TestCMSInventoryCarriesSiteProofAndDirtiesResolverOnlyAfterCommittedDowngrade(t *testing.T) {
	serverID := testProcessorServerID
	sites := newSiteFakeStore()
	sites.serverID = serverID
	sites.seedRoots(serverID, []storage.SiteRoot{{
		SiteID: ssSiteAID, DocRoot: "/www/example", Domain: "example.test",
	}})
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "WP-1", Component: "wordpress", Version: "6.7.1",
		Severity: "critical", Kind: "core", InstanceKey: "/www/example", SiteRoot: "/www/example",
	}}}
	facts := &fakeVulnerabilityStore{result: storage.VulnerabilityReplaceResult{SiteLineageDowngraded: true}}
	processor := NewProcessor(nil, nil, nil, "", sites, nil).
		WithSites(sites).
		WithVulnerabilities(matcher, facts)

	if err := processor.Handle(context.Background(), cmsInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if len(facts.facts) != 1 || facts.facts[0].SiteID != ssSiteAID || facts.facts[0].SiteDocRootProof != "/www/example" {
		t.Fatalf("facts=%#v", facts.facts)
	}
	processor.siteMu.Lock()
	loaded := processor.siteLoaded[serverID]
	processor.siteMu.Unlock()
	if loaded {
		t.Fatal("committed site downgrade must invalidate resolver cache for the next event")
	}

	facts.result.SiteLineageDowngraded = true
	facts.err = errors.New("commit failed")
	processor.siteMu.Lock()
	processor.siteLoaded[serverID] = true
	processor.siteMu.Unlock()
	if err := processor.Handle(context.Background(), cmsInventoryRecord()); err == nil {
		t.Fatal("store failure must remain retryable")
	}
	processor.siteMu.Lock()
	loaded = processor.siteLoaded[serverID]
	processor.siteMu.Unlock()
	if !loaded {
		t.Fatal("failed transaction must not change resolver completion state")
	}
}

func TestWordPressPluginInventoryUsesIndependentSource(t *testing.T) {
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "WP-PLUGIN-1", Component: "wordfence", Version: "8.0.3",
		Severity: "high", Kind: "plugin", InstanceKey: "/www/example", SiteRoot: "/www/example",
	}}}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(matcher, facts)
	if err := processor.Handle(context.Background(), wordpressPluginInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if facts.calls != 1 || facts.source != "osv-cms:wordpress-plugin" || facts.complete ||
		len(facts.facts) != 1 || facts.facts[0].Component != "wordfence" || facts.facts[0].InstanceKey != "/www/example" {
		t.Fatalf("facts=%#v", facts)
	}
}

func TestEyouCMSWeappInventoryUsesIndependentSource(t *testing.T) {
	matcher := &fakeVulnerabilityMatcher{covered: true, matches: []vuln.Match{{
		Source: "osv", AdvisoryID: "EYOU-WEAPP-1", Component: "demo0001", Version: "v1.2.3",
		Severity: "high", Kind: "plugin", InstanceKey: "/www/example", SiteRoot: "/www/example",
	}}}
	facts := &fakeVulnerabilityStore{}
	processor := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(matcher, facts)
	if err := processor.Handle(context.Background(), eyouCMSWeappInventoryRecord()); err != nil {
		t.Fatal(err)
	}
	if facts.calls != 1 || facts.source != "osv-cms:eyoucms-weapp" || facts.complete ||
		len(facts.facts) != 1 || facts.facts[0].Component != "demo0001" || facts.facts[0].InstanceKey != "/www/example" {
		t.Fatalf("facts=%#v", facts)
	}
}

func TestInjectedCMSMatcherCannotAuthorizeClosure(t *testing.T) {
	tests := []struct {
		name             string
		snapshotComplete bool
		feedCovered      bool
		withMatch        bool
		wantCall         bool
	}{
		{name: "claimed complete with match is additive only", snapshotComplete: true, feedCovered: true, withMatch: true, wantCall: true},
		{name: "agent incomplete", feedCovered: true, withMatch: true, wantCall: true},
		{name: "feed incomplete positive retained", snapshotComplete: true, withMatch: true, wantCall: true},
		{name: "claimed complete empty is skipped", snapshotComplete: true, feedCovered: true},
		{name: "feed incomplete empty skipped", snapshotComplete: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			record := cmsInventoryRecord()
			record.Event.Data["complete"] = test.snapshotComplete
			matcher := &fakeVulnerabilityMatcher{covered: test.feedCovered}
			if test.withMatch {
				matcher.matches = []vuln.Match{{
					Source: "osv", AdvisoryID: "WP-1", Component: "wordpress", Version: "6.7.1",
					Severity: "high", Kind: "core", InstanceKey: "/www/example", SiteRoot: "/www/example",
				}}
			}
			facts := &fakeVulnerabilityStore{}
			processor := NewProcessor(nil, nil, nil, "", &fakeStore{}, nil).WithVulnerabilities(matcher, facts)
			if err := processor.Handle(context.Background(), record); err != nil {
				t.Fatal(err)
			}
			if (facts.calls == 1) != test.wantCall {
				t.Fatalf("calls=%d wantCall=%v", facts.calls, test.wantCall)
			}
			if facts.calls == 1 && facts.complete {
				t.Fatalf("injected matcher obtained closure authority: snapshot=%v claimed=%v", test.snapshotComplete, test.feedCovered)
			}
		})
	}
}

func TestCMSVulnerabilitySourcesAreEcosystemIsolated(t *testing.T) {
	tests := []struct {
		ecosystem string
		source    string
	}{
		{vuln.WordPressCoreEcosystem, "osv-cms:wordpress-core"},
		{vuln.WordPressPluginEcosystem, "osv-cms:wordpress-plugin"},
		{vuln.WordPressThemeEcosystem, "osv-cms:wordpress-theme"},
		{vuln.EyouCMSCoreEcosystem, "osv-cms:eyoucms-core"},
		{vuln.EyouCMSWeappEcosystem, "osv-cms:eyoucms-weapp"},
	}
	seen := make(map[string]bool, len(tests))
	for _, test := range tests {
		source, ok := cmsVulnerabilitySource(test.ecosystem)
		if !ok || source != test.source || seen[source] {
			t.Fatalf("ecosystem=%q source=%q ok=%v duplicate=%v", test.ecosystem, source, ok, seen[source])
		}
		seen[source] = true
	}
	if source, ok := cmsVulnerabilitySource("SentinelEDR CMS:unknown"); ok || source != "" {
		t.Fatalf("unsupported source=%q ok=%v", source, ok)
	}
}

// fakeAlertPolicyReader 记录每次投递前的租户策略读取，并允许测试在同一 Processor 生命周期
// 内修改 decision，以锁定“无需重启热生效”的行为。
type fakeAlertPolicyReader struct {
	decision  storage.AlertPolicyDecision
	decisions map[string]storage.AlertPolicyDecision
	err       error
	errors    map[string]error
	calls     int
	orgID     string
	kind      string
	kinds     []string
	panicVal  any
}

func (f *fakeAlertPolicyReader) GetAlertPolicyDecision(_ context.Context, orgID, kind string) (storage.AlertPolicyDecision, error) {
	f.calls++
	f.orgID = orgID
	f.kind = kind
	f.kinds = append(f.kinds, kind)
	if f.panicVal != nil {
		panic(f.panicVal)
	}
	if err, ok := f.errors[kind]; ok {
		return storage.AlertPolicyDecision{}, err
	}
	if decision, ok := f.decisions[kind]; ok {
		return decision, nil
	}
	return f.decision, f.err
}

func webshellRecord() pipeline.Record {
	return pipeline.Record{
		AgentID: "agent-7",
		Event: model.Event{
			Seq:      9,
			Type:     "webshell",
			Score:    80,
			Title:    "eval upload",
			Entities: map[string]string{"file": "/www/wwwroot/s/x.php"},
			Data:     map[string]any{"snippet": "<?php @eval($_POST['c']); ?>"},
		},
	}
}

func maliciousProc(reply string) (*Processor, *captureAlerter) {
	prov := &fakeProvider{reply: reply}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	alerter := &captureAlerter{}
	p := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskHigh, nil, nil)
	return p, alerter
}

func TestProcessorAlertsOnMaliciousHigh(t *testing.T) {
	p, alerter := maliciousProc(`{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell","remediation":"delete file"}`)
	if err := p.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(alerter.sent) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerter.sent))
	}
	msg := alerter.sent[0]
	for _, want := range []string{"SentinelEDR", "webshell", "/www/wwwroot/s/x.php", "agent-7", "95%"} {
		if !contains(msg, want) {
			t.Fatalf("alert missing %q:\n%s", want, msg)
		}
	}
}

// maliciousProcSuppressed is maliciousProc with a duplicate-alert suppressor
// attached (window long enough that a test's rapid Handle calls all fall inside
// it, so repeats collapse deterministically without a clock).
func maliciousProcSuppressed(reply string, window time.Duration) (*Processor, *captureAlerter) {
	p, alerter := maliciousProc(reply)
	p.WithSuppressor(dedup.New(window))
	return p, alerter
}

func TestProcessorSuppressesDuplicateAlerts(t *testing.T) {
	// Same threat reported three times in quick succession -> one alert; the two
	// repeats are collapsed by the suppressor (all within the 5m window).
	p, alerter := maliciousProcSuppressed(
		`{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell","remediation":"delete file"}`,
		5*time.Minute)
	for i := 0; i < 3; i++ {
		if err := p.Handle(context.Background(), webshellRecord()); err != nil {
			t.Fatalf("Handle #%d: %v", i, err)
		}
	}
	if len(alerter.sent) != 1 {
		t.Fatalf("expected 1 alert after 3 identical events, got %d", len(alerter.sent))
	}
}

func TestProcessorDistinctThreatsNotSuppressed(t *testing.T) {
	// Two different files -> two distinct alert keys -> both alert despite the
	// suppressor, because they are not duplicates of one another.
	p, alerter := maliciousProcSuppressed(
		`{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`,
		5*time.Minute)

	first := webshellRecord()
	if err := p.Handle(context.Background(), first); err != nil {
		t.Fatalf("Handle first: %v", err)
	}
	second := webshellRecord()
	second.Event.Entities = map[string]string{"file": "/www/wwwroot/s/other.php"}
	if err := p.Handle(context.Background(), second); err != nil {
		t.Fatalf("Handle second: %v", err)
	}
	if len(alerter.sent) != 2 {
		t.Fatalf("expected 2 alerts for 2 distinct files, got %d", len(alerter.sent))
	}
}

func TestProcessorDistinctNetworkSourcesNotSuppressed(t *testing.T) {
	p, alerter := maliciousProcSuppressed(
		`{"malicious":true,"attack_type":"web_attack","risk_level":"critical","confidence":95,"summary":"malicious request"}`,
		5*time.Minute)

	first := webshellRecord()
	first.Event.Type = "weblog"
	first.Event.Entities = map[string]string{"ip": "45.9.148.99"}
	if err := p.Handle(context.Background(), first); err != nil {
		t.Fatalf("Handle first: %v", err)
	}
	second := first
	second.Event.Seq++
	second.Event.Entities = map[string]string{"ip": "8.8.8.8"}
	if err := p.Handle(context.Background(), second); err != nil {
		t.Fatalf("Handle second: %v", err)
	}

	if len(alerter.sent) != 2 {
		t.Fatalf("alerts for two source IPs = %d, want 2", len(alerter.sent))
	}
}

func TestProcessorNoAlertBelowThreshold(t *testing.T) {
	// Verdict is medium but the alert threshold is high -> no alert.
	p, alerter := maliciousProc(`{"malicious":true,"attack_type":"webshell","risk_level":"medium","confidence":60,"summary":"maybe"}`)
	if err := p.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(alerter.sent) != 0 {
		t.Fatalf("expected no alert below threshold, got %d", len(alerter.sent))
	}
}

func TestProcessorTenantAlertPolicyHotReload(t *testing.T) {
	store := &fakeStore{}
	prov := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	alerter := &captureAlerter{}
	policies := &fakeAlertPolicyReader{decision: storage.AlertPolicyDecision{
		Configured: true, Enabled: false, MinSeverity: "high",
	}}
	proc := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskHigh, store, nil).
		WithAlertPolicies(policies, storage.AlertChannelTelegram)

	first := webshellRecord()
	first.Event.Seq = 101
	if err := proc.Handle(context.Background(), first); err != nil {
		t.Fatalf("Handle disabled: %v", err)
	}
	if len(alerter.sent) != 0 {
		t.Fatalf("disabled tenant policy sent %d alerts", len(alerter.sent))
	}

	// 同一个 Processor 不重启，仅修改存储返回值；下一次投递必须立即采用新策略。
	policies.decision.Enabled = true
	second := webshellRecord()
	second.Event.Seq = 102
	if err := proc.Handle(context.Background(), second); err != nil {
		t.Fatalf("Handle enabled: %v", err)
	}
	if len(alerter.sent) != 1 {
		t.Fatalf("enabled tenant policy sent %d alerts, want 1", len(alerter.sent))
	}
	if policies.calls != 2 || policies.orgID != storage.DefaultOrgID || policies.kind != storage.AlertChannelTelegram {
		t.Fatalf("policy lookups = %d org=%q kind=%q", policies.calls, policies.orgID, policies.kind)
	}
}

func TestProcessorTenantAlertPolicyCanOnlyTightenGlobalThreshold(t *testing.T) {
	store := &fakeStore{}
	prov := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"medium","confidence":70,"summary":"suspicious"}`}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	alerter := &captureAlerter{}
	policies := &fakeAlertPolicyReader{decision: storage.AlertPolicyDecision{
		Configured: true, Enabled: true, MinSeverity: "critical",
	}}
	proc := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskMedium, store, nil).
		WithAlertPolicies(policies, storage.AlertChannelTelegram)

	if err := proc.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(alerter.sent) != 0 {
		t.Fatalf("tenant critical threshold sent %d medium alerts", len(alerter.sent))
	}
}

func TestProcessorAlertPolicyFallbackPreservesEnvironmentBehavior(t *testing.T) {
	tests := []struct {
		name     string
		decision storage.AlertPolicyDecision
		err      error
	}{
		{"not configured", storage.AlertPolicyDecision{}, nil},
		{"lookup failed", storage.AlertPolicyDecision{}, errors.New("db unavailable")},
		{"invalid stored severity", storage.AlertPolicyDecision{Configured: true, Enabled: true, MinSeverity: "urgent"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeStore{}
			prov := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`}
			analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
			alerter := &captureAlerter{}
			policies := &fakeAlertPolicyReader{decision: tt.decision, err: tt.err}
			proc := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskHigh, store, nil).
				WithAlertPolicies(policies, storage.AlertChannelTelegram)

			if err := proc.Handle(context.Background(), webshellRecord()); err != nil {
				t.Fatalf("Handle: %v", err)
			}
			if len(alerter.sent) != 1 {
				t.Fatalf("fallback sent %d alerts, want 1", len(alerter.sent))
			}
		})
	}
}

func TestProcessorAlertPolicyFailuresDoNotLeakAndFallBack(t *testing.T) {
	const secret = "sensitive-alert-policy-sentinel"
	tests := []struct {
		name      string
		err       error
		panicVal  any
		decision  storage.AlertPolicyDecision
		wantClass string
	}{
		{name: "error", err: errors.New(secret), wantClass: "alert policy lookup failed"},
		{name: "panic", panicVal: secret, wantClass: "alert policy lookup failed"},
		{name: "invalid severity", decision: storage.AlertPolicyDecision{
			Configured: true, Enabled: true, MinSeverity: secret,
		}, wantClass: "invalid alert policy severity"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeStore{}
			prov := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`}
			analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
			alerter := &captureAlerter{}
			policies := &fakeAlertPolicyReader{decision: tt.decision, err: tt.err, panicVal: tt.panicVal}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			proc := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskHigh, store, logger).
				WithAlertPolicies(policies, storage.AlertChannelTelegram)

			if err := proc.Handle(context.Background(), webshellRecord()); err != nil {
				t.Fatalf("Handle: %v", err)
			}
			if len(alerter.sent) != 1 {
				t.Fatalf("environment fallback sent %d alerts, want 1", len(alerter.sent))
			}
			if got := logs.String(); !strings.Contains(got, tt.wantClass) || strings.Contains(got, secret) {
				t.Fatalf("unsafe or missing synthetic policy log: %q", got)
			}
		})
	}
}

func TestProcessorRoutesEachChannelByItsTenantPolicy(t *testing.T) {
	store := &fakeStore{}
	prov := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	telegramAlerts := &captureAlerter{}
	webhookAlerts := &captureAlerter{}
	policies := &fakeAlertPolicyReader{decisions: map[string]storage.AlertPolicyDecision{
		storage.AlertChannelTelegram: {Configured: true, Enabled: false, MinSeverity: "high"},
		storage.AlertChannelWebhook:  {Configured: true, Enabled: true, MinSeverity: "critical"},
	}}
	proc := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, store, nil).
		WithAlertRoute(storage.AlertChannelTelegram, telegramAlerts).
		WithAlertRoute(storage.AlertChannelWebhook, webhookAlerts).
		WithAlertPolicies(policies, storage.AlertChannelTelegram)

	if err := proc.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatal(err)
	}
	if len(telegramAlerts.sent) != 0 || len(webhookAlerts.sent) != 1 {
		t.Fatalf("telegram=%d webhook=%d, want 0/1", len(telegramAlerts.sent), len(webhookAlerts.sent))
	}
	if len(policies.kinds) != 2 || policies.kinds[0] != storage.AlertChannelTelegram || policies.kinds[1] != storage.AlertChannelWebhook {
		t.Fatalf("policy kinds = %v", policies.kinds)
	}
}

func TestProcessorChannelFailureDoesNotStopOtherRoutes(t *testing.T) {
	store := &fakeStore{}
	prov := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	failing := &failingAlerter{}
	succeeding := &captureAlerter{}
	proc := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, store, nil).
		WithAlertRoute(storage.AlertChannelTelegram, failing).
		WithAlertRoute(storage.AlertChannelWebhook, succeeding)

	if err := proc.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatal(err)
	}
	if failing.calls != 1 || len(succeeding.sent) != 1 {
		t.Fatalf("failed route calls=%d, succeeding deliveries=%d", failing.calls, len(succeeding.sent))
	}
}

func TestProcessorRouteErrorDoesNotLeakAndDoesNotConsumeWindow(t *testing.T) {
	const secret = "sensitive-alert-route-error-sentinel"
	failing := &failingAlerter{err: errors.New(secret)}
	healthy := &captureAlerter{}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	processor := NewProcessor(nil, nil, nil, ai.RiskHigh, nil, logger).
		WithAlertRoute(storage.AlertChannelTelegram, failing).
		WithAlertRoute(storage.AlertChannelWebhook, healthy).
		WithSuppressor(dedup.New(time.Hour))
	rec := webshellRecord()
	finding := ai.Finding{FilePath: rec.Event.Entities["file"]}
	result := ai.Result{Malicious: true, AttackType: "webshell", RiskLevel: ai.RiskCritical, Confidence: 95}

	processor.dispatchAlert(context.Background(), rec, finding, result)
	rec.Event.Seq++
	processor.dispatchAlert(context.Background(), rec, finding, result)

	if failing.calls != 2 || len(healthy.sent) != 1 {
		t.Fatalf("failed route calls=%d healthy deliveries=%d, want 2/1", failing.calls, len(healthy.sent))
	}
	if got := logs.String(); strings.Count(got, "alert delivery failed") != 2 || strings.Contains(got, secret) {
		t.Fatalf("unsafe or missing synthetic route logs: %q", got)
	}
}

func TestProcessorFailedRouteDoesNotConsumeSuppressionWindow(t *testing.T) {
	provider := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`}
	analyzer := ai.NewAnalyzer(provider, ai.NewRedactor(), nil)
	flaky := &failOnceAlerter{}
	successful := &captureAlerter{}
	processor := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, nil, nil).
		WithAlertRoute(storage.AlertChannelTelegram, flaky).
		WithAlertRoute(storage.AlertChannelWebhook, successful).
		WithSuppressor(dedup.New(time.Hour))

	first := webshellRecord()
	first.Event.Seq = 401
	if err := processor.Handle(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	second := webshellRecord()
	second.Event.Seq = 402
	if err := processor.Handle(context.Background(), second); err != nil {
		t.Fatal(err)
	}

	if flaky.calls != 2 || len(flaky.sent) != 1 {
		t.Fatalf("flaky route calls/successes = %d/%d, want 2/1", flaky.calls, len(flaky.sent))
	}
	if len(successful.sent) != 1 {
		t.Fatalf("successful route deliveries = %d, want duplicate suppressed at 1", len(successful.sent))
	}
}

func TestProcessorInflightFailureDoesNotSuppressConcurrentDelivery(t *testing.T) {
	alerter := &blockingFailFirstAlerter{started: make(chan struct{}), release: make(chan struct{})}
	processor := NewProcessor(nil, nil, nil, ai.RiskHigh, nil, nil).
		WithAlertRoute(storage.AlertChannelTelegram, alerter).
		WithSuppressor(dedup.New(time.Hour))
	rec := webshellRecord()
	finding := ai.Finding{FilePath: rec.Event.Entities["file"]}
	result := ai.Result{Malicious: true, AttackType: "webshell", RiskLevel: ai.RiskCritical, Confidence: 95}

	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		processor.dispatchAlert(context.Background(), rec, finding, result)
	}()
	<-alerter.started
	second := rec
	second.Event.Seq++
	processor.dispatchAlert(context.Background(), second, finding, result)
	close(alerter.release)
	<-firstDone

	alerter.mu.Lock()
	defer alerter.mu.Unlock()
	if alerter.calls != 2 || alerter.sent != 1 {
		t.Fatalf("concurrent route calls/successes = %d/%d, want 2/1", alerter.calls, alerter.sent)
	}
}

func TestProcessorBlockedRouteDoesNotDelayHealthyRoute(t *testing.T) {
	blocked := &blockingAlerter{started: make(chan struct{}), release: make(chan struct{})}
	healthy := &signalingAlerter{called: make(chan struct{})}
	processor := NewProcessor(nil, nil, nil, ai.RiskHigh, nil, nil).
		WithAlertRoute(storage.AlertChannelTelegram, blocked).
		WithAlertRoute(storage.AlertChannelWebhook, healthy).
		WithSuppressor(dedup.New(time.Hour))
	rec := webshellRecord()
	finding := ai.Finding{FilePath: rec.Event.Entities["file"]}
	result := ai.Result{Malicious: true, AttackType: "webshell", RiskLevel: ai.RiskCritical, Confidence: 95}

	done := make(chan struct{})
	go func() {
		defer close(done)
		processor.dispatchAlert(context.Background(), rec, finding, result)
	}()
	<-blocked.started
	select {
	case <-healthy.called:
		close(blocked.release)
		<-done
	case <-time.After(500 * time.Millisecond):
		close(blocked.release)
		<-done
		t.Fatal("healthy webhook was blocked behind the Telegram route")
	}
}

func TestProcessorPanickingRouteIsIsolatedAndRetried(t *testing.T) {
	panicking := &panicAlerter{}
	healthy := &captureAlerter{}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	processor := NewProcessor(nil, nil, nil, ai.RiskHigh, nil, logger).
		WithAlertRoute(storage.AlertChannelTelegram, panicking).
		WithAlertRoute(storage.AlertChannelWebhook, healthy).
		WithSuppressor(dedup.New(time.Hour))
	rec := webshellRecord()
	finding := ai.Finding{FilePath: rec.Event.Entities["file"]}
	result := ai.Result{Malicious: true, AttackType: "webshell", RiskLevel: ai.RiskCritical, Confidence: 95}

	processor.dispatchAlert(context.Background(), rec, finding, result)
	second := rec
	second.Event.Seq++
	processor.dispatchAlert(context.Background(), second, finding, result)

	panicking.mu.Lock()
	panicCalls := panicking.calls
	panicking.mu.Unlock()
	if panicCalls != 2 {
		t.Fatalf("panicking route calls = %d, want retry on both events", panicCalls)
	}
	if len(healthy.sent) != 1 {
		t.Fatalf("healthy route deliveries = %d, want one with duplicate suppressed", len(healthy.sent))
	}
	if strings.Contains(logs.String(), "sensitive-provider-panic-sentinel") {
		t.Fatalf("panic content leaked to logs: %s", logs.String())
	}
	if got := strings.Count(logs.String(), "alert route panic recovered"); got != 2 {
		t.Fatalf("synthetic panic logs = %d, want 2: %s", got, logs.String())
	}
}

func TestProcessorAllDisabledRoutesDoNotConsumeSuppressionWindow(t *testing.T) {
	store := &fakeStore{}
	prov := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	alerts := &captureAlerter{}
	policies := &fakeAlertPolicyReader{decisions: map[string]storage.AlertPolicyDecision{
		storage.AlertChannelWebhook: {Configured: true, Enabled: false, MinSeverity: "high"},
	}}
	proc := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, store, nil).
		WithAlertRoute(storage.AlertChannelWebhook, alerts).
		WithAlertPolicies(policies, storage.AlertChannelTelegram).
		WithSuppressor(dedup.New(time.Hour))

	first := webshellRecord()
	first.Event.Seq = 201
	if err := proc.Handle(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	policies.decisions[storage.AlertChannelWebhook] = storage.AlertPolicyDecision{
		Configured: true, Enabled: true, MinSeverity: "high",
	}
	second := webshellRecord()
	second.Event.Seq = 202
	if err := proc.Handle(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	if len(alerts.sent) != 1 {
		t.Fatalf("alerts=%d, disabled event must not consume dedup window", len(alerts.sent))
	}
}

func TestProcessorSuppressionIsScopedPerAlertRoute(t *testing.T) {
	store := &fakeStore{}
	provider := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"clear webshell"}`}
	analyzer := ai.NewAnalyzer(provider, ai.NewRedactor(), nil)
	telegramAlerts := &captureAlerter{}
	webhookAlerts := &captureAlerter{}
	policies := &fakeAlertPolicyReader{decisions: map[string]storage.AlertPolicyDecision{
		storage.AlertChannelTelegram: {Configured: true, Enabled: false, MinSeverity: "high"},
		storage.AlertChannelWebhook:  {Configured: true, Enabled: true, MinSeverity: "high"},
	}}
	processor := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, store, nil).
		WithAlertRoute(storage.AlertChannelTelegram, telegramAlerts).
		WithAlertRoute(storage.AlertChannelWebhook, webhookAlerts).
		WithAlertPolicies(policies, storage.AlertChannelTelegram).
		WithSuppressor(dedup.New(time.Hour))

	first := webshellRecord()
	first.Event.Seq = 301
	if err := processor.Handle(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	policies.decisions[storage.AlertChannelTelegram] = storage.AlertPolicyDecision{
		Configured: true, Enabled: true, MinSeverity: "high",
	}
	second := webshellRecord()
	second.Event.Seq = 302
	if err := processor.Handle(context.Background(), second); err != nil {
		t.Fatal(err)
	}

	if len(telegramAlerts.sent) != 1 || len(webhookAlerts.sent) != 1 {
		t.Fatalf("telegram=%d webhook=%d, want 1/1 after route-local suppression",
			len(telegramAlerts.sent), len(webhookAlerts.sent))
	}
}

func TestProcessorNoAlertWhenBenign(t *testing.T) {
	p, alerter := maliciousProc(`{"malicious":false,"risk_level":"low","confidence":10,"summary":"benign"}`)
	if err := p.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(alerter.sent) != 0 {
		t.Fatalf("benign verdict must not alert, got %d", len(alerter.sent))
	}
}

func TestProcessorSkipsNonCandidate(t *testing.T) {
	prov := &fakeProvider{reply: `{"malicious":true,"risk_level":"critical","confidence":99}`}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	alerter := &captureAlerter{}
	p := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskHigh, nil, nil)

	rec := webshellRecord()
	rec.Event.Type = "ssh" // not a code-artifact type
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if prov.lastUser != "" {
		t.Fatal("analyzer must not be called for a non-candidate")
	}
	if len(alerter.sent) != 0 {
		t.Fatalf("non-candidate must not alert")
	}
}

func TestProcessorAnalyzerDisabled(t *testing.T) {
	// nil analyzer: candidates are gated but not judged; must not panic/alert.
	alerter := &captureAlerter{}
	p := NewProcessor(triage.NewGate(nil, 0), nil, alerter, ai.RiskHigh, nil, nil)
	if err := p.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(alerter.sent) != 0 {
		t.Fatalf("disabled analyzer must not alert")
	}
}

func TestProcessorAIErrorIsBestEffort(t *testing.T) {
	// A provider that returns unparseable output -> Analyze errors. Handle must
	// swallow it (ack) so the stream is not wedged.
	const secret = "sensitive-provider-response-sentinel"
	prov := &fakeProvider{reply: "not json " + secret}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	alerter := &captureAlerter{}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	p := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskHigh, nil, logger)
	if err := p.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("Handle should ack on AI error, got %v", err)
	}
	if len(alerter.sent) != 0 {
		t.Fatalf("no alert on AI error")
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("provider response leaked to worker logs: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "contains no JSON object") {
		t.Fatalf("worker log lost the synthetic diagnostic class: %s", logs.String())
	}
}

func TestProcessorProviderErrorDoesNotLeakToLogs(t *testing.T) {
	const secret = "sensitive-provider-error-sentinel"
	prov := &fakeProvider{err: errors.New("upstream response contained " + secret)}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	p := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, nil, logger)

	if err := p.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("Handle should ack on provider error, got %v", err)
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("provider error leaked to worker logs: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "ai provider request failed") {
		t.Fatalf("worker log lost synthetic provider error class: %s", logs.String())
	}
}

func TestProcessorProviderPanicIsRecoveredAndAcknowledged(t *testing.T) {
	const secret = "sensitive-provider-panic-sentinel"
	prov := &fakeProvider{panicVal: secret}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	p := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, nil, logger)

	if err := p.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("Handle should ack on provider panic, got %v", err)
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("provider panic value leaked to worker logs: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "ai provider request failed") {
		t.Fatalf("worker log lost synthetic provider panic class: %s", logs.String())
	}
}

func TestProcessorPersistsEventAndFinding(t *testing.T) {
	store := &fakeStore{}
	prov := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":90,"summary":"clear webshell"}`}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	p := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, store, nil)

	rec := webshellRecord()
	rec.Event.Severity = "high"
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if len(store.events) != 1 {
		t.Fatalf("events persisted = %d, want 1", len(store.events))
	}
	if store.events[0].AgentSeq != rec.Event.Seq {
		t.Fatalf("event seq = %d, want %d", store.events[0].AgentSeq, rec.Event.Seq)
	}
	if len(store.findings) != 1 {
		t.Fatalf("findings persisted = %d, want 1", len(store.findings))
	}
	fnd := store.findings[0]
	if fnd.EventID != 1 {
		t.Fatalf("finding.EventID = %d, want 1 (links to inserted event)", fnd.EventID)
	}
	if fnd.Severity != "critical" {
		t.Fatalf("finding severity = %q, want critical (AI verdict wins)", fnd.Severity)
	}
	if fnd.AISummary == "" {
		t.Fatal("expected AI summary on an AI-confirmed finding")
	}
}

func TestProcessorAICannotDowngradeAgentCriticalFindingOrResponse(t *testing.T) {
	store := &fakeStore{}
	provider := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"low","confidence":35,"summary":"model confirms malicious but underrates impact"}`}
	analyzer := ai.NewAnalyzer(provider, ai.NewRedactor(), nil)
	alerter := &captureAlerter{}
	commands := &fakeCmdStore{retID: testResponderCommandID}
	processor := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskHigh, store, nil).
		WithResponder(commands, "high", 3600)

	rec := webshellRecord()
	rec.AgentID = testResponderAgentID
	rec.Event.Severity = "critical"
	rec.Event.Entities["ip"] = "45.9.148.99"
	if err := processor.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if len(store.findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(store.findings))
	}
	if got := store.findings[0].Severity; got != "critical" {
		t.Fatalf("finding severity = %q, want critical (AI must not downgrade agent evidence)", got)
	}
	if len(alerter.sent) != 1 || !strings.Contains(alerter.sent[0], "CRITICAL") {
		t.Fatalf("effective critical verdict alerts = %v, want one CRITICAL alert", alerter.sent)
	}
	if len(commands.enq) != 1 || commands.enq[0].IP != "45.9.148.99" {
		t.Fatalf("auto-block commands = %+v, want one command for 45.9.148.99", commands.enq)
	}
}

func TestProcessorResponderFailuresDoNotRetryPersistedFinding(t *testing.T) {
	const secret = "sensitive-command-store-processor-sentinel"
	for _, tc := range []struct {
		name string
		err  error
		pan  any
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", pan: secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeStore{}
			commands := &fakeCmdStore{retErr: tc.err, panicV: tc.pan}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, logger).
				WithResponder(commands, "high", 3600)

			rec := webshellRecord()
			rec.AgentID = testResponderAgentID
			rec.Event.Severity = "critical"
			rec.Event.Entities["ip"] = "45.9.148.99"
			if err := processor.Handle(context.Background(), rec); err != nil {
				t.Fatalf("finding 后响应失败不应触发重试: %v", err)
			}
			if len(store.findings) != 1 || len(commands.enq) != 1 {
				t.Fatalf("findings=%d commands=%d, want 1/1", len(store.findings), len(commands.enq))
			}
			got := logs.String()
			if !strings.Contains(got, "responder: enqueue block failed") || strings.Contains(got, secret) {
				t.Fatalf("响应失败日志未合成化: %s", got)
			}
		})
	}
}

func TestProcessorResponderLogPanicDoesNotRetryPersistedFinding(t *testing.T) {
	store := &fakeStore{}
	commands := &fakeCmdStore{retID: testResponderCommandID}
	logger := slog.New(responderPanicHandler{})
	processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, logger).
		WithResponder(commands, "high", 3600)

	rec := webshellRecord()
	rec.AgentID = testResponderAgentID
	rec.Event.Type = "process"
	rec.Event.Title = "suspicious process"
	rec.Event.Data = nil
	rec.Event.Severity = "critical"
	rec.Event.Entities = map[string]string{"ip": "45.9.148.99"}
	if err := processor.Handle(context.Background(), rec); err != nil {
		t.Fatalf("responder logger panic retried committed finding: %v", err)
	}
	if len(store.findings) != 1 || len(commands.enq) != 1 {
		t.Fatalf("findings=%d commands=%d, want 1/1", len(store.findings), len(commands.enq))
	}
}

func TestProcessorBenignAICannotRelabelAgentFinding(t *testing.T) {
	store := &fakeStore{}
	provider := &fakeProvider{reply: `{"malicious":false,"attack_type":"credential_theft","risk_level":"critical","confidence":90,"summary":"contradictory benign response"}`}
	analyzer := ai.NewAnalyzer(provider, ai.NewRedactor(), nil)
	processor := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, store, nil)

	rec := webshellRecord()
	rec.Event.Title = ""
	rec.Event.Severity = "high"
	if err := processor.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	if len(store.findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(store.findings))
	}
	got := store.findings[0]
	if got.Title != rec.Event.Type || got.Severity != "high" || got.AISummary != "" {
		t.Fatalf("benign AI relabeled agent finding: %+v", got)
	}
}

func TestProcessorPersistsFindingWithoutAI(t *testing.T) {
	// No analyzer: a high-severity event still yields a finding from the agent's
	// own assessment, with no AI summary.
	store := &fakeStore{}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)

	rec := webshellRecord()
	rec.Event.Severity = "critical"
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(store.findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(store.findings))
	}
	if got := store.findings[0]; got.AISummary != "" || got.Severity != "critical" {
		t.Fatalf("agent-only finding = %+v, want severity=critical, empty AISummary", got)
	}
}

func TestProcessorNoFindingWhenNotActionable(t *testing.T) {
	// Benign AI verdict + low agent severity => event persisted, no finding.
	store := &fakeStore{}
	prov := &fakeProvider{reply: `{"malicious":false,"risk_level":"low","confidence":5,"summary":"benign"}`}
	analyzer := ai.NewAnalyzer(prov, ai.NewRedactor(), nil)
	p := NewProcessor(triage.NewGate(nil, 0), analyzer, nil, ai.RiskHigh, store, nil)

	rec := webshellRecord()
	rec.Event.Severity = "low"
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(store.events) != 1 {
		t.Fatalf("events = %d, want 1 (event always persisted)", len(store.events))
	}
	if len(store.findings) != 0 {
		t.Fatalf("benign+low must not persist a finding, got %d", len(store.findings))
	}
}

func TestProcessorStorageErrorRetries(t *testing.T) {
	// A failed event persist must be returned (entry stays pending), not acked.
	store := &fakeStore{failEvent: errors.New("db down")}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)
	if err := p.Handle(context.Background(), webshellRecord()); err == nil {
		t.Fatal("expected error when event persistence fails, so the entry is retried")
	}
}

func TestProcessorEventLineageFailureRetriesWithoutDerivedFacts(t *testing.T) {
	store := &fakeStore{failEvent: storage.ErrInvalidEventLineage}
	processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)
	err := processor.Handle(context.Background(), webshellRecord())
	if err == nil || err == pipeline.ErrUnknownAgent {
		t.Fatalf("event lineage failure misclassified: %v", err)
	}
	if len(store.events) != 0 || len(store.findings) != 0 {
		t.Fatalf("event lineage failure persisted events/findings = %d/%d", len(store.events), len(store.findings))
	}
}

func TestProcessorRejectsInvalidEventStoreSuccessBeforeDerivedFacts(t *testing.T) {
	tests := []storage.EventWriteResult{
		{},
		{ID: 1, SiteID: "14300000-0000-4000-8000-00000000001Z"},
		{ID: 1, SiteID: "14300000-0000-4000-8000-0000000000AA"},
	}
	for _, result := range tests {
		result := result
		store := &fakeStore{eventResult: &result}
		processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)
		err := processor.Handle(context.Background(), webshellRecord())
		if !errors.Is(err, storage.ErrInvalidEventWriteResult) {
			t.Fatalf("result=%+v error=%v, want fixed invalid success", result, err)
		}
		if len(store.events) != 0 || len(store.findings) != 0 {
			t.Fatalf("invalid success produced events/findings = %d/%d", len(store.events), len(store.findings))
		}
	}
}

func TestProcessorFindingLineageFailureRetriesAfterEvent(t *testing.T) {
	store := &fakeStore{failFind: storage.ErrInvalidFindingLineage}
	processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)
	rec := webshellRecord()
	rec.Event.Severity = "high"

	err := processor.Handle(context.Background(), rec)
	if err == nil || err == pipeline.ErrUnknownAgent {
		t.Fatalf("finding lineage failure misclassified: %v", err)
	}
	if len(store.events) != 1 || len(store.findings) != 0 {
		t.Fatalf("finding lineage failure persisted events/findings = %d/%d, want 1/0", len(store.events), len(store.findings))
	}
}

func TestProcessorClassifiesOnlyUnknownAgentForQuarantine(t *testing.T) {
	unknown := &fakeStore{resolveErr: storage.ErrNotFound}
	processor := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, unknown, nil)
	if err := processor.Handle(context.Background(), webshellRecord()); err != pipeline.ErrUnknownAgent {
		t.Fatalf("unknown agent error = %v, want fixed pipeline disposition", err)
	}

	databaseFailure := &fakeStore{resolveErr: errors.New("database-secret-sentinel")}
	processor = NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, databaseFailure, nil)
	if err := processor.Handle(context.Background(), webshellRecord()); err == nil || err == pipeline.ErrUnknownAgent {
		t.Fatalf("database failure misclassified: %v", err)
	}

	invalidLineage := &fakeStore{resolveErr: storage.ErrInvalidAgentLineage}
	processor = NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, invalidLineage, nil)
	if err := processor.Handle(context.Background(), webshellRecord()); err == nil || err == pipeline.ErrUnknownAgent {
		t.Fatalf("invalid lineage misclassified: %v", err)
	}
	if len(invalidLineage.events) != 0 || len(invalidLineage.findings) != 0 {
		t.Fatalf("invalid lineage persisted events/findings = %d/%d", len(invalidLineage.events), len(invalidLineage.findings))
	}
}

func TestProcessorDuplicateEventCompletesMissingFinding(t *testing.T) {
	store := &fakeStore{duplicateEvent: true}
	proc := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)
	rec := webshellRecord()
	rec.Event.Severity = "high"

	if err := proc.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle duplicate replay = %v, want safe continuation", err)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.events) != 0 || len(store.findings) != 1 {
		t.Fatalf("duplicate replay persisted events/findings = %d/%d, want 0/1",
			len(store.events), len(store.findings))
	}
	if store.findings[0].EventID != 41 {
		t.Fatalf("finding event id = %d, want existing event 41", store.findings[0].EventID)
	}
}

func TestProcessorCompletedReplaySkipsAlertAndSideEffects(t *testing.T) {
	store := &fakeStore{duplicateEvent: true, duplicateFind: true}
	provider := &fakeProvider{reply: `{"malicious":true,"attack_type":"webshell","risk_level":"critical","confidence":95,"summary":"bad"}`}
	analyzer := ai.NewAnalyzer(provider, nil, nil)
	alerter := &captureAlerter{}
	proc := NewProcessor(triage.NewGate(nil, 0), analyzer, alerter, ai.RiskHigh, store, nil)

	if err := proc.Handle(context.Background(), webshellRecord()); err != nil {
		t.Fatalf("completed replay must ACK, got %v", err)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.events) != 0 || len(store.findings) != 0 || len(alerter.sent) != 0 {
		t.Fatalf("completed replay side effects: events=%d findings=%d alerts=%d, want 0/0/0",
			len(store.events), len(store.findings), len(alerter.sent))
	}
}

func TestProcessorResolvesAgentOnce(t *testing.T) {
	// The agent-ref lookup is cached: many events, one ResolveAgent call.
	store := &fakeStore{}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)
	for i := 0; i < 3; i++ {
		if err := p.Handle(context.Background(), webshellRecord()); err != nil {
			t.Fatalf("Handle #%d: %v", i, err)
		}
	}
	if store.resolveN != 1 {
		t.Fatalf("ResolveAgent called %d times, want 1 (cached per agent)", store.resolveN)
	}
}

func TestProcessorResolveRefCollapsesConcurrentMisses(t *testing.T) {
	// Fix #2 (M2 audit): a pre-enroll burst of events for the same not-yet-known
	// agent must collapse into a SINGLE ResolveAgent call. Without singleflight,
	// each pool goroutine that observes the cache miss resolves-and-provisions in
	// parallel, and every loser leaks an orphan "unknown" server row (agents.server_id
	// is UNIQUE, so only one can ever attach). The sequential test above passes with a
	// plain sync.Map; only a concurrent burst actually exercises the collapse. Run this
	// under `-race` to also assert the cache/singleflight interplay is data-race free.
	store := &fakeStore{resolveDelay: 20 * time.Millisecond}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil)

	const n = 32
	var wg sync.WaitGroup
	start := make(chan struct{})
	refs := make([]storage.AgentRef, n)
	errs := make([]error, n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			<-start // release all goroutines at once to maximize contention on the miss
			refs[i], errs[i] = p.resolveRef(context.Background(), "agent-burst")
		}(i)
	}
	close(start)
	wg.Wait()

	if store.resolveN != 1 {
		t.Fatalf("ResolveAgent called %d times under a %d-way concurrent burst, want 1 "+
			"(singleflight must collapse concurrent misses)", store.resolveN, n)
	}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("resolveRef[%d]: %v", i, errs[i])
		}
		if refs[i].ServerID != testProcessorServerID || refs[i].OrgID != storage.DefaultOrgID {
			t.Fatalf("resolveRef[%d] = %+v, want {%s %s}", i, refs[i], storage.DefaultOrgID, testProcessorServerID)
		}
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
