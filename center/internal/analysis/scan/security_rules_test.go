package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/rules"
)

type fakeSecurityRuleReader struct {
	rules  []rules.Rule
	err    error
	panicV any
	calls  int
}

func (f *fakeSecurityRuleReader) ListEnabledSecurityRules(_ context.Context, _ string) ([]rules.Rule, error) {
	f.calls++
	if f.panicV != nil {
		panic(f.panicV)
	}
	return append([]rules.Rule(nil), f.rules...), f.err
}

func eventRule(id, severity string, score int) rules.Rule {
	return rules.Rule{
		ID: runtimeRuleID(id), Name: "tenant-" + id, Category: "process", Score: score, Severity: severity, Enabled: true,
		Conditions: rules.Conditions{Schema: rules.SchemaEventV1, MinSourceScore: 0},
	}
}

func runtimeRuleID(label string) string {
	sum := sha256.Sum256([]byte(label))
	raw := hex.EncodeToString(sum[:16])
	return raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:32]
}

func TestSecurityRuleEvaluatorSelectsBestAndCaches(t *testing.T) {
	critical := eventRule("critical", "critical", 80)
	reader := &fakeSecurityRuleReader{rules: []rules.Rule{
		eventRule("medium", "medium", 99), critical, eventRule("high", "high", 95),
	}}
	evaluator := newSecurityRuleEvaluator(reader, time.Minute)
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	evaluator.now = func() time.Time { return now }
	event := model.Event{Type: "process", Severity: "low", Score: 10}

	for range 2 {
		got, ok, err := evaluator.bestMatch(context.Background(), "org-1", event)
		if err != nil || !ok || got.ID != critical.ID {
			t.Fatalf("match = %#v, %v, %v", got, ok, err)
		}
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls = %d, want 1 within ttl", reader.calls)
	}
	now = now.Add(2 * time.Minute)
	_, _, _ = evaluator.bestMatch(context.Background(), "org-1", event)
	if reader.calls != 2 {
		t.Fatalf("reader calls = %d, want reload after ttl", reader.calls)
	}
}

func TestSecurityRuleCreatesFindingAndPersistsProvenance(t *testing.T) {
	store := &fakeStore{}
	reader := &fakeSecurityRuleReader{rules: []rules.Rule{eventRule("rule-high", "high", 88)}}
	processor := NewProcessor(nil, nil, nil, "", store, nil).WithSecurityRules(reader, time.Hour)
	record := pipeline.Record{AgentID: "agent-rules", Event: model.Event{
		Seq: 1, Type: "process", Severity: "low", Score: 20, Title: "weak signal", Message: "observed",
	}}
	if err := processor.Handle(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if len(store.findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(store.findings))
	}
	got := store.findings[0]
	if got.RuleID != reader.rules[0].ID || got.Title != "tenant-rule-high" || got.Severity != "high" || got.Score != 88 || got.Confidence != 0.5 {
		t.Fatalf("finding = %#v", got)
	}
}

func TestSecurityRuleNeverLowersBuiltInFindingAndLoadFailureFailsOpen(t *testing.T) {
	store := &fakeStore{}
	reader := &fakeSecurityRuleReader{rules: []rules.Rule{eventRule("rule-low", "low", 10)}}
	processor := NewProcessor(nil, nil, nil, "", store, nil).WithSecurityRules(reader, time.Hour)
	record := pipeline.Record{AgentID: "agent-rules", Event: model.Event{
		Seq: 1, Type: "process", Severity: "critical", Score: 97, Title: "built-in critical",
	}}
	if err := processor.Handle(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	got := store.findings[0]
	if got.RuleID != "" || got.Title != "built-in critical" || got.Severity != "critical" || got.Score != 97 {
		t.Fatalf("finding was lowered or re-attributed: %#v", got)
	}

	failingStore := &fakeStore{}
	failing := &fakeSecurityRuleReader{err: errors.New("rules unavailable")}
	processor = NewProcessor(nil, nil, nil, "", failingStore, nil).WithSecurityRules(failing, time.Hour)
	record.Event.Seq = 2
	if err := processor.Handle(context.Background(), record); err != nil {
		t.Fatalf("optional rule load must fail open: %v", err)
	}
	if len(failingStore.findings) != 1 {
		t.Fatalf("built-in finding lost on rule failure: %d", len(failingStore.findings))
	}
}

func TestSecurityRuleReaderFailuresAreSyntheticAndFailOpen(t *testing.T) {
	const secret = "sensitive-security-rule-reader-sentinel"
	for _, tc := range []struct {
		name   string
		err    error
		panicV any
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panicV: secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeStore{}
			reader := &fakeSecurityRuleReader{err: tc.err, panicV: tc.panicV}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			processor := NewProcessor(nil, nil, nil, "", store, logger).WithSecurityRules(reader, time.Hour)
			record := pipeline.Record{AgentID: "agent-rules-failure", Event: model.Event{
				Seq: 9, Type: "process", Severity: "critical", Score: 97, Title: "built-in critical",
			}}

			if err := processor.Handle(context.Background(), record); err != nil {
				t.Fatalf("可选规则读取失败不应触发事件重投: %v", err)
			}
			if len(store.events) != 1 || len(store.findings) != 1 || reader.calls != 1 {
				t.Fatalf("events=%d findings=%d calls=%d, want 1/1/1", len(store.events), len(store.findings), reader.calls)
			}
			got := logs.String()
			if !strings.Contains(got, "租户增量规则加载失败，保留内置检测结果") {
				t.Fatalf("缺少合成规则失败类别: %s", got)
			}
			if strings.Contains(got, secret) {
				t.Fatalf("规则 Reader 失败值泄漏到日志: %s", got)
			}
		})
	}
}

func TestSecurityRuleEvaluatorBoundsAndSnapshotsReaderSuccess(t *testing.T) {
	rule := eventRule("snapshot", "high", 88)
	rule.Conditions.DataEquals = map[string]string{"mode": "attack"}
	reader := &fakeSecurityRuleReader{rules: []rules.Rule{rule}}
	evaluator := newSecurityRuleEvaluator(reader, time.Hour)
	event := model.Event{Type: "process", Data: map[string]any{"mode": "attack"}}

	if got, ok, err := evaluator.bestMatch(context.Background(), "org-1", event); err != nil || !ok || got.ID != rule.ID {
		t.Fatalf("first match = %#v, %v, %v", got, ok, err)
	}
	reader.rules[0].Conditions.DataEquals["mode"] = "mutated"
	if got, ok, err := evaluator.bestMatch(context.Background(), "org-1", event); err != nil || !ok || got.ID != rule.ID {
		t.Fatalf("cached snapshot changed with reader-owned map: %#v, %v, %v", got, ok, err)
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls = %d, want 1", reader.calls)
	}
}

func TestSecurityRuleEvaluatorCanonicalizesOrderAndIdentity(t *testing.T) {
	higherID := eventRule("z-rule", "high", 88)
	lowerID := eventRule("a-rule", "high", 88)
	if lowerID.ID > higherID.ID {
		lowerID, higherID = higherID, lowerID
	}
	reader := &fakeSecurityRuleReader{rules: []rules.Rule{higherID, lowerID}}
	evaluator := newSecurityRuleEvaluator(reader, time.Hour)
	got, ok, err := evaluator.bestMatch(context.Background(), "org-1", model.Event{Type: "process"})
	if err != nil || !ok || got.ID != lowerID.ID {
		t.Fatalf("canonical match=%#v ok=%v err=%v", got, ok, err)
	}

	mixed := lowerID
	mixed.ID = strings.ToUpper(mixed.ID)
	reader = &fakeSecurityRuleReader{rules: []rules.Rule{mixed}}
	evaluator = newSecurityRuleEvaluator(reader, time.Hour)
	got, ok, err = evaluator.bestMatch(context.Background(), "org-1", model.Event{Type: "process"})
	if err != nil || !ok || got.ID != lowerID.ID {
		t.Fatalf("canonical identity=%#v ok=%v err=%v", got, ok, err)
	}
}

func TestSecurityRuleEvaluatorRejectsUnboundedOrMalformedSuccess(t *testing.T) {
	tooMany := make([]rules.Rule, maxEnabledSecurityRules+1)
	for i := range tooMany {
		tooMany[i] = eventRule(fmt.Sprintf("rule-%d", i), "high", 80)
	}
	badID := eventRule("bad-id", "high", 80)
	badID.ID = "not-a-uuid"
	badSchema := eventRule("bad-schema", "high", 80)
	badSchema.Conditions.Schema = "legacy"
	badValue := eventRule("bad-value", "high", 80)
	badValue.Conditions.DataEquals = map[string]string{"mode": strings.Repeat("x", maxRuntimeRuleDataValueBytes+1)}
	duplicate := eventRule("duplicate", "high", 80)
	duplicateAlias := duplicate
	duplicateAlias.ID = strings.ToUpper(duplicateAlias.ID)
	duplicateAlias.Score = 81

	for _, tc := range []struct {
		name  string
		rules []rules.Rule
	}{
		{name: "too many", rules: tooMany},
		{name: "invalid id", rules: []rules.Rule{badID}},
		{name: "invalid schema", rules: []rules.Rule{badSchema}},
		{name: "oversized value", rules: []rules.Rule{badValue}},
		{name: "duplicate identity", rules: []rules.Rule{duplicate, duplicateAlias}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &fakeSecurityRuleReader{rules: tc.rules}
			evaluator := newSecurityRuleEvaluator(reader, time.Hour)
			for range 2 {
				if _, ok, err := evaluator.bestMatch(context.Background(), "org-1", model.Event{Type: "process"}); err == nil || ok {
					t.Fatalf("malformed success accepted: ok=%v err=%v", ok, err)
				}
			}
			if reader.calls != 2 {
				t.Fatalf("invalid success was cached: calls=%d, want 2", reader.calls)
			}
		})
	}
}

func TestValidUUIDTextAcceptsHexCaseAndRejectsInvalidByte(t *testing.T) {
	if !validUUIDText("ABCDEF12-3456-7890-abcd-EF1234567890") {
		t.Fatal("valid mixed-case UUID rejected")
	}
	if validUUIDText("ABCDEF12-3456-7890-abcd-EF123456789g") {
		t.Fatal("non-hex UUID byte accepted")
	}
}
