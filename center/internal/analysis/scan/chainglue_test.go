package scan

// chainglue.go 的单元测试。用一个记账式 fakeChainSink 断言「关联结果 -> 落库」的编排:
// 新链建一次、同链只追加、桥接合并触发 MergeChains,以及 tacticFor/chainAction 的纯函数
// 映射。全程走内存关联器(chain.New),不碰数据库。

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/chain"
	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/storage"
)

// mergeCall 记录一次 MergeChains 调用的关键参数。
type mergeCall struct {
	survivorID string
	absorbed   []string
}

// fakeChainSink 是 chainSink 的记账伪实现:CreateChain 顺序发号 "db-1"、"db-2"……,
// 其余方法把入参存进切片供断言。零错误路径(除非显式设 failCreate)。
type fakeChainSink struct {
	created  []storage.ChainRow
	appended []storage.ChainEventRow
	rollups  []storage.ChainRollup
	merges   []mergeCall
	nextID   int

	failCreate bool // CreateChain 是否返回错误(测 best-effort 中断)
}

func (f *fakeChainSink) CreateChain(_ context.Context, row storage.ChainRow) (string, error) {
	if f.failCreate {
		return "", fmt.Errorf("boom")
	}
	f.created = append(f.created, row)
	f.nextID++
	return fmt.Sprintf("db-%d", f.nextID), nil
}

func (f *fakeChainSink) UpdateChainRollup(_ context.Context, _, _ string, r storage.ChainRollup) error {
	f.rollups = append(f.rollups, r)
	return nil
}

func (f *fakeChainSink) AppendChainEvent(_ context.Context, row storage.ChainEventRow) (int64, error) {
	f.appended = append(f.appended, row)
	return int64(len(f.appended)), nil
}

func (f *fakeChainSink) MergeChains(_ context.Context, _, survivorID string, absorbed []string) (int64, error) {
	f.merges = append(f.merges, mergeCall{survivorID: survivorID, absorbed: absorbed})
	return int64(len(absorbed) + 2), nil
}

var _ chainSink = (*fakeChainSink)(nil)

type untrustedChainSink struct {
	base     *fakeChainSink
	method   string
	err      error
	panicVal any
}

func (u *untrustedChainSink) fail(method string) error {
	if u.method != method {
		return nil
	}
	if u.panicVal != nil {
		panic(u.panicVal)
	}
	return u.err
}

func (u *untrustedChainSink) CreateChain(ctx context.Context, row storage.ChainRow) (string, error) {
	if err := u.fail("create"); err != nil {
		return "", err
	}
	return u.base.CreateChain(ctx, row)
}

func (u *untrustedChainSink) UpdateChainRollup(ctx context.Context, orgID, chainID string, row storage.ChainRollup) error {
	if err := u.fail("rollup"); err != nil {
		return err
	}
	return u.base.UpdateChainRollup(ctx, orgID, chainID, row)
}

func (u *untrustedChainSink) AppendChainEvent(ctx context.Context, row storage.ChainEventRow) (int64, error) {
	if err := u.fail("append"); err != nil {
		return 0, err
	}
	return u.base.AppendChainEvent(ctx, row)
}

func (u *untrustedChainSink) MergeChains(ctx context.Context, orgID, survivorID string, absorbed []string) (int64, error) {
	if err := u.fail("merge"); err != nil {
		return 0, err
	}
	return u.base.MergeChains(ctx, orgID, survivorID, absorbed)
}

var _ chainSink = (*untrustedChainSink)(nil)

// newChainProc 造一个仅启用了攻击链关联的 Processor(gate 自建、无 AI/告警/持久化),
// 便于直接调用 correlate 单测编排逻辑。log 传 nil,由 NewProcessor 兜底为 slog.Default()。
func newChainProc(sink chainSink) *Processor {
	return NewProcessor(nil, nil, nil, "", nil, nil).WithChains(chain.New(0), sink)
}

// observe 构造一条 finding 并喂给 correlate;occurred 用作事件时间(窗口判定基准)。
func observe(p *Processor, serverID string, ents map[string]string, occurred time.Time, title string) {
	rec := pipeline.Record{
		AgentID: "agent-x",
		Event: model.Event{
			Type:      "webshell",
			Entities:  ents,
			Message:   "msg",
			Title:     title,
			Score:     80,
			Severity:  "high",
			Timestamp: occurred,
		},
	}
	row := storage.FindingRow{OrgID: "org-1", ServerID: serverID, Title: title, Score: 80, Severity: "high"}
	p.correlate(context.Background(), rec, row, "finding-x", nil)
}

func TestCorrelateNewChain(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	observe(p, "srv-1", map[string]string{"file": "/a"}, t0, "webshell A")

	if len(sink.created) != 1 {
		t.Fatalf("CreateChain calls = %d, want 1", len(sink.created))
	}
	if len(sink.appended) != 1 {
		t.Fatalf("AppendChainEvent calls = %d, want 1", len(sink.appended))
	}
	if len(sink.rollups) != 1 {
		t.Fatalf("UpdateChainRollup calls = %d, want 1", len(sink.rollups))
	}
	if got := sink.appended[0].ChainID; got != "db-1" {
		t.Fatalf("event ChainID = %q, want db-1", got)
	}
	// 内部 Key -> DB uuid 映射登记。
	if id := p.chainKeys["chain-1"]; id != "db-1" {
		t.Fatalf("chainKeys[chain-1] = %q, want db-1", id)
	}
}

func TestCorrelateSameChainAppends(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// 两条共享 file 实体、且在窗口内 => 同一条链,只建一次、追加两步。
	observe(p, "srv-1", map[string]string{"file": "/a"}, t0, "step 1")
	observe(p, "srv-1", map[string]string{"file": "/a"}, t0.Add(time.Minute), "step 2")

	if len(sink.created) != 1 {
		t.Fatalf("CreateChain calls = %d, want 1 (same chain)", len(sink.created))
	}
	if len(sink.appended) != 2 {
		t.Fatalf("AppendChainEvent calls = %d, want 2", len(sink.appended))
	}
	if sink.appended[0].ChainID != "db-1" || sink.appended[1].ChainID != "db-1" {
		t.Fatalf("both events should target db-1, got %q, %q", sink.appended[0].ChainID, sink.appended[1].ChainID)
	}
	if len(sink.merges) != 0 {
		t.Fatalf("MergeChains calls = %d, want 0", len(sink.merges))
	}
}

func TestCorrelateBridgeMerge(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// A(file=/a)与 B(user=u1)彼此无共享实体 => 两条独立链(db-1, db-2)。
	observe(p, "srv-1", map[string]string{"file": "/a"}, t0, "A")
	observe(p, "srv-1", map[string]string{"user": "u1"}, t0.Add(time.Minute), "B")
	// C 同时命中 /a 与 u1 => 桥接合并,存活链为 id 最小者(chain-1/db-1)。
	observe(p, "srv-1", map[string]string{"file": "/a", "user": "u1"}, t0.Add(2*time.Minute), "C")

	if len(sink.created) != 2 {
		t.Fatalf("CreateChain calls = %d, want 2", len(sink.created))
	}
	if len(sink.appended) != 3 {
		t.Fatalf("AppendChainEvent calls = %d, want 3", len(sink.appended))
	}
	if len(sink.merges) != 1 {
		t.Fatalf("MergeChains calls = %d, want 1", len(sink.merges))
	}
	m := sink.merges[0]
	if m.survivorID != "db-1" {
		t.Fatalf("merge survivor = %q, want db-1", m.survivorID)
	}
	if len(m.absorbed) != 1 || m.absorbed[0] != "db-2" {
		t.Fatalf("merge absorbed = %v, want [db-2]", m.absorbed)
	}
	// 被并链的 Key 映射已摘除,存活链保留。
	if _, ok := p.chainKeys["chain-2"]; ok {
		t.Fatal("chainKeys[chain-2] should be deleted after merge")
	}
	if id := p.chainKeys["chain-1"]; id != "db-1" {
		t.Fatalf("chainKeys[chain-1] = %q, want db-1", id)
	}
}

func TestCorrelateCreateFailIsBestEffort(t *testing.T) {
	sink := &fakeChainSink{failCreate: true}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	// CreateChain 失败:correlate 不 panic、不追加事件,映射不登记(best-effort 中断)。
	observe(p, "srv-1", map[string]string{"file": "/a"}, t0, "A")

	if len(sink.appended) != 0 {
		t.Fatalf("AppendChainEvent calls = %d, want 0 (create failed)", len(sink.appended))
	}
	if len(p.chainKeys) != 0 {
		t.Fatalf("chainKeys size = %d, want 0", len(p.chainKeys))
	}
}

func TestCorrelateSinkFailuresAreSyntheticAndBestEffort(t *testing.T) {
	const secret = "sensitive-chain-sink-sentinel"
	tests := []struct {
		name      string
		method    string
		panicVal  any
		err       error
		wantClass string
		wantRoll  int
	}{
		{name: "create error", method: "create", err: errors.New(secret), wantClass: "ensure chain failed", wantRoll: 0},
		{name: "create panic", method: "create", panicVal: secret, wantClass: "ensure chain failed", wantRoll: 0},
		{name: "append error", method: "append", err: errors.New(secret), wantClass: "append event failed", wantRoll: 1},
		{name: "append panic", method: "append", panicVal: secret, wantClass: "append event failed", wantRoll: 1},
		{name: "rollup error", method: "rollup", err: errors.New(secret), wantClass: "rollup failed", wantRoll: 0},
		{name: "rollup panic", method: "rollup", panicVal: secret, wantClass: "rollup failed", wantRoll: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := &fakeChainSink{}
			sink := &untrustedChainSink{base: base, method: tt.method, err: tt.err, panicVal: tt.panicVal}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			p := NewProcessor(nil, nil, nil, "", nil, logger).WithChains(chain.New(0), sink)

			observe(p, "srv-1", map[string]string{"file": "/a"}, time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC), "A")

			if len(base.rollups) != tt.wantRoll {
				t.Fatalf("rollups=%d, want %d", len(base.rollups), tt.wantRoll)
			}
			if got := logs.String(); !strings.Contains(got, tt.wantClass) || strings.Contains(got, secret) {
				t.Fatalf("unsafe or missing synthetic chain log: %q", got)
			}
		})
	}
}

func TestCorrelateMergeFailuresStillRefreshRollupWithoutLeak(t *testing.T) {
	const secret = "sensitive-chain-merge-sentinel"
	tests := []struct {
		name     string
		err      error
		panicVal any
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", panicVal: secret},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := &fakeChainSink{}
			sink := &untrustedChainSink{base: base}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			p := NewProcessor(nil, nil, nil, "", nil, logger).WithChains(chain.New(0), sink)
			t0 := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
			observe(p, "srv-1", map[string]string{"file": "/a"}, t0, "A")
			observe(p, "srv-1", map[string]string{"user": "u1"}, t0.Add(time.Minute), "B")
			sink.method, sink.err, sink.panicVal = "merge", tt.err, tt.panicVal

			observe(p, "srv-1", map[string]string{"file": "/a", "user": "u1"}, t0.Add(2*time.Minute), "C")

			if len(base.rollups) != 3 {
				t.Fatalf("rollups=%d, want 3 (merge failure must not skip refresh)", len(base.rollups))
			}
			if got := logs.String(); !strings.Contains(got, "merge failed") || strings.Contains(got, secret) {
				t.Fatalf("unsafe or missing synthetic merge log: %q", got)
			}
		})
	}
}

func TestCorrelateDisabledNoop(t *testing.T) {
	// 未 WithChains:correlate 直接返回,不触碰任何 sink。
	p := NewProcessor(nil, nil, nil, "", nil, nil)
	observe(p, "srv-1", map[string]string{"file": "/a"}, time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC), "A")
	// 无 panic 即通过(correlator 为 nil 时提前返回)。
}

func TestCorrelateBenignAICannotOverrideAgentAttackType(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	rec := pipeline.Record{
		AgentID: "agent-x",
		Event: model.Event{
			Type:      "process",
			Data:      map[string]any{"attack_type": "masquerade"},
			Entities:  map[string]string{"file": "/tmp/tool"},
			Score:     80,
			Severity:  "high",
			Timestamp: time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC),
		},
	}
	row := storage.FindingRow{OrgID: "org-1", ServerID: "srv-1", Title: "agent process", Score: 80, Severity: "high"}
	verdict := &ai.Result{Malicious: false, AttackType: "reverse_shell", RiskLevel: ai.RiskCritical}

	p.correlate(context.Background(), rec, row, "finding-benign-ai", verdict)

	if len(sink.appended) != 1 {
		t.Fatalf("appended events = %d, want 1", len(sink.appended))
	}
	if got := sink.appended[0].Tactic; got != "defense_evasion" {
		t.Fatalf("chain tactic = %q, want defense_evasion from agent evidence", got)
	}
}

func TestTacticFor(t *testing.T) {
	cases := []struct {
		event   string
		attacks []string
		want    string
	}{
		{"webshell", []string{"php_webshell"}, "persistence"}, // attack_type 优先
		{"weblog", nil, "initial_access"},                     // 回落到 event 类型
		{"process", []string{"reverse_shell"}, "command_and_control"},
		{"ssh", []string{"bruteforce"}, "credential_access"},
		{"unknown", []string{"unknown"}, ""}, // 双未命中 => 空
		{"WEBLOG", nil, "initial_access"},    // 大小写归一

		// 进程采集器规则 attack_type(M2.2):补全后不再塌回 process=>execution。
		{"process", []string{"web_rce"}, "execution"},
		{"process", []string{"masquerade"}, "defense_evasion"},
		{"process", []string{"fileless"}, "defense_evasion"},
		{"process", []string{"suspicious_download"}, "command_and_control"},
		{"process", []string{"tmp_exec"}, "execution"},
		{"process", []string{"cryptominer"}, "impact"},
		{"process", nil, "execution"}, // 无 attack 候选 => 回落事件类型 process

		// 多候选优先级:靠前的 AI 判定命中即胜;AI 空/未命中时退到采集器自带的 attack_type。
		{"process", []string{"reverse_shell", "masquerade"}, "command_and_control"},
		{"process", []string{"", "masquerade"}, "defense_evasion"},
		{"process", []string{"nope", "fileless"}, "defense_evasion"},

		// 持久化采集器 attack_type(M2.5):事件以 integrity 落库,各驻留手法均映射 persistence。
		{"integrity", []string{"rogue_account"}, "persistence"},
		{"integrity", []string{"empty_password_account"}, "persistence"},
		{"integrity", []string{"ld_preload"}, "persistence"},
		{"integrity", []string{"cron_persistence"}, "persistence"},
		{"integrity", []string{"systemd_persistence"}, "persistence"},
		{"integrity", []string{"boot_persistence"}, "persistence"},
		{"integrity", []string{"profile_persistence"}, "persistence"},
		{"integrity", []string{"backdoor"}, "persistence"}, // 采集器兜底类

		// SSH authorized_keys / PAM 驻留采集器 attack_type(M2.9):同以 integrity 落库,
		// 各 SSH/PAM 后门驻留手法均映射 persistence(否则 integrity 未登记 event 类型会塌成空)。
		{"integrity", []string{"ssh_authorized_keys"}, "persistence"},
		{"integrity", []string{"ssh_authorized_keys_tamper"}, "persistence"},
		{"integrity", []string{"ssh_forced_command"}, "persistence"},
		{"integrity", []string{"pam_module_backdoor"}, "persistence"},

		// 蜜罐采集器 attack_type(M3.6):事件以 honeypot 落库,各访问类映射到中后段战术。
		{"honeypot", []string{"honeypot_read"}, "credential_access"},
		{"honeypot", []string{"honeypot_write"}, "defense_evasion"},
		{"honeypot", []string{"honeypot_delete"}, "defense_evasion"},
		{"honeypot", []string{"honeypot_new"}, "persistence"},
		{"honeypot", []string{"honeypot_tripwire"}, "discovery"},
		{"honeypot", nil, "discovery"},              // 无 attack 候选 => 回落事件类型 honeypot
		{"honeypot", []string{"nope"}, "discovery"}, // attack 未命中 => 回落事件类型 honeypot

		// 多站点隔离采集器 attack_type(M3.7a):事件以 vuln 落库。仅真正的跨租户越界推进链;
		// 纯态势弱点与 vuln 事件类型本身刻意不映射(留空,不参与 stage),与 vulnscan 一致。
		{"vuln", []string{"cross_site_symlink"}, "lateral_movement"},
		{"vuln", []string{"nested_docroot"}, "lateral_movement"},
		{"vuln", []string{"world_writable_docroot"}, "privilege_escalation"},
		{"vuln", []string{"shared_docroot"}, ""},      // 纯态势:共享根不单独推进阶段
		{"vuln", []string{"docroot_owner_drift"}, ""}, // 纯态势:属主漂移/无用户隔离不推进
		{"vuln", []string{"site_isolation"}, ""},      // 泛化兜底不推进
		{"vuln", nil, ""},                             // vuln 事件类型本身未映射 => 空

		// 提权面采集器 attack_type(M3.9a/M4.9a):事件以 vuln 落库。精确提权途径均推进
		// privilege_escalation;泛化兜底 priv_baseline 刻意不映射(留空,不参与 stage)。
		{"vuln", []string{"suid_unexpected"}, "privilege_escalation"},
		{"vuln", []string{"sgid_unexpected"}, "privilege_escalation"},
		{"vuln", []string{"suid_suspicious_path"}, "privilege_escalation"},
		{"vuln", []string{"capability_escalation"}, "privilege_escalation"},
		{"vuln", []string{"sudo_privilege_escalation"}, "privilege_escalation"},
		{"vuln", []string{"priv_baseline"}, ""}, // 泛化提权面基线不单独推进阶段
	}
	for _, c := range cases {
		if got := tacticFor(c.event, c.attacks...); got != c.want {
			t.Errorf("tacticFor(%q,%v) = %q, want %q", c.event, c.attacks, got, c.want)
		}
	}
}

func TestEventAttackType(t *testing.T) {
	if got := eventAttackType(map[string]any{"attack_type": "cryptominer"}); got != "cryptominer" {
		t.Errorf("string value: got %q, want cryptominer", got)
	}
	if got := eventAttackType(map[string]any{"attack_type": 42}); got != "" {
		t.Errorf("non-string value should yield empty, got %q", got)
	}
	if got := eventAttackType(nil); got != "" {
		t.Errorf("nil data should yield empty, got %q", got)
	}
	if got := eventAttackType(map[string]any{"rule": "miner"}); got != "" {
		t.Errorf("missing key should yield empty, got %q", got)
	}
}

// TestCorrelateUsesAgentAttackType 钉死本次改动的价值:一条未经 AI 判定(verdict=nil)的
// 进程事件,其战术必须来自采集器自带的 Data["attack_type"](cryptominer=>impact),而不是
// 塌回粗粒度的 process=>execution。同时校验 rollup 的 Stage 也随之置为 impact。
func TestCorrelateUsesAgentAttackType(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	rec := pipeline.Record{
		AgentID: "agent-x",
		Event: model.Event{
			Type:      "process",
			Entities:  map[string]string{"file": "/tmp/xmrig"},
			Data:      map[string]any{"attack_type": "cryptominer", "rule": "miner"},
			Title:     "Cryptominer process detected",
			Message:   "xmrig (pid 4242)",
			Score:     92,
			Severity:  "critical",
			Timestamp: t0,
		},
	}
	row := storage.FindingRow{OrgID: "org-1", ServerID: "srv-1", Title: "Cryptominer process detected", Score: 92, Severity: "critical"}
	// verdict=nil:AI 未判定,战术应由采集器自带 attack_type 提供。
	p.correlate(context.Background(), rec, row, "finding-p", nil)

	if len(sink.appended) != 1 {
		t.Fatalf("AppendChainEvent calls = %d, want 1", len(sink.appended))
	}
	if got := sink.appended[0].Tactic; got != "impact" {
		t.Fatalf("event tactic = %q, want impact (from agent attack_type, not process=>execution)", got)
	}
	if len(sink.rollups) != 1 {
		t.Fatalf("UpdateChainRollup calls = %d, want 1", len(sink.rollups))
	}
	if got := sink.rollups[0].Stage; got != "impact" {
		t.Fatalf("rollup stage = %q, want impact", got)
	}
}

// TestCorrelatePersistenceIntegrityEvent 钉死 M2.5 的价值:一条持久化采集器发来的
// integrity 事件(未经 AI 判定,verdict=nil),其战术必须由 Data["attack_type"] 精确落到
// persistence,而不是因 integrity 未登记 event 类型而塌成空 tactic。同时校验 rollup Stage。
func TestCorrelatePersistenceIntegrityEvent(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)

	rec := pipeline.Record{
		AgentID: "agent-x",
		Event: model.Event{
			Type:      "integrity",
			Entities:  map[string]string{"file": "/etc/passwd", "user": "hax"},
			Data:      map[string]any{"attack_type": "rogue_account", "category": "account", "rule": "rogue_uid0"},
			Title:     "Root-equivalent account (UID 0)",
			Message:   "account hax has UID 0",
			Score:     92,
			Severity:  "critical",
			Timestamp: t0,
		},
	}
	row := storage.FindingRow{OrgID: "org-1", ServerID: "srv-1", Title: "Root-equivalent account (UID 0)", Score: 92, Severity: "critical"}
	p.correlate(context.Background(), rec, row, "finding-persist", nil)

	if len(sink.appended) != 1 {
		t.Fatalf("AppendChainEvent calls = %d, want 1", len(sink.appended))
	}
	if got := sink.appended[0].Tactic; got != "persistence" {
		t.Fatalf("event tactic = %q, want persistence (from persist attack_type, not empty)", got)
	}
	if len(sink.rollups) != 1 {
		t.Fatalf("UpdateChainRollup calls = %d, want 1", len(sink.rollups))
	}
	if got := sink.rollups[0].Stage; got != "persistence" {
		t.Fatalf("rollup stage = %q, want persistence", got)
	}
}

// TestCorrelateSSHKeysIntegrityEvent 钉死 M2.9 的价值:一条 sshkeys 采集器发来的 integrity
// 事件(未经 AI 判定,verdict=nil)—— authorized_keys 里植入的公钥(ssh_authorized_keys)——
// 其战术必须由 Data["attack_type"] 精确落到 persistence,而不是因 integrity 未登记 event
// 类型、且该 attack_type 起初漏登记 tacticLookup 而塌成空 tactic。同时校验 rollup Stage。
func TestCorrelateSSHKeysIntegrityEvent(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	rec := pipeline.Record{
		AgentID: "agent-x",
		Event: model.Event{
			Type:      "integrity",
			Entities:  map[string]string{"file": "/home/deploy/.ssh/authorized_keys", "user": "deploy"},
			Data:      map[string]any{"attack_type": "ssh_authorized_keys", "category": "sshkey", "rule": "ssh_authkeys_system_account", "technique": "T1098.004"},
			Title:     "SSH key planted on a no-login account",
			Message:   "authorized_keys populated on a service account with a no-login shell",
			Score:     75,
			Severity:  "high",
			Timestamp: t0,
		},
	}
	row := storage.FindingRow{OrgID: "org-1", ServerID: "srv-1", Title: "SSH key planted on a no-login account", Score: 75, Severity: "high"}
	// verdict=nil:AI 未判定,战术应由采集器自带 attack_type(ssh_authorized_keys)提供。
	p.correlate(context.Background(), rec, row, "finding-sk", nil)

	if len(sink.appended) != 1 {
		t.Fatalf("AppendChainEvent calls = %d, want 1", len(sink.appended))
	}
	if got := sink.appended[0].Tactic; got != "persistence" {
		t.Fatalf("event tactic = %q, want persistence (from ssh_authorized_keys, not integrity=>empty)", got)
	}
	if len(sink.rollups) != 1 {
		t.Fatalf("UpdateChainRollup calls = %d, want 1", len(sink.rollups))
	}
	if got := sink.rollups[0].Stage; got != "persistence" {
		t.Fatalf("rollup stage = %q, want persistence", got)
	}
}

// TestCorrelateHoneypotEvent 钉死 M3.6 的价值:一条蜜罐采集器发来的 honeypot 事件
// (未经 AI 判定,verdict=nil),其战术必须由 Data["attack_type"] 精确落位 —— 攻击者往蜜罐
// 目录投放新文件(honeypot_new)映射 persistence,而不是因 honeypot 事件类型兜底而塌成
// discovery。同时校验 rollup 的 Stage 随之置为 persistence。
func TestCorrelateHoneypotEvent(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	rec := pipeline.Record{
		AgentID: "agent-x",
		Event: model.Event{
			Type:      "honeypot",
			Entities:  map[string]string{"file": "/opt/security-agent/honeypot/shell.php"},
			Data:      map[string]any{"attack_type": "honeypot_new", "access_kind": "new", "rule": "hp_dir_intruder"},
			Title:     "Unexpected file in honeypot directory",
			Message:   "unexpected file appeared inside a honeypot directory",
			Score:     78,
			Severity:  "high",
			Timestamp: t0,
		},
	}
	row := storage.FindingRow{OrgID: "org-1", ServerID: "srv-1", Title: "Unexpected file in honeypot directory", Score: 78, Severity: "high"}
	// verdict=nil:AI 未判定,战术应由采集器自带 attack_type(honeypot_new)提供。
	p.correlate(context.Background(), rec, row, "finding-hp", nil)

	if len(sink.appended) != 1 {
		t.Fatalf("AppendChainEvent calls = %d, want 1", len(sink.appended))
	}
	if got := sink.appended[0].Tactic; got != "persistence" {
		t.Fatalf("event tactic = %q, want persistence (from honeypot_new, not honeypot=>discovery)", got)
	}
	if len(sink.rollups) != 1 {
		t.Fatalf("UpdateChainRollup calls = %d, want 1", len(sink.rollups))
	}
	if got := sink.rollups[0].Stage; got != "persistence" {
		t.Fatalf("rollup stage = %q, want persistence", got)
	}
}

// TestCorrelateSiteguardEvent 钉死 M3.7a 的价值:一条多站点隔离采集器发来的 vuln 事件
// (未经 AI 判定,verdict=nil),当它是真正的跨租户越界(cross_site_symlink:一个站点里的
// 软链直指另一站点 docroot)时,战术必须由 Data["attack_type"] 精确落到 lateral_movement,
// 而不是因 vuln 事件类型未登记而塌成空 tactic。同时校验 rollup 的 Stage 随之置为
// lateral_movement。
func TestCorrelateSiteguardEvent(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	rec := pipeline.Record{
		AgentID: "agent-x",
		Event: model.Event{
			Type:      "vuln",
			Entities:  map[string]string{"file": "/www/wwwroot/a.com/peek"},
			Data:      map[string]any{"attack_type": "cross_site_symlink", "category": "isolation", "rule": "cross_site_symlink", "peer": "b.com"},
			Title:     "Cross-site symlink",
			Message:   "a symlink in this site's tree points into another site's document root",
			Score:     80,
			Severity:  "high",
			Timestamp: t0,
		},
	}
	row := storage.FindingRow{OrgID: "org-1", ServerID: "srv-1", Title: "Cross-site symlink", Score: 80, Severity: "high"}
	// verdict=nil:AI 未判定,战术应由采集器自带 attack_type(cross_site_symlink)提供。
	p.correlate(context.Background(), rec, row, "finding-sg", nil)

	if len(sink.appended) != 1 {
		t.Fatalf("AppendChainEvent calls = %d, want 1", len(sink.appended))
	}
	if got := sink.appended[0].Tactic; got != "lateral_movement" {
		t.Fatalf("event tactic = %q, want lateral_movement (from cross_site_symlink, not vuln=>empty)", got)
	}
	if len(sink.rollups) != 1 {
		t.Fatalf("UpdateChainRollup calls = %d, want 1", len(sink.rollups))
	}
	if got := sink.rollups[0].Stage; got != "lateral_movement" {
		t.Fatalf("rollup stage = %q, want lateral_movement", got)
	}
}

// TestCorrelatePrivescEvent 钉死 M3.9a 的价值:一条提权面基线采集器发来的 vuln 事件
// (未经 AI 判定,verdict=nil),当它是一个 setuid 的解释器/shell 落在临时目录
// (suid_suspicious_path)这类真实提权途径时,战术必须由 Data["attack_type"] 精确落到
// privilege_escalation,而不是因 vuln 事件类型未登记而塌成空 tactic。同时校验 rollup 的
// Stage 随之置为 privilege_escalation。
func TestCorrelatePrivescEvent(t *testing.T) {
	sink := &fakeChainSink{}
	p := newChainProc(sink)
	t0 := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	rec := pipeline.Record{
		AgentID: "agent-x",
		Event: model.Event{
			Type:      "vuln",
			Entities:  map[string]string{"file": "/tmp/rootbash"},
			Data:      map[string]any{"attack_type": "suid_suspicious_path", "category": "suid", "rule": "suid_suspicious_path"},
			Title:     "Setuid binary in a writable path",
			Message:   "a setuid/setgid binary sits in a writable/temp/web/home path",
			Score:     94,
			Severity:  "critical",
			Timestamp: t0,
		},
	}
	row := storage.FindingRow{OrgID: "org-1", ServerID: "srv-1", Title: "Setuid binary in a writable path", Score: 94, Severity: "critical"}
	// verdict=nil:AI 未判定,战术应由采集器自带 attack_type(suid_suspicious_path)提供。
	p.correlate(context.Background(), rec, row, "finding-pe", nil)

	if len(sink.appended) != 1 {
		t.Fatalf("AppendChainEvent calls = %d, want 1", len(sink.appended))
	}
	if got := sink.appended[0].Tactic; got != "privilege_escalation" {
		t.Fatalf("event tactic = %q, want privilege_escalation (from suid_suspicious_path, not vuln=>empty)", got)
	}
	if len(sink.rollups) != 1 {
		t.Fatalf("UpdateChainRollup calls = %d, want 1", len(sink.rollups))
	}
	if got := sink.rollups[0].Stage; got != "privilege_escalation" {
		t.Fatalf("rollup stage = %q, want privilege_escalation", got)
	}
}

func TestChainAction(t *testing.T) {
	if got := chainAction(chain.Signal{Title: "T", Type: "webshell"}); got != "T" {
		t.Errorf("action = %q, want T (title wins)", got)
	}
	if got := chainAction(chain.Signal{Type: "webshell"}); got != "webshell" {
		t.Errorf("action = %q, want webshell (type fallback)", got)
	}
	if got := chainAction(chain.Signal{}); got != "event" {
		t.Errorf("action = %q, want event (default)", got)
	}
}
