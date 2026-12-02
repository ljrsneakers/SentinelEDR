package scan

// responder.go 的白盒单元测试。用一个记账式 fakeCmdStore 断言「携带网络实体 + 达阈值
// 的 finding -> block_ip 入队」的编排:合法 IP + 越阈值才入队、缺 IP/非法 IP/未达阈值都
// 不入队,以及 dedup(空 id)/入队出错两条尽力而为路径都不 panic 且仍算一次尝试。
// severityRank 的纯函数序也顺带断言。全程走内存,不碰数据库。
//
// 注意:enqueueBlock 现在会短路一切保留/非路由地址(ClassifyReserved),因此"应入队"
// 的样本必须用真正可路由的公网 IP(45.9.148.99),不能用 RFC5737 文档段(如 203.0.113.x,
// 属 TEST-NET-3 保留),否则会被守卫拒绝、断言落空。与 threatintel 集成测试保持同一占位。

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/sentineledr/center/internal/storage"
)

const (
	testResponderCommandID = "91000000-0000-4000-8000-000000000001"
	testResponderAgentID   = "91000000-0000-4000-8000-000000000002"
	testResponderFindingID = "91000000-0000-4000-8000-000000000003"
)

// fakeCmdStore 是 storage.CommandStore 的记账伪实现:把每次 EnqueueCommand 的入参
// 追加进 enq 供断言,并按 retID/retErr 返回可控结果。其余方法为无操作桩。
type fakeCmdStore struct {
	enq    []storage.CommandRow
	retID  string
	retErr error
	panicV any
}

func (f *fakeCmdStore) EnqueueCommand(ctx context.Context, cmd storage.CommandRow) (string, error) {
	f.enq = append(f.enq, cmd)
	if f.panicV != nil {
		panic(f.panicV)
	}
	return f.retID, f.retErr
}

func (f *fakeCmdStore) PendingCommands(ctx context.Context, agentID string, limit int) ([]storage.Command, error) {
	return nil, nil
}

func (f *fakeCmdStore) AckCommand(ctx context.Context, agentID string, res storage.CommandResult) error {
	return nil
}

// discardLog 返回一个丢弃全部输出的 logger,让测试不刷屏。
func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func validResponderFinding() storage.FindingRow {
	return storage.FindingRow{
		OrgID:    storage.DefaultOrgID,
		Title:    "SSH brute-force",
		Severity: "critical",
		Entities: map[string]string{"ip": "45.9.148.99"},
	}
}

type responderPanicHandler struct{}

func (responderPanicHandler) Enabled(context.Context, slog.Level) bool { return true }
func (responderPanicHandler) Handle(context.Context, slog.Record) error {
	panic("sensitive-responder-log-panic")
}
func (h responderPanicHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h responderPanicHandler) WithGroup(string) slog.Handler      { return h }

func TestSeverityRank(t *testing.T) {
	// high 解析为具体的正数等级(3),而非未知的 -1。
	if got := severityRank("high"); got != 3 {
		t.Fatalf("high rank = %d, want 3", got)
	}
	// critical 严格高于 high。
	if severityRank("critical") <= severityRank("high") {
		t.Fatalf("critical (%d) should rank above high (%d)", severityRank("critical"), severityRank("high"))
	}
	// medium 严格低于 high。
	if severityRank("medium") >= severityRank("high") {
		t.Fatalf("medium (%d) should rank below high (%d)", severityRank("medium"), severityRank("high"))
	}
	// 大小写/空白不敏感。
	if severityRank("  HIGH  ") != severityRank("high") {
		t.Fatalf("severityRank should be case/whitespace insensitive")
	}
	// 未知(含空串)返回 -1。
	if got := severityRank(""); got != -1 {
		t.Fatalf("empty severity rank = %d, want -1", got)
	}
	if got := severityRank("bogus"); got != -1 {
		t.Fatalf("bogus severity rank = %d, want -1", got)
	}
}

func TestEnqueueBlockHappyPath(t *testing.T) {
	fake := &fakeCmdStore{retID: testResponderCommandID}
	r := newResponder(fake, "high", 3600, discardLog())
	row := validResponderFinding()
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)

	if len(fake.enq) != 1 {
		t.Fatalf("enqueue count = %d, want 1", len(fake.enq))
	}
	got := fake.enq[0]
	if got.Action != storage.CmdBlockIP {
		t.Errorf("Action = %q, want %q", got.Action, storage.CmdBlockIP)
	}
	if got.IP != "45.9.148.99" {
		t.Errorf("IP = %q, want 45.9.148.99", got.IP)
	}
	if got.AgentID != testResponderAgentID {
		t.Errorf("AgentID = %q, want %s", got.AgentID, testResponderAgentID)
	}
	if got.OrgID != row.OrgID {
		t.Errorf("OrgID = %q, want %q", got.OrgID, row.OrgID)
	}
	if got.Reason != automaticCommandReason {
		t.Errorf("Reason = %q, want %q", got.Reason, automaticCommandReason)
	}
	if got.TTLSec != 3600 {
		t.Errorf("TTLSec = %d, want 3600", got.TTLSec)
	}
	if got.SourceFinding != testResponderFindingID {
		t.Errorf("SourceFinding = %q, want %s", got.SourceFinding, testResponderFindingID)
	}
}

func TestEnqueueBlockBelowThreshold(t *testing.T) {
	fake := &fakeCmdStore{retID: testResponderCommandID}
	r := newResponder(fake, "high", 0, discardLog())
	row := validResponderFinding()
	row.Severity = "medium"
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)

	if len(fake.enq) != 0 {
		t.Fatalf("enqueue count = %d, want 0 (below threshold)", len(fake.enq))
	}
}

func TestEnqueueBlockNoIP(t *testing.T) {
	fake := &fakeCmdStore{retID: testResponderCommandID}
	r := newResponder(fake, "high", 0, discardLog())
	// Entities 为 nil(也覆盖了不含 "ip" 键的情形)。
	row := validResponderFinding()
	row.Entities = nil
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)

	if len(fake.enq) != 0 {
		t.Fatalf("enqueue count = %d, want 0 (no ip entity)", len(fake.enq))
	}
}

func TestEnqueueBlockInvalidIP(t *testing.T) {
	fake := &fakeCmdStore{retID: testResponderCommandID}
	r := newResponder(fake, "high", 0, discardLog())
	row := validResponderFinding()
	row.Entities["ip"] = "999.999.0.1"
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)

	if len(fake.enq) != 0 {
		t.Fatalf("enqueue count = %d, want 0 (invalid ip)", len(fake.enq))
	}
}

func TestEnqueueBlockDedupNoop(t *testing.T) {
	// retID 为空模拟去重 no-op:仍算一次入队尝试,且不 panic。
	fake := &fakeCmdStore{retID: ""}
	r := newResponder(fake, "high", 0, discardLog())
	row := validResponderFinding()
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)

	if len(fake.enq) != 1 {
		t.Fatalf("enqueue count = %d, want 1 (dedup still attempts)", len(fake.enq))
	}
}

func TestEnqueueBlockStoreErr(t *testing.T) {
	// 入队返回错误:尽力而为,不 panic,且仍记录了这次尝试。
	fake := &fakeCmdStore{retErr: context.DeadlineExceeded}
	r := newResponder(fake, "high", 0, discardLog())
	row := validResponderFinding()
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)

	if len(fake.enq) != 1 {
		t.Fatalf("enqueue count = %d, want 1 (attempt recorded despite error)", len(fake.enq))
	}
}

func TestEnqueueBlockStoreFailuresAreSynthetic(t *testing.T) {
	const secret = "sensitive-command-store-sentinel"
	for _, tc := range []struct {
		name string
		err  error
		pan  any
	}{
		{name: "error", err: errors.New(secret)},
		{name: "panic", pan: secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			fake := &fakeCmdStore{retErr: tc.err, panicV: tc.pan}
			r := newResponder(fake, "high", 0, logger)
			row := validResponderFinding()

			r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)

			if len(fake.enq) != 1 {
				t.Fatalf("enqueue count = %d, want 1", len(fake.enq))
			}
			got := logs.String()
			if !strings.Contains(got, "responder: enqueue block failed") {
				t.Fatalf("synthetic failure class missing: %s", got)
			}
			if strings.Contains(got, secret) {
				t.Fatalf("store failure value leaked into log: %s", got)
			}
		})
	}
}

func TestEnqueueBlockFreezesReasonAndRejectsInvalidStoreID(t *testing.T) {
	const secret = "sensitive-finding-title-or-store-id"
	row := validResponderFinding()
	row.Title = strings.Repeat("x", storage.MaxCommandReasonBytes+1) + "\t" + secret

	var logs bytes.Buffer
	valid := &fakeCmdStore{retID: testResponderCommandID}
	r := newResponder(valid, "high", 0, slog.New(slog.NewTextHandler(&logs, nil)))
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)
	if len(valid.enq) != 1 || valid.enq[0].Reason != automaticCommandReason {
		t.Fatalf("valid enqueue=%+v, want one fixed reason", valid.enq)
	}
	if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), row.Title) {
		t.Fatalf("finding title leaked into responder log: %s", logs.String())
	}

	logs.Reset()
	invalid := &fakeCmdStore{retID: secret}
	r = newResponder(invalid, "high", 0, slog.New(slog.NewTextHandler(&logs, nil)))
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)
	if len(invalid.enq) != 1 {
		t.Fatalf("invalid success enqueue count=%d, want 1", len(invalid.enq))
	}
	if !strings.Contains(logs.String(), "responder: enqueue block failed") ||
		strings.Contains(logs.String(), secret) {
		t.Fatalf("invalid Store ID log not synthetic: %s", logs.String())
	}
}

func TestResponderLoggerPanicNeverEscapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  func() storage.FindingRow
		fake *fakeCmdStore
	}{
		{name: "invalid ip", row: func() storage.FindingRow {
			row := validResponderFinding()
			row.Entities["ip"] = "not-an-ip"
			return row
		}, fake: &fakeCmdStore{retID: testResponderCommandID}},
		{name: "reserved ip", row: func() storage.FindingRow {
			row := validResponderFinding()
			row.Entities["ip"] = "127.0.0.1"
			return row
		}, fake: &fakeCmdStore{retID: testResponderCommandID}},
		{name: "invalid row", row: validResponderFinding, fake: &fakeCmdStore{retID: testResponderCommandID}},
		{name: "store error", row: validResponderFinding, fake: &fakeCmdStore{retErr: errors.New("secret")}},
		{name: "dedup", row: validResponderFinding, fake: &fakeCmdStore{}},
		{name: "success", row: validResponderFinding, fake: &fakeCmdStore{retID: testResponderCommandID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newResponder(tc.fake, "high", 0, slog.New(responderPanicHandler{}))
			agentID := testResponderAgentID
			if tc.name == "invalid row" {
				agentID = "invalid-agent"
			}
			r.enqueueBlock(context.Background(), agentID, tc.row(), testResponderFindingID)
		})
	}
}

func TestNewResponderNilStore(t *testing.T) {
	r := newResponder(nil, "high", 0, discardLog())
	if r != nil {
		t.Fatalf("newResponder(nil, ...) = %v, want nil", r)
	}
	// nil receiver 的 enqueueBlock 不得 panic。
	row := validResponderFinding()
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)
}

func TestNewResponderBadSeverityDefaultsHigh(t *testing.T) {
	// 非法阈值应回落到 "high"(而非 -1);一条 high finding 因此得以入队。
	fake := &fakeCmdStore{retID: testResponderCommandID}
	r := newResponder(fake, "bogus", 0, discardLog())
	row := validResponderFinding()
	row.Severity = "high"
	r.enqueueBlock(context.Background(), testResponderAgentID, row, testResponderFindingID)

	if len(fake.enq) != 1 {
		t.Fatalf("enqueue count = %d, want 1 (bad severity should default to high, not -1)", len(fake.enq))
	}
}
