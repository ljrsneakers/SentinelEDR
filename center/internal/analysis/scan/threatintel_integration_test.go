package scan

// M2.7 集成测试:验证「检测 → 情报 → 处置」闭环在 Handle 全链路上真正打通。
// 关键因果:一条携带公网 IP 的 high finding 本处于 critical 自动封禁阈值之下;威胁
// 情报把其信誉分判为高危(→critical),严重度被 只抬不降 地抬升,越过阈值后经
// enqueueBlock 真正入队一条 block_ip。复用既有 fakeStore/fakeCmdStore/discardLog,
// 全程走内存、离线、确定性。
//
// 另含两条对照:无情报时 high 停在阈值之下(不封禁);保留/内网 IP 即便提供方会给
// 满分也绝不触达提供方、绝不抬升(防误封自身内网)。

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/threatintel"
	"github.com/sentineledr/center/internal/analysis/triage"
	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pipeline"
)

// fakeTIProvider 是 threatintel.Provider 的记账式伪实现,返回预置评估。用于在处理器
// 层驱动一次确定性的信誉富化,无需真实网络提供方。
type fakeTIProvider struct {
	assess threatintel.Assessment
	ok     bool
	calls  int
}

func (f *fakeTIProvider) Name() string { return "fake-ti" }
func (f *fakeTIProvider) Lookup(_ context.Context, _ net.IP) (threatintel.Assessment, bool, error) {
	f.calls++
	return f.assess, f.ok, nil
}

// sshBlockRecord 构造一条携带指定 IP 的 high 级 SSH 事件:agentActionable("high")
// 为真 => 落库 finding。调用方按需传入公网可路由 IP(如 45.9.148.99)以触发情报富化,
// 或私网/保留 IP(如 10.0.0.5)以验证短路。注意:203.0.113.0/24 等 RFC5737 文档段属
// 保留地址,会被 classifyReserved 短路,不能用作"公网"样本。
func sshBlockRecord(ip string) pipeline.Record {
	return pipeline.Record{
		AgentID: testResponderAgentID,
		Event: model.Event{
			Seq:      11,
			Type:     "ssh",
			Score:    40,
			Title:    "SSH brute-force",
			Severity: "high",
			Entities: map[string]string{"ip": ip},
		},
	}
}

func TestProcessorThreatIntelEscalationFeedsResponder(t *testing.T) {
	store := &fakeStore{}
	cmds := &fakeCmdStore{retID: testResponderCommandID}
	// 自动封禁只在 critical 触发:一条 high finding 本身在阈值之下。
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil).
		WithResponder(cmds, "critical", 3600)

	// 情报把该 IP 判为高危(90 分 => Severity(90,50)="critical")。
	prov := &fakeTIProvider{assess: threatintel.Assessment{Score: 90, Categories: []string{"c2"}, Country: "RU"}, ok: true}
	tiSvc := threatintel.NewService(time.Hour, discardLog(), prov)
	p = p.WithThreatIntel(tiSvc, 50)

	rec := sshBlockRecord("45.9.148.99")
	if err := p.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle: %v", err)
	}

	// finding 落库,且被抬升为 critical、附带情报标注。
	if len(store.findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(store.findings))
	}
	got := store.findings[0]
	if got.Severity != "critical" {
		t.Errorf("severity = %q, want critical (escalated by threat intel)", got.Severity)
	}
	if got.Score < 90 {
		t.Errorf("score = %d, want >= 90 (raised to reputation score)", got.Score)
	}
	if got.Entities["threat_score"] != "90" {
		t.Errorf("threat_score entity = %q, want 90", got.Entities["threat_score"])
	}
	if got.Entities["threat_cats"] != "c2" {
		t.Errorf("threat_cats entity = %q, want c2", got.Entities["threat_cats"])
	}
	if got.Entities["threat_country"] != "RU" {
		t.Errorf("threat_country entity = %q, want RU", got.Entities["threat_country"])
	}
	if !contains(got.AISummary, "威胁情报") {
		t.Errorf("AISummary missing intel note: %q", got.AISummary)
	}

	// 关键:抬升后的严重度越过封禁阈值 => 真正入队一条 block_ip。
	if len(cmds.enq) != 1 {
		t.Fatalf("enqueue count = %d, want 1 (escalation must feed the responder)", len(cmds.enq))
	}
	if cmds.enq[0].IP != "45.9.148.99" {
		t.Errorf("blocked IP = %q, want 45.9.148.99", cmds.enq[0].IP)
	}

	// 富化前必须浅拷贝:来源事件的 entities 不得被写入情报字段(防污染其它引用者)。
	if _, ok := rec.Event.Entities["threat_score"]; ok {
		t.Errorf("source event entities were mutated; enrichment must clone before writing")
	}
}

func TestProcessorNoThreatIntelStaysBelowBlockThreshold(t *testing.T) {
	// 对照组:不启用情报,同一条 high 事件停在 critical 阈值之下,不封禁、不改动。
	store := &fakeStore{}
	cmds := &fakeCmdStore{retID: testResponderCommandID}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil).
		WithResponder(cmds, "critical", 3600)

	if err := p.Handle(context.Background(), sshBlockRecord("45.9.148.99")); err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if len(store.findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(store.findings))
	}
	if sev := store.findings[0].Severity; sev != "high" {
		t.Errorf("severity = %q, want high (unchanged without intel)", sev)
	}
	if _, annotated := store.findings[0].Entities["threat_score"]; annotated {
		t.Errorf("no intel provider => finding must not be annotated")
	}
	if len(cmds.enq) != 0 {
		t.Fatalf("enqueue count = %d, want 0 (high stays below critical block threshold)", len(cmds.enq))
	}
}

func TestProcessorThreatIntelSkipsReservedIP(t *testing.T) {
	// 保留/内网 IP:即便提供方会给满分,也必须短路(不触达提供方)、不抬升、不封禁,
	// 以免把服务器自身内网地址误封。
	store := &fakeStore{}
	cmds := &fakeCmdStore{retID: testResponderCommandID}
	p := NewProcessor(triage.NewGate(nil, 0), nil, nil, ai.RiskHigh, store, nil).
		WithResponder(cmds, "critical", 3600)

	prov := &fakeTIProvider{assess: threatintel.Assessment{Score: 100, Categories: []string{"c2"}}, ok: true}
	tiSvc := threatintel.NewService(time.Hour, discardLog(), prov)
	p = p.WithThreatIntel(tiSvc, 50)

	if err := p.Handle(context.Background(), sshBlockRecord("10.0.0.5")); err != nil { // RFC1918
		t.Fatalf("Handle: %v", err)
	}
	got := store.findings[0]
	if got.Severity != "high" {
		t.Errorf("severity = %q, want high (reserved IP must not escalate)", got.Severity)
	}
	if _, ok := got.Entities["threat_score"]; ok {
		t.Errorf("reserved IP must not be annotated, got threat_score=%q", got.Entities["threat_score"])
	}
	if prov.calls != 0 {
		t.Errorf("provider called %d times for a reserved IP; must be short-circuited", prov.calls)
	}
	if len(cmds.enq) != 0 {
		t.Fatalf("reserved IP high finding stays below critical, enq = %d, want 0", len(cmds.enq))
	}
}
