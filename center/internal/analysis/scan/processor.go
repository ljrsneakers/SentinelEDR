// Package scan is the worker's per-event analysis stage: it persists the raw
// event, decides via the triage gate whether it warrants AI judgment, runs the
// analyzer, alerts on malicious high-severity verdicts and persists a finding
// when the event is actionable. Keeping it out of package main makes the
// persistence/escalation/alerting policy unit-testable with fakes.
//
// Delivery contract (matches pipeline.Handler): returning nil ACKs the event；普通
// error 留 PEL 重试；仅资产确实不存在映射为固定 unknown-agent disposition，交由
// Consumer 在宽限期后隔离。The two classes of work have
// deliberately different failure handling:
//
//   - 持久化(event + finding)采用 durable-or-retry:存储错误返回给消费者并保留待重投。
//     原始事件按 (agent_id,agent_seq) 复用既有 id;finding 按 event_id 只插一次。这样
//     首次处理在两次写入之间失败时可安全续跑,已完成重放又不会重复告警或响应动作。
//   - AI judgment and alert delivery are best-effort: a bad API key or provider
//     outage is logged and ACK'd, so it cannot poison-loop the stream. A missing
//     verdict just means the finding (if any) falls back to the agent's own
//     severity assessment.
//
// When no store is configured (bring-up / unit tests), persistence is skipped
// and the stage degrades to gate → AI → alert only.
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sync/singleflight"

	"github.com/sentineledr/center/internal/alerting/dedup"
	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/chain"
	"github.com/sentineledr/center/internal/analysis/threatintel"
	"github.com/sentineledr/center/internal/analysis/triage"
	"github.com/sentineledr/center/internal/analysis/vuln"
	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/rules"
	"github.com/sentineledr/center/internal/storage"
)

// Alerter sends a human-readable alert. Telegram and Webhook clients satisfy it.
type Alerter interface {
	Send(ctx context.Context, text string) error
}

type tenantAlerter interface {
	SendForOrg(ctx context.Context, orgID, text string) error
}

type alertDeliveryOutbox interface {
	Prepare(context.Context, storage.AlertDeliveryAttempt, string) error
	Complete(context.Context, string, string) error
}

type alertRoute struct {
	kind   string
	sender Alerter
}

// Processor orchestrates persist -> gate -> analyzer -> alert -> persist finding
// for one event at a time. It is safe for concurrent use by the consumer pool:
// the only shared state is the agent-ref cache (a sync.Map).
type Processor struct {
	gate        *triage.Gate
	analyzer    *ai.Analyzer // nil when AI is disabled
	aiProviders ai.ProviderResolver
	alertRoutes []alertRoute       // empty when alerting is disabled
	store       storage.EventStore // nil when persistence is disabled (bring-up/tests)
	minAlert    ai.RiskLevel       // minimum verdict risk that triggers an alert
	suppressor  *dedup.Suppressor  // nil => no duplicate-alert suppression
	log         *slog.Logger
	refs        sync.Map           // agentID -> storage.AgentRef (resolve-once cache)
	refGroup    singleflight.Group // collapses concurrent misses for the same agentID

	// 租户级告警路由策略。每次真正准备投递时从存储读取，因此控制台修改无需重启
	// Worker 即可生效；nil 时完全保留原有环境变量阈值行为。
	alertPolicies storage.AlertPolicyReader

	// 生产投递历史是 finding 提交后的 best-effort 派生事实。它只记录固定身份、
	// 通道、状态与时间；失败或 panic 绝不能让 Redis Event 重投或阻断外发。
	alertDeliveryHistory storage.AlertDeliveryHistoryWriter

	// 人工重试只依赖短期加密正文。该派生存储仍是 best-effort；失败只令对应
	// history 行不可重试，绝不能取得首次 sender、dedup 或 Redis ACK 控制权。
	alertDeliveryOutbox alertDeliveryOutbox

	// Attack-chain correlation (M2). Enabled via WithChains; both nil => disabled.
	// The correlator is not concurrency-safe and chainKeys is shared, so both are
	// guarded by chainMu across the whole observe+persist step (see correlate).
	correlator *chain.Correlator
	chainSink  chainSink         // nil => chain persistence disabled
	chainMu    sync.Mutex        // serializes correlator + chainKeys access
	chainKeys  map[string]string // correlator Key -> DB chain uuid (guarded by chainMu)

	// Auto-block responder (M2.6). Enabled via WithResponder; nil => disabled.
	// enqueueBlock is nil-receiver safe, so the call site needs no guard.
	resp *responder

	// 威胁情报富化(M2.7)。经 WithThreatIntel 启用;ti nil => 禁用。在 finding 落库
	// 前,对携带网络实体(Entities["ip"])的 finding 查询 IP 信誉,并据此 只抬升
	// 严重度/分数、追加情报标注 —— 抬升后的严重度随后喂给 M2.6 响应器,闭合"检测→情报
	// →处置"回路。enrichThreatIntel 是 nil-receiver 安全的,故调用点无需额外守卫。
	ti         *threatintel.Service
	tiMinScore int // 触发严重度抬升的最小信誉分

	// Site-census stamping (M3.7b). Enabled via WithSites; sites nil => disabled.
	// When on, siteguard inventory events upsert the server's site census, and any
	// event/finding whose file lies under a known doc_root is stamped with its
	// site id. resolver is the in-memory doc_root->site_id index; siteLoaded tracks
	// which servers' roots have been loaded from the store (once per server per
	// process), guarded by siteMu.
	sites      storage.SiteStore
	resolver   *siteResolver
	siteMu     sync.Mutex
	siteLoaded map[string]bool

	// 软件包 CVE 匹配(M3.40a)。matcher 只读本地 OSV 目录，不含网络客户端；
	// vulnStore 以完整/不完整快照语义原子更新漏洞事实。两者任一为空即禁用。
	vulnMatcher vulnerabilityMatcher
	vulnStore   storage.VulnerabilityStore

	// Agent metadata-only 录像投影。nil 表示关闭；来源 Event ID 是 PostgreSQL
	// 重试时的幂等键。
	recordings storage.EventRecordingWriter

	// 租户增量事件规则(M4.3a)。规则只生成或抬升 finding，不能降低/屏蔽 Agent 与
	// AI 结论；缓存有界过期，使控制台修改无需重启 Worker。
	securityRules *securityRuleEvaluator
}

// vulnerabilityMatcher 是 Processor 对本地情报索引的最窄依赖，便于单测注入。
type vulnerabilityMatcher interface {
	Match(snapshot vuln.Snapshot) ([]vuln.Match, bool)
}

const (
	maxVulnerabilityMatches     = 20_000
	maxVulnerabilityAdvisory    = 256
	maxVulnerabilityCVE         = 128
	maxVulnerabilityComponent   = 256
	maxVulnerabilityVersion     = 512
	maxVulnerabilitySummary     = 1024
	maxVulnerabilityAliases     = 32
	maxVulnerabilityAlias       = 256
	maxVulnerabilityKind        = 32
	maxVulnerabilityInstance    = 1024
	maxVulnerabilityBatchBytes  = 32 << 20
	vulnerabilityMatchFixedCost = 256
)

// NewProcessor wires the stage. A nil analyzer means "AI disabled" (candidates
// are gated but not judged); a nil alerter means "no alerting"; a nil store
// means "persistence disabled" (the stage still gates/judges/alerts). minAlert
// empty defaults to high.
func NewProcessor(gate *triage.Gate, analyzer *ai.Analyzer, alerter Alerter, minAlert ai.RiskLevel, store storage.EventStore, log *slog.Logger) *Processor {
	if gate == nil {
		gate = triage.NewGate(nil, 0)
	}
	if !validRisk(minAlert) {
		minAlert = ai.RiskHigh
	}
	if log == nil {
		log = slog.Default()
	}
	p := &Processor{gate: gate, analyzer: analyzer, store: store, minAlert: minAlert, log: log}
	if alerter != nil {
		p.alertRoutes = []alertRoute{{sender: alerter}}
	}
	return p
}

// WithSuppressor attaches a duplicate-alert suppressor and returns the receiver
// for chaining at construction (proc := NewProcessor(...).WithSuppressor(s)). It
// is a separate opt-in rather than a constructor parameter so the core wiring
// contract stays stable and suppression reads as the delivery-side alerting
// policy it is. A nil suppressor leaves alerting unthrottled (every qualifying
// verdict alerts), matching the pre-M1.7 behavior.
func (p *Processor) WithSuppressor(s *dedup.Suppressor) *Processor {
	p.suppressor = s
	return p
}

// WithAlertPolicies 启用租户级告警路由决策。kind 用于兼容构造器传入的单通道；
// 新装配应通过 WithAlertRoute 显式标注每个通道。策略只能在全局
// AI_ALERT_MIN_RISK 基础上进一步收紧，不能绕过全局安全基线放宽阈值。
func (p *Processor) WithAlertPolicies(reader storage.AlertPolicyReader, kind string) *Processor {
	if reader == nil || strings.TrimSpace(kind) == "" {
		return p
	}
	p.alertPolicies = reader
	if len(p.alertRoutes) == 1 && p.alertRoutes[0].kind == "" {
		p.alertRoutes[0].kind = strings.ToLower(strings.TrimSpace(kind))
	}
	return p
}

// WithAlertRoute 注册一个具名告警通道。同 kind 重复注册时以后者替换前者，避免一次
// 告警被同一通道重复投递；空 kind 或 nil sender 安全忽略。
func (p *Processor) WithAlertRoute(kind string, sender Alerter) *Processor {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || sender == nil {
		return p
	}
	for i := range p.alertRoutes {
		if p.alertRoutes[i].kind == kind {
			p.alertRoutes[i].sender = sender
			return p
		}
	}
	p.alertRoutes = append(p.alertRoutes, alertRoute{kind: kind, sender: sender})
	return p
}

// WithAlertDeliveryHistory 启用生产告警投递的最小持久历史。nil 保持原行为。
func (p *Processor) WithAlertDeliveryHistory(writer storage.AlertDeliveryHistoryWriter) *Processor {
	p.alertDeliveryHistory = writer
	return p
}

func (p *Processor) WithAlertDeliveryOutbox(outbox alertDeliveryOutbox) *Processor {
	p.alertDeliveryOutbox = outbox
	return p
}

// WithSecurityRules 启用租户增量事件规则。ttl<=0 使用 30 秒默认值；reader 为空时
// 保持原流程不变。
func (p *Processor) WithSecurityRules(reader storage.SecurityRuleReader, ttl time.Duration) *Processor {
	p.securityRules = newSecurityRuleEvaluator(reader, ttl)
	return p
}

// WithAIProviderResolver 让候选事件按已解析的 Agent 组织动态选择 Provider。静态
// analyzer 仍作为没有动态解析器时的环境变量兼容路径。
func (p *Processor) WithAIProviderResolver(resolver ai.ProviderResolver) *Processor {
	p.aiProviders = resolver
	return p
}

// WithChains enables attack-chain correlation (M2) and returns the receiver for
// chaining (proc := NewProcessor(...).WithChains(correlator, store)). Like
// WithSuppressor it is a separate opt-in rather than a constructor parameter, so
// the core wiring contract stays stable and chain correlation reads as the
// downstream, best-effort concern it is. Correlation activates only when BOTH a
// correlator and a sink are supplied; a nil in either leaves chains disabled and
// the stage behaves exactly as before (gate → AI → alert → finding).
func (p *Processor) WithChains(c *chain.Correlator, sink chainSink) *Processor {
	if c == nil || sink == nil {
		return p
	}
	p.correlator = c
	p.chainSink = sink
	p.chainKeys = make(map[string]string)
	return p
}

// WithResponder enables the M2.6 auto-block loop: when a persisted finding carries
// a network entity (Entities["ip"]) and its severity crosses minSeverity, a
// block_ip command is enqueued into the per-agent command queue for the target
// agent to execute on its next heartbeat (idempotent, whitelist-guarded, host
// side). Like WithChains it is a separate opt-in so the core wiring contract stays
// stable and auto-response reads as the downstream, best-effort concern it is. A
// nil store leaves it disabled (newResponder returns nil, and enqueueBlock is
// nil-receiver safe); ttlSec is the block-lease hint handed to the agent (0 =>
// the agent's configured default). minSeverity accepts info/low/medium/high/
// critical; an unknown value falls back to high.
func (p *Processor) WithResponder(store storage.CommandStore, minSeverity string, ttlSec int) *Processor {
	p.resp = newResponder(store, minSeverity, ttlSec, p.log)
	return p
}

// WithSites enables M3.7b site-census stamping and returns the receiver for
// chaining. Like WithChains/WithResponder it is a separate opt-in so the core
// wiring contract stays stable and site attribution reads as the downstream,
// best-effort enrichment it is. It activates only with a non-nil SiteStore; a nil
// leaves stamping disabled and every event/finding ships an empty site_id exactly
// as before. When on: a siteguard inventory event upserts the reporting server's
// site census (census-replace + soft-delete), and any event/finding whose file
// entity lies under a known document root is stamped with that site's id.
func (p *Processor) WithSites(sites storage.SiteStore) *Processor {
	if sites == nil {
		return p
	}
	p.sites = sites
	p.resolver = newSiteResolver()
	p.siteLoaded = make(map[string]bool)
	return p
}

// WithVulnerabilities 启用软件包快照的本地离线 CVE 匹配。调用方必须同时提供
// 情报索引与事实存储；缺任一项时保持原流程不变。
func (p *Processor) WithVulnerabilities(matcher vulnerabilityMatcher, store storage.VulnerabilityStore) *Processor {
	if matcher == nil || store == nil {
		return p
	}
	p.vulnMatcher = matcher
	p.vulnStore = store
	return p
}

// WithThreatIntel enables M2.7 IP-reputation enrichment and returns the receiver
// for chaining. Like WithResponder/WithSites it is a separate opt-in so the core
// wiring contract stays stable and reputation enrichment reads as the downstream,
// best-effort concern it is. It activates only when svc is non-nil AND actually
// carries scoring providers (Providers() > 0 — the built-in reserved-address
// classifier alone can never raise a severity); a nil/empty svc leaves enrichment
// disabled and every finding ships exactly as before. minScore <= 0 falls back to
// threatintel.DefaultMinScore. When on, a persisted finding carrying Entities["ip"]
// whose reputation crosses minScore is escalated (severity/score raised, never
// lowered) and annotated before InsertFinding — so the raised severity can feed the
// auto-block responder.
func (p *Processor) WithThreatIntel(svc *threatintel.Service, minScore int) *Processor {
	if svc == nil || svc.Providers() == 0 {
		return p
	}
	if minScore <= 0 {
		minScore = threatintel.DefaultMinScore
	}
	p.ti = svc
	p.tiMinScore = minScore
	return p
}

// WithRecordings 启用已持久 Agent Event 中严格 recording_v1 的摄取；此处不解释
// 任何原始 PTY 或进程正文。
func (p *Processor) WithRecordings(writer storage.EventRecordingWriter) *Processor {
	p.recordings = writer
	return p
}

// Handle is a pipeline.Handler. It is safe to pass directly to Consumer.Run.
func (p *Processor) Handle(ctx context.Context, rec pipeline.Record) error {
	// 0) trace_key 只用于落库与攻击链缝合：在两者之前统一规范化，使 events.trace_key
	// 与关联器令牌始终一致，并让关联器内存只持有有界键。合法键原样保留（M4.513a）。
	rec.Event.TraceKey = normalizePersistedTraceKey(rec.Event.TraceKey)

	// 1) Durability first: persist the raw event before any (best-effort)
	// analysis, so a crash mid-analysis cannot lose telemetry. A storage error is
	// returned (entry stays pending, redelivered) rather than swallowed.
	eventID, eventInserted, siteID, err := p.persistEvent(ctx, rec)
	if err != nil {
		return err
	}
	// 后续 finding、告警去重和派生处理只能看到经服务器清册冻结的站点身份，
	// 禁止原始 Agent 声明在主事件落库后从其它分支重新扩散。
	rec.Event.SiteID = siteID

	// 1.1) 录像是以原始 Event ID 为键的持久派生投影。确定性畸形正文仍保留在
	// 原始 Event 并 ACK；数据库故障继续 durable-or-retry，重放只返回同一行。
	if err := p.ingestEventRecording(ctx, eventID, rec); err != nil {
		return err
	}

	// 1.25) 软件包清单是事实型输入：原始事件落库后，本地匹配并原子刷新漏洞事实。
	// 存储失败必须返回重试；重复原始事件会再次执行幂等 Replace，补偿“两次写入之间”
	// 的崩溃。坏快照或情报未覆盖该 ecosystem 则安全跳过，绝不误关闭历史事实。
	if err := p.ingestPackageInventory(ctx, rec); err != nil {
		return err
	}
	if err := p.ingestCMSInventory(ctx, rec); err != nil {
		return err
	}

	// 1.5) Best-effort: ingest a siteguard inventory event's site census. This
	// refreshes the reporting server's tenant map (census-replace + soft-delete)
	// and reloads the stamping resolver, so subsequent events/findings whose file
	// lies under a known doc_root get attributed. Errors are logged, not returned:
	// a census-upsert failure must not redeliver (and duplicate) the raw event.
	if eventInserted {
		p.ingestCensus(ctx, rec)
	}

	// 2) Triage → AI judgment. AI failures are best-effort: log and continue with
	// no verdict, letting the finding fall back to the agent's own severity.
	f, isCandidate := p.gate.Candidate(rec.Event)
	var verdict *ai.Result
	analyzer := p.analyzer
	if isCandidate && p.aiProviders != nil {
		analyzer = nil
		if value, ok := p.refs.Load(rec.AgentID); ok {
			if ref, valid := value.(storage.AgentRef); valid {
				provider, resolveErr := p.aiProviders.ProviderFor(ctx, ref.OrgID)
				if resolveErr != nil {
					p.log.Warn("ai settings unavailable; continuing without verdict")
				} else if provider != nil {
					analyzer = ai.NewAnalyzer(provider, ai.NewRedactor(), p.log)
				}
			}
		}
	}
	switch {
	case isCandidate && analyzer != nil:
		res, aerr := analyzer.Analyze(ctx, f)
		if aerr != nil {
			// Analyzer 只返回 ai 包内合成的固定错误类别：Provider 原始错误、
			// 响应正文和 panic 值都已在共享边界清除。保留该类别便于诊断，
			// 但不得把任意 Provider error 直接交给日志系统。
			p.log.Error("ai analyze failed; continuing without verdict",
				"agent", rec.AgentID, "seq", rec.Event.Seq, "file", f.FilePath,
				"class", aerr.Error())
		} else {
			verdict = &res
			p.log.Info("ai verdict",
				"agent", rec.AgentID, "seq", rec.Event.Seq, "file", f.FilePath,
				"malicious", res.Malicious, "attack_type", res.AttackType,
				"risk", res.RiskLevel, "confidence", res.Confidence, "redacted", res.RedactedFields)
			// 无持久化的 bring-up 模式保持即时告警。正常持久化模式须等 finding
			// 首次提交后再投递,否则重试会重复外发,或在 finding 失败时产生幽灵告警。
			if p.store == nil && res.Malicious && riskAtLeast(res.RiskLevel, p.minAlert) {
				p.dispatchAlert(ctx, rec, f, res)
			}
		}
	case isCandidate:
		p.log.Debug("ai candidate skipped (analyzer disabled)",
			"agent", rec.AgentID, "seq", rec.Event.Seq, "type", rec.Event.Type, "file", f.FilePath)
	}

	// 3) Persist a finding when the event is actionable. Like the event write,
	// a storage failure is returned so an actionable finding is never lost.
	if p.store != nil {
		matchedRule := p.matchSecurityRule(ctx, rec)
		if row, ok := p.buildFinding(rec, eventID, f, verdict, matchedRule); ok {
			// 2.5) Best-effort: enrich with IP reputation BEFORE persisting, so a raised
			// severity is durably stored AND flows into the auto-block responder below.
			// Nil-receiver safe when threat intel is disabled.
			p.enrichThreatIntel(ctx, &row)

			// 2.6) 唯一写出口前把 finding 规范到 Findings 列表的逐行读侧预算（含富化追加的
			// 键）。被攻陷 Agent 的超限文本/entity 不得让本行或整页读侧 fail-closed，
			// 也不得以确定性数据库错误永久留在 PEL；合法值保持不变（M4.513a）。
			row = boundPersistedFinding(row)

			findingID, findingInserted, err := p.store.InsertFinding(ctx, row)
			if err != nil {
				return fmt.Errorf("scan: persist finding (agent %s seq %d): %w", rec.AgentID, rec.Event.Seq, err)
			}
			if !findingInserted {
				p.log.Debug("finding replay acknowledged",
					"agent", rec.AgentID, "seq", rec.Event.Seq, "finding_id", findingID)
				return nil
			}
			if verdict != nil && verdict.Malicious {
				alertVerdict := verdictAtFindingSeverity(*verdict, row.Severity)
				if riskAtLeast(alertVerdict.RiskLevel, p.minAlert) {
					p.dispatchAlert(ctx, rec, f, alertVerdict, findingID)
				}
			}
			// 4) Best-effort: stitch the (now durably stored) finding into its
			// attack chain. Deliberately after the finding is committed and its
			// errors are swallowed — the finding is safe, and returning an error
			// here would redeliver the event and duplicate the finding row.
			p.correlate(ctx, rec, row, findingID, verdict)

			// 5) Best-effort: enqueue an auto-block command when the finding warrants
			// it (network entity + severity threshold). Same discipline as correlate —
			// after the finding is committed, errors swallowed. Nil-receiver safe when
			// the responder is disabled.
			p.resp.enqueueBlock(ctx, rec.AgentID, row, findingID)
		}
	}
	return nil
}

func (p *Processor) ingestPackageInventory(ctx context.Context, rec pipeline.Record) error {
	if p.vulnMatcher == nil || p.vulnStore == nil {
		return nil
	}
	snapshot, recognized, err := vuln.ParseSnapshot(rec.Event.Data)
	if !recognized {
		return nil
	}
	if err != nil {
		p.log.Warn("软件包清单不合法，跳过漏洞匹配", "agent", rec.AgentID, "seq", rec.Event.Seq)
		return nil
	}
	matches, covered, failed := callVulnerabilityMatcher(p.vulnMatcher, snapshot)
	if failed {
		p.log.Warn("本地漏洞匹配失败，保留既有漏洞事实", "agent", rec.AgentID, "ecosystem", snapshot.Ecosystem)
		return nil
	}
	matches, valid := normalizeVulnerabilityMatches(snapshot, matches)
	if !valid {
		p.log.Warn("本地漏洞匹配结果不合法，保留既有漏洞事实", "agent", rec.AgentID, "ecosystem", snapshot.Ecosystem)
		return nil
	}
	if !covered && len(matches) == 0 {
		p.log.Warn("本地漏洞情报未覆盖主机生态，保留既有漏洞事实",
			"agent", rec.AgentID, "ecosystem", snapshot.Ecosystem)
		return nil
	}
	ref, err := p.resolveRef(ctx, rec.AgentID)
	if err != nil {
		return fmt.Errorf("scan: resolve package inventory agent %s: %w", rec.AgentID, err)
	}
	facts := make([]storage.VulnerabilityFactInput, 0, len(matches))
	for _, match := range matches {
		facts = append(facts, storage.VulnerabilityFactInput{
			Source:       match.Source,
			AdvisoryID:   match.AdvisoryID,
			CVE:          match.CVE,
			Component:    match.Component,
			Version:      match.Version,
			FixedVersion: match.FixedVersion,
			Severity:     match.Severity,
			Summary:      match.Summary,
			Aliases:      match.Aliases,
		})
	}
	complete := snapshot.Complete && covered
	if err := storage.ValidateVulnerabilityFacts(ref.OrgID, ref.ServerID, "osv", facts); err != nil {
		p.log.Warn("软件包漏洞事实不合法，保留既有漏洞事实", "agent", rec.AgentID, "ecosystem", snapshot.Ecosystem)
		return nil
	}
	if _, err := p.vulnStore.ReplaceVulnerabilities(ctx, ref.OrgID, ref.ServerID, "osv", complete, facts); err != nil {
		return fmt.Errorf("scan: replace vulnerabilities (agent %s seq %d): %w", rec.AgentID, rec.Event.Seq, err)
	}
	p.log.Info("软件包漏洞快照已更新", "agent", rec.AgentID, "ecosystem", snapshot.Ecosystem,
		"packages", len(snapshot.Packages), "matches", len(facts), "complete", complete)
	return nil
}

func (p *Processor) ingestCMSInventory(ctx context.Context, rec pipeline.Record) error {
	if p.vulnMatcher == nil || p.vulnStore == nil {
		return nil
	}
	snapshot, recognized, err := vuln.ParseCMSSnapshot(rec.Event.Data)
	if !recognized {
		return nil
	}
	if err != nil {
		p.log.Warn("CMS 版本清单不合法，跳过漏洞匹配", "agent", rec.AgentID, "seq", rec.Event.Seq)
		return nil
	}
	matches, covered, failed := callVulnerabilityMatcher(p.vulnMatcher, snapshot)
	if failed {
		p.log.Warn("本地漏洞匹配失败，保留既有漏洞事实", "agent", rec.AgentID, "ecosystem", snapshot.Ecosystem)
		return nil
	}
	matches, valid := normalizeVulnerabilityMatches(snapshot, matches)
	if !valid {
		p.log.Warn("本地漏洞匹配结果不合法，保留既有漏洞事实", "agent", rec.AgentID, "ecosystem", snapshot.Ecosystem)
		return nil
	}
	if !covered && len(matches) == 0 {
		p.log.Warn("本地漏洞情报未覆盖 CMS 生态，保留既有漏洞事实",
			"agent", rec.AgentID, "ecosystem", snapshot.Ecosystem)
		return nil
	}
	ref, err := p.resolveRef(ctx, rec.AgentID)
	if err != nil {
		return fmt.Errorf("scan: resolve CMS inventory agent %s: %w", rec.AgentID, err)
	}
	source, ok := cmsVulnerabilitySource(snapshot.Ecosystem)
	if !ok {
		return nil
	}
	facts := make([]storage.VulnerabilityFactInput, 0, len(matches))
	for _, match := range matches {
		var site siteStamp
		if p.resolver != nil && match.SiteRoot != "" {
			site = p.resolver.ResolveStamp(ref.ServerID, match.SiteRoot)
			if site.kind != storage.EventSiteMatchPath {
				site = siteStamp{}
			}
		}
		facts = append(facts, storage.VulnerabilityFactInput{
			Source:           source,
			AdvisoryID:       match.AdvisoryID,
			CVE:              match.CVE,
			Category:         "web",
			Component:        match.Component,
			InstanceKey:      match.InstanceKey,
			SiteID:           site.siteID,
			SiteDocRootProof: site.value,
			Version:          match.Version,
			FixedVersion:     match.FixedVersion,
			Severity:         match.Severity,
			Summary:          match.Summary,
			Aliases:          match.Aliases,
		})
	}
	complete := snapshot.Complete && covered
	if err := storage.ValidateVulnerabilityFacts(ref.OrgID, ref.ServerID, source, facts); err != nil {
		p.log.Warn("CMS 漏洞事实不合法，保留既有漏洞事实", "agent", rec.AgentID, "ecosystem", snapshot.Ecosystem)
		return nil
	}
	result, err := p.vulnStore.ReplaceVulnerabilities(ctx, ref.OrgID, ref.ServerID, source, complete, facts)
	if err != nil {
		return fmt.Errorf("scan: replace CMS vulnerabilities (agent %s seq %d): %w", rec.AgentID, rec.Event.Seq, err)
	}
	if result.SiteLineageDowngraded && p.resolver != nil {
		p.markSiteRootsDirty(ref.ServerID)
	}
	p.log.Info("CMS 漏洞快照已更新", "agent", rec.AgentID, "ecosystem", snapshot.Ecosystem,
		"components", len(snapshot.Packages), "matches", len(facts), "complete", complete)
	return nil
}

func cmsVulnerabilitySource(ecosystem string) (string, bool) {
	switch ecosystem {
	case vuln.WordPressCoreEcosystem:
		return "osv-cms:wordpress-core", true
	case vuln.WordPressPluginEcosystem:
		return "osv-cms:wordpress-plugin", true
	case vuln.WordPressThemeEcosystem:
		return "osv-cms:wordpress-theme", true
	case vuln.EyouCMSCoreEcosystem:
		return "osv-cms:eyoucms-core", true
	case vuln.EyouCMSWeappEcosystem:
		return "osv-cms:eyoucms-weapp", true
	default:
		return "", false
	}
}

// callVulnerabilityMatcher 隔离本地漏洞匹配扩展。清单原始事件已经持久化，Matcher
// panic 只能令本次事实刷新跳过并保留旧事实，不能把同一清单困在 Redis pending。
// recovered value 不越过边界，避免情报内容或扩展正文进入日志。
//
// covered 不是普通成功值：它会授权 complete 快照关闭本批未出现的旧事实。只有内置
// Directory 在同一次 Match 中根据已校验 manifest 得出的声明才有该权限；测试替身、
// 包装器或未来适配器即使返回 true 也只能贡献正向命中，绝不能获得删除性权限。这里
// 不二次读取 Stats/索引，避免 Reload 恰好发生时把两代索引的 matches 与覆盖授权拼接。
func callVulnerabilityMatcher(matcher vulnerabilityMatcher, snapshot vuln.Snapshot) (matches []vuln.Match, covered, failed bool) {
	defer func() {
		if recover() != nil {
			matches = nil
			covered = false
			failed = true
		}
	}()
	claimedMatches, claimedCovered := matcher.Match(snapshot)
	matches = claimedMatches
	if _, trusted := matcher.(*vuln.Directory); trusted {
		covered = claimedCovered
	}
	return matches, covered, false
}

// normalizeVulnerabilityMatches 对 Matcher 成功值做数量、身份、字段与整批成本围栏。
// 第一遍必须完整验证后，第二遍才分配结果并深拷贝 aliases；坏末项不得先复制或写入
// 合法前缀。任何越界都整批失败，调用方不得写库或关闭旧事实；静默截断会把被截掉
// 的活动漏洞误标为已修复。每条 match 还必须绑定本次已验证快照中的组件身份。
func normalizeVulnerabilityMatches(snapshot vuln.Snapshot, matches []vuln.Match) ([]vuln.Match, bool) {
	return normalizeVulnerabilityMatchesWithBudget(snapshot, matches, maxVulnerabilityBatchBytes)
}

func normalizeVulnerabilityMatchesWithBudget(snapshot vuln.Snapshot, matches []vuln.Match, budget int) ([]vuln.Match, bool) {
	if len(matches) > maxVulnerabilityMatches {
		return nil, false
	}
	packages := make(map[string]struct{}, len(snapshot.Packages))
	for _, pkg := range snapshot.Packages {
		packages[vulnerabilityPackageKey(pkg)] = struct{}{}
	}
	used := 0
	for _, match := range matches {
		cost, valid := vulnerabilityMatchCost(match)
		if match.Source != "osv" || !valid || cost > budget-used {
			return nil, false
		}
		pkg := vuln.Package{
			Name: match.Component, Version: match.Version, Kind: match.Kind,
			InstanceKey: match.InstanceKey, SiteRoot: match.SiteRoot,
		}
		if _, ok := packages[vulnerabilityPackageKey(pkg)]; !ok {
			return nil, false
		}
		used += cost
	}
	normalized := make([]vuln.Match, 0, len(matches))
	for _, match := range matches {
		match.Aliases = append([]string(nil), match.Aliases...)
		normalized = append(normalized, match)
	}
	return normalized, true
}

func vulnerabilityPackageKey(pkg vuln.Package) string {
	return pkg.Name + "\x00" + pkg.Version + "\x00" + pkg.Kind + "\x00" + pkg.InstanceKey + "\x00" + pkg.SiteRoot
}

func validVulnerabilityMatchFields(match vuln.Match) bool {
	_, valid := vulnerabilityMatchCost(match)
	return valid
}

func vulnerabilityMatchCost(match vuln.Match) (int, bool) {
	if !boundedSafeText(match.AdvisoryID, 1, maxVulnerabilityAdvisory) ||
		!boundedSafeText(match.Component, 1, maxVulnerabilityComponent) ||
		!boundedSafeText(match.Version, 1, maxVulnerabilityVersion) ||
		!boundedSafeText(match.CVE, 0, maxVulnerabilityCVE) ||
		!boundedSafeText(match.FixedVersion, 0, maxVulnerabilityVersion) ||
		!boundedSafeText(match.Summary, 0, maxVulnerabilitySummary) ||
		!boundedSafeText(match.Kind, 0, maxVulnerabilityKind) ||
		!boundedSafeText(match.InstanceKey, 0, maxVulnerabilityInstance) ||
		!boundedSafeText(match.SiteRoot, 0, maxVulnerabilityInstance) ||
		severityRank(match.Severity) < 0 || len(match.Aliases) > maxVulnerabilityAliases {
		return 0, false
	}
	cost := vulnerabilityMatchFixedCost + len(match.Source) + len(match.AdvisoryID) + len(match.CVE) +
		len(match.Component) + len(match.Version) + len(match.FixedVersion) + len(match.Severity) +
		len(match.Summary) + len(match.Kind) + len(match.InstanceKey) + len(match.SiteRoot)
	for _, alias := range match.Aliases {
		if !boundedSafeText(alias, 1, maxVulnerabilityAlias) {
			return 0, false
		}
		cost += len(alias)
	}
	return cost, true
}

func boundedSafeText(value string, minBytes, maxBytes int) bool {
	if len(value) < minBytes || len(value) > maxBytes || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value {
		return false
	}
	return !strings.ContainsAny(value, "\x00\r\n")
}

// persistEvent 解析事件租户/服务器并写入原始事件,返回 id、是否首次插入以及数据库
// 实际冻结的 site_id。未配置存储时返回 (0,true,"",nil),使 bring-up 模式继续执行
// 分析和即时告警。重放不得返回本拍 resolver 的新值，否则 Event 已提交而 Finding
// 未完成的补偿会因站点清册变化永久违反源 Event 谱系。
func (p *Processor) persistEvent(ctx context.Context, rec pipeline.Record) (int64, bool, string, error) {
	if p.store == nil {
		return 0, true, "", nil
	}
	ref, err := p.resolveRef(ctx, rec.AgentID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return 0, false, "", pipeline.ErrUnknownAgent
		}
		return 0, false, "", fmt.Errorf("scan: resolve agent %s: %w", rec.AgentID, err)
	}
	occurred := rec.Event.Timestamp
	if occurred.IsZero() {
		occurred = rec.IngestedAt
	}
	// Load this server's site roots once (best-effort) so the stamp can resolve.
	p.ensureSiteRoots(ctx, ref.OrgID, ref.ServerID)
	site := p.siteStampFor(ref.ServerID, rec.Event)
	siteID := site.siteID
	storedEvent := rec.Event
	storedEvent.SiteID = siteID
	eventRow := storage.EventRow{
		AgentID:  rec.AgentID,
		OrgID:    ref.OrgID,
		ServerID: ref.ServerID,
		AgentSeq: rec.Event.Seq,
		Type:     rec.Event.Type,
		// Handle 已规范化；此处再次调用是幂等的，保证任何调用路径写出的键都可被索引。
		TraceKey:       normalizePersistedTraceKey(rec.Event.TraceKey),
		SiteID:         siteID,
		SiteMatchKind:  site.kind,
		SiteMatchValue: site.value,
		// JSONB 拒收 NUL（22P05）；投影只做该最小替换，其余原始证据保持不变。
		Data:       persistedEventData(storedEvent),
		OccurredAt: occurred,
	}
	result, err := p.store.InsertEvent(ctx, eventRow)
	siteLineageDowngraded := false
	if errors.Is(err, storage.ErrInvalidEventSiteLineage) && siteID != "" {
		// Site 盖章是 best-effort 富化。正缓存可能在 owner 带外改库后陈旧；仅当
		// Store 明确证明首次 Site 谱系失效时，同时清除列与 JSONB 中的 site_id
		// 并重试一次。数据库故障或其它谱系错误仍返回 Handler/PEL，绝不误吞。
		storedEvent.SiteID = ""
		eventRow.SiteID = ""
		eventRow.SiteMatchKind = storage.EventSiteMatchNone
		eventRow.SiteMatchValue = ""
		eventRow.Data = persistedEventData(storedEvent)
		result, err = p.store.InsertEvent(ctx, eventRow)
		siteLineageDowngraded = err == nil
	}
	if err != nil {
		return 0, false, "", fmt.Errorf("scan: persist event (agent %s seq %d): %w", rec.AgentID, rec.Event.Seq, err)
	}
	if err := storage.ValidateEventWriteResult(result); err != nil {
		return 0, false, "", fmt.Errorf("scan: persist event (agent %s seq %d): %w", rec.AgentID, rec.Event.Seq, err)
	}
	if siteLineageDowngraded {
		// 数据库已精确证明当前正缓存中的 Site 失效；保留 last-known-good resolver，
		// 只把该 Server 标为待重验。下一事件会复用既有安全加载边界：成功才替换，
		// 失败继续保留旧 roots 并维持 dirty，避免永久重复失败事务又不引入轮询。
		p.markSiteRootsDirty(ref.ServerID)
	}
	return result.ID, result.Inserted, result.SiteID, nil
}

// resolveRef maps an agent id (cert CN) to its org/server, caching the result so
// the lookup happens once per agent per worker process (not per event).
func (p *Processor) resolveRef(ctx context.Context, agentID string) (storage.AgentRef, error) {
	if v, ok := p.refs.Load(agentID); ok {
		if ref, ok := v.(storage.AgentRef); ok {
			return ref, nil
		}
	}
	// 合并同一 Agent 的并发缓存 miss，限制新入册身份的数据库读取，并让等待者共享
	// enroll/heartbeat 建档完成前的瞬时 ErrNotFound。Worker 绝不从 Redis 身份建档。
	v, err, _ := p.refGroup.Do(agentID, func() (any, error) {
		// Re-check the cache under the singleflight: an earlier holder for this same
		// key may have just populated it, letting a late waiter skip the DB round-trip.
		if cached, ok := p.refs.Load(agentID); ok {
			if ref, ok := cached.(storage.AgentRef); ok {
				return ref, nil
			}
		}
		ref, rerr := p.store.ResolveAgent(ctx, agentID)
		if rerr != nil {
			return storage.AgentRef{}, rerr
		}
		p.refs.Store(agentID, ref)
		return ref, nil
	})
	if err != nil {
		return storage.AgentRef{}, err
	}
	// The closure only ever returns a storage.AgentRef on the nil-error path, but
	// assert defensively: a mismatch becomes a resolve error, never a pool-goroutine panic.
	ref, ok := v.(storage.AgentRef)
	if !ok {
		return storage.AgentRef{}, fmt.Errorf("scan: resolveRef: unexpected result type %T", v)
	}
	return ref, nil
}

// ingestCensus upserts a siteguard inventory event's site census for the
// reporting server and refreshes the stamping resolver. It is best-effort: not a
// census event, stamping disabled, an unresolved ref or an empty parse are all
// silent no-ops, and an upsert error is logged (never returned — the raw event is
// already persisted and returning here would redeliver + duplicate it). An empty
// census is deliberately ignored rather than applied, so a malformed payload can
// never mass-soft-delete a server's sites.
func (p *Processor) ingestCensus(ctx context.Context, rec pipeline.Record) {
	if p.sites == nil {
		return
	}
	census, ok := parseSiteCensus(rec.Event)
	if !ok || len(census) == 0 {
		return
	}
	v, ok := p.refs.Load(rec.AgentID) // persistEvent populated this when a store is set
	if !ok {
		return
	}
	ref, ok := v.(storage.AgentRef)
	if !ok {
		return
	}
	if failed := callUpsertCensus(p.sites, ctx, ref.OrgID, ref.ServerID, census); failed {
		p.log.Warn("site census upsert failed",
			"agent", rec.AgentID, "server", ref.ServerID, "sites", len(census))
		return
	}
	p.log.Info("site census updated",
		"agent", rec.AgentID, "server", ref.ServerID, "sites", len(census))
	// Reload the resolver from the just-written census so later events attribute.
	p.loadSiteRoots(ctx, ref.OrgID, ref.ServerID)
}

// ensureSiteRoots loads a server's site roots into the resolver once per server
// per process. A quick check under the lock skips the load on the hot path; a
// first-touch race may load twice, which is harmless (Set is idempotent).
func (p *Processor) ensureSiteRoots(ctx context.Context, orgID, serverID string) {
	if p.sites == nil {
		return
	}
	p.siteMu.Lock()
	done := p.siteLoaded[serverID]
	p.siteMu.Unlock()
	if done {
		return
	}
	p.loadSiteRoots(ctx, orgID, serverID)
}

func (p *Processor) markSiteRootsDirty(serverID string) {
	p.siteMu.Lock()
	p.siteLoaded[serverID] = false
	p.siteMu.Unlock()
}

// loadSiteRoots fetches a server's live site roots and replaces its resolver
// entry, marking the server loaded. A store error is logged and leaves the
// resolver as-is (stamping simply misses until the next successful load), never
// failing the event.
func (p *Processor) loadSiteRoots(ctx context.Context, orgID, serverID string) {
	if p.sites == nil {
		return
	}
	roots, failed := callListSiteRoots(p.sites, ctx, orgID, serverID)
	if failed {
		p.log.Warn("site roots load failed", "server", serverID)
		return
	}
	p.resolver.Set(serverID, srRootsFromStorage(roots))
	p.siteMu.Lock()
	p.siteLoaded[serverID] = true
	p.siteMu.Unlock()
}

// callUpsertCensus/callListSiteRoots 隔离可选 SiteStore 扩展。站点归属只是事件事实之外
// 的 best-effort 元数据：Store panic/error 都只能令本次归属刷新失败，不能阻断原始事件
// 持久化或让已提交事件重投。底层 error 与 recovered value 均不越过调用边界。
func callUpsertCensus(store storage.SiteStore, ctx context.Context, orgID, serverID string, sites []storage.SiteInput) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store.UpsertCensus(ctx, orgID, serverID, sites) != nil
}

func callListSiteRoots(store storage.SiteStore, ctx context.Context, orgID, serverID string) (roots []storage.SiteRoot, failed bool) {
	defer func() {
		if recover() != nil {
			roots = nil
			failed = true
		}
	}()
	roots, err := store.ListSiteRoots(ctx, orgID, serverID)
	if err != nil {
		return nil, true
	}
	// SiteStore 可由测试/扩展替换；先复制再验证，禁止发布超量、畸形或共享可变切片。
	roots = storage.CloneSiteRoots(roots)
	if storage.ValidateSiteRootList(roots) != nil {
		return nil, true
	}
	return roots, false
}

// siteIDFor 从当前服务器已加载的活跃清册中冻结站点身份。文件路径命中优先，避免
// Agent 声明同服务器内另一个站点；无可解析文件时只接受确属该服务器的显式 site_id。
// 清册未启用、加载失败或声明越权均返回空。函数本身不执行 I/O。
func (p *Processor) siteStampFor(serverID string, e model.Event) siteStamp {
	if p.sites == nil {
		return siteStamp{}
	}
	if stamp := p.resolver.ResolveStamp(serverID, e.Entities["file"]); stamp.siteID != "" {
		return stamp
	}
	if stamp := p.resolver.ResolveReferenceStamp(serverID, e.SiteID); stamp.siteID != "" {
		return stamp
	}
	return siteStamp{}
}

// buildFinding 判断事件是否应形成 finding，并把 Agent、AI 与租户规则的结论合并为
// 单调不降的有效严重度。AI 恶意判定可以抬升本地结论，但不能降低已经由主机证据给出的
// high/critical；false 表示事件不可处置，或存储关闭导致引用未缓存。
func (p *Processor) buildFinding(rec pipeline.Record, eventID int64, f ai.Finding, verdict *ai.Result, matchedRule *rules.Rule) (storage.FindingRow, bool) {
	aiMalicious := verdict != nil && verdict.Malicious
	if !aiMalicious && !agentActionable(rec.Event.Severity) && matchedRule == nil {
		return storage.FindingRow{}, false
	}
	v, ok := p.refs.Load(rec.AgentID) // resolveRef populated this during persistEvent
	if !ok {
		return storage.FindingRow{}, false
	}
	ref, ok := v.(storage.AgentRef)
	if !ok {
		return storage.FindingRow{}, false
	}

	row := storage.FindingRow{
		OrgID:       ref.OrgID,
		ServerID:    ref.ServerID,
		EventID:     eventID,
		Type:        rec.Event.Type,
		Title:       findingTitle(rec.Event, verdict),
		Description: rec.Event.Message,
		Score:       rec.Event.Score,
		Confidence:  0.5, // schema default until AI supplies a calibrated value
		Severity:    rec.Event.Severity,
		Entities:    rec.Event.Entities,
		// persistEvent 已按当前服务器清册冻结归属，finding 必须复用同一事实。
		SiteID: rec.Event.SiteID,
	}
	if aiMalicious {
		if severityRank(string(verdict.RiskLevel)) > severityRank(row.Severity) {
			row.Severity = string(verdict.RiskLevel)
		}
		row.Confidence = float64(verdict.Confidence) / 100
		row.AISummary = verdict.Summary
	}
	if matchedRule != nil {
		baselineActionable := aiMalicious || agentActionable(rec.Event.Severity)
		ruleEffective := !baselineActionable ||
			rules.SeverityRank(matchedRule.Severity) > rules.SeverityRank(row.Severity) ||
			matchedRule.Score > row.Score
		if ruleEffective {
			row.RuleID = matchedRule.ID
			row.Title = matchedRule.Name
			if rules.SeverityRank(matchedRule.Severity) > rules.SeverityRank(row.Severity) {
				row.Severity = matchedRule.Severity
			}
			if matchedRule.Score > row.Score {
				row.Score = matchedRule.Score
			}
		}
	}
	if row.Entities == nil && f.FilePath != "" {
		row.Entities = map[string]string{"file": f.FilePath}
	}
	return row, true
}

// matchSecurityRule 读取事件所属租户的最佳增量规则。配置面故障是 best-effort：记录
// 后按无规则继续，绝不让可选配置查询把已持久化的事件困在 Redis 重投循环中。
func (p *Processor) matchSecurityRule(ctx context.Context, rec pipeline.Record) *rules.Rule {
	if p.securityRules == nil {
		return nil
	}
	value, ok := p.refs.Load(rec.AgentID)
	if !ok {
		return nil
	}
	ref, ok := value.(storage.AgentRef)
	if !ok {
		return nil
	}
	matched, ok, err := p.securityRules.bestMatch(ctx, ref.OrgID, rec.Event)
	if err != nil {
		p.log.Warn("租户增量规则加载失败，保留内置检测结果", "org", ref.OrgID)
		return nil
	}
	if !ok {
		return nil
	}
	return &matched
}

// enrichThreatIntel 在 finding 落库前查询其网络实体的 IP 信誉,并据此 只抬升、绝不
// 降级 地调整严重度、抬高分数、追加情报标注。best-effort 且 nil-receiver 安全:未
// 启用、无 IP 实体、IP 不可解析/为保留地址、分数未达阈值时均为无副作用的空操作。
// 抬升后的严重度随后经 enqueueBlock 喂给 M2.6 自动封禁 —— 闭合"检测→情报→处置"。
//
// 安全:仅把信誉分/类别写入 entities 与 AISummary(供面板检索与人读),绝不回显任何
// 凭据或密钥。严重度用 severityRank 比较后取更高者,故绝不会把既有高危判定改低。
func (p *Processor) enrichThreatIntel(ctx context.Context, row *storage.FindingRow) {
	if p.ti == nil {
		return
	}
	ip := strings.TrimSpace(row.Entities["ip"])
	if ip == "" {
		return // 无网络实体 —— 无从富化
	}
	v, ok := p.ti.Score(ctx, ip)
	if !ok || v.Reserved || v.Score < p.tiMinScore {
		return // 不可解析 / 保留地址 / 未达阈值:不改动
	}
	// 严重度只抬不降:仅当情报判定更严重时替换。
	if sev := threatintel.Severity(v.Score, p.tiMinScore); severityRank(sev) > severityRank(row.Severity) {
		row.Severity = sev
	}
	if v.Score > row.Score {
		row.Score = v.Score
	}
	// 情报标注写入 entities(JSONB,面板可按情报检索)。row.Entities 可能与来源事件
	// 共享底层 map;此处按需浅拷贝,避免污染其它引用者。
	row.Entities = cloneEntities(row.Entities)
	row.Entities["threat_score"] = strconv.Itoa(v.Score)
	if len(v.Categories) > 0 {
		row.Entities["threat_cats"] = strings.Join(v.Categories, ",")
	}
	if v.Country != "" {
		row.Entities["threat_country"] = v.Country
	}
	// AISummary 追加一行人读摘要(不覆盖既有 AI 判定)。
	note := fmt.Sprintf("威胁情报: IP %s 信誉分 %d", ip, v.Score)
	if len(v.Categories) > 0 {
		note += " [" + strings.Join(v.Categories, ",") + "]"
	}
	if row.AISummary == "" {
		row.AISummary = note
	} else {
		row.AISummary += "\n" + note
	}
	p.log.Info("threatintel: finding enriched",
		"ip", ip, "score", v.Score, "severity", row.Severity, "cats", v.Categories)
}

// cloneEntities 返回 m 的浅拷贝(nil 入参回一个新 map),使富化写入不影响与来源
// 事件共享同一底层 map 的其它引用(如已落库的 event 投影)。
func cloneEntities(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+3)
	for k, val := range m {
		out[k] = val
	}
	return out
}

// dispatchAlert best-effort delivers an alert, subject to duplicate suppression;
// delivery failure is logged, not returned (alerting must never wedge the stream).
//
// Suppression collapses repeats of the same threat (same agent + attack type +
// artifact) within the window to one alert. When the window rolls over and an
// alert fires again, the count of repeats collapsed meanwhile is appended so the
// operator sees the burst was not a single event. A nil suppressor admits every
// alert (Admit is nil-safe).
func (p *Processor) dispatchAlert(ctx context.Context, rec pipeline.Record, f ai.Finding, res ai.Result, findingIDs ...string) {
	if len(p.alertRoutes) == 0 {
		return
	}
	allowed := make([]alertRoute, 0, len(p.alertRoutes))
	for _, route := range p.alertRoutes {
		if p.tenantAlertAllowed(ctx, rec.AgentID, route.kind, res.RiskLevel) {
			allowed = append(allowed, route)
		}
	}
	if len(allowed) == 0 {
		return
	}
	// 各通道在同一批次内并行投递，避免一个慢/坏 provider 阻塞其它健康通道。仍等待
	// 全部 goroutine 收尾，不把发送变成脱离 Handler/context 生命周期的后台任务。
	var deliveries sync.WaitGroup
	for _, route := range allowed {
		route := route
		deliveries.Add(1)
		go func() {
			key := ""
			var ticket uint64
			var attempt storage.AlertDeliveryAttempt
			sendStarted := false
			defer func() {
				if recovered := recover(); recovered != nil {
					// provider panic 内容可能携带第三方响应或敏感材料，绝不回显。
					// 只回滚本 route 已取得的票据，其它并行通道继续独立完成。
					p.suppressor.Rollback(key, ticket)
					if sendStarted {
						p.completeAlertDelivery(ctx, storage.AlertDeliveryCompletion{
							AlertDeliveryAttempt: attempt,
							Status:               storage.AlertDeliveryUnknown,
						})
						p.completeAlertDeliveryOutbox(ctx, attempt.ID, storage.AlertDeliveryUnknown)
					}
					safeAlertRouteLog(p.log, slog.LevelError, "alert route panic recovered", "agent", rec.AgentID,
						"seq", rec.Event.Seq, "kind", route.kind)
				}
				deliveries.Done()
			}()
			key = alertKey(route.kind, rec, f, res)
			allow, collapsed, reserved := p.suppressor.Reserve(key)
			ticket = reserved
			if !allow {
				safeAlertRouteLog(p.log, slog.LevelDebug, "alert suppressed (duplicate within window)",
					"agent", rec.AgentID, "seq", rec.Event.Seq, "kind", route.kind, "key", key)
				return
			}
			text := formatAlert(rec, f, res)
			if collapsed > 0 {
				text += fmt.Sprintf("\n_(+%d similar suppressed in last %s)_", collapsed, p.suppressor.Window())
			}
			attempt = p.newAlertDeliveryAttempt(rec.AgentID, route.kind, findingIDs...)
			p.prepareAlertDeliveryOutbox(ctx, attempt, text)
			p.startAlertDelivery(ctx, attempt)
			sendStarted = true
			if err := p.sendAlertRoute(ctx, route.sender, rec.AgentID, text); err != nil {
				p.suppressor.Rollback(key, ticket)
				p.completeAlertDelivery(ctx, storage.AlertDeliveryCompletion{
					AlertDeliveryAttempt: attempt,
					Status:               storage.AlertDeliveryUnknown,
				})
				p.completeAlertDeliveryOutbox(ctx, attempt.ID, storage.AlertDeliveryUnknown)
				sendStarted = false
				safeAlertRouteLog(p.log, slog.LevelWarn, "alert delivery failed", "agent", rec.AgentID, "seq", rec.Event.Seq,
					"kind", route.kind)
				return
			}
			p.completeAlertDelivery(ctx, storage.AlertDeliveryCompletion{
				AlertDeliveryAttempt: attempt,
				Status:               storage.AlertDeliveryAccepted,
			})
			p.completeAlertDeliveryOutbox(ctx, attempt.ID, storage.AlertDeliveryAccepted)
			sendStarted = false
			p.suppressor.Commit(key, ticket)
		}()
	}
	deliveries.Wait()
}

func (p *Processor) sendAlertRoute(ctx context.Context, sender Alerter, agentID, text string) error {
	if scoped, ok := sender.(tenantAlerter); ok {
		value, found := p.refs.Load(agentID)
		if !found {
			return errors.New("alert route organization unavailable")
		}
		ref, ok := value.(storage.AgentRef)
		if !ok || !storage.ValidLoginUUID(ref.OrgID) {
			return errors.New("alert route organization unavailable")
		}
		return scoped.SendForOrg(ctx, ref.OrgID, text)
	}
	return sender.Send(ctx, text)
}

func (p *Processor) newAlertDeliveryAttempt(agentID, kind string, findingIDs ...string) storage.AlertDeliveryAttempt {
	if p.alertDeliveryHistory == nil || len(findingIDs) == 0 || findingIDs[0] == "" {
		return storage.AlertDeliveryAttempt{}
	}
	value, ok := p.refs.Load(agentID)
	if !ok {
		return storage.AlertDeliveryAttempt{}
	}
	ref, ok := value.(storage.AgentRef)
	if !ok || ref.OrgID == "" {
		return storage.AlertDeliveryAttempt{}
	}
	findingID := strings.ToLower(findingIDs[0])
	return storage.AlertDeliveryAttempt{
		ID:        alertDeliveryAttemptID(findingID, kind),
		OrgID:     strings.ToLower(ref.OrgID),
		FindingID: findingID,
		Kind:      kind,
	}
}

func alertDeliveryAttemptID(findingID, kind string) string {
	sum := sha256.Sum256([]byte("sentineledr:alert-delivery:v1\x00" + findingID + "\x00" + kind))
	// 只把摘要编码成规范 UUID 形状；身份由 SHA-256 摘要的前128位决定。
	sum[6] = sum[6]&0x0f | 0x40
	sum[8] = sum[8]&0x3f | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		binary.BigEndian.Uint32(sum[0:4]),
		binary.BigEndian.Uint16(sum[4:6]),
		binary.BigEndian.Uint16(sum[6:8]),
		binary.BigEndian.Uint16(sum[8:10]),
		sum[10:16])
}

func (p *Processor) startAlertDelivery(ctx context.Context, attempt storage.AlertDeliveryAttempt) {
	if p.alertDeliveryHistory == nil || storage.ValidateAlertDeliveryAttempt(attempt) != nil {
		return
	}
	failed := true
	func() {
		defer func() { _ = recover() }()
		failed = p.alertDeliveryHistory.StartAlertDelivery(ctx, attempt) != nil
	}()
	if failed {
		safeAlertRouteLog(p.log, slog.LevelWarn, "alert delivery history start failed", "kind", attempt.Kind)
	}
}

func (p *Processor) completeAlertDelivery(ctx context.Context, completion storage.AlertDeliveryCompletion) {
	if p.alertDeliveryHistory == nil || storage.ValidateAlertDeliveryCompletion(completion) != nil {
		return
	}
	failed := true
	func() {
		defer func() { _ = recover() }()
		failed = p.alertDeliveryHistory.CompleteAlertDelivery(ctx, completion) != nil
	}()
	if failed {
		safeAlertRouteLog(p.log, slog.LevelWarn, "alert delivery history completion failed", "kind", completion.Kind)
	}
}

func (p *Processor) prepareAlertDeliveryOutbox(ctx context.Context, attempt storage.AlertDeliveryAttempt, text string) {
	if p.alertDeliveryOutbox == nil || storage.ValidateAlertDeliveryAttempt(attempt) != nil {
		return
	}
	failed := true
	func() {
		defer func() { _ = recover() }()
		failed = p.alertDeliveryOutbox.Prepare(ctx, attempt, text) != nil
	}()
	if failed {
		safeAlertRouteLog(p.log, slog.LevelWarn, "alert delivery outbox prepare failed", "kind", attempt.Kind)
	}
}

func (p *Processor) completeAlertDeliveryOutbox(ctx context.Context, attemptID, status string) {
	if p.alertDeliveryOutbox == nil || !storage.ValidLoginUUID(attemptID) {
		return
	}
	failed := true
	func() {
		defer func() { _ = recover() }()
		failed = p.alertDeliveryOutbox.Complete(ctx, attemptID, status) != nil
	}()
	if failed {
		safeAlertRouteLog(p.log, slog.LevelWarn, "alert delivery outbox completion failed")
	}
}

// safeAlertRouteLog prevents diagnostics from owning sender, dedup, history, or
// goroutine-completion semantics. Handler panic values are intentionally discarded.
func safeAlertRouteLog(log *slog.Logger, level slog.Level, message string, args ...any) {
	if log == nil {
		return
	}
	defer func() { _ = recover() }()
	log.Log(context.Background(), level, message, args...)
}

// tenantAlertAllowed 在去重计数前应用租户策略，避免禁用期间的事件消耗去重窗口。
// 查询失败采用 fail-open：数据库瞬时故障不能悄悄吞掉原本按环境变量应投递的高危告警。
func (p *Processor) tenantAlertAllowed(ctx context.Context, agentID, kind string, risk ai.RiskLevel) bool {
	if p.alertPolicies == nil || kind == "" {
		return true
	}
	v, ok := p.refs.Load(agentID)
	if !ok {
		return true
	}
	ref, ok := v.(storage.AgentRef)
	if !ok || ref.OrgID == "" {
		return true
	}
	decision, failed := callAlertPolicy(p.alertPolicies, ctx, ref.OrgID, kind)
	if failed {
		p.log.Warn("alert policy lookup failed; using environment policy",
			"agent", agentID, "org", ref.OrgID, "kind", kind)
		return true
	}
	if !decision.Configured {
		return true
	}
	if !decision.Enabled {
		p.log.Debug("alert disabled by tenant policy", "agent", agentID, "org", ref.OrgID, "kind", kind)
		return false
	}
	minRisk := ai.RiskLevel(strings.ToLower(ai.SanitizeModelText(decision.MinSeverity, alertRiskMaxBytes)))
	if !validRisk(minRisk) {
		p.log.Warn("invalid alert policy severity; using environment policy",
			"agent", agentID, "org", ref.OrgID, "kind", kind)
		return true
	}
	return riskAtLeast(risk, minRisk)
}

// callAlertPolicy 把租户策略适配器视为不可信 best-effort 扩展。panic 与 error 都
// 只表示本次读取失败,绝不把 recovered value 或 error 对象交给上层日志。
func callAlertPolicy(reader storage.AlertPolicyReader, ctx context.Context, orgID, kind string) (decision storage.AlertPolicyDecision, failed bool) {
	defer func() {
		if recover() != nil {
			decision = storage.AlertPolicyDecision{}
			failed = true
		}
	}()
	decision, err := reader.GetAlertPolicyDecision(ctx, orgID, kind)
	return decision, err != nil
}

// alertKey 为每个投递通道生成固定长度的告警身份。身份覆盖 Agent、攻击分类、事件/站点、
// 分析主文件和全部有序实体，因此不同源 IP/用户/进程不会在无文件事件上互相抑制；通道名
// 隔离各自窗口，使运行时启用的新通道能收到首条告警。严重度刻意不入键，避免同一攻击因
// 风险抖动绕过去重。长度前缀消除字段边界碰撞，SHA-256 避免超长路径/实体常驻内存键。
func alertKey(kind string, rec pipeline.Record, finding ai.Finding, result ai.Result) string {
	h := sha256.New()
	var size [8]byte
	writePart := func(value string) {
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	writePart("sentineledr-alert-v2")
	writePart(kind)
	writePart(rec.AgentID)
	writePart(result.AttackType)
	writePart(rec.Event.Type)
	writePart(rec.Event.SiteID)
	writePart(finding.FilePath)

	keys := make([]string, 0, len(rec.Event.Entities))
	for key := range rec.Event.Entities {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	binary.BigEndian.PutUint64(size[:], uint64(len(keys)))
	_, _ = h.Write(size[:])
	for _, key := range keys {
		writePart(key)
		writePart(rec.Event.Entities[key])
	}
	return "v2:" + hex.EncodeToString(h.Sum(nil))
}

const (
	maxTelegramAlertBytes    = 4096
	alertRiskMaxBytes        = 16
	alertAttackTypeMaxBytes  = 64
	alertFilePathMaxBytes    = 512
	alertAgentIDMaxBytes     = 128
	alertSummaryMaxBytes     = 512
	alertRemediationMaxBytes = 512
)

// formatAlert renders a concise Markdown alert for Telegram. 各动态字段使用保守字节预算；
// 即使全部字符都需 Markdown 双倍转义，完整正文也不会超过 Telegram 的 4096 字节安全线。
func formatAlert(rec pipeline.Record, f ai.Finding, res ai.Result) string {
	var b strings.Builder
	risk := ai.SanitizeModelText(strings.ToUpper(string(res.RiskLevel)), alertRiskMaxBytes)
	fmt.Fprintf(&b, "🚨 *SentinelEDR* %s\n", escapeTelegramMarkdown(risk))
	if res.AttackType != "" {
		fmt.Fprintf(&b, "*type:* %s\n",
			escapeTelegramMarkdown(ai.SanitizeModelText(res.AttackType, alertAttackTypeMaxBytes)))
	}
	if f.FilePath != "" {
		fmt.Fprintf(&b, "*file:* `%s`\n",
			escapeTelegramCode(ai.SanitizeModelText(f.FilePath, alertFilePathMaxBytes)))
	}
	fmt.Fprintf(&b, "*agent:* %s  *seq:* %d\n",
		escapeTelegramMarkdown(ai.SanitizeModelText(rec.AgentID, alertAgentIDMaxBytes)), rec.Event.Seq)
	fmt.Fprintf(&b, "*confidence:* %d%%\n", res.Confidence)
	if res.Summary != "" {
		fmt.Fprintf(&b, "%s\n",
			escapeTelegramMarkdown(ai.SanitizeModelText(res.Summary, alertSummaryMaxBytes)))
	}
	if res.Remediation != "" {
		fmt.Fprintf(&b, "_fix:_ %s",
			escapeTelegramMarkdown(ai.SanitizeModelText(res.Remediation, alertRemediationMaxBytes)))
	}
	// 字段预算保证正文在 maxTelegramAlertBytes 内；门禁测试以最坏转义输入锁定该代数边界，
	// 不在这里按最终字节硬切，避免破坏 UTF-8 或留下未闭合的 Markdown 结构。
	return strings.TrimRight(b.String(), "\n")
}

// escapeTelegramMarkdown 只转义不可信动态字段,固定模板标记仍保留格式。
// 这阻止模型摘要或 Agent 路径伪造链接、粗体等 SOC 消息结构。
func escapeTelegramMarkdown(s string) string {
	return strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", "\\*",
		"_", "\\_",
		"[", "\\[",
		"]", "\\]",
	).Replace(s)
}

// escapeTelegramCode 处理反引号代码段内仅有的两个结构字符。
func escapeTelegramCode(s string) string {
	return strings.NewReplacer(`\`, `\\`, "`", "\\`").Replace(s)
}

// agentActionable reports whether the agent's own severity already warrants a
// stored finding, independent of AI judgment.
func agentActionable(sev string) bool {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high", "critical":
		return true
	default:
		return false
	}
}

// findingTitle 优先保留事件标题；只有 AI 明确判恶时才允许其 attack_type/summary
// 补齐标题，避免语义矛盾的 benign 响应污染 Agent 已成立的 finding。
func findingTitle(e model.Event, verdict *ai.Result) string {
	if e.Title != "" {
		return e.Title
	}
	if verdict != nil && verdict.Malicious {
		if verdict.AttackType != "" {
			return verdict.AttackType
		}
		if verdict.Summary != "" {
			return verdict.Summary
		}
	}
	return e.Type
}

// eventData projects an event into the JSONB payload stored with the row: the
// human-facing fields plus the collector's opaque detail bag (nested under
// "detail" to avoid key collisions), so the events table is self-describing for
// later correlation/tracing without re-reading the stream.
func eventData(e model.Event) map[string]any {
	d := map[string]any{
		"title":    e.Title,
		"severity": e.Severity,
		"score":    e.Score,
	}
	if e.Message != "" {
		d["message"] = e.Message
	}
	if len(e.Entities) > 0 {
		d["entities"] = e.Entities
	}
	if e.SiteID != "" {
		d["site_id"] = e.SiteID
	}
	if len(e.Data) > 0 {
		d["detail"] = e.Data
	}
	return d
}

// riskRank orders the severity vocabulary so thresholds can be compared.
var riskRank = map[ai.RiskLevel]int{
	ai.RiskInfo:     0,
	ai.RiskLow:      1,
	ai.RiskMedium:   2,
	ai.RiskHigh:     3,
	ai.RiskCritical: 4,
}

func riskAtLeast(got, min ai.RiskLevel) bool {
	return riskRank[got] >= riskRank[min]
}

// verdictAtFindingSeverity 让告警沿用持久化 finding 的有效严重度，避免模型低估风险时
// finding 已是 critical、告警却仍按 low 被阈值抑制。仅接受词表内且更高的严重度。
func verdictAtFindingSeverity(verdict ai.Result, severity string) ai.Result {
	effective := ai.RiskLevel(strings.ToLower(strings.TrimSpace(severity)))
	if validRisk(effective) && riskRank[effective] > riskRank[verdict.RiskLevel] {
		verdict.RiskLevel = effective
	}
	return verdict
}

func validRisk(r ai.RiskLevel) bool {
	_, ok := riskRank[r]
	return ok
}
