// Command worker drains the raw-event stream (Redis consumer group), runs the
// AI triage/analysis stage on candidates and dispatches alerts. P1.6 wires the
// consumer + gate + analyzer + Telegram; event persistence and the remaining
// correlation/chain stages land in the next blocks.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sentineledr/center/internal/alertdeliveryretention"
	"github.com/sentineledr/center/internal/alerting/alertconfig"
	"github.com/sentineledr/center/internal/alerting/dedup"
	emailalert "github.com/sentineledr/center/internal/alerting/email"
	"github.com/sentineledr/center/internal/alerting/outbox"
	"github.com/sentineledr/center/internal/alerting/telegram"
	"github.com/sentineledr/center/internal/alerting/webhook"
	"github.com/sentineledr/center/internal/alertoutboxretention"
	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/aiconfig"
	"github.com/sentineledr/center/internal/analysis/chain"
	"github.com/sentineledr/center/internal/analysis/report"
	"github.com/sentineledr/center/internal/analysis/scan"
	"github.com/sentineledr/center/internal/analysis/threatintel"
	"github.com/sentineledr/center/internal/analysis/triage"
	"github.com/sentineledr/center/internal/analysis/vuln"
	"github.com/sentineledr/center/internal/liveness"
	"github.com/sentineledr/center/internal/mfapending"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/reputation"
	"github.com/sentineledr/center/internal/storage"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	alertOutboxKeyStatusMode := len(os.Args) == 2 && os.Args[1] == "-alert-outbox-key-status"
	if len(os.Args) > 1 && !alertOutboxKeyStatusMode {
		log.Error("worker arguments rejected")
		os.Exit(2)
	}

	tg := telegram.New(os.Getenv("TELEGRAM_BOT_TOKEN"), os.Getenv("TELEGRAM_CHAT_ID"))
	hook, hookErr := webhook.New(
		os.Getenv("ALERT_WEBHOOK_URL"),
		os.Getenv("ALERT_WEBHOOK_HMAC_SECRET"),
		envBool("ALERT_WEBHOOK_ALLOW_HTTP", false),
	)
	if hookErr != nil {
		// 只记录配置类别，不记录端点或底层错误细节，避免 URL 查询参数等凭据进入日志。
		log.Warn("Webhook 告警配置无效，通道已禁用")
		hook = nil
	}
	mailSender, mailErr := emailalert.New(
		os.Getenv("ALERT_SMTP_SERVER"), os.Getenv("ALERT_SMTP_USERNAME"),
		os.Getenv("ALERT_SMTP_PASSWORD"), os.Getenv("ALERT_EMAIL_FROM"),
		os.Getenv("ALERT_EMAIL_TO"),
	)
	if mailErr != nil {
		log.Warn("Email 告警配置无效，通道已禁用")
		mailSender = nil
	}
	analyzer := buildAnalyzer(log)
	gate := buildGate(log)
	minAlert := envRisk("AI_ALERT_MIN_RISK", ai.RiskHigh)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, closeStore := buildStore(ctx, log)
	defer closeStore()
	fallbackAlertSenders := map[string]alertconfig.Sender{}
	if tg.Enabled() {
		fallbackAlertSenders[storage.AlertChannelTelegram] = tg
	}
	if hook != nil && hook.Enabled() {
		fallbackAlertSenders[storage.AlertChannelWebhook] = hook
	}
	if mailSender != nil && mailSender.Enabled() {
		fallbackAlertSenders[storage.AlertChannelEmail] = mailSender
	}
	var alertCredentials *alertconfig.Service
	if credentialStore, ok := store.(storage.AlertChannelCredentialStore); ok {
		var credentialsErr error
		alertCredentials, credentialsErr = alertconfig.New(credentialStore,
			os.Getenv("ALERT_CREDENTIALS_MASTER_KEY"), fallbackAlertSenders)
		if credentialsErr != nil {
			log.Error("alert credential encryption configuration rejected")
			os.Exit(1)
		}
	}
	var alertOutbox *outbox.Service
	if outboxStore, ok := store.(storage.AlertDeliveryOutboxWriter); ok {
		var outboxErr error
		alertOutbox, outboxErr = outbox.New(outboxStore, os.Getenv("ALERT_OUTBOX_MASTER_KEY"),
			os.Getenv("ALERT_OUTBOX_PREVIOUS_MASTER_KEY"))
		if outboxErr != nil {
			log.Error("alert outbox encryption configuration rejected")
			os.Exit(1)
		}
		keyStore, keyStoreOK := store.(storage.AlertOutboxKeyStore)
		if !keyStoreOK {
			log.Error("alert outbox key state unavailable")
			os.Exit(1)
		}
		activeIdentity, activeErr := alertOutbox.ActiveKeyIdentity()
		previousIdentity, previousErr := alertOutbox.PreviousKeyIdentity()
		if activeErr != nil || previousErr != nil {
			log.Error("alert outbox key identity unavailable")
			os.Exit(1)
		}
		if alertOutboxKeyStatusMode {
			status, statusErr := keyStore.GetAlertOutboxKeyStatus(ctx, activeIdentity, previousIdentity)
			if statusErr != nil || writeAlertOutboxKeyStatus(status) != nil {
				log.Error("alert outbox key status unavailable")
				os.Exit(1)
			}
			return
		}
		status, reconcileErr := keyStore.ReconcileAlertOutboxKeys(ctx, activeIdentity, previousIdentity)
		if reconcileErr != nil {
			log.Error("alert outbox key state rejected", "category", alertOutboxKeyErrorCategory(reconcileErr))
			os.Exit(1)
		}
		log.Info("alert outbox key state ready", "phase", status.Phase,
			"unexpired_previous_payloads", status.UnexpiredPreviousPayloads)
	}
	if alertOutboxKeyStatusMode {
		log.Error("alert outbox key status unavailable")
		os.Exit(1)
	}
	var aiSettings *aiconfig.Service
	if settingsStore, ok := store.(storage.AISettingsStore); ok {
		var settingsErr error
		aiSettings, settingsErr = aiconfig.New(settingsStore, aiConfigFromEnv(), os.Getenv("AI_SETTINGS_MASTER_KEY"))
		if settingsErr != nil {
			log.Error("AI settings encryption configuration rejected")
			os.Exit(1)
		}
	}

	// 离线扫描循环:把长期未心跳的 agent(及随之空置的服务器)置为 offline。仅在已接库
	// 时启用(bring-up 模式无库可扫);与 ctx 同生命周期,进程收到停止信号即退出。
	startOfflineSweep(ctx, store, log)

	// 信誉过期清扫循环(M2.8 补口):周期性物理删除 threat_intel 表中已过期的信誉行,
	// 补上读取侧惰性过滤(WHERE expires_at > now())只隐藏不删除的短板。仅在已接库时启用;
	// 与 ctx 同生命周期。
	startReputationSweep(ctx, store, log)

	// 未确认TOTP的十分钟窗口由PostgreSQL在确认路径强制执行；本循环只负责把
	// 已过期密文以固定批量物理清除。Worker仅获受限函数EXECUTE，不读取秘密列。
	startMFAPendingSweep(ctx, store, log)

	// 生产告警投递历史仅保留固定无秘密状态；本循环通过受限数据库函数维持
	// 90天保留、每组织10万行稳态上限和每拍1000行工作上限。失败不影响外发。
	startAlertDeliveryRetention(ctx, store, log)
	startAlertOutboxRetention(ctx, store, log)

	// 手工连接测试由 Worker 使用请求冻结版本的租户凭据异步执行。未配置 sender 返回
	// unavailable；已认领请求无论失败或完成不明都绝不自动重发。
	testSenders := make(map[string]alertChannelTestSender, 3)
	if alertCredentials != nil {
		testSenders[storage.AlertChannelTelegram] = alertCredentials.Sender(storage.AlertChannelTelegram)
		testSenders[storage.AlertChannelWebhook] = alertCredentials.Sender(storage.AlertChannelWebhook)
		testSenders[storage.AlertChannelEmail] = alertCredentials.Sender(storage.AlertChannelEmail)
	} else {
		for kind, sender := range fallbackAlertSenders {
			testSenders[kind] = sender
		}
	}
	startAlertChannelTests(ctx, store, testSenders, log)
	retrySenders := make(map[string]alertDeliveryRetrySender, len(testSenders))
	for kind, sender := range testSenders {
		retrySenders[kind] = sender
	}
	startAlertDeliveryRetries(ctx, store, alertOutbox, retrySenders, log)

	// Duplicate-alert suppression: collapse repeats of the same threat within a
	// window (default 5m) to one notification, so a hammering attacker or a
	// flapping detector cannot bury operators in an identical-alert storm.
	suppressWindow := envDuration("ALERT_SUPPRESS_WINDOW", dedup.DefaultWindow)
	suppressor := dedup.New(suppressWindow)
	proc := scan.NewProcessor(gate, analyzer, nil, minAlert, store, log).WithSuppressor(suppressor)
	if aiSettings != nil {
		proc = proc.WithAIProviderResolver(aiSettings)
	}
	recordingsEnabled := false
	if recordings, ok := store.(storage.EventRecordingWriter); ok {
		proc = proc.WithRecordings(recordings)
		recordingsEnabled = true
	}
	if alertCredentials != nil {
		proc = proc.WithAlertRoute(storage.AlertChannelTelegram,
			alertCredentials.Sender(storage.AlertChannelTelegram))
		proc = proc.WithAlertRoute(storage.AlertChannelWebhook,
			alertCredentials.Sender(storage.AlertChannelWebhook))
		proc = proc.WithAlertRoute(storage.AlertChannelEmail,
			alertCredentials.Sender(storage.AlertChannelEmail))
	} else {
		if tg.Enabled() {
			proc = proc.WithAlertRoute(storage.AlertChannelTelegram, tg)
		}
		if hook != nil && hook.Enabled() {
			proc = proc.WithAlertRoute(storage.AlertChannelWebhook, hook)
		}
		if mailSender != nil && mailSender.Enabled() {
			proc = proc.WithAlertRoute(storage.AlertChannelEmail, mailSender)
		}
	}
	if history, ok := store.(storage.AlertDeliveryHistoryWriter); ok {
		proc = proc.WithAlertDeliveryHistory(history)
	}
	if alertOutbox != nil {
		proc = proc.WithAlertDeliveryOutbox(alertOutbox)
	}

	// 本地 OSV 情报匹配：仅从 VULN_FEED_DIR 读取 JSON，不调用外部 API。只有情报
	// 索引和 PostgreSQL 漏洞事实面同时可用时才接入 Processor。
	vulnEnabled := false
	if feed := startVulnerabilityFeed(ctx, log); feed != nil {
		if vulnStore, ok := store.(storage.VulnerabilityStore); ok {
			proc = proc.WithVulnerabilities(feed, vulnStore)
			vulnEnabled = true
		} else {
			log.Warn("本地漏洞情报已加载，但存储缺少漏洞事实写入面")
		}
	}
	// 租户告警策略按真正的 agent->org 映射和通道分别读取，每次投递前查询，控制台
	// 修改无需重启 Worker 即刻生效。无数据库/无策略时完整保留环境变量行为。
	if policies, ok := store.(storage.AlertPolicyReader); ok {
		proc = proc.WithAlertPolicies(policies, storage.AlertChannelTelegram)
	}
	// 租户增量事件规则只生成/抬升 finding，不会覆盖 Agent 内置检测。Worker 以短 TTL
	// 缓存启用规则，控制台写入无需重启即可生效，同时避免每条事件查询 PostgreSQL。
	securityRulesEnabled := false
	securityRuleCacheTTL := envDuration("SECURITY_RULE_CACHE_TTL", 30*time.Second)
	if ruleStore, ok := store.(storage.SecurityRuleReader); ok {
		proc = proc.WithSecurityRules(ruleStore, securityRuleCacheTTL)
		securityRulesEnabled = true
	}

	// Attack-chain correlation (M2): stitch stored findings into per-server
	// timelines. Requires persistence — the correlator is in-memory but its chains
	// must be projected into attack_chains/_events. A bring-up (nil) store fails the
	// type assertion, leaving correlation disabled and the stage unchanged.
	chainEnabled := false
	chainWindow := envDuration("CHAIN_WINDOW", chain.DefaultWindow)
	if sink, ok := store.(storage.ChainCorrelationStore); ok {
		proc = proc.WithChains(chain.New(chainWindow), sink)
		chainEnabled = true
	}

	// Auto-block loop (M2.6): enqueue a block_ip command when a finding carries a
	// network entity and crosses AUTOBLOCK_MIN_SEVERITY (default high). The target
	// agent drains it on its next heartbeat and executes it locally (idempotent,
	// whitelist-guarded). Requires persistence (the command queue is in Postgres);
	// a bring-up (nil) store fails the type assertion, leaving auto-block disabled.
	// Off by default — set AUTOBLOCK_ENABLED=1 to arm it.
	autoblockEnabled := false
	autoblockMinSev := envOr("AUTOBLOCK_MIN_SEVERITY", "high")
	autoblockTTL := envDuration("AUTOBLOCK_TTL", 24*time.Hour)
	if envBool("AUTOBLOCK_ENABLED", false) {
		if cmds, ok := store.(storage.CommandStore); ok {
			proc = proc.WithResponder(cmds, autoblockMinSev, int(autoblockTTL/time.Second))
			autoblockEnabled = true
		}
	}

	// Threat-intel enrichment (M2.7): before a finding is persisted, look up its
	// network entity's IP reputation and raise severity/score + annotate when it
	// crosses THREATINTEL_MIN_SCORE — the raised severity then feeds the auto-block
	// loop above (closing detect→intel→respond). OFF by default; needs at least one
	// scoring provider (offline blocklist / AbuseIPDB / OTX). Reserved/private IPs
	// short-circuit (never sent to network providers). No persistence dependency:
	// enrichment mutates the in-memory finding regardless of store.
	tiEnabled := false
	tiMinScore := 0
	tiPersist := false
	if svc, minScore := buildThreatIntel(log); svc != nil {
		// Persistent reputation layer (M2.8): when persistence supports the
		// threat-intel read/write surface, back the intel service with a
		// cross-worker/cross-restart shared store — complete, opinionated verdicts
		// write through and later cache misses read through, so one worker flagging
		// a bad IP instantly benefits every worker and survives restarts. A
		// bring-up (nil) store or one lacking the surface fails the type assertion,
		// leaving the service on its in-memory cache only.
		if tis, ok := store.(storage.ThreatIntelStore); ok {
			svc = svc.WithStore(newPersistentIntelStore(tis))
			tiPersist = true
		}
		proc = proc.WithThreatIntel(svc, minScore)
		tiEnabled = true
		tiMinScore = minScore
	}

	// Site-census stamping (M3.7b): ingest siteguard inventory events into the
	// per-server site registry and stamp site_id onto events/findings whose file
	// lies under a known document root. Auto-on when persistence supports the site
	// surface (pure enrichment, no external side effects); a bring-up (nil) store
	// fails the type assertion, leaving stamping disabled.
	sitesEnabled := false
	if sites, ok := store.(storage.SiteStore); ok {
		proc = proc.WithSites(sites)
		sitesEnabled = true
	}

	concurrency := envInt("EVENTS_CONCURRENCY", pipeline.DefaultConcurrency)
	log.Info("worker starting",
		"telegram_enabled", tg.Enabled(), "webhook_enabled", hook.Enabled(),
		"email_enabled", mailSender != nil && mailSender.Enabled(), "ai_enabled", analyzer != nil,
		"persist_enabled", store != nil, "alert_min_risk", minAlert,
		"alert_suppress_window", suppressWindow.String(), "concurrency", concurrency,
		"chain_enabled", chainEnabled, "chain_window", chainWindow.String(),
		"recording_ingest_enabled", recordingsEnabled,
		"autoblock_enabled", autoblockEnabled, "autoblock_min_severity", autoblockMinSev,
		"sites_enabled", sitesEnabled,
		"vulnerability_feed_enabled", vulnEnabled,
		"security_rules_enabled", securityRulesEnabled, "security_rule_cache_ttl", securityRuleCacheTTL.String(),
		"threatintel_enabled", tiEnabled, "threatintel_min_score", tiMinScore,
		"threatintel_persist", tiPersist)

	// Optional connectivity check: run one sample through the model on boot.
	if analyzer != nil && os.Getenv("AI_SELFTEST") == "1" {
		aiSelfTest(ctx, analyzer, log)
	}

	redisURL := strings.TrimSpace(os.Getenv("REDIS_URL"))
	if redisURL == "" {
		log.Warn("REDIS_URL not set; event consumer disabled (worker idle)")
		// M4.131a 起定时报告也必须经 Redis 全局 cadence lease；无 Redis 时
		// 宁可不生成，不能退回每副本各自生成。start 仍负责固定配置诊断。
		startReportSchedulerWithResolver(ctx, store, nil, aiSettings, log)
		<-ctx.Done()
		log.Info("worker stopped")
		return
	}
	auth, err := pipeline.NewEnvelopeAuth(os.Getenv("EVENTS_HMAC_ACTIVE_KID"), os.Getenv("EVENTS_HMAC_KEYS"))
	if err != nil {
		log.Error("event envelope authentication configuration invalid")
		os.Exit(1)
	}

	cons, err := pipeline.NewConsumerFromURL(ctx, redisURL, pipeline.ConsumerConfig{
		Stream:                  envOr("EVENTS_STREAM", pipeline.DefaultStream),
		Group:                   envOr("EVENTS_GROUP", pipeline.DefaultGroup),
		Consumer:                consumerName(),
		Concurrency:             concurrency,
		EnvelopeAuth:            auth,
		StreamRetention:         envDurationSetting("EVENTS_RETENTION", pipeline.DefaultStreamRetention),
		TrimInterval:            envDurationSetting("EVENTS_TRIM_INTERVAL", pipeline.DefaultTrimInterval),
		TrimBatch:               envInt64Setting("EVENTS_TRIM_BATCH", pipeline.DefaultTrimBatch),
		ConsumerCleanupIdle:     envDurationSetting("EVENTS_CONSUMER_CLEANUP_IDLE", pipeline.DefaultConsumerCleanupIdle),
		ConsumerCleanupInterval: envDurationSetting("EVENTS_CONSUMER_CLEANUP_INTERVAL", pipeline.DefaultConsumerCleanupInterval),
		ConsumerCleanupBatch:    envInt64Setting("EVENTS_CONSUMER_CLEANUP_BATCH", pipeline.DefaultConsumerCleanupBatch),
	}, pipeline.RedisDialConfig{AllowPlaintext: envBool("REDIS_ALLOW_PLAINTEXT", false)}, log)
	if err != nil {
		log.Error("redis consumer init failed")
		os.Exit(1)
	}
	defer func() { _ = cons.Close() }()

	// 定时报告复用 Consumer 已校验、已认证的 Redis 客户端竞争全局 cadence
	// slot；只有 Redis 成功建连后才能启动，AI 关闭时叙述仍走确定性回退。
	startReportSchedulerWithResolver(ctx, store, cons, aiSettings, log)

	if err := cons.Run(ctx, proc.Handle); err != nil && ctx.Err() == nil {
		log.Error("consumer stopped with error")
		os.Exit(1)
	}
	log.Info("worker stopped")
}

func alertOutboxKeyErrorCategory(err error) string {
	switch {
	case errors.Is(err, storage.ErrAlertOutboxKeyState):
		return "state"
	case errors.Is(err, storage.ErrAlertOutboxKeyRetirement):
		return "retirement"
	default:
		return "dependency"
	}
}

func writeAlertOutboxKeyStatus(status storage.AlertOutboxKeyStatus) error {
	if !validAlertOutboxKeyStatus(status) {
		return errors.New("invalid alert outbox key status")
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Phase                     string `json:"phase"`
		UnexpiredPreviousPayloads int64  `json:"unexpired_previous_payloads"`
		RetirementReady           bool   `json:"retirement_ready"`
	}{Phase: status.Phase, UnexpiredPreviousPayloads: status.UnexpiredPreviousPayloads,
		RetirementReady: status.RetirementReady})
}

func validAlertOutboxKeyStatus(status storage.AlertOutboxKeyStatus) bool {
	return (status.Phase == "active" || status.Phase == "prepared" || status.Phase == "activated") &&
		status.UnexpiredPreviousPayloads >= 0 &&
		status.RetirementReady == (status.Phase == "activated" && status.UnexpiredPreviousPayloads == 0)
}

// startVulnerabilityFeed 加载运维挂载的本地 OSV JSON 目录，并按周期原子刷新。
// 未配置目录时功能关闭；显式配置却无法加载视为安全配置错误，进程拒绝启动。
func startVulnerabilityFeed(ctx context.Context, log *slog.Logger) *vuln.Directory {
	dir := strings.TrimSpace(os.Getenv("VULN_FEED_DIR"))
	if dir == "" {
		log.Info("本地漏洞情报未配置", "env", "VULN_FEED_DIR")
		return nil
	}
	feed, err := vuln.NewDirectory(dir)
	if err != nil {
		log.Error("本地漏洞情报加载失败", "dir", dir, "err", err)
		os.Exit(1)
	}
	stats := feed.Stats()
	if stats.Records == 0 {
		log.Warn("本地漏洞情报目录为空；软件包快照不会关闭任何既有漏洞", "dir", dir)
	} else {
		log.Info("本地漏洞情报已加载", "dir", dir, "files", stats.Files,
			"records", stats.Records, "affected", stats.Affected, "ecosystems", stats.Ecosystems,
			"complete_ecosystems", stats.CompleteEcosystems)
	}
	interval := envDuration("VULN_FEED_REFRESH_INTERVAL", 6*time.Hour)
	go runVulnerabilityFeedRefresh(ctx, feed, interval, log)
	return feed
}

// vulnerabilityFeedReloader 收窄热刷新依赖，避免后台循环绑定具体目录实现。
type vulnerabilityFeedReloader interface {
	Reload() (vuln.Stats, error)
}

// runVulnerabilityFeedRefresh 周期刷新离线漏洞索引。Reload 已保证只有完整新索引才原子
// 发布；本层进一步隔离 panic/error，使坏刷新只保留上一版本并等待下一拍。
func runVulnerabilityFeedRefresh(ctx context.Context, feed vulnerabilityFeedReloader, interval time.Duration, log *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stats, failed := callVulnerabilityFeedReload(feed)
			if failed {
				log.Error("本地漏洞情报刷新失败，继续使用上一版本")
				continue
			}
			log.Info("本地漏洞情报已刷新", "files", stats.Files,
				"records", stats.Records, "affected", stats.Affected, "ecosystems", stats.Ecosystems,
				"complete_ecosystems", stats.CompleteEcosystems)
		}
	}
}

// callVulnerabilityFeedReload 在当前 goroutine 内隔离刷新器，绝不暴露 error/recovered
// value。负统计不可能来自有效索引，按整拍失败处理，禁止污染运维观测。
func callVulnerabilityFeedReload(feed vulnerabilityFeedReloader) (stats vuln.Stats, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			stats = vuln.Stats{}
			failed = true
		}
	}()

	var err error
	stats, err = feed.Reload()
	if err != nil || stats.Files < 0 || stats.Records < 0 || stats.Affected < 0 ||
		stats.Ecosystems < 0 || stats.CompleteEcosystems < 0 ||
		stats.Ecosystems > stats.Affected || stats.CompleteEcosystems > stats.Ecosystems {
		return vuln.Stats{}, true
	}
	return stats, false
}

// buildStore opens the PostgreSQL persistence layer from DATABASE_URL, or
// returns a nil store (persistence disabled) when it is unset — the worker then
// runs analysis/alerting without writing to the database (bring-up mode). A
// configured-but-unreachable database is fatal: the operator asked for
// persistence and silently dropping events/findings would be worse.
func buildStore(ctx context.Context, log *slog.Logger) (storage.Store, func()) {
	dbURL := os.Getenv("DATABASE_URL")
	if strings.TrimSpace(dbURL) == "" {
		log.Warn("DATABASE_URL not set; event/finding persistence disabled (bring-up mode, not for production)")
		return nil, func() {}
	}
	st, err := storage.New(ctx, dbURL, log, storage.PostgresDialConfig{
		AllowPlaintext: os.Getenv("POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if err != nil {
		log.Error("postgres init failed", "err", err)
		os.Exit(1)
	}
	log.Info("persistence: postgres")
	return st, func() { st.Close() }
}

// startOfflineSweep launches the background liveness sweep when persistence is
// enabled. A nil store (bring-up mode) has nothing to sweep, so the loop is
// skipped. The threshold and cadence are tunable via env:
//
//	OFFLINE_AFTER           mark an agent offline after this much silence (default 90s)
//	OFFLINE_SWEEP_INTERVAL  how often to run the sweep                    (default 30s)
//
// The loop shares the process context, so a SIGINT/SIGTERM stops it cleanly.
func startOfflineSweep(ctx context.Context, store storage.Store, log *slog.Logger) {
	sweeper, ok := store.(storage.LivenessSweeper)
	if !ok {
		log.Warn("offline sweep disabled (no persistence; bring-up mode)")
		return
	}
	interval := envDuration("OFFLINE_SWEEP_INTERVAL", liveness.DefaultInterval)
	staleAfter := envDuration("OFFLINE_AFTER", liveness.DefaultStaleAfter)
	loop := liveness.NewLoop(sweeper, interval, staleAfter, log)
	go loop.Run(ctx)
	log.Info("offline sweep enabled",
		"interval", interval.String(), "stale_after", staleAfter.String())
}

// startReputationSweep launches the background reputation-expiry sweep when
// persistence is enabled. A store lacking the sweep surface (bring-up mode) has
// nothing to clean, so the loop is skipped. Cadence is tunable via env:
//
//	REPUTATION_SWEEP_INTERVAL  how often to purge expired threat_intel rows (default 5m)
//
// The single storage.ReputationSweeper assertion doubles as the persistence
// check and the constructor argument. The loop shares the process context, so a
// SIGINT/SIGTERM stops it cleanly.
func startReputationSweep(ctx context.Context, store storage.Store, log *slog.Logger) {
	sweeper, ok := store.(storage.ReputationSweeper)
	if !ok {
		log.Warn("reputation sweep disabled (no persistence; bring-up mode)")
		return
	}
	interval := envDuration("REPUTATION_SWEEP_INTERVAL", reputation.DefaultInterval)
	loop := reputation.New(sweeper, interval, log)
	go loop.Run(ctx)
	log.Info("reputation sweep enabled", "interval", interval.String())
}

// startMFAPendingSweep 启动固定一分钟、每拍最多256行的秘密清扫。节拍和批量不
// 暴露给环境变量，防止误配置形成忙循环或无界事务；多副本通过数据库SKIP LOCKED
// 协作，单拍失败只等待下一拍。
func startMFAPendingSweep(ctx context.Context, store storage.Store, log *slog.Logger) {
	sweeper, ok := store.(storage.MFAPendingSweeper)
	if !ok {
		log.Warn("expired MFA pending sweep disabled (no persistence; bring-up mode)")
		return
	}
	loop := mfapending.New(sweeper, mfapending.DefaultInterval, log)
	go loop.Run(ctx)
	log.Info("expired MFA pending sweep enabled", "interval", mfapending.DefaultInterval.String(),
		"batch", storage.MFAPendingSweepBatch)
}

// startAlertDeliveryRetention intentionally exposes no environment knobs:
// shortening retention or inflating a batch is destructive capacity authority.
// The fixed database function and fixed cadence keep every replica bounded.
func startAlertDeliveryRetention(ctx context.Context, store storage.Store, log *slog.Logger) {
	sweeper, ok := store.(storage.AlertDeliveryRetentionSweeper)
	if !ok {
		log.Warn("alert delivery retention disabled (no persistence; bring-up mode)")
		return
	}
	loop := alertdeliveryretention.New(sweeper, alertdeliveryretention.DefaultInterval, log)
	go loop.Run(ctx)
	log.Info("alert delivery retention enabled",
		"interval", alertdeliveryretention.DefaultInterval.String(),
		"batch", storage.AlertDeliveryRetentionBatch,
		"per_org", storage.AlertDeliveryRetentionPerOrg)
}

// startAlertOutboxRetention 使用固定节拍清除过期密文。Worker 只有受限函数执行权，
// 不持有表级 DELETE；失败只影响本拍，不影响告警外发或 Redis ACK。
func startAlertOutboxRetention(ctx context.Context, store storage.Store, log *slog.Logger) {
	sweeper, ok := store.(storage.AlertDeliveryOutboxRetentionStore)
	if !ok {
		return
	}
	loop := alertoutboxretention.New(sweeper, alertoutboxretention.DefaultInterval, log)
	go loop.Run(ctx)
	log.Info("alert delivery outbox retention enabled",
		"interval", alertoutboxretention.DefaultInterval.String(), "batch", 1000)
}

// startReportScheduler launches a periodic security-report generation loop. It
// is OFF by default (REPORT_SCHEDULE unset) and requires persistence — a
// bring-up (nil) store or one that lacks the report surface skips the loop. Each
// tick generates one report over a rolling window and persists it; the AI
// narrative is best-effort (a nil/failed provider degrades to a deterministic
// summary, so a scheduled report never fails just because the model is down).
//
// Env:
//
//	REPORT_SCHEDULE  generation interval, 1h..30d (e.g. 24h); empty => disabled
//	REPORT_WINDOW    rolling window, 1h..90d                (default 24h)
//	REPORT_FORMAT    html | markdown                        (default html)
//	REPORT_LANG      zh | en                                (default zh)
//
// The loop shares the process context, so a SIGINT/SIGTERM stops it cleanly.
func startReportScheduler(ctx context.Context, store storage.Store, lease scheduledReportLease, log *slog.Logger) {
	startReportSchedulerWithResolver(ctx, store, lease, nil, log)
}

func startReportSchedulerWithResolver(ctx context.Context, store storage.Store, lease scheduledReportLease,
	resolver ai.ProviderResolver, log *slog.Logger,
) {
	config, err := parseScheduledReportConfig(os.Getenv("REPORT_SCHEDULE"), os.Getenv("REPORT_WINDOW"))
	if err != nil {
		// 环境原文可能含控制字符或 secret sentinel，只写固定类别。配置验证
		// 严格位于 Store 断言、AI Provider 初始化和 ticker 创建之前。
		log.Warn("invalid scheduled report configuration; scheduled reports disabled")
		return
	}
	if !config.enabled {
		log.Info("scheduled reports disabled (set REPORT_SCHEDULE=24h to enable)")
		return
	}
	if lease == nil {
		log.Warn("scheduled reports disabled (distributed cadence lease unavailable)")
		return
	}
	rs, ok := store.(storage.ReportStore)
	if !ok {
		log.Warn("scheduled reports disabled (no persistence; bring-up mode)")
		return
	}

	// Provider is optional: a nil/failed provider yields deterministic narratives.
	provider, err := ai.NewProvider(aiConfigFromEnv())
	if err != nil {
		log.Warn("report ai provider init failed; using deterministic narrative")
		provider = nil
	}
	gen := report.NewGenerator(rs, provider, log).WithProviderResolver(resolver)

	format := report.NormalizeFormat(report.Format(strings.ToLower(envOr("REPORT_FORMAT", "html"))))
	lang := report.NormalizeLang(report.Lang(strings.ToLower(envOr("REPORT_LANG", "zh"))))
	log.Info("scheduled reports enabled",
		"every", config.every.String(), "window", config.window.String(),
		"format", string(format), "lang", string(lang), "ai", provider != nil)

	go runReportScheduler(ctx, gen, lease, config.every, config.window, format, lang, log)
}

// scheduledReportGenerator 收窄定时任务依赖，允许把报告编排器当作不可信扩展边界测试。
type scheduledReportGenerator interface {
	Generate(context.Context, report.GenerateRequest) (storage.StoredReport, error)
}

// scheduledReportLease 只暴露定时路径需要的全局 cadence slot 能力，禁止调度层
// 取得 Redis 原始客户端或任意 key 权限。
type scheduledReportLease interface {
	TryAcquireReportSchedule(context.Context, time.Duration) (bool, error)
}

// runReportScheduler 运行定时报告循环。报告是派生产物，单拍失败不得拥有终止 Worker
// 的权限；父 context 取消时不再把正常停机记录成生成失败。
func runReportScheduler(ctx context.Context, gen scheduledReportGenerator, lease scheduledReportLease, every, window time.Duration, format report.Format, lang report.Lang, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			leaseCtx, cancelLease := context.WithTimeout(ctx, 5*time.Second)
			acquired, leaseFailed := callScheduledReportLease(leaseCtx, lease, every)
			cancelLease()
			if leaseFailed {
				if ctx.Err() != nil {
					return
				}
				log.Error("scheduled report cadence lease failed; report skipped")
				continue
			}
			if !acquired {
				continue
			}
			now := time.Now()
			req := report.GenerateRequest{
				OrgID:            storage.DefaultOrgID,
				GenerationSource: storage.ReportGenerationScheduled,
				Window:           report.Window{From: now.Add(-window), To: now},
				Format:           format,
				Lang:             lang,
			}
			// 单次生成设硬超时，避免慢模型或数据库永久卡住循环。
			genCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			failed := callScheduledReport(genCtx, gen, req)
			cancel()
			if failed {
				if ctx.Err() != nil {
					return
				}
				log.Error("scheduled report failed")
				continue
			}
			log.Info("scheduled report generated", "from", req.Window.From, "to", req.Window.To)
		}
	}
}

// callScheduledReportLease 把 Redis 适配器视为不可信扩展点；error 与 panic 只折叠为
// 固定失败布尔，绝不返回或记录原值。失败时宁可缺本拍，不允许无租约 Generate。
func callScheduledReportLease(ctx context.Context, lease scheduledReportLease, every time.Duration) (acquired, failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			acquired = false
			failed = true
		}
	}()
	if lease == nil {
		return false, true
	}
	acquired, err := lease.TryAcquireReportSchedule(ctx, every)
	return acquired, err != nil
}

// callScheduledReport 在当前 goroutine 内隔离生成器。panic/error 均合成为失败布尔值，
// 调用方不得观察或记录其原始值；不另起 goroutine，保留超时与取消的生命周期约束。
func callScheduledReport(ctx context.Context, gen scheduledReportGenerator, req report.GenerateRequest) (failed bool) {
	failed = true
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()

	_, err := gen.Generate(ctx, req)
	return err != nil
}

// buildGate constructs the AI escalation gate from environment. Defaults embody
// the DeepSeek "cheap -> scan more" strategy: a broad candidate-type set and a
// low score threshold. Lower AI_MIN_SCORE / widen AI_SCAN_TYPES to scan finer.
//
// Env:
//
//	AI_SCAN_TYPES  comma-separated event types  (default webshell,fim,weblog)
//	AI_MIN_SCORE   minimum event score to escalate (default 1)
func buildGate(log *slog.Logger) *triage.Gate {
	types := splitCSV(os.Getenv("AI_SCAN_TYPES"))
	minScore := envInt("AI_MIN_SCORE", triage.DefaultMinScore)
	g := triage.NewGate(types, minScore)
	if len(types) == 0 {
		types = triage.DefaultTypes
	}
	log.Info("ai triage gate", "types", types, "min_score", minScore)
	return g
}

// consumerName is a stable-per-instance name for the consumer group, so the
// pending-entry list (PEL) and reclaim work correctly across restarts.
func consumerName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "worker"
	}
	return fmt.Sprintf("%s-%d", host, os.Getpid())
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func splitCSV(v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// envRisk parses a RiskLevel from env, falling back to def on empty/invalid.
func envRisk(k string, def ai.RiskLevel) ai.RiskLevel {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "info":
		return ai.RiskInfo
	case "low":
		return ai.RiskLow
	case "medium":
		return ai.RiskMedium
	case "high":
		return ai.RiskHigh
	case "critical":
		return ai.RiskCritical
	default:
		return def
	}
}

// aiConfigFromEnv assembles the AI provider config from environment. Shared by
// the analysis analyzer (buildAnalyzer) and the report narrator so both resolve
// the provider/model/key the same way. A blank AI_PROVIDER yields a config that
// ai.NewProvider treats as disabled (returns a nil provider).
//
// Env:
//
//	AI_PROVIDER   deepseek | anthropic | local | none   (default none)
//	AI_MODEL      model id                               (provider default if empty)
//	AI_MAX_TOKENS response cap                            (default 1024)
//	# deepseek:   AI_API_KEY or DEEPSEEK_API_KEY; AI_ENDPOINT/AI_MODEL optional
//	# anthropic:  ANTHROPIC_API_KEY
//	# local:      AI_ENDPOINT (e.g. http://vllm:8000/v1), AI_API_KEY (optional)
func aiConfigFromEnv() ai.Config {
	provider := strings.TrimSpace(os.Getenv("AI_PROVIDER"))
	cfg := ai.Config{
		Provider:  provider,
		Model:     os.Getenv("AI_MODEL"),
		Endpoint:  os.Getenv("AI_ENDPOINT"),
		MaxTokens: envInt("AI_MAX_TOKENS", 1024),
		Timeout:   60 * time.Second,
	}
	switch strings.ToLower(provider) {
	case "deepseek":
		cfg.APIKey = firstNonEmpty(os.Getenv("AI_API_KEY"), os.Getenv("DEEPSEEK_API_KEY"))
	case "anthropic", "claude":
		cfg.APIKey = os.Getenv("ANTHROPIC_API_KEY")
	case "local", "vllm", "ollama", "openai-compatible":
		cfg.APIKey = os.Getenv("AI_API_KEY")
	}
	return cfg
}

// buildAnalyzer constructs the AI analyzer from environment, or returns nil when
// AI analysis is disabled (AI_PROVIDER unset/none).
func buildAnalyzer(log *slog.Logger) *ai.Analyzer {
	p, err := ai.NewProvider(aiConfigFromEnv())
	if err != nil {
		log.Error("ai provider init failed; analysis disabled")
		return nil
	}
	if p == nil {
		log.Info("ai analysis disabled (set AI_PROVIDER=deepseek|anthropic|local to enable)")
		return nil
	}
	info, err := ai.InspectProvider(p)
	if err != nil {
		log.Error("ai provider identity failed; analysis disabled")
		return nil
	}
	log.Info("ai analysis enabled", "provider", info.Name, "model", info.Model)
	return ai.NewAnalyzer(p, ai.NewRedactor(), log)
}

// buildThreatIntel assembles the M2.7 IP-reputation service, or returns (nil, 0)
// when threat-intel enrichment is disabled. OFF by default (THREATINTEL_ENABLED
// unset/false). It wires the built-in reserved-address classifier plus any
// configured scoring providers: an optional offline CIDR blocklist (loaded from
// the file at THREATINTEL_BLOCKLIST) and the network providers AbuseIPDB / OTX
// (each enabled only when its API key is present). With no scoring provider it
// returns nil (WithThreatIntel then stays disabled) — the classifier alone can
// never raise a severity.
//
// Env:
//
//	THREATINTEL_ENABLED    set 1/true to enable enrichment
//	THREATINTEL_MIN_SCORE  minimum reputation score that raises severity (default 50)
//	THREATINTEL_CACHE_TTL  in-memory cache TTL                           (default 1h)
//	THREATINTEL_BLOCKLIST  path to an offline "CIDR [score] [category]" feed (optional)
//	ABUSEIPDB_API_KEY      enables the AbuseIPDB provider                 (optional)
//	OTX_API_KEY            enables the AlienVault OTX provider            (optional)
//	GREYNOISE_API_KEY      enables the GreyNoise Community provider       (optional)
func buildThreatIntel(log *slog.Logger) (*threatintel.Service, int) {
	if !envBool("THREATINTEL_ENABLED", false) {
		log.Info("threat-intel enrichment disabled (set THREATINTEL_ENABLED=1 to enable)")
		return nil, 0
	}
	minScore := envInt("THREATINTEL_MIN_SCORE", threatintel.DefaultMinScore)
	ttl := envDuration("THREATINTEL_CACHE_TTL", threatintel.DefaultTTL)

	var providers []threatintel.Provider
	if path := strings.TrimSpace(os.Getenv("THREATINTEL_BLOCKLIST")); path != "" {
		// loadBlocklist distinguishes a fatal failure (nil bl: open/parse error)
		// from NewBlocklist's non-fatal partial-CIDR aggregate (non-nil bl, still
		// usable). Salvage the usable provider whenever bl != nil — discarding a
		// 999-good-rule blocklist over one typo'd CIDR would silently take the
		// only offline provider (and the whole intel→auto-block feed) dark.
		bl, err := loadBlocklist(path)
		switch {
		case bl != nil:
			providers = append(providers, bl)
			if err != nil {
				log.Warn("threat-intel: offline blocklist loaded with invalid CIDR(s) skipped",
					"path", path, "err", err)
			} else {
				log.Info("threat-intel: offline blocklist loaded", "path", path)
			}
		case err != nil:
			log.Error("threat-intel: blocklist load failed; skipping", "path", path, "err", err)
		}
	}
	// Network providers: NewX returns a concrete-typed nil when its key is unset.
	// Append only when non-nil (a concrete-pointer check) to avoid the classic
	// "typed nil stored in a non-nil interface" trap that would defeat the filter.
	if ab := threatintel.NewAbuseIPDB(os.Getenv("ABUSEIPDB_API_KEY"), nil); ab != nil {
		providers = append(providers, ab)
		log.Info("threat-intel: abuseipdb provider enabled")
	}
	if ox := threatintel.NewOTX(os.Getenv("OTX_API_KEY"), nil); ox != nil {
		providers = append(providers, ox)
		log.Info("threat-intel: otx provider enabled")
	}
	if gn := threatintel.NewGreyNoise(os.Getenv("GREYNOISE_API_KEY"), nil); gn != nil {
		providers = append(providers, gn)
		log.Info("threat-intel: greynoise provider enabled")
	}

	svc := threatintel.NewService(ttl, log, providers...)
	if svc.Providers() == 0 {
		log.Warn("threat-intel enabled but no scoring providers configured " +
			"(set THREATINTEL_BLOCKLIST / ABUSEIPDB_API_KEY / OTX_API_KEY); staying disabled")
		return nil, 0
	}
	log.Info("threat-intel enrichment enabled",
		"providers", svc.Providers(), "min_score", minScore, "cache_ttl", ttl.String())
	return svc, minScore
}

// loadBlocklist opens and parses an offline CIDR blocklist feed into a Blocklist
// provider. It returns two distinct shapes the caller must tell apart:
//   - fatal   (nil, err):  os.Open / ParseBlocklist failed — nothing usable.
//   - partial (bl,  err):  NewBlocklist skipped some invalid CIDRs but the valid
//     rules still loaded into a usable *Blocklist; err aggregates the bad lines.
//   - clean   (bl,  nil):  every rule loaded.
//
// The (bl, err) partial case is deliberately surfaced (not swallowed) so the
// caller can both USE the provider and log which lines were dropped.
func loadBlocklist(path string) (*threatintel.Blocklist, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	rules, err := threatintel.ParseBlocklist(f)
	if err != nil {
		return nil, err
	}
	return threatintel.NewBlocklist(rules)
}

// aiSelfTest sends one obviously-suspicious sample through the model and logs
// the verdict, so operators can verify connectivity at deploy time.
func aiSelfTest(ctx context.Context, a *ai.Analyzer, log *slog.Logger) {
	res, err := a.Analyze(ctx, ai.Finding{
		FilePath: "/tmp/selftest.php",
		Language: "php",
		Snippet:  `<?php @eval($_POST['cmd']); ?>`,
		RuleHits: []string{"php_eval_post"},
		Context:  "AI self-test sample",
	})
	if err != nil {
		log.Error("ai self-test failed", "err", err)
		return
	}
	log.Info("ai self-test ok",
		"malicious", res.Malicious, "attack_type", res.AttackType,
		"risk", res.RiskLevel, "confidence", res.Confidence, "summary", res.Summary)
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// envInt64Setting 保留显式错误供配置边界拒绝，避免把危险的运维拼写静默回落默认值。
func envInt64Setting(key string, def int64) int64 {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return def
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return -1
	}
	return parsed
}

// envBool parses a boolean feature flag from env. Accepts 1/true/yes/on (any
// case) as true, everything else falls back to def, so an unset or garbled flag
// keeps the safe default (auto-block stays off unless explicitly armed).
func envBool(key string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

// envDuration parses a Go duration (e.g. "90s", "2m") from env, falling back to
// def on empty/invalid/non-positive so a typo can never disable or invert the
// threshold (a zero/negative stale-after would mark every live host offline).
func envDuration(key string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

// envDurationSetting 用于必须失败关闭的基础设施配置；显式畸形值返回负数，
// 由 pipeline 的统一硬边界在任何 Redis I/O 前拒绝。
func envDurationSetting(key string, def time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return def
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return -1
	}
	return parsed
}

// firstNonEmpty returns the first non-empty string, used to accept either the
// generic AI_API_KEY or a provider-specific key (e.g. DEEPSEEK_API_KEY).
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
