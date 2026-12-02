// Command api serves the management REST API for the Vue dashboard. It exposes
// health plus, when a database is configured, the read-only resource endpoints
// (findings, servers, agents). When JWT_SECRET is set those resource endpoints
// are placed behind JWT auth + RBAC and a public login endpoint is mounted.
// 未设置 JWT_SECRET 时默认拒绝启动；只有显式 API_ALLOW_UNAUTHENTICATED_DEV=1 才
// 退化为不鉴权的开发直通（单机 bring-up / dev），防止一次误配把资源 API 整体开放。
package main

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sentineledr/center/internal/agentinstaller"
	"github.com/sentineledr/center/internal/alerting/alertconfig"
	"github.com/sentineledr/center/internal/analysis/ai"
	"github.com/sentineledr/center/internal/analysis/aiconfig"
	"github.com/sentineledr/center/internal/analysis/report"
	"github.com/sentineledr/center/internal/api"
	"github.com/sentineledr/center/internal/auth"
	"github.com/sentineledr/center/internal/mfarewrap"
	"github.com/sentineledr/center/internal/reportpdf"
	"github.com/sentineledr/center/internal/storage"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx)
	stop()
	os.Exit(code)
}

func run(ctx context.Context) int {
	if ctx == nil {
		return 1
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	addr := envOr("API_ADDR", ":8080")

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// The resource endpoints need the store; without DATABASE_URL the API serves
	// health only (bring-up). A configured-but-unreachable DB is fatal.
	dbURL := os.Getenv("DATABASE_URL")
	if strings.TrimSpace(dbURL) == "" {
		log.Warn("DATABASE_URL not set; resource API disabled (health only)")
		return serveExitCode(ctx, addr, mux, log)
	}

	dbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	st, err := storage.New(dbCtx, dbURL, log, storage.PostgresDialConfig{
		AllowPlaintext: os.Getenv("POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	cancel()
	if err != nil {
		log.Error("postgres init failed", "err", err)
		return 1
	}
	defer st.Close()

	// 从 active 与可选 previous JWT 密钥构造签发器。任一已设置配置无效都必须启动失败，
	// 不能静默降级认证强度。active 未设置时默认拒绝启动（D-01）：只有运维显式声明
	// API_ALLOW_UNAUTHENTICATED_DEV=1 才保留开发直通；该开关在 JWT 模式下不被读取。
	issuer, err := buildIssuer(log)
	if err != nil {
		log.Error("JWT signing keyring rejected")
		return 1
	}
	if issuer == nil {
		allowed, valid := unauthenticatedDevAllowed()
		if !valid {
			log.Error("API_ALLOW_UNAUTHENTICATED_DEV rejected")
			return 1
		}
		if !allowed {
			log.Error(missingJWTSecretMessage)
			return 1
		}
	}
	var mfaService *auth.MFAService
	var mfaRewrapLoop *mfarewrap.Loop
	var mfaRotationHandler *api.MFAKeyRotationHandler
	var refreshHandler *api.RefreshHandler
	if issuer != nil {
		mfaService, err = auth.NewMFAService(os.Getenv("MFA_MASTER_KEY"),
			os.Getenv("MFA_PREVIOUS_MASTER_KEY"))
		if err != nil {
			log.Error("MFA encryption configuration rejected")
			return 1
		}
		mfaCtx, stopMFA := context.WithTimeout(ctx, 10*time.Second)
		err = preflightMFAKeyIdentity(mfaCtx, st, mfaService)
		stopMFA()
		if err != nil {
			log.Error("MFA key identity preflight failed")
			return 1
		}
		activeIdentity, activeErr := mfaService.KeyIdentity()
		previousIdentity, previousErr := mfaService.PreviousKeyIdentity()
		rewrapEnabled, enabledOK := parseOptionalStrictBoolean(os.Getenv("MFA_TOTP_REWRAP_ENABLED"))
		if activeErr != nil || previousErr != nil || !enabledOK ||
			(rewrapEnabled && len(previousIdentity) == 0) {
			log.Error("MFA TOTP rewrap configuration rejected")
			return 1
		}
		mfaRotationHandler, err = api.NewMFAKeyRotationHandler(st, activeIdentity,
			previousIdentity, rewrapEnabled, log)
		if err != nil {
			log.Error("MFA key rotation status configuration rejected")
			return 1
		}
		if rewrapEnabled {
			mfaRewrapLoop, err = mfarewrap.New(st, mfaService, activeIdentity,
				previousIdentity, mfarewrap.DefaultInterval, log)
			if err != nil {
				log.Error("MFA TOTP rewrap loop configuration rejected")
				return 1
			}
		}
		refreshService, refreshErr := auth.NewRefreshService(os.Getenv("REFRESH_MASTER_KEY"),
			os.Getenv("REFRESH_PREVIOUS_MASTER_KEY"))
		cookieSecure, secureOK := parseStrictBoolean(os.Getenv("AUTH_REFRESH_COOKIE_SECURE"))
		if refreshErr != nil || !secureOK {
			log.Error("refresh session configuration rejected")
			return 1
		}
		refreshCtx, stopRefresh := context.WithTimeout(ctx, 10*time.Second)
		err = preflightRefreshKeyIdentity(refreshCtx, st, refreshService)
		stopRefresh()
		if err != nil {
			log.Error("refresh key identity preflight failed")
			return 1
		}
		refreshHandler, err = api.NewRefreshHandler(st, issuer, refreshService, api.RefreshHTTPConfig{
			PublicOrigin: strings.TrimSpace(os.Getenv("AUTH_PUBLIC_ORIGIN")),
			CookieSecure: cookieSecure,
		}, log)
		if err != nil {
			log.Error("refresh HTTP configuration rejected")
			return 1
		}
	}
	aiSettings, err := aiconfig.New(st, aiConfigFromEnv(), os.Getenv("AI_SETTINGS_MASTER_KEY"))
	if err != nil {
		log.Error("AI settings encryption configuration rejected")
		return 1
	}
	alertCredentials, err := alertconfig.New(st, os.Getenv("ALERT_CREDENTIALS_MASTER_KEY"), nil)
	if err != nil {
		log.Error("alert credential encryption configuration rejected")
		return 1
	}

	findings := api.NewFindingsHandler(st, log).
		WithWorkloadReader(st).
		WithStatusWriter(st).
		WithBatchStatusWriter(st).
		WithBatchAssignmentWriter(st).
		WithStatusHistoryReader(st).
		WithAssignmentHistoryReader(st).
		WithAssignmentStore(st).
		WithCommentStore(st)
	servers := api.NewServersHandler(st, log)
	sites := api.NewSitesHandler(st, log)
	events := api.NewEventsHandler(st, log)
	agentLifecycle := api.NewAgentLifecycleHandler(st, log)
	chains := api.NewChainsHandler(st, log)
	vulnerabilities := buildVulnerabilitiesHandler(st, log)

	// M3.3 report endpoints. Requires the report surface on the store; a store
	// without it (never *Postgres in practice) leaves reports nil and the routes
	// are skipped rather than panicking.
	var reports *api.ReportsHandler
	if gen := buildReportGenerator(st, aiSettings, log); gen != nil {
		var pdfRenderer reportpdf.Renderer
		if socketPath := strings.TrimSpace(os.Getenv("REPORT_PDF_SOCKET")); socketPath != "" {
			client, clientErr := reportpdf.NewUnixClient(socketPath)
			if clientErr != nil {
				log.Error("pdf renderer configuration rejected")
				return 1
			}
			pdfRenderer = client
		}
		reports = api.NewReportsHandler(gen, log, pdfRenderer)
	}

	// M3.8 session recording replay endpoints (read-only). The capture (agent-side
	// privileged tracing) and ingestion of recordings are a separate milestone and
	// are deliberately not wired here — this is purely the playback read side over
	// recordings already in the table.
	recordings := buildRecordingsHandler(st, log)

	// M2.8 threat-intel query endpoint (read-only). Serves the persisted IP
	// reputation the worker's enrichment path writes through; it never queries an
	// external intel source or writes. Requires the store's threat-intel read
	// surface (a *Postgres always has it); otherwise the route is skipped.
	threatintel := buildThreatIntelHandler(st, log)

	// M2.6 manual block/unblock command endpoint (write). Enqueues block_ip/
	// unblock_ip into the per-agent command queue for the target agent to drain on
	// its next heartbeat. Requires the store's command surface (a *Postgres always
	// has it); otherwise the route is skipped. Unlike every other resource route
	// this MUTATES a host firewall, so in auth mode it is guarded at analyst (not
	// the viewer blanket guard) — see the protected wiring below.
	commands := buildCommandsHandler(st, log)
	var agentUpgrades *api.AgentUpgradesHandler
	var maintenanceUpgrades *api.MaintenanceUpgradesHandler
	var agentConfigs *api.AgentConfigsHandler
	var agentInstallers *api.AgentInstallersHandler
	if issuer != nil {
		releaseDirectory := envOr("AGENT_RELEASE_DIR", "/releases")
		releasePublicKey := envOr("AGENT_RELEASE_PUBLIC_KEY", "/release-key/release-signing.pub")
		releaseVerifier, verifyErr := api.NewAgentReleaseVerifier(releaseDirectory, releasePublicKey)
		if verifyErr != nil {
			log.Error("Agent release verification configuration rejected")
			return 1
		}
		agentUpgrades = api.NewAgentUpgradesHandler(st, log).WithReleaseVerifier(releaseVerifier)
		maintenanceVerifier, maintenanceVerifyErr := api.NewMaintenanceReleaseVerifier(
			releaseDirectory, releasePublicKey)
		if maintenanceVerifyErr != nil {
			log.Error("Agent maintenance release verification configuration rejected")
			return 1
		}
		maintenanceUpgrades = api.NewMaintenanceUpgradesHandler(st, log).
			WithReleaseVerifier(maintenanceVerifier)
		configVerifier, configVerifyErr := api.NewAgentConfigVerifier(
			envOr("AGENT_CONFIG_DIR", "/configs"),
			envOr("AGENT_CONFIG_PUBLIC_KEY", "/config-key/config-signing.pub"),
		)
		if configVerifyErr != nil {
			log.Error("Agent config verification configuration rejected")
			return 1
		}
		agentConfigs = api.NewAgentConfigsHandler(st, log).WithVerifier(configVerifier)
		installerEndpoint := strings.TrimSpace(os.Getenv("AGENT_INSTALLER_ENDPOINT"))
		if installerEndpoint != "" {
			installerClient, installerErr := agentinstaller.NewUnixClient(
				envOr("AGENT_INSTALLER_SOCKET", "/run/sentineledr-installer/renderer.sock"))
			if installerErr != nil {
				log.Error("Agent installer renderer configuration rejected")
				return 1
			}
			agentInstallers, installerErr = api.NewAgentInstallersHandler(st, installerClient,
				installerEndpoint, log)
			if installerErr != nil {
				log.Error("Agent installer endpoint configuration rejected")
				return 1
			}
		} else {
			log.Warn("AGENT_INSTALLER_ENDPOINT not set; Web installer issuance disabled")
		}
	}

	// 租户级告警路由策略对 viewer 可读；策略和加密凭据写入仅允许 admin/owner。
	alertChannels := api.NewAlertChannelsHandler(st, log).WithCredentials(alertCredentials)
	securityRules := api.NewSecurityRulesHandler(st, log)
	notifications := buildNotificationsHandler(st, log)
	accountManagement := api.NewAccountManagementHandler(st, log)
	auditActivities := api.NewAuditActivityHandler(st, log)
	hostResponses := api.NewHostResponsesHandler(st, log)

	if issuer == nil {
		// Dev / bring-up: mount resources open.
		findings.Register(mux)
		servers.Register(mux)
		sites.Register(mux)
		events.Register(mux)
		chains.Register(mux)
		if vulnerabilities != nil {
			vulnerabilities.Register(mux)
		}
		if reports != nil {
			reports.Register(mux)
		}
		if recordings != nil {
			recordings.Register(mux)
		}
		if threatintel != nil {
			threatintel.Register(mux)
		}
		if commands != nil {
			commands.Register(mux)
			// 开发模式无守卫:命令历史 GET 与写 POST 一并开放(RegisterRead 在 reader 为 nil 时 no-op)。
			commands.RegisterRead(mux)
		}
		alertChannels.RegisterRead(mux)
		alertChannels.RegisterWrite(mux)
		securityRules.RegisterRead(mux)
		securityRules.RegisterWrite(mux)
		log.Warn("JWT_SECRET not set; resource API is UNAUTHENTICATED (dev mode)",
			"routes", "GET /api/v1/{findings,findings/{id},servers,servers/{id},agents,sites,sites/{id},events,events/{id},events/{id}/{ssh,process,network,fim,honeypot,webshell,weblog,persistence,ssh-residency,cms-core,cms-db-audit,wordpress-integrity,eyoucms-integrity,security-baseline,site-isolation,privilege-surface,inventory-snapshot},chains,chains/{id},vulnerabilities,reports,reports/{id},reports/{id}/raw,reports/{id}/pdf,recordings,recordings/{id},recordings/{id}/replay,threat-intel/{ip},commands,alert-channels,alert-deliveries,rules} POST /api/v1/{reports,commands,rules} PUT /api/v1/{alert-channels/{kind},rules/{id}}")
		return serveExitCode(ctx, addr, mux, log)
	}

	// Public: login issues tokens (registered on the outer mux so its specific
	// pattern wins over the /api/v1/ guard below).
	refreshHandler.Register(mux)
	api.NewLoginHandler(st, issuer, log).WithMFA(st, mfaService).WithLoginHistory(st).
		WithSessions(st).WithRefresh(refreshHandler).Register(mux)

	// Protected sub-mux: every resource route requires a valid token whose role
	// is at least viewer. Go 1.22 mux precedence routes the more-specific login
	// pattern to the outer mux, so it bypasses the guard.
	protected := http.NewServeMux()
	sessionAuth := auth.SessionMiddleware(issuer, st)
	// 当前账户改密是临时口令会话唯一可达的受保护动作；资料读取仍要求完整会话。
	accountMux := http.NewServeMux()
	api.NewAccountHandler(st, log).WithMFA(st, mfaService).WithLoginHistory(st).WithSessions(st).Register(accountMux)
	mux.Handle("PUT /api/v1/account/password", sessionAuth(accountMux))
	accountFullGuard := sessionAuth(auth.RequireFullSession(
		auth.RequireRole(string(auth.RoleViewer))(accountMux)))
	mux.Handle("POST /api/v1/account/sessions/revoke", accountFullGuard)
	mux.Handle("GET /api/v1/account", accountFullGuard)
	mux.Handle("GET /api/v1/account/login-history", accountFullGuard)
	mux.Handle("GET /api/v1/account/sessions", accountFullGuard)
	mux.Handle("PUT /api/v1/account/sessions/current/name", accountFullGuard)
	mux.Handle("POST /api/v1/account/sessions/revoke-others", accountFullGuard)
	mux.Handle("DELETE /api/v1/account/sessions/{id}", accountFullGuard)
	mux.Handle("POST /api/v1/account/mfa/totp/setup", accountFullGuard)
	mux.Handle("DELETE /api/v1/account/mfa/totp/setup", accountFullGuard)
	mux.Handle("POST /api/v1/account/mfa/totp/confirm", accountFullGuard)
	mux.Handle("POST /api/v1/account/mfa/recovery-codes/regenerate", accountFullGuard)
	mux.Handle("POST /api/v1/account/mfa/disable", accountFullGuard)
	if notifications != nil {
		notifications.Register(protected)
	}
	findings.Register(protected)
	findings.RegisterWorkload(protected)
	findings.RegisterHistory(protected)
	findings.RegisterAssignmentRead(protected)
	findings.RegisterCommentRead(protected)
	servers.Register(protected)
	sites.Register(protected)
	events.Register(protected)
	chains.Register(protected)
	if vulnerabilities != nil {
		vulnerabilities.Register(protected)
	}
	if reports != nil {
		reports.RegisterRead(protected)
	}
	if recordings != nil {
		recordings.Register(protected)
	}
	if threatintel != nil {
		threatintel.Register(protected)
	}
	// 命令历史列表(GET)是 viewer 可读的只读端点,挂在 viewer 守卫的 protected 子 mux 上。
	// 写端点 POST /api/v1/commands 因是更具体的方法+路径模式(见下),仍被路由到 analyst 门禁,
	// GET 则回落到本 viewer 守卫。reader 为 nil 时 RegisterRead no-op。
	if commands != nil {
		commands.RegisterRead(protected)
	}

	// Finding 人工处置会修改事实状态并追加同事务审计，只允许 analyst 及以上。
	// 它不挂入无 JWT 的开发模式，也不与只读列表共享 viewer 门禁。
	findingsWriteMux := http.NewServeMux()
	findings.RegisterWrite(findingsWriteMux)
	findings.RegisterBatchWrite(findingsWriteMux)
	findings.RegisterAssignmentWrite(findingsWriteMux)
	findings.RegisterCommentWrite(findingsWriteMux)
	mux.Handle("PATCH /api/v1/findings/{id}/status",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAnalyst))(findingsWriteMux))))
	mux.Handle("PATCH /api/v1/findings/status/batch",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAnalyst))(findingsWriteMux))))
	mux.Handle("GET /api/v1/findings/assignees",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAnalyst))(findingsWriteMux))))
	mux.Handle("PATCH /api/v1/findings/{id}/assignment",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAnalyst))(findingsWriteMux))))
	mux.Handle("PATCH /api/v1/findings/assignment/batch",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAnalyst))(findingsWriteMux))))
	mux.Handle("POST /api/v1/findings/{id}/comments",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAnalyst))(findingsWriteMux))))
	alertChannels.RegisterRead(protected)
	securityRules.RegisterRead(protected)
	guard := func(h http.Handler) http.Handler {
		return sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleViewer))(h)))
	}
	mux.Handle("/api/v1/", guard(protected))

	// 手工报告生成会扫描窗口、调用 AI 并持久化，不属于 viewer 只读面。具体 POST
	// 模式优先于上面的 /api/v1/ viewer fallback，服务端授权才是最终边界。
	if reports != nil {
		reportsWriteMux := http.NewServeMux()
		reports.RegisterWrite(reportsWriteMux)
		registerAnalystReportWrite(mux, sessionAuth, reportsWriteMux)
	}

	// The manual command endpoint is a firewall-mutating WRITE, so it is NOT placed
	// on the viewer-gated `protected` mux above. It gets its own analyst gate; its
	// method+path pattern is more specific than "/api/v1/", so Go 1.22 mux precedence
	// routes POST /api/v1/commands here rather than through the viewer guard.
	if commands != nil {
		commandsMux := http.NewServeMux()
		commands.Register(commandsMux)
		mux.Handle("POST /api/v1/commands",
			sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAnalyst))(commandsMux))))
	}

	// 告警策略会改变租户的外部通知行为，写入必须达到 admin；读取仍走上面的 viewer
	// 门禁。具体 PUT 模式比 /api/v1/ 更精确，因此不会落入 viewer 子 mux。
	alertChannelsWriteMux := http.NewServeMux()
	alertChannels.RegisterWrite(alertChannelsWriteMux)
	alertChannels.RegisterTest(alertChannelsWriteMux)
	alertChannels.RegisterCredentials(alertChannelsWriteMux)
	alertChannels.RegisterRetry(alertChannelsWriteMux)
	mux.Handle("PUT /api/v1/alert-channels/{kind}",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(alertChannelsWriteMux))))
	mux.Handle("POST /api/v1/alert-channels/{kind}/test",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(alertChannelsWriteMux))))
	mux.Handle("GET /api/v1/alert-channels/{kind}/test/{request_id}",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(alertChannelsWriteMux))))
	mux.Handle("GET /api/v1/alert-channels/{kind}/credentials",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(alertChannelsWriteMux))))
	mux.Handle("PUT /api/v1/alert-channels/{kind}/credentials",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(alertChannelsWriteMux))))
	mux.Handle("POST /api/v1/alert-deliveries/{id}/retry",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(alertChannelsWriteMux))))
	mux.Handle("GET /api/v1/alert-delivery-retries/{request_id}",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(alertChannelsWriteMux))))

	// 租户增量规则会改变 finding 生成与抬升行为，创建和更新均要求 admin。规则只能
	// 增强检测，不含放行/降级动作；读端点仍由 viewer 门禁提供。
	securityRulesWriteMux := http.NewServeMux()
	securityRules.RegisterWrite(securityRulesWriteMux)
	securityRulesWriteGuard := sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(securityRulesWriteMux)))
	mux.Handle("POST /api/v1/rules", securityRulesWriteGuard)
	mux.Handle("PUT /api/v1/rules/{id}", securityRulesWriteGuard)

	// AI Provider 设置包含写入密钥的能力，只向 admin/owner 开放。响应永不包含密钥
	// 原文；API 与 Worker 从同一按组织配置源读取，更新后短缓存内生效。
	aiSettingsMux := http.NewServeMux()
	api.NewAISettingsHandler(aiSettings, log).Register(aiSettingsMux)
	mfaRotationHandler.Register(aiSettingsMux)
	aiSettingsGuard := sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(aiSettingsMux)))
	mux.Handle("GET /api/v1/settings/ai", aiSettingsGuard)
	mux.Handle("PUT /api/v1/settings/ai", aiSettingsGuard)
	mux.Handle("POST /api/v1/settings/ai/test", aiSettingsGuard)
	mux.Handle("GET /api/v1/settings/mfa-key-rotation", aiSettingsGuard)

	// 跨用户账户目录、纯创建与版本化角色/启停只允许当前 owner。Store 会再次证明
	// JWT actor 仍为同组织 active owner；本路由不在无 JWT 开发模式挂载，也不复用
	// 带外 UpsertUser。SessionMiddleware 保证权限变化后的旧令牌在 RBAC 前失效。
	accountsMux := http.NewServeMux()
	accountManagement.Register(accountsMux)
	accountsGuard := sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleOwner))(accountsMux)))
	mux.Handle("GET /api/v1/accounts", accountsGuard)
	mux.Handle("GET /api/v1/accounts/deleted", accountsGuard)
	mux.Handle("POST /api/v1/accounts", accountsGuard)
	mux.Handle("PATCH /api/v1/accounts/{id}", accountsGuard)
	mux.Handle("DELETE /api/v1/accounts/{id}", accountsGuard)
	mux.Handle("PUT /api/v1/accounts/{id}/password", accountsGuard)
	mux.Handle("PUT /api/v1/accounts/{id}/mfa/reset", accountsGuard)
	mux.Handle("PUT /api/v1/accounts/{id}/restore", accountsGuard)
	mux.Handle("POST /api/v1/accounts/{id}/sessions/revoke", accountsGuard)
	// 已提交管理活动包含跨用户与永久吊销身份，仅向 admin/owner 开放；原始
	// audit_logs detail/IP 不在 Store 能力中，也不在无 JWT 开发模式挂载。
	auditActivityMux := http.NewServeMux()
	auditActivities.Register(auditActivityMux)
	mux.Handle("GET /api/v1/audit-activities",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(auditActivityMux))))
	// 主机文件隔离/进程终止是不可逆高权限动作：候选读取、准备、批准和状态
	// 全部只在 JWT 模式挂载，并统一要求 full-session admin/owner。无鉴权开发模式
	// 不暴露这组路由，浏览器也不能提交路径、PID 或其它目标身份。
	hostResponseMux := http.NewServeMux()
	hostResponses.Register(hostResponseMux)
	hostResponseGuard := sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAdmin))(hostResponseMux)))
	mux.Handle("GET /api/v1/events/{id}/host-response-candidate", hostResponseGuard)
	mux.Handle("POST /api/v1/host-responses", hostResponseGuard)
	mux.Handle("GET /api/v1/host-responses/{id}", hostResponseGuard)
	mux.Handle("POST /api/v1/host-responses/{id}/approve", hostResponseGuard)
	mux.Handle("POST /api/v1/host-responses/{id}/restore", hostResponseGuard)
	// 永久吊销只改变 Agent tombstone，Store 会再次证明 actor 仍为同组织 active Owner。
	// 它不复用 viewer 资产路由，也不联动 Server、证书 CA/CRL 或 Redis cursor。
	agentLifecycleMux := http.NewServeMux()
	agentLifecycle.Register(agentLifecycleMux)
	agentLifecycleGuard := sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleOwner))(agentLifecycleMux)))
	mux.Handle("POST /api/v1/agents/{id}/revoke", agentLifecycleGuard)
	if agentUpgrades != nil {
		agentUpgradeMux := http.NewServeMux()
		agentUpgrades.Register(agentUpgradeMux)
		mux.Handle("POST /api/v1/agent-upgrades",
			sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleOwner))(agentUpgradeMux))))
		mux.Handle("GET /api/v1/agent-upgrades",
			sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleOwner))(agentUpgradeMux))))
		mux.Handle("POST /api/v1/agent-releases",
			sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleOwner))(agentUpgradeMux))))
		mux.Handle("GET /api/v1/agent-releases",
			sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleOwner))(agentUpgradeMux))))
	}
	if maintenanceUpgrades != nil {
		maintenanceUpgradeMux := http.NewServeMux()
		maintenanceUpgrades.Register(maintenanceUpgradeMux)
		maintenanceUpgradeGuard := sessionAuth(auth.RequireFullSession(
			auth.RequireRole(string(auth.RoleOwner))(maintenanceUpgradeMux)))
		mux.Handle("GET /api/v1/agent-maintenance-releases", maintenanceUpgradeGuard)
		mux.Handle("POST /api/v1/agent-maintenance-releases", maintenanceUpgradeGuard)
		mux.Handle("GET /api/v1/agent-maintenance-upgrades", maintenanceUpgradeGuard)
		mux.Handle("POST /api/v1/agent-maintenance-upgrades", maintenanceUpgradeGuard)
	}
	if agentConfigs != nil {
		agentConfigMux := http.NewServeMux()
		agentConfigs.Register(agentConfigMux)
		agentConfigGuard := sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleOwner))(agentConfigMux)))
		mux.Handle("GET /api/v1/agent-configs", agentConfigGuard)
		mux.Handle("POST /api/v1/agent-configs", agentConfigGuard)
		mux.Handle("GET /api/v1/agent-config-jobs", agentConfigGuard)
		mux.Handle("POST /api/v1/agent-config-jobs", agentConfigGuard)
	}
	if agentInstallers != nil {
		agentInstallerMux := http.NewServeMux()
		agentInstallers.Register(agentInstallerMux)
		agentInstallerGuard := sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleOwner))(agentInstallerMux)))
		mux.Handle("GET /api/v1/agent-installers", agentInstallerGuard)
		mux.Handle("POST /api/v1/agent-installers", agentInstallerGuard)
	}
	log.Info("resource API enabled (JWT auth + RBAC)",
		"login", "POST /api/v1/auth/login",
		"routes", "GET /api/v1/{account,account/login-history,notifications,notifications/unread-count,notifications/preferences,findings,findings/{id},findings/{id}/{history,assignment,assignment/history},servers,servers/{id},agents,agents/{id},sites,sites/{id},events,events/{id},events/{id}/{ssh,process,network,fim,honeypot,webshell,weblog,persistence,ssh-residency,cms-core,cms-db-audit,wordpress-integrity,eyoucms-integrity,security-baseline,site-isolation,privilege-surface,inventory-snapshot},chains,chains/{id},vulnerabilities,reports,reports/{id},reports/{id}/raw,reports/{id}/pdf,recordings,recordings/{id},recordings/{id}/replay,threat-intel/{ip},commands,alert-channels,alert-deliveries,rules,settings/ai,settings/mfa-key-rotation} PUT /api/v1/{account/password,account/sessions/current/name,notifications/read-through,notifications/preferences,notifications/{id}/read} POST /api/v1/account/{sessions/revoke,mfa/totp/setup,mfa/totp/confirm,mfa/disable} GET /api/v1/findings/assignees[analyst] PATCH /api/v1/findings/{id}/{status,assignment}[analyst] POST /api/v1/{reports,commands}[analyst] POST /api/v1/settings/ai/test[admin] POST /api/v1/rules[admin] PUT /api/v1/{alert-channels/{kind},rules/{id},settings/ai}[admin] GET /api/v1/{audit-activities,alert-delivery-retries/{request_id},events/{id}/host-response-candidate,host-responses/{id}}[admin] POST /api/v1/{alert-deliveries/{id}/retry,host-responses,host-responses/{id}/{approve,restore}}[admin] GET,POST /api/v1/accounts[owner] GET /api/v1/accounts/deleted[owner] PATCH,DELETE /api/v1/accounts/{id}[owner] PUT /api/v1/accounts/{id}/{password,mfa/reset,restore}[owner] POST /api/v1/accounts/{id}/sessions/revoke[owner] POST /api/v1/agents/{id}/revoke[owner] GET,POST /api/v1/{agent-installers,agent-releases,agent-upgrades,agent-maintenance-releases,agent-maintenance-upgrades,agent-configs,agent-config-jobs}[owner]")

	if mfaRewrapLoop == nil {
		return serveExitCode(ctx, addr, mux, log)
	}
	loopCtx, stopLoop := context.WithCancel(ctx)
	loopDone := make(chan struct{})
	go func() {
		mfaRewrapLoop.Run(loopCtx)
		close(loopDone)
	}()
	code := serveExitCode(ctx, addr, mux, log)
	stopLoop()
	<-loopDone
	return code
}

func registerAnalystReportWrite(mux *http.ServeMux, sessionAuth func(http.Handler) http.Handler, handler http.Handler) {
	mux.Handle("POST /api/v1/reports",
		sessionAuth(auth.RequireFullSession(auth.RequireRole(string(auth.RoleAnalyst))(handler))))
}

func buildNotificationsHandler(st storage.Store, log *slog.Logger) *api.NotificationsHandler {
	store, ok := st.(storage.NotificationStore)
	if !ok {
		log.Warn("站内通知 API 已禁用：存储缺少通知面")
		return nil
	}
	return api.NewNotificationsHandler(store, log)
}

// buildVulnerabilitiesHandler 在存储暴露漏洞只读面时启用 API。
func buildVulnerabilitiesHandler(st storage.Store, log *slog.Logger) *api.VulnerabilitiesHandler {
	reader, ok := st.(storage.VulnerabilityReader)
	if !ok {
		log.Warn("漏洞事实 API 已禁用：存储缺少只读面")
		return nil
	}
	log.Info("漏洞事实 API 已启用")
	return api.NewVulnerabilitiesHandler(reader, log)
}

// buildIssuer 从 JWT_SECRET active 与可选 JWT_PREVIOUS_SECRET 构造有界双钥签发器。
// active 未设置且 previous 也为空时返回 nil，由调用方按 API_ALLOW_UNAUTHENTICATED_DEV
// 决定拒绝启动或进入开发直通；previous 不允许独立存在。
const maxJWTTTLMinutes = uint64(math.MaxInt64 / int64(time.Minute))

// missingJWTSecretMessage 是缺少 JWT_SECRET 且未显式允许开发直通时的固定启动错误。
const missingJWTSecretMessage = "JWT_SECRET not set; refusing to start with an unauthenticated resource API " +
	"(set API_ALLOW_UNAUTHENTICATED_DEV=1 only for local dev bring-up)"

// unauthenticatedDevAllowed 严格解析开发直通开关：空或 "0" 为关闭，"1" 为开启；其余任何
// 值均视为无效配置并失败关闭，且不回显原值。只在 JWT_SECRET 未设置时调用。
func unauthenticatedDevAllowed() (allowed, valid bool) {
	return parseOptionalStrictBoolean(os.Getenv("API_ALLOW_UNAUTHENTICATED_DEV"))
}

func buildIssuer(log *slog.Logger) (*auth.Issuer, error) {
	secret := strings.TrimSpace(os.Getenv("JWT_SECRET"))
	previousSecret := strings.TrimSpace(os.Getenv("JWT_PREVIOUS_SECRET"))
	if secret == "" {
		if previousSecret != "" {
			return nil, errors.New("JWT previous secret requires active secret")
		}
		return nil, nil
	}
	ttl := 15 * time.Minute
	if raw := strings.TrimSpace(os.Getenv("JWT_TTL_MINUTES")); raw != "" {
		if parsed, ok := parseJWTTTL(raw); ok {
			ttl = parsed
		} else {
			log.Warn("invalid JWT_TTL_MINUTES; using default", "default", "15m")
		}
	}
	var previous [][]byte
	if previousSecret != "" {
		previous = append(previous, []byte(previousSecret))
	}
	iss, err := auth.NewIssuer([]byte(secret), ttl,
		envOr("JWT_ISSUER", "sentineledr-center"), previous...)
	if err != nil {
		return nil, err
	}
	return iss, nil
}

func parseJWTTTL(raw string) (time.Duration, bool) {
	if raw == "" || len(raw) > 9 {
		return 0, false
	}
	minutes, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || minutes == 0 || minutes > maxJWTTTLMinutes {
		return 0, false
	}
	return time.Duration(minutes) * time.Minute, true
}

func parseStrictBoolean(raw string) (bool, bool) {
	switch strings.TrimSpace(raw) {
	case "0":
		return false, true
	case "1":
		return true, true
	default:
		return false, false
	}
}

func parseOptionalStrictBoolean(raw string) (bool, bool) {
	if strings.TrimSpace(raw) == "" {
		return false, true
	}
	return parseStrictBoolean(raw)
}

// buildReportGenerator constructs the M3.3 report generator when the store
// exposes the report surface. A *Postgres always does; a store that does not
// yields nil and the caller skips the report routes (honest wiring instead of a
// panic). The AI provider is optional — a nil/failed provider makes narratives
// deterministic, so the report API works with AI switched off.
func buildReportGenerator(st storage.Store, resolver ai.ProviderResolver, log *slog.Logger) *report.Generator {
	rs, ok := st.(storage.ReportStore)
	if !ok {
		log.Warn("report API disabled (store lacks report surface)")
		return nil
	}
	provider, err := ai.NewProvider(aiConfigFromEnv())
	if err != nil {
		log.Warn("report ai provider init failed; using deterministic narrative")
		provider = nil
	}
	log.Info("report API enabled", "ai", provider != nil)
	return report.NewGenerator(rs, provider, log).WithProviderResolver(resolver)
}

// buildRecordingsHandler constructs the M3.8 read-only recording replay handler
// when the store exposes the recording read surface. A *Postgres always does; a
// store that does not yields nil and the caller skips the recording routes
// (honest wiring instead of a panic). Recording capture and ingestion are a
// separate milestone and are not wired by this binary — this handler only serves
// playback reads over recordings already in the table.
func buildRecordingsHandler(st storage.Store, log *slog.Logger) *api.RecordingsHandler {
	rr, ok := st.(storage.RecordingReader)
	if !ok {
		log.Warn("recording API disabled (store lacks recording surface)")
		return nil
	}
	log.Info("recording replay API enabled")
	return api.NewRecordingsHandler(rr, log)
}

// buildThreatIntelHandler constructs the M2.8 read-only threat-intel query
// handler when the store exposes the threat-intel read surface. A *Postgres
// always does; a store that does not yields nil and the caller skips the route
// (honest wiring instead of a panic). This endpoint only replays reputation the
// worker's enrichment path has persisted — it never queries an external intel
// source and never writes.
func buildThreatIntelHandler(st storage.Store, log *slog.Logger) *api.ThreatIntelHandler {
	tr, ok := st.(storage.ThreatIntelReader)
	if !ok {
		log.Warn("threat-intel API disabled (store lacks threat-intel surface)")
		return nil
	}
	log.Info("threat-intel query API enabled")
	return api.NewThreatIntelHandler(tr, log)
}

// buildCommandsHandler constructs the M2.6 manual block/unblock command handler
// when the store exposes the per-agent command queue surface. A *Postgres always
// does; a store that does not yields nil and the caller skips the route (honest
// wiring instead of a panic). This is the only WRITE endpoint that dispatches a
// firewall action — center-side it validates the IP and refuses reserved/non-
// routable targets for block_ip (mirroring the auto-responder), and the target
// agent independently re-checks its whitelist before executing.
func buildCommandsHandler(st storage.Store, log *slog.Logger) *api.CommandsHandler {
	cs, ok := st.(storage.CommandStore)
	if !ok {
		log.Warn("command API disabled (store lacks command surface)")
		return nil
	}
	// 命令历史只读接口是独立的可选类型断言(与 RecordingReader/ThreatIntelReader 同套路):
	// 断言失败 => cr 为 nil,RegisterRead 届时自动跳过 GET 路由,只保留写端点。
	cr, _ := st.(storage.CommandReader)
	log.Info("manual command API enabled", "history", cr != nil)
	return api.NewCommandsHandler(cs, log).WithReader(cr)
}

// aiConfigFromEnv assembles the AI provider config from environment, mirroring
// the worker so both binaries resolve provider/model/key identically. A blank
// AI_PROVIDER yields a config ai.NewProvider treats as disabled (nil provider),
// which the report narrator degrades to a deterministic narrative.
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

const (
	apiReadHeaderTimeout = 5 * time.Second
	apiReadTimeout       = 15 * time.Second
	apiWriteTimeout      = 90 * time.Second
	apiIdleTimeout       = 120 * time.Second
	apiShutdownTimeout   = 10 * time.Second
	apiMaxHeaderBytes    = 32 << 10
)

var (
	errAPIServerStopped  = errors.New("api: server stopped")
	errAPIServerShutdown = errors.New("api: server shutdown failed")
)

// apiHTTPServer 是运行边界所需的最小 net/http 服务面，测试可注入受控阻塞、
// error 或 panic，而无需监听真实生产端口。
type apiHTTPServer interface {
	ListenAndServe() error
	Shutdown(context.Context) error
	Close() error
}

// newAPIServer 固定管理 API 的传输资源预算。MaxBytesReader 只限制累计正文大小，
// ReadTimeout 另行限制慢速正文占用；WriteTimeout 为现有 60 秒 AI 报告预算留出余量。
func newAPIServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: apiReadHeaderTimeout,
		ReadTimeout:       apiReadTimeout,
		WriteTimeout:      apiWriteTimeout,
		IdleTimeout:       apiIdleTimeout,
		MaxHeaderBytes:    apiMaxHeaderBytes,
	}
}

func serveExitCode(ctx context.Context, addr string, handler http.Handler, log *slog.Logger) int {
	if log == nil {
		log = slog.Default()
	}
	log.Info("api listening", "addr", addr)
	if err := serveAPI(ctx, newAPIServer(addr, handler), apiShutdownTimeout, log); err != nil {
		log.Error("api server stopped")
		return 1
	}
	return 0
}

// serveAPI 在监听失败或 context 取消前阻塞。正常 SIGINT/SIGTERM 先给在途请求一个
// 独立、不可继承取消的关闭窗口；窗口耗尽后强制 Close。底层 error 与 panic 均只映射
// 为固定类别，绝不进入日志，也不在本 helper 内 os.Exit，从而让上层 defer 先执行。
func serveAPI(ctx context.Context, srv apiHTTPServer, shutdownTimeout time.Duration, log *slog.Logger) error {
	if ctx == nil || srv == nil || shutdownTimeout <= 0 {
		return errAPIServerStopped
	}
	if log == nil {
		log = slog.Default()
	}
	if ctx.Err() != nil {
		return nil
	}

	result := make(chan error, 1)
	go func() {
		result <- callAPIServer(func() error { return srv.ListenAndServe() })
	}()

	select {
	case <-result:
		// ListenAndServe 的正常生命周期只能由下方 context 取消路径收口；在此
		// 提前返回（包括异常实现返回 nil/ErrServerClosed）都表示服务意外停止。
		return errAPIServerStopped
	case <-ctx.Done():
		log.Info("api shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	shutdownErr := callAPIServer(func() error { return srv.Shutdown(shutdownCtx) })
	cancel()
	if shutdownErr != nil {
		log.Error("api graceful shutdown failed")
		_ = callAPIServer(srv.Close)
	}

	err := <-result
	if normalized := normalizeAPIServerResult(err); normalized != nil {
		return errAPIServerShutdown
	}
	if shutdownErr != nil {
		return errAPIServerShutdown
	}
	log.Info("api stopped")
	return nil
}

func callAPIServer(call func() error) (err error) {
	if call == nil {
		return errAPIServerStopped
	}
	defer func() {
		if recover() != nil {
			err = errAPIServerStopped
		}
	}()
	return call()
}

func normalizeAPIServerResult(err error) (normalized error) {
	defer func() {
		if recover() != nil {
			normalized = errAPIServerStopped
		}
	}()
	switch {
	case err == nil, errors.Is(err, http.ErrServerClosed):
		return nil
	default:
		return errAPIServerStopped
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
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
