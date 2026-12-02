// Command ingest is the center's agent-facing edge. It bootstraps (or loads) the
// agent CA, terminates mTLS, enrolls agents via one-time tokens and accepts
// batched event uploads. Accepted, deduplicated events are published to the
// Redis Stream `events:raw` (P1.6) when REDIS_URL is set; without it, ingest
// runs in bring-up mode and logs events via a LogSink.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sentineledr/center/internal/ingest"
	"github.com/sentineledr/center/internal/pipeline"
	"github.com/sentineledr/center/internal/pki"
	"github.com/sentineledr/center/internal/storage"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if !validRuntimeDependencies(os.Getenv("REDIS_URL"), os.Getenv("DATABASE_URL")) {
		log.Error("production ingest requires postgres authorization storage")
		os.Exit(1)
	}

	caCert := envOr("CA_CERT", "/certs/ca.crt")
	caKey := envOr("CA_KEY", "/certs/ca.key")
	addr := envOr("INGEST_ADDR", ":8443")

	ca, err := pki.LoadOrCreateCA(caCert, caKey)
	if err != nil {
		log.Error("ca init failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sink, closeSink := buildSink(ctx, log)
	defer closeSink()

	store, closeStore := buildStore(ctx, log)
	defer closeStore()

	rawTokens := splitEnv("ENROLL_TOKENS")
	targets, targetsOK := parseEnrollmentTargetsEnv(os.Getenv("ENROLL_TARGETS_JSON"))
	if !targetsOK {
		log.Error("enrollment target configuration rejected")
		os.Exit(1)
	}
	tokens, tokenMode := buildTokenStore(ctx, store, rawTokens, targets, log)
	configuredTokens := len(rawTokens) + len(targets)
	if configuredTokens == 0 {
		log.Warn("no new enrollment tokens configured; set ENROLL_TOKENS to seed enrollment access")
	}

	// Redis Producer 自身持久化 per-Agent cursor，并与 Stream XADD 在同一 Lua
	// 线性化点提交；仅 LogSink bring-up 路径需要进程内 tracker。
	var seqs ingest.SeqTracker
	if _, atomic := sink.(ingest.AtomicBatchAcceptor); !atomic {
		seqs = ingest.NewMemSeqTracker()
	}
	srv := ingest.NewServer(ca, tokens, seqs, sink, store, log, ingest.Config{
		ServerName: envOr("INGEST_SERVER_NAME", "sentineledr-ingest"),
		ServerDNS:  splitEnv("INGEST_SERVER_DNS"),
		ServerIPs:  parseIPs(splitEnv("INGEST_SERVER_IPS")),
		CertTTL:    envDuration("AGENT_CERT_TTL", 90*24*time.Hour),
	})

	// M2.6 命令通道:心跳响应携带 center→agent 的待执行命令(block_ip/unblock_ip),
	// 并消费 agent 回传的执行结果 ack。命令队列落在 Postgres,故仅在已接库时启用;
	// bring-up(nil store)下类型断言失败,心跳退回纯存活确认,不下发任何命令。
	commandChannel := false
	if store != nil {
		if cmds, ok := store.(storage.CommandStore); ok {
			srv = srv.WithCommands(cmds)
			commandChannel = true
		}
	}
	log.Info("ingest command channel", "enabled", commandChannel)
	upgradeChannel := false
	if store != nil {
		if upgrades, ok := store.(storage.AgentUpgradeStore); ok {
			srv = srv.WithUpgrades(upgrades, envOr("AGENT_RELEASE_DIR", "/releases"))
			upgradeChannel = true
		}
	}
	log.Info("ingest signed upgrade channel", "enabled", upgradeChannel)
	maintenanceUpgradeChannel := false
	if store != nil {
		if maintenance, ok := store.(storage.MaintenanceUpgradeStore); ok {
			srv = srv.WithMaintenanceUpgrades(maintenance, envOr("AGENT_RELEASE_DIR", "/releases"))
			maintenanceUpgradeChannel = true
		}
	}
	log.Info("ingest signed maintenance upgrade channel", "enabled", maintenanceUpgradeChannel)
	configChannel := false
	if store != nil {
		if configs, ok := store.(storage.AgentConfigStore); ok {
			srv = srv.WithConfigs(configs, envOr("AGENT_CONFIG_DIR", "/configs"))
			configChannel = true
		}
	}
	log.Info("ingest signed config channel", "enabled", configChannel)
	hostResponseChannel := false
	if os.Getenv("HOST_RESPONSE_CHANNEL_ENABLED") == "1" {
		delivery, ok := store.(ingest.HostResponseDeliveryStore)
		if !ok {
			log.Error("host response channel requires postgres delivery storage")
			os.Exit(1)
		}
		srv = srv.WithHostResponses(delivery)
		hostResponseChannel = true
	}
	log.Info("ingest host response channel", "enabled", hostResponseChannel)

	tlsCfg, err := srv.TLSConfig()
	if err != nil {
		log.Error("server tls init failed", "err", err)
		os.Exit(1)
	}

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Info("ingest listening (mTLS)", "addr", addr, "ca", caCert,
			"token_store", tokenMode, "configured_tokens", configuredTokens)
		// Certs come from TLSConfig, so pass empty file args.
		if err := httpSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Error("ingest server stopped", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("ingest shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	log.Info("ingest stopped")
}

// validRuntimeDependencies 保证生产 Redis 接入绝不退化为无授权数据库的
// bring-up 模式。校验只判断配置是否存在，不解析或回显其中可能携带的凭据。
func validRuntimeDependencies(redisURL, databaseURL string) bool {
	return strings.TrimSpace(redisURL) == "" || strings.TrimSpace(databaseURL) != ""
}

// persistentEnrollmentTokens 是 *storage.Postgres 提供的窄接口。保持它不进入 storage.Store
// 联合接口,避免 API/Worker 等不消费注册令牌的调用方被迫依赖这组启动期能力。
type persistentEnrollmentTokens interface {
	SeedEnrollmentTokens(ctx context.Context, tokens []string) error
	SeedEnrollmentTargets(ctx context.Context, targets []storage.EnrollmentTargetSeed) error
	ClaimEnrollmentToken(ctx context.Context, token, hostname, proposedAgentID, keyFingerprint string) (storage.EnrollmentGrant, bool, error)
}

type durableTokenStore struct{ persistentEnrollmentTokens }

func (s durableTokenStore) Claim(ctx context.Context, token, hostname, proposedAgentID, keyFingerprint string) (storage.EnrollmentGrant, bool, error) {
	return s.ClaimEnrollmentToken(ctx, token, hostname, proposedAgentID, keyFingerprint)
}

func buildTokenStore(ctx context.Context, store storage.Store, raw []string, targets []storage.EnrollmentTargetSeed, log *slog.Logger) (ingest.TokenStore, string) {
	if durable, ok := store.(persistentEnrollmentTokens); ok {
		if err := durable.SeedEnrollmentTokens(ctx, raw); err != nil {
			log.Error("enrollment token seed failed")
			os.Exit(1)
		}
		if err := durable.SeedEnrollmentTargets(ctx, targets); err != nil {
			log.Error("enrollment target seed failed")
			os.Exit(1)
		}
		log.Info("enrollment tokens: postgres", "configured", len(raw)+len(targets))
		return durableTokenStore{persistentEnrollmentTokens: durable}, "postgres"
	}
	if len(targets) != 0 {
		log.Error("host-bound enrollment requires postgres")
		os.Exit(1)
	}

	memory := ingest.NewMemTokenStore(raw)
	log.Warn("enrollment tokens: volatile memory; consumed tokens reset on ingest restart",
		"configured", memory.Len())
	return memory, "memory"
}

type enrollmentTargetEnvelope struct {
	Token        string `json:"token"`
	OrgID        string `json:"org_id"`
	Hostname     string `json:"hostname"`
	Architecture string `json:"architecture"`
	ExpiresAt    string `json:"expires_at"`
}

func parseEnrollmentTargetsEnv(raw string) ([]storage.EnrollmentTargetSeed, bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, true
	}
	if len(raw) > 64<<10 {
		return nil, false
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var envelope []enrollmentTargetEnvelope
	if err := decoder.Decode(&envelope); err != nil || len(envelope) == 0 || len(envelope) > 64 {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, false
	}
	targets := make([]storage.EnrollmentTargetSeed, 0, len(envelope))
	for _, item := range envelope {
		expiresAt, err := time.Parse(time.RFC3339, item.ExpiresAt)
		if err != nil {
			return nil, false
		}
		targets = append(targets, storage.EnrollmentTargetSeed{
			Token: item.Token, OrgID: item.OrgID, Hostname: item.Hostname,
			Architecture: item.Architecture, ExpiresAt: expiresAt,
		})
	}
	return targets, true
}

// buildSink selects where accepted events go. With REDIS_URL set, it is the
// Redis Stream producer (the real pipeline); a connection failure is fatal
// because the operator explicitly asked for redis and silently degrading to logs
// would drop events. Without REDIS_URL, it is a LogSink for local bring-up.
// The returned closer releases any owned connection on shutdown.
func buildSink(ctx context.Context, log *slog.Logger) (ingest.Sink, func()) {
	redisURL := strings.TrimSpace(os.Getenv("REDIS_URL"))
	if redisURL == "" {
		log.Warn("REDIS_URL not set; events will be logged only (bring-up mode, not for production)")
		return ingest.LogSink{Log: log}, func() {}
	}
	stream := envOr("EVENTS_STREAM", pipeline.DefaultStream)
	auth, err := pipeline.NewEnvelopeAuth(os.Getenv("EVENTS_HMAC_ACTIVE_KID"), os.Getenv("EVENTS_HMAC_KEYS"))
	if err != nil {
		log.Error("event envelope authentication configuration invalid")
		os.Exit(1)
	}
	prod, err := pipeline.NewProducerFromURL(ctx, redisURL, stream, auth, pipeline.RedisDialConfig{
		AllowPlaintext: os.Getenv("REDIS_ALLOW_PLAINTEXT") == "1",
	})
	if err != nil {
		log.Error("redis producer init failed")
		os.Exit(1)
	}
	log.Info("event sink: redis stream", "stream", prod.Stream())
	return prod, func() { _ = prod.Close() }
}

// buildStore 从 DATABASE_URL 打开 enroll 持久层；未配置时仅支持 transport bring-up。
// 该模式不创建 PostgreSQL 资产，Worker 也不得从 Redis Stream 内容推断建档。
func buildStore(ctx context.Context, log *slog.Logger) (storage.Store, func()) {
	dbURL := os.Getenv("DATABASE_URL")
	if strings.TrimSpace(dbURL) == "" {
		log.Warn("DATABASE_URL not set; enroll-time provisioning disabled (bring-up mode)")
		return nil, func() {}
	}
	st, err := storage.New(ctx, dbURL, log, storage.PostgresDialConfig{
		AllowPlaintext: os.Getenv("POSTGRES_ALLOW_PLAINTEXT") == "1",
	})
	if err != nil {
		log.Error("postgres init failed", "err", err)
		os.Exit(1)
	}
	log.Info("provisioning: postgres")
	return st, func() { st.Close() }
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func splitEnv(k string) []string {
	v := strings.TrimSpace(os.Getenv(k))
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

func parseIPs(ss []string) []net.IP {
	out := make([]net.IP, 0, len(ss))
	for _, s := range ss {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

func envDuration(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}
