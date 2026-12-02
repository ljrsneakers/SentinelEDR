package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sentineledr/center/internal/model"
	"github.com/sentineledr/center/internal/pki"
	"github.com/sentineledr/center/internal/storage"
)

// maxCommandsPerBeat caps how many pending commands ride down on a single
// heartbeat response, bounding the response size; the rest drain on the next
// beat (~30s later). Generous relative to real per-agent command volume.
const (
	maxCommandsPerBeat       = storage.MaxPendingCommands
	batchMutationLockStripes = 256
)

var errInvalidRequest = errors.New("invalid request")

// AgentStore 是 ingest 的最小持久层：核对当前证书授权、注册时建档、心跳时刷新存活。
// 三者合为一个依赖，因为生产 *storage.Postgres 同时实现它们；nil 只允许无 Redis 的
// bring-up 模式。这里刻意不依赖完整 storage.Store，便于测试注入窄 fake。
type AgentStore interface {
	storage.Provisioner
	storage.AgentAuthenticator
	storage.HeartbeatWriter
}

// Config tunes the ingest server.
type Config struct {
	CertTTL      time.Duration // client cert lifetime issued at enroll
	MaxBatchByte int64         // request body cap for events:batch
	ServerName   string        // CN + SAN for the server cert
	ServerDNS    []string
	ServerIPs    []net.IP
}

func (c *Config) withDefaults() {
	if c.CertTTL <= 0 {
		c.CertTTL = 90 * 24 * time.Hour
	}
	if c.MaxBatchByte <= 0 || c.MaxBatchByte > maxBatchRequestBytes {
		c.MaxBatchByte = maxBatchRequestBytes
	}
	if c.ServerName == "" {
		c.ServerName = "sentineledr-ingest"
	}
}

// Server terminates mTLS and serves the enroll + event-batch endpoints.
type Server struct {
	ca            *pki.CA
	tokens        TokenStore
	seqs          SeqTracker
	sink          Sink
	store         AgentStore           // nil => provisioning + heartbeat persistence disabled (bring-up mode)
	cmds          storage.CommandStore // nil => M2.6 command channel disabled (heartbeats carry liveness only)
	upgrades      storage.AgentUpgradeStore
	maintenance   storage.MaintenanceUpgradeStore
	releaseDir    string
	configs       storage.AgentConfigStore
	configDir     string
	hostResponses HostResponseDeliveryStore
	log           *slog.Logger
	cfg           Config
	// 生产 Redis Sink 必须有 PostgreSQL 授权事实；即使上层装配遗漏启动校验，
	// 受保护路由也只会固定 503，绝不退化为只信任 CA 的宽松模式。
	authorizationRequired bool

	// 固定分片门把同一 Agent 的 Highest→Sink→Advance 收拢为单进程临界区，
	// 同时避免按身份维护无界锁表。不同 Agent 的哈希碰撞只降低并行度。
	batchMutationGates [batchMutationLockStripes]batchMutationGate
}

type batchMutationGate struct {
	once  sync.Once
	token chan struct{}
}

func (g *batchMutationGate) acquire(ctx context.Context) bool {
	g.once.Do(func() {
		g.token = make(chan struct{}, 1)
		g.token <- struct{}{}
	})
	select {
	case <-ctx.Done():
		return false
	case <-g.token:
		return true
	}
}

func (g *batchMutationGate) release() {
	g.token <- struct{}{}
}

// WithCommands enables the M2.6 center→agent command channel: pending commands
// (auto-block/unblock) ride down on heartbeat responses and the agent's acks ride
// up on heartbeat requests. A separate opt-in (not a NewServer parameter) so the
// core enroll/ingest wiring contract stays stable and the channel reads as the
// downstream concern it is. A nil store leaves it disabled — heartbeats behave
// exactly as before (liveness only). Returns the receiver for chaining.
func (s *Server) WithCommands(cmds storage.CommandStore) *Server {
	s.cmds = cmds
	return s
}

func (s *Server) WithUpgrades(upgrades storage.AgentUpgradeStore, releaseDir string) *Server {
	if upgrades == nil || !filepath.IsAbs(releaseDir) || filepath.Clean(releaseDir) != releaseDir {
		return s
	}
	s.upgrades = upgrades
	s.releaseDir = releaseDir
	return s
}

func (s *Server) WithMaintenanceUpgrades(maintenance storage.MaintenanceUpgradeStore, releaseDir string) *Server {
	if maintenance == nil || !filepath.IsAbs(releaseDir) || filepath.Clean(releaseDir) != releaseDir {
		return s
	}
	s.maintenance = maintenance
	s.releaseDir = releaseDir
	return s
}

func (s *Server) WithConfigs(configs storage.AgentConfigStore, configDir string) *Server {
	if configs == nil || !filepath.IsAbs(configDir) || filepath.Clean(configDir) != configDir {
		return s
	}
	s.configs = configs
	s.configDir = configDir
	return s
}

// HostResponseDeliveryStore is deliberately narrower than storage.HostResponseStore:
// ingest may claim and acknowledge an already-approved request, but can never
// prepare or approve one.
type HostResponseDeliveryStore interface {
	ClaimHostResponse(ctx context.Context, agentID string) (*storage.HostResponseJob, error)
	AckHostResponse(ctx context.Context, agentID string, ack storage.HostResponseAck) error
}

// WithHostResponses enables only the heartbeat half of the independently
// approved host-response state machine. Runtime assembly keeps it disabled by
// default until an operator explicitly opts in.
func (s *Server) WithHostResponses(store HostResponseDeliveryStore) *Server {
	if store != nil {
		s.hostResponses = store
	}
	return s
}

// NewServer 装配 ingest；nil store 表示仅用于 bring-up，不执行 enroll/heartbeat
// 持久化。Worker 不得从 Redis Stream 内容反向创建 Agent 资产。
func NewServer(ca *pki.CA, tokens TokenStore, seqs SeqTracker, sink Sink, store AgentStore, log *slog.Logger, cfg Config) *Server {
	cfg.withDefaults()
	if log == nil {
		log = slog.Default()
	}
	_, authorizationRequired := sink.(AtomicBatchAcceptor)
	return &Server{
		ca: ca, tokens: tokens, seqs: seqs, sink: sink, store: store, log: log, cfg: cfg,
		authorizationRequired: authorizationRequired,
	}
}

// TLSConfig returns the listener config: a CA-signed server cert plus optional
// client-cert verification. Client auth is VerifyClientCertIfGiven (not
// Require) because /enroll must work before the agent has a cert; per-route
// middleware enforces client-cert presence for everything else.
func (s *Server) TLSConfig() (*tls.Config, error) {
	srvCert, err := s.ca.IssueServerCert(s.cfg.ServerName, s.cfg.ServerDNS, s.cfg.ServerIPs, 0)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    s.ca.Pool(),
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/v1/enroll", s.handleEnroll)
	mux.HandleFunc("/api/v1/events:batch", s.requireClientCert(false, s.handleBatch))
	mux.HandleFunc("/api/v1/heartbeat", s.requireClientCert(true, s.handleHeartbeat))
	if s.upgrades != nil && s.releaseDir != "" {
		mux.HandleFunc("/api/v1/agent-releases/", s.requireClientCert(false, s.handleReleaseDownload))
	}
	if s.maintenance != nil && s.releaseDir != "" {
		mux.HandleFunc("/api/v1/agent-maintenance-releases/", s.requireClientCert(false, s.handleMaintenanceReleaseDownload))
	}
	if s.configs != nil && s.configDir != "" {
		mux.HandleFunc("/api/v1/agent-configs/", s.requireClientCert(false, s.handleConfigDownload))
	}
	return mux
}

// requireClientCert 不只要求 TLS 已验证证书，还在读取请求正文和触碰 Redis/命令队列前
// 核对当前 PostgreSQL 授权事实。heartbeat 可让 CA 已签发但建档暂缺的身份继续自愈；
// batch 对未知身份返回 503，让 Agent 保留本地事实直到 heartbeat 完成建档。
func (s *Server) requireClientCert(allowUnknown bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			writeErr(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		certificate := r.TLS.PeerCertificates[0]
		agentID := certificate.Subject.CommonName
		if agentID == "" {
			writeErr(w, http.StatusForbidden, "client certificate is not authorized")
			return
		}
		if s.store == nil && s.authorizationRequired {
			s.logMessage(slog.LevelError, "agent authorization storage unavailable", "agent", agentID)
			writeErr(w, http.StatusServiceUnavailable, "agent authorization temporarily unavailable")
			return
		}
		if s.store != nil {
			switch callAuthorizeAgent(r.Context(), s.store, agentID, certFingerprint(certificate)) {
			case agentAuthorized:
			case agentUnknown:
				if !allowUnknown {
					s.logMessage(slog.LevelWarn, "agent authorization pending", "agent", agentID)
					writeErr(w, http.StatusServiceUnavailable, "agent identity not ready")
					return
				}
			case agentDenied:
				s.logMessage(slog.LevelWarn, "agent authorization denied", "agent", agentID)
				writeErr(w, http.StatusForbidden, "client certificate is not authorized")
				return
			default:
				s.logMessage(slog.LevelError, "agent authorization unavailable", "agent", agentID)
				writeErr(w, http.StatusServiceUnavailable, "agent authorization temporarily unavailable")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req EnrollRequest
	if err := decodeJSON(w, r, maxEnrollRequestBytes, true, &req); err != nil {
		writeErr(w, http.StatusBadRequest, errInvalidRequest.Error())
		return
	}
	// 必须在消费一次性 token 前完成全部字段、主机身份和 CSR 公钥验证。
	canonicalHostname, hostnameOK := storage.NormalizeEnrollmentHostname(req.Hostname)
	if req.Hostname == "" {
		canonicalHostname, hostnameOK = "unknown", true
	}
	keyFingerprint, keyErr := pki.ClientCSRPublicKeyFingerprint([]byte(req.CSRPEM))
	if !validEnrollRequest(req) || !hostnameOK || keyErr != nil {
		writeErr(w, http.StatusBadRequest, errInvalidRequest.Error())
		return
	}
	proposedAgentID, err := newAgentID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "id generation failed")
		return
	}
	grant, claimed, completed := callTokenClaim(r.Context(), s.tokens, req.Token,
		canonicalHostname, proposedAgentID, keyFingerprint)
	if !completed {
		// 失败关闭且绝不记录请求携带的 token。数据库瞬时故障不得回退到宽松或重启
		// 可重置的内存状态。
		s.logMessage(slog.LevelError, "enroll token store unavailable", "hostname", req.Hostname, "remote", r.RemoteAddr)
		writeErr(w, http.StatusServiceUnavailable, "enrollment temporarily unavailable")
		return
	}
	if !claimed || !validUUIDText(grant.AgentID) ||
		(grant.OrgID != "" && !validUUIDText(grant.OrgID)) ||
		(grant.ServerID != "" && !validUUIDText(grant.ServerID)) {
		// Uniform message + log: don't reveal whether a token existed.
		s.logMessage(slog.LevelWarn, "enroll rejected", "hostname", req.Hostname, "remote", r.RemoteAddr)
		writeErr(w, http.StatusUnauthorized, "invalid or used enrollment token")
		return
	}
	issued, err := s.ca.IssueClientCert([]byte(req.CSRPEM), grant.AgentID, s.cfg.CertTTL)
	if err != nil {
		s.logMessage(slog.LevelError, "enroll: sign failed", "agent", grant.AgentID)
		writeErr(w, http.StatusBadRequest, "csr rejected")
		return
	}
	// 持久 token 模式必须先把证书指纹提交到同一冻结 Org/Server。若数据库抖动，
	// exact token+hostname+public-key retry 会取回同一 AgentID 并重新签发；不得回落默认租户。
	if s.store != nil {
		if completed := callProvisionAgent(r.Context(), s.store, storage.ProvisionInput{
			AgentID:     grant.AgentID,
			OrgID:       grant.OrgID,
			ServerID:    grant.ServerID,
			Hostname:    canonicalHostname,
			Version:     req.Version,
			Fingerprint: issued.Fingerprint,
		}); !completed {
			s.logMessage(slog.LevelWarn, "enroll: provision failed", "agent", grant.AgentID)
			writeErr(w, http.StatusServiceUnavailable, "enrollment temporarily unavailable")
			return
		}
	}

	s.logMessage(slog.LevelInfo, "agent enrolled",
		"agent", grant.AgentID, "hostname", canonicalHostname, "version", req.Version,
		"fpr", issued.Fingerprint, "not_after", issued.NotAfter)
	writeJSON(w, http.StatusOK, EnrollResponse{
		AgentID:     grant.AgentID,
		CertPEM:     string(issued.CertPEM),
		CACertPEM:   string(s.ca.CertPEM()),
		Fingerprint: issued.Fingerprint,
		NotAfter:    issued.NotAfter,
	})
}

func (s *Server) handleBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	agentID := r.TLS.PeerCertificates[0].Subject.CommonName
	if agentID == "" {
		writeErr(w, http.StatusForbidden, "client cert missing agent identity")
		return
	}
	var req BatchRequest
	// Not strict: a newer agent may add event fields; ignore unknowns.
	if err := decodeBatchJSON(w, r, s.cfg.MaxBatchByte, &req); err != nil {
		writeErr(w, http.StatusBadRequest, errInvalidRequest.Error())
		return
	}
	maxSeq, valid := validBatchEvents(req.Events)
	if !valid {
		writeErr(w, http.StatusBadRequest, errInvalidRequest.Error())
		return
	}

	response, completed := s.acceptBatch(r.Context(), agentID, req.Events, maxSeq)
	if !completed {
		writeErr(w, http.StatusServiceUnavailable, "ingest temporarily unavailable")
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) acceptBatch(ctx context.Context, agentID string, events []Event, maxSeq uint64) (BatchResponse, bool) {
	// 生产 Redis Sink 同时实现 AtomicBatchAcceptor，把跨副本共享的持久游标与
	// Stream 发布置于同一 Redis 脚本线性化点。该路径不读取/推进进程内 tracker，
	// 也不需要本机分片锁；多个 ingest 副本可安全竞争同一 Agent。
	if atomic, ok := s.sink.(AtomicBatchAcceptor); ok {
		response, completed := callAtomicBatchAccept(ctx, atomic, agentID, events, maxSeq)
		if !completed {
			s.logMessage(slog.LevelError, "atomic batch ingest failed", "agent", agentID)
		}
		return response, completed
	}

	gate := s.batchMutationGate(agentID)
	if !gate.acquire(ctx) {
		return BatchResponse{}, false
	}
	defer gate.release()

	// 幂等去重跳过不高于已接收游标的事实，网络中断后的整批重放因此为空操作。
	high, completed := callSeqHighest(s.seqs, agentID)
	if !completed {
		s.logMessage(slog.LevelError, "sequence tracker unavailable", "agent", agentID)
		return BatchResponse{}, false
	}
	fresh := make([]Event, 0, len(events))
	for _, e := range events {
		if e.Seq > high {
			fresh = append(fresh, e)
		}
	}

	if len(fresh) > 0 {
		if completed := callSinkIngest(ctx, s.sink, agentID, fresh); !completed {
			// Sink 未完整接收时不得推进游标，Agent 必须保留整批重试。
			s.logMessage(slog.LevelError, "sink ingest failed", "agent", agentID)
			return BatchResponse{}, false
		}
		if completed := callSeqAdvance(s.seqs, agentID, maxSeq); !completed {
			s.logMessage(slog.LevelError, "sequence tracker unavailable", "agent", agentID)
			return BatchResponse{}, false
		}
		high = maxSeq
	}

	return BatchResponse{
		AckedSeq: high,
		Accepted: len(fresh),
	}, true
}

func (s *Server) batchMutationGate(agentID string) *batchMutationGate {
	// FNV-1a 足以做非安全分片；身份仍由已验证的客户端证书决定。
	var hash uint32 = 2_166_136_261
	for i := 0; i < len(agentID); i++ {
		hash ^= uint32(agentID[i])
		hash *= 16_777_619
	}
	return &s.batchMutationGates[hash&(batchMutationLockStripes-1)]
}

// handleHeartbeat 记录 Agent 存活。路由边界已把证书 CN 与 DER 指纹核对到未吊销的
// Agent 及父 Server，所以仅持有另一张同 CA 证书不能冒充该资产。存储错误返回 503；
// 下一拍会自然重试。Agent 行缺失时，合法 CA 证书可按呈现指纹自愈建档并再补记心跳。
// 无 Redis 的 bring-up 模式允许 nil store，此时只确认而不落库。
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	agentID := r.TLS.PeerCertificates[0].Subject.CommonName
	if agentID == "" {
		writeErr(w, http.StatusForbidden, "client cert missing agent identity")
		return
	}
	var req HeartbeatRequest
	// 保留向前兼容的未知字段，但整个文档与 ACK 组件都必须有界。
	if err := decodeJSON(w, r, maxHeartbeatRequestBytes, false, &req); err != nil || !validHeartbeatRequest(req) {
		writeErr(w, http.StatusBadRequest, errInvalidRequest.Error())
		return
	}

	if s.store == nil {
		// Bring-up: no persistence layer. Acknowledge so the agent's loop is happy.
		writeJSON(w, http.StatusOK, HeartbeatResponse{OK: true})
		return
	}

	fingerprint := certFingerprint(r.TLS.PeerCertificates[0])
	missing, denied, completed := callUpdateHeartbeat(r.Context(), s.store, agentID, req.Version, fingerprint)
	if denied {
		s.logMessage(slog.LevelWarn, "heartbeat authorization denied", "agent", agentID)
		writeErr(w, http.StatusForbidden, "client certificate is not authorized")
		return
	}
	if missing && completed {
		// Self-heal: materialize the asset row, then re-stamp. ProvisionAgent sets
		// status=online but not last_heartbeat, so the follow-up UpdateHeartbeat is
		// what records the beat time. Fingerprint is recomputed from the presented
		// client cert (same SHA-256-of-DER hex the CA stored at enroll).
		if completed := callProvisionAgent(r.Context(), s.store, storage.ProvisionInput{
			AgentID:     agentID,
			Hostname:    req.Hostname,
			Version:     req.Version,
			Fingerprint: fingerprint,
		}); !completed {
			s.logMessage(slog.LevelError, "heartbeat: self-heal provision failed", "agent", agentID)
			writeErr(w, http.StatusServiceUnavailable, "heartbeat temporarily unavailable")
			return
		}
		s.logMessage(slog.LevelInfo, "heartbeat: provisioned missing agent row", "agent", agentID, "hostname", req.Hostname)
		missing, denied, completed = callUpdateHeartbeat(r.Context(), s.store, agentID, req.Version, fingerprint)
	}
	if denied {
		s.logMessage(slog.LevelWarn, "heartbeat authorization denied", "agent", agentID)
		writeErr(w, http.StatusForbidden, "client certificate is not authorized")
		return
	}
	if !completed || missing {
		s.logMessage(slog.LevelError, "heartbeat: update failed", "agent", agentID)
		writeErr(w, http.StatusServiceUnavailable, "heartbeat temporarily unavailable")
		return
	}

	// High-privilege state ACKs are fail-closed: a 503 makes the Agent retain
	// the exact epoch-bound ACK or request for replay. No new downlink is
	// co-delivered with an upgrade/config/maintenance ACK.
	resp := HeartbeatResponse{OK: true}
	if s.cmds != nil {
		s.ackCommands(r.Context(), agentID, req.Acks)
	}
	if s.upgrades != nil && !s.ackUpgrades(r.Context(), agentID, req.Version, req.UpgradeAcks) {
		s.logMessage(slog.LevelWarn, "heartbeat: agent upgrade acknowledgement failed", "agent", agentID)
		writeErr(w, http.StatusServiceUnavailable, "heartbeat temporarily unavailable")
		return
	}
	if s.maintenance != nil && !s.ackMaintenanceUpgrades(r.Context(), agentID, req.MaintenanceAcks) {
		s.logMessage(slog.LevelWarn, "heartbeat: maintenance upgrade acknowledgement failed", "agent", agentID)
		writeErr(w, http.StatusServiceUnavailable, "heartbeat temporarily unavailable")
		return
	}
	if s.configs != nil && !s.ackConfigs(r.Context(), agentID, req.ConfigAcks) {
		s.logMessage(slog.LevelWarn, "heartbeat: agent config acknowledgement failed", "agent", agentID)
		writeErr(w, http.StatusServiceUnavailable, "heartbeat temporarily unavailable")
		return
	}
	if s.hostResponses != nil {
		if !s.ackHostResponses(r.Context(), agentID, req.HostResponseAcks) {
			s.logMessage(slog.LevelWarn, "heartbeat: host response acknowledgement failed", "agent", agentID)
			writeErr(w, http.StatusServiceUnavailable, "heartbeat temporarily unavailable")
			return
		}
		// Upgrade/config staged ACKs can cause an immediate service restart.
		// Return a clean 200 first; do not mark a host action delivered into that
		// restart window.
		if len(req.UpgradeAcks) == 0 && len(req.ConfigAcks) == 0 && len(req.MaintenanceAcks) == 0 {
			var completed bool
			resp.HostResponse, completed = s.claimHostResponse(r.Context(), agentID)
			if !completed {
				s.logMessage(slog.LevelWarn, "heartbeat: host response claim failed", "agent", agentID)
				writeErr(w, http.StatusServiceUnavailable, "heartbeat temporarily unavailable")
				return
			}
		}
	}
	if resp.HostResponse == nil && len(req.UpgradeAcks) == 0 && len(req.ConfigAcks) == 0 && len(req.MaintenanceAcks) == 0 {
		if s.maintenance != nil {
			s.deliverMaintenanceUpgrade(r.Context(), agentID, &resp)
		}
		if resp.Maintenance == nil {
			if s.cmds != nil {
				s.deliverCommands(r.Context(), agentID, &resp)
			}
			if s.upgrades != nil {
				s.deliverUpgrade(r.Context(), agentID, &resp)
			}
			if s.configs != nil && resp.Upgrade == nil {
				s.deliverConfig(r.Context(), agentID, &resp)
			}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) drainConfigs(ctx context.Context, agentID string, acks []ConfigAck, resp *HeartbeatResponse) bool {
	if !s.ackConfigs(ctx, agentID, acks) {
		return false
	}
	s.deliverConfig(ctx, agentID, resp)
	return true
}

func (s *Server) ackConfigs(ctx context.Context, agentID string, acks []ConfigAck) bool {
	for _, ack := range acks {
		if completed := callAckAgentConfig(ctx, s.configs, agentID, storage.AgentConfigAck{
			JobID: ack.JobID, ClaimEpoch: ack.ClaimEpoch, SHA256: ack.SHA256, Status: ack.Status,
		}); !completed {
			return false
		}
	}
	return true
}

func (s *Server) deliverConfig(ctx context.Context, agentID string, resp *HeartbeatResponse) {
	job, completed := callPendingAgentConfig(ctx, s.configs, agentID)
	if !completed || job == nil {
		return
	}
	resp.Config = &ConfigCommand{JobID: job.ID, ClaimEpoch: job.ClaimEpoch,
		ConfigID: job.Bundle.ID, Revision: job.Bundle.Revision,
		SHA256: job.Bundle.SHA256, Size: job.Bundle.Size, Signature: job.Bundle.Signature}
}

func (s *Server) handleConfigDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	digest := strings.TrimPrefix(r.URL.Path, "/api/v1/agent-configs/")
	if len(digest) != 64 || digest != strings.ToLower(digest) {
		writeErr(w, http.StatusNotFound, "config not found")
		return
	}
	if _, err := hex.DecodeString(digest); err != nil {
		writeErr(w, http.StatusNotFound, "config not found")
		return
	}
	agentID := r.TLS.PeerCertificates[0].Subject.CommonName
	authorized, completed := callAuthorizeAgentConfig(r.Context(), s.configs, agentID, digest)
	if !completed {
		writeErr(w, http.StatusServiceUnavailable, "config temporarily unavailable")
		return
	}
	if !authorized {
		writeErr(w, http.StatusNotFound, "config not found")
		return
	}
	path := filepath.Join(s.configDir, digest+".yaml")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() <= 0 || info.Size() > storage.MaxAgentConfigBytes {
		writeErr(w, http.StatusNotFound, "config not found")
		return
	}
	file, err := os.Open(path)
	if err != nil {
		writeErr(w, http.StatusNotFound, "config not found")
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.CopyN(w, file, info.Size())
}

func (s *Server) ackUpgrades(ctx context.Context, agentID, currentVersion string, acks []UpgradeAck) bool {
	for _, ack := range acks {
		if completed := callAckAgentUpgrade(ctx, s.upgrades, agentID, currentVersion, storage.AgentUpgradeAck{
			JobID: ack.JobID, ClaimEpoch: ack.ClaimEpoch, SHA256: ack.SHA256, Status: ack.Status,
		}); !completed {
			return false
		}
	}
	return true
}

func (s *Server) deliverUpgrade(ctx context.Context, agentID string, resp *HeartbeatResponse) {
	job, completed := callPendingAgentUpgrade(ctx, s.upgrades, agentID)
	if !completed || job == nil {
		return
	}
	resp.Upgrade = &UpgradeCommand{JobID: job.ID, ClaimEpoch: job.ClaimEpoch, ReleaseID: job.Release.ID,
		TargetVersion: job.Release.Version, Architecture: job.Release.Architecture,
		SHA256: job.Release.SHA256, Size: job.Release.Size, Signature: job.Release.Signature}
}

func (s *Server) ackMaintenanceUpgrades(ctx context.Context, agentID string, acks []MaintenanceUpgradeAck) bool {
	for _, ack := range acks {
		if completed := callAckMaintenanceUpgrade(ctx, s.maintenance, agentID, storage.MaintenanceUpgradeAck{
			JobID: ack.JobID, Status: ack.Status,
		}); !completed {
			return false
		}
	}
	return true
}

func (s *Server) deliverMaintenanceUpgrade(ctx context.Context, agentID string, resp *HeartbeatResponse) {
	job, completed := callPendingMaintenanceUpgrade(ctx, s.maintenance, agentID)
	if !completed || job == nil {
		return
	}
	resp.Maintenance = &MaintenanceUpgradeCommand{JobID: job.ID, ReleaseID: job.Release.ID,
		TargetVersion: job.Release.Version, Architecture: job.Release.Architecture,
		SHA256: job.Release.SHA256, Size: job.Release.Size, Signature: job.Release.Signature}
}

func (s *Server) handleReleaseDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	digest := strings.TrimPrefix(r.URL.Path, "/api/v1/agent-releases/")
	if len(digest) != 64 || digest != strings.ToLower(digest) {
		writeErr(w, http.StatusNotFound, "release not found")
		return
	}
	if _, err := hex.DecodeString(digest); err != nil {
		writeErr(w, http.StatusNotFound, "release not found")
		return
	}
	agentID := r.TLS.PeerCertificates[0].Subject.CommonName
	authorized, completed := callAuthorizeAgentRelease(r.Context(), s.upgrades, agentID, digest)
	if !completed {
		writeErr(w, http.StatusServiceUnavailable, "release temporarily unavailable")
		return
	}
	if !authorized {
		writeErr(w, http.StatusNotFound, "release not found")
		return
	}
	path := filepath.Join(s.releaseDir, digest+".bin")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() <= 0 || info.Size() > storage.MaxAgentReleaseBytes {
		writeErr(w, http.StatusNotFound, "release not found")
		return
	}
	file, err := os.Open(path)
	if err != nil {
		writeErr(w, http.StatusNotFound, "release not found")
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.CopyN(w, file, info.Size())
}

func (s *Server) handleMaintenanceReleaseDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	digest := strings.TrimPrefix(r.URL.Path, "/api/v1/agent-maintenance-releases/")
	if len(digest) != 64 || digest != strings.ToLower(digest) {
		writeErr(w, http.StatusNotFound, "maintenance release not found")
		return
	}
	if _, err := hex.DecodeString(digest); err != nil {
		writeErr(w, http.StatusNotFound, "maintenance release not found")
		return
	}
	agentID := r.TLS.PeerCertificates[0].Subject.CommonName
	authorized, completed := callAuthorizeMaintenanceRelease(r.Context(), s.maintenance, agentID, digest)
	if !completed {
		writeErr(w, http.StatusServiceUnavailable, "maintenance release temporarily unavailable")
		return
	}
	if !authorized {
		writeErr(w, http.StatusNotFound, "maintenance release not found")
		return
	}
	path := filepath.Join(s.releaseDir, digest+".bin")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() <= 0 || info.Size() > storage.MaxMaintenanceReleaseBytes {
		writeErr(w, http.StatusNotFound, "maintenance release not found")
		return
	}
	file, err := os.Open(path)
	if err != nil {
		writeErr(w, http.StatusNotFound, "maintenance release not found")
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.CopyN(w, file, info.Size())
}

// drainCommands 是 M2.6 命令通道的 Center 半边。路由已授权证书身份，SQL 又重复
// revoked/deleted 守卫，因此心跳不能确认或领取另一身份及已吊销身份的命令。各步仍为
// best-effort：命令队列故障不改写已完成的心跳存活语义。
func (s *Server) drainCommands(ctx context.Context, agentID string, acks []CommandAck, resp *HeartbeatResponse) {
	s.ackCommands(ctx, agentID, acks)
	s.deliverCommands(ctx, agentID, resp)
}

func (s *Server) ackCommands(ctx context.Context, agentID string, acks []CommandAck) {
	for _, a := range acks {
		if !validCommandAck(a) {
			continue
		}
		if completed := callAckCommand(ctx, s.cmds, agentID, storage.CommandResult{
			ID:     a.ID,
			Status: a.Status,
			Detail: a.Detail,
		}); !completed {
			s.logMessage(slog.LevelWarn, "heartbeat: ack command failed", "agent", agentID, "cmd", a.ID)
		}
	}
}

func (s *Server) deliverCommands(ctx context.Context, agentID string, resp *HeartbeatResponse) {
	pending, completed := callPendingCommands(ctx, s.cmds, agentID)
	if !completed || !validPendingCommands(pending) {
		s.logMessage(slog.LevelWarn, "heartbeat: fetch pending commands failed", "agent", agentID)
		return
	}
	for _, c := range pending {
		resp.Commands = append(resp.Commands, Command{
			ID:     c.ID,
			Action: c.Action,
			IP:     c.IP,
			Reason: c.Reason,
			TTLSec: c.TTLSec,
		})
	}
	if len(resp.Commands) > 0 {
		s.logMessage(slog.LevelInfo, "heartbeat: delivering commands", "agent", agentID, "count", len(resp.Commands))
	}
}

func (s *Server) logMessage(level slog.Level, message string, args ...any) {
	if s == nil {
		return
	}
	_ = safeDiagnosticLog(s.log, level, message, args...)
}

// certFingerprint 计算证书原始 DER 的十六进制 SHA-256，与注册时写入
// agents.cert_fpr 的格式一致，确保心跳自愈绑定的仍是本次呈现证书。
func certFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func decodeJSON(w http.ResponseWriter, r *http.Request, max int64, strict bool, dst any) error {
	body, err := readJSONBody(w, r, max)
	if err != nil {
		return err
	}
	return decodeJSONDocument(body, strict, dst)
}

func decodeBatchJSON(w http.ResponseWriter, r *http.Request, max int64, dst *BatchRequest) error {
	body, err := readJSONBody(w, r, max)
	if err != nil || !jsonDepthWithin(body, maxBatchJSONDepth) {
		return errInvalidRequest
	}
	return decodeJSONDocument(body, false, dst)
}

func readJSONBody(w http.ResponseWriter, r *http.Request, max int64) ([]byte, error) {
	if max <= 0 || max > maxBatchRequestBytes {
		return nil, errInvalidRequest
	}
	r.Body = http.MaxBytesReader(w, r.Body, max)
	body, err := io.ReadAll(r.Body)
	if err != nil || !utf8.Valid(body) {
		return nil, errInvalidRequest
	}
	return body, nil
}

func decodeJSONDocument(body []byte, strict bool, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return errInvalidRequest
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errInvalidRequest
	}
	return nil
}

// jsonDepthWithin 在分配 map/slice 前扫描 JSON 结构字符。语法与括号配对仍由正式
// decoder 判定；这里仅负责遇到超深输入时尽早停止，字符串中的括号不计入深度。
func jsonDepthWithin(body []byte, maximum int) bool {
	return model.JSONDepthWithin(body, maximum)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
