package ingest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/sentineledr/center/internal/storage"
)

// TokenStore 校验并消费一次性注册令牌。生产使用 PostgreSQL;内存实现只服务于未设置
// DATABASE_URL 的显式 bring-up 模式,ingest 每次重启都会重置。
type TokenStore interface {
	// Claim atomically consumes a fresh token or returns the same grant for an
	// exact retry from the same public key and hostname.
	Claim(ctx context.Context, token, hostname, proposedAgentID, keyFingerprint string) (storage.EnrollmentGrant, bool, error)
}

// MemTokenStore is a thread-safe one-time token set.
type MemTokenStore struct {
	mu       sync.Mutex
	tokens   map[string]struct{}
	redeemed map[string]memoryEnrollmentClaim
}

type memoryEnrollmentClaim struct {
	grant          storage.EnrollmentGrant
	hostname       string
	keyFingerprint string
}

// NewMemTokenStore seeds the store from a slice of tokens (blank entries
// ignored). Tokens should be high-entropy; the agent presents one exactly once.
func NewMemTokenStore(tokens []string) *MemTokenStore {
	s := &MemTokenStore{tokens: make(map[string]struct{}), redeemed: make(map[string]memoryEnrollmentClaim)}
	for _, t := range tokens {
		if t = strings.TrimSpace(t); t != "" {
			s.tokens[t] = struct{}{}
		}
	}
	return s
}

// Redeem 持锁消费令牌,保证并发注册最多一个成功。
func (s *MemTokenStore) Claim(_ context.Context, token, hostname, proposedAgentID, keyFingerprint string) (storage.EnrollmentGrant, bool, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return storage.EnrollmentGrant{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if prior, ok := s.redeemed[token]; ok {
		if prior.hostname != hostname || prior.keyFingerprint != keyFingerprint {
			return storage.EnrollmentGrant{}, false, nil
		}
		prior.grant.Replayed = true
		return prior.grant, true, nil
	}
	if _, ok := s.tokens[token]; !ok {
		return storage.EnrollmentGrant{}, false, nil
	}
	delete(s.tokens, token)
	grant := storage.EnrollmentGrant{AgentID: proposedAgentID, OrgID: storage.DefaultOrgID}
	s.redeemed[token] = memoryEnrollmentClaim{grant: grant, hostname: hostname, keyFingerprint: keyFingerprint}
	return grant, true, nil
}

// Len reports remaining unredeemed tokens (for logging/metrics).
func (s *MemTokenStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tokens)
}

// SeqTracker records the highest per-agent sequence durably accepted, giving the
// server idempotent, replay-safe ingest: an agent may resend a batch after a
// network blip and the server skips anything already seen. M4.103a 起它只用于
// 无 Redis 的 LogSink bring-up；生产 Redis 路径由 AtomicBatchAcceptor 持久化 cursor。
type SeqTracker interface {
	// Highest returns the last accepted seq for agentID (0 if none).
	Highest(agentID string) uint64
	// Advance records that agentID's highest accepted seq is now seq (monotonic;
	// a lower value is ignored).
	Advance(agentID string, seq uint64)
}

// MemSeqTracker is an in-memory SeqTracker.
type MemSeqTracker struct {
	mu   sync.Mutex
	high map[string]uint64
}

func NewMemSeqTracker() *MemSeqTracker {
	return &MemSeqTracker{high: make(map[string]uint64)}
}

func (t *MemSeqTracker) Highest(agentID string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.high[agentID]
}

func (t *MemSeqTracker) Advance(agentID string, seq uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if seq > t.high[agentID] {
		t.high[agentID] = seq
	}
}

// Sink receives validated, deduplicated events. The P1.2 default logs them; the
// Redis Stream producer implements the same interface in P1.6, feeding the
// analysis workers.
type Sink interface {
	Ingest(ctx context.Context, agentID string, events []Event) error
}

// AtomicBatchAcceptor 把“读取持久序号游标、发布新事件、推进游标”收拢为一个
// 下游原子边界。Redis Producer 实现该窄接口；Server 检测到它时不再使用进程内
// SeqTracker，也不依赖本机分片锁。返回值分别是持久 high watermark 与本次新增数。
// LogSink 等 bring-up 实现仍只满足 Sink，继续走进程内兼容路径。
type AtomicBatchAcceptor interface {
	AcceptBatch(ctx context.Context, agentID string, events []Event) (ackedSeq uint64, accepted int, err error)
}

// LogSink logs accepted events at INFO. Useful for end-to-end bring-up before
// the pipeline exists.
type LogSink struct{ Log *slog.Logger }

var errLogSinkFailed = errors.New("ingest log sink failed")

func (s LogSink) Ingest(_ context.Context, agentID string, events []Event) error {
	for _, e := range events {
		if !safeDiagnosticLog(s.Log, slog.LevelInfo, "event accepted",
			"agent", agentID, "seq", e.Seq, "type", e.Type,
			"sev", e.Severity, "score", e.Score, "title", e.Title) {
			return errLogSinkFailed
		}
	}
	return nil
}

// newAgentID returns a random RFC-4122 v4 UUID string used as the agent's
// stable identity (and client-cert CommonName).
func newAgentID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
