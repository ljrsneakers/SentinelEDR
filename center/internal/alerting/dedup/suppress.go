// Package dedup collapses repeated security alerts for the same threat within a
// sliding time window, so an attacker hammering the same endpoint (or a flapping
// detector re-reporting an unchanged webshell) yields one notification per window
// instead of a storm that trains operators to ignore the channel.
//
// It is the alerting counterpart to at-least-once event delivery: raw events are
// never dropped (they are all persisted and correlated), but *notifications* about
// an already-reported threat are rate-limited so the alert channel stays
// actionable. Suppression is a delivery-side policy only — it never touches
// findings or events, and a suppressed repeat still lands in the database.
package dedup

import (
	"sync"
	"time"
)

const (
	// DefaultWindow is the suppression window: repeats of the same alert key
	// arriving within this span after a delivery are collapsed into it. 5 minutes
	// matches the M1.7 DoD (重复事件 5min 抑制).
	DefaultWindow = 5 * time.Minute

	// DefaultMaxKeys bounds the tracking map. When a new key would exceed it, the
	// suppressor first reaps fully-expired entries (see reapLocked). This is a
	// safety valve against a unique-key spray (e.g. an attacker probing thousands
	// of distinct paths), not a tuning knob — under normal load the live-key set
	// is far smaller than this.
	DefaultMaxKeys = 8192

	// maxPendingPerKey 限制单一热键尚未确认的并发投递票据。Worker 当前并发仅 4；
	// 64 留足余量，并在异常调用方下保持每键内存有界。超限仍 fail-open 发送但不跟踪。
	maxPendingPerKey = 64
)

// Suppressor tracks, per alert key, when that alert last fired and how many
// repeats have been collapsed since. It is safe for concurrent use by the worker
// consumer pool.
//
// The zero value is not usable; construct with New. A nil *Suppressor is a valid
// "suppression disabled" sentinel — every method is nil-safe (Admit always
// allows, Window returns 0) so callers can hold an optional suppressor without
// nil checks scattered through the alert path.
type Suppressor struct {
	window  time.Duration
	maxKeys int
	now     func() time.Time // injectable clock; time.Now in production

	mu   sync.Mutex
	seen map[string]*state
	next uint64
}

// state is the per-key record: when the alert last fired and how many repeats
// have been suppressed since that firing (reset to 0 on each delivery).
type state struct {
	lastFired  time.Time
	suppressed int
	pending    map[uint64]reservation
}

// reservation 记录预留时观察到的最后成功窗口。只有该基线仍未被其它并发发送推进时，
// Commit 才能建立新窗口；迟到成功/失败均不能覆盖更新状态。
type reservation struct {
	baseLastFired time.Time
}

// New returns a Suppressor with the given suppression window. A window <= 0 falls
// back to DefaultWindow, so a misconfiguration can never disable suppression by
// collapsing the window to zero (which would let every repeat through).
func New(window time.Duration) *Suppressor {
	return newWithClock(window, time.Now)
}

// newWithClock is New with an injectable clock, so tests can advance time
// deterministically instead of sleeping.
func newWithClock(window time.Duration, now func() time.Time) *Suppressor {
	if window <= 0 {
		window = DefaultWindow
	}
	return &Suppressor{
		window:  window,
		maxKeys: DefaultMaxKeys,
		now:     now,
		seen:    make(map[string]*state),
	}
}

// Window reports the configured suppression window, for alert annotation and
// startup logging. Returns 0 on a nil (disabled) suppressor.
func (s *Suppressor) Window() time.Duration {
	if s == nil {
		return 0
	}
	return s.window
}

// Admit decides whether an alert identified by key should be delivered now.
//
// It returns allow=true for the first occurrence of a key and for the first
// occurrence once the window has elapsed since the last delivery; in between it
// returns allow=false and counts the repeat. When a delivery is allowed,
// collapsed is the number of repeats suppressed during the window that just
// closed (0 on a first-ever alert or when nothing was suppressed), so the caller
// can annotate the outgoing alert with "+N similar suppressed".
//
// A nil *Suppressor admits everything (suppression disabled).
func (s *Suppressor) Admit(key string) (allow bool, collapsed int) {
	allow, collapsed, ticket := s.Reserve(key)
	if allow {
		s.Commit(key, ticket)
	}
	return allow, collapsed
}

// Reserve 原子预留一次投递尝试，但在发送成功前不建立抑制窗口。若同键只有未决请求，
// 后续并发事件也会放行，避免首请求失败时把所有并发证据一起静默吞掉。调用方成功后须
// Commit，失败须 Rollback；nil、容量或单键未决上限 fail-open 返回 ticket=0。
func (s *Suppressor) Reserve(key string) (allow bool, collapsed int, ticket uint64) {
	if s == nil {
		return true, 0, 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	st, ok := s.seen[key]
	if !ok {
		// 新键到达容量边界时先回收已过期状态；若所有窗口仍活跃则 fail-open 放行但
		// 不追踪新键。这样既不驱逐活跃键而错误解除其抑制，也不让唯一键喷射突破
		// maxKeys 导致 Worker 内存无界增长。未追踪键的重复会继续告警，安全优先。
		if len(s.seen) >= s.maxKeys {
			s.reapLocked(now)
			if len(s.seen) >= s.maxKeys {
				return true, 0, 0
			}
		}
		st = &state{}
		s.seen[key] = st
	}

	if !st.lastFired.IsZero() && now.Sub(st.lastFired) < s.window {
		// 已确认成功的窗口内才抑制并计数；纯 in-flight 状态绝不冒充成功送达。
		st.suppressed++
		return false, 0, 0
	}

	if len(st.pending) >= maxPendingPerKey {
		return true, st.suppressed, 0
	}
	if st.pending == nil {
		st.pending = make(map[uint64]reservation)
	}
	ticket = s.nextTicketLocked()
	st.pending[ticket] = reservation{baseLastFired: st.lastFired}
	return true, st.suppressed, ticket
}

// Commit 在 sender 确认成功后建立抑制窗口。只有 ticket 预留时看到的成功基线仍未变化
// 才推进 lastFired/清零汇总；其它并发发送已经先成功时，本次只清理自己的未决票据。
func (s *Suppressor) Commit(key string, ticket uint64) {
	if s == nil || ticket == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.seen[key]
	if !ok {
		return
	}
	res, ok := st.pending[ticket]
	if !ok {
		return
	}
	delete(st.pending, ticket)
	if st.lastFired.Equal(res.baseLastFired) {
		st.lastFired = s.now()
		st.suppressed = 0
	}
}

// Rollback 清理一次失败投递的未决票据。若该键从未成功且已无其它未决发送，则删除空壳；
// 已有成功窗口或其它并发票据均保留。ticket=0 表示未跟踪，直接忽略。
func (s *Suppressor) Rollback(key string, ticket uint64) {
	if s == nil || ticket == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.seen[key]; ok {
		delete(st.pending, ticket)
		if st.lastFired.IsZero() && len(st.pending) == 0 {
			delete(s.seen, key)
		}
	}
}

// nextTicketLocked 返回非零单调代次；调用方必须持有 s.mu。
func (s *Suppressor) nextTicketLocked() uint64 {
	s.next++
	if s.next == 0 {
		s.next++
	}
	return s.next
}

// reapLocked drops entries whose window has fully elapsed. For such a key the
// next Admit would allow anyway, so forgetting it only discards a stale
// suppressed count (which describes a window that already closed and will never
// be reported). Entries still inside their window are kept, because dropping one
// would wrongly re-allow a threat that is actively being suppressed. The caller
// must hold s.mu.
func (s *Suppressor) reapLocked(now time.Time) {
	for k, st := range s.seen {
		if len(st.pending) == 0 && (st.lastFired.IsZero() || now.Sub(st.lastFired) >= s.window) {
			delete(s.seen, k)
		}
	}
}
