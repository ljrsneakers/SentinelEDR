package api

import (
	"sync"
	"time"
)

// loginRateLimiter 是进程级、无后台 goroutine 的 token bucket。公开登录与已认证
// 口令证明各自构造独立实例；每个实例只保护单个 API 进程，不读取来源或身份。
type loginRateLimiter struct {
	mu          sync.Mutex
	capacity    int
	tokens      int
	refillEvery time.Duration
	last        time.Time
	initialized bool
	now         func() time.Time
}

func newLoginRateLimiter(capacity int, refillEvery time.Duration, now func() time.Time) *loginRateLimiter {
	return &loginRateLimiter{
		capacity:    capacity,
		tokens:      capacity,
		refillEvery: refillEvery,
		now:         now,
	}
}

// allow 消费一个 token。非法构造或时钟 panic 均固定失败关闭且不改变状态；
// recovered value 永不格式化。时钟回拨不补 token，也不把 refill 基点向后移动。
func (l *loginRateLimiter) allow() bool {
	if l == nil || l.capacity <= 0 || l.refillEvery <= 0 || l.now == nil {
		return false
	}
	now, ok := callLoginRateClock(l.now)
	if !ok {
		return false
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.initialized {
		l.last = now
		l.initialized = true
	} else if now.After(l.last) {
		elapsed := now.Sub(l.last)
		refills := elapsed / l.refillEvery
		if refills > 0 {
			missing := l.capacity - l.tokens
			if refills >= time.Duration(missing) {
				l.tokens = l.capacity
			} else {
				l.tokens += int(refills)
			}
			// 只推进完整 refill 间隔，保留不足一拍的余量；乘积不超过 elapsed。
			l.last = l.last.Add(refills * l.refillEvery)
		}
	}
	if l.tokens == 0 {
		return false
	}
	l.tokens--
	return true
}

func callLoginRateClock(now func() time.Time) (value time.Time, ok bool) {
	defer func() {
		if recover() != nil {
			value = time.Time{}
			ok = false
		}
	}()
	return now(), true
}
