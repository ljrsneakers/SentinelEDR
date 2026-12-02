package api

import (
	"sync"
	"time"
)

// reportGenerationAdmission 是手工报告生成的进程级非阻塞门。生产只允许一个在途
// Generate，避免窗口查询、AI、渲染与写库在单实例内并行放大。
type reportGenerationAdmission struct {
	slots chan struct{}
}

func newReportGenerationAdmission(maxInFlight int) *reportGenerationAdmission {
	return &reportGenerationAdmission{slots: make(chan struct{}, maxInFlight)}
}

func (a *reportGenerationAdmission) tryAcquire() (func(), bool) {
	if a == nil || cap(a.slots) == 0 {
		return nil, false
	}
	select {
	case a.slots <- struct{}{}:
		return func() { <-a.slots }, true
	default:
		return nil, false
	}
}

// reportGenerationRate 是无后台 goroutine 的进程级 token bucket。它刻意不按用户、
// 租户或来源建可增长状态；跨实例/公平性不在本地资源边界的证明范围。
type reportGenerationRate struct {
	mu          sync.Mutex
	capacity    int
	tokens      int
	refillEvery time.Duration
	last        time.Time
	initialized bool
	now         func() time.Time
}

func newReportGenerationRate(capacity int, refillEvery time.Duration, now func() time.Time) *reportGenerationRate {
	return &reportGenerationRate{
		capacity:    capacity,
		tokens:      capacity,
		refillEvery: refillEvery,
		now:         now,
	}
}

func (r *reportGenerationRate) allow() bool {
	if r == nil || r.capacity <= 0 || r.refillEvery <= 0 || r.now == nil {
		return false
	}
	now, ok := callReportRateClock(r.now)
	if !ok {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.initialized {
		r.last = now
		r.initialized = true
	} else if now.After(r.last) {
		refills := now.Sub(r.last) / r.refillEvery
		if refills > 0 {
			missing := r.capacity - r.tokens
			if refills >= time.Duration(missing) {
				r.tokens = r.capacity
			} else {
				r.tokens += int(refills)
			}
			r.last = r.last.Add(refills * r.refillEvery)
		}
	}
	if r.tokens == 0 {
		return false
	}
	r.tokens--
	return true
}

func callReportRateClock(now func() time.Time) (value time.Time, ok bool) {
	defer func() {
		if recover() != nil {
			value = time.Time{}
			ok = false
		}
	}()
	return now(), true
}
