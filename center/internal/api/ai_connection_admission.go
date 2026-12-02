package api

import (
	"sync"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const (
	maxConcurrentAIConnectionTests = 4
	aiConnectionTestCooldown       = 60 * time.Second
	aiConnectionTestRetryAfter     = "60"
	maxAIConnectionAdmissionOrgs   = 4096
)

type aiConnectionOrgAdmission struct {
	inFlight    bool
	nextAllowed time.Time
}

// aiConnectionAdmission 是单 API 进程的 best-effort 费用/并发护栏。它不声称跨副本、
// 重启或响应丢失后的持久计费幂等；这些限制会在 API/产品文档中明确呈现。
type aiConnectionAdmission struct {
	slots chan struct{}
	mu    sync.Mutex
	orgs  map[string]aiConnectionOrgAdmission
	now   func() time.Time
}

var processAIConnectionAdmission = newAIConnectionAdmission(maxConcurrentAIConnectionTests, time.Now)

func newAIConnectionAdmission(concurrency int, now func() time.Time) *aiConnectionAdmission {
	if concurrency < 1 {
		concurrency = 1
	}
	return &aiConnectionAdmission{slots: make(chan struct{}, concurrency),
		orgs: make(map[string]aiConnectionOrgAdmission), now: now}
}

func (a *aiConnectionAdmission) tryAcquire(orgID string) (release func(), admitted bool) {
	if a == nil || !storage.ValidLoginUUID(orgID) {
		return nil, false
	}
	select {
	case a.slots <- struct{}{}:
	default:
		return nil, false
	}
	now, ok := callAIConnectionAdmissionClock(a.now)
	if !ok {
		<-a.slots
		return nil, false
	}

	a.mu.Lock()
	for key, entry := range a.orgs {
		if !entry.inFlight && !now.Before(entry.nextAllowed) {
			delete(a.orgs, key)
		}
	}
	entry, exists := a.orgs[orgID]
	if entry.inFlight || now.Before(entry.nextAllowed) ||
		!exists && len(a.orgs) >= maxAIConnectionAdmissionOrgs {
		a.mu.Unlock()
		<-a.slots
		return nil, false
	}
	entry.inFlight = true
	entry.nextAllowed = now.Add(aiConnectionTestCooldown)
	a.orgs[orgID] = entry
	a.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			current, exists := a.orgs[orgID]
			if exists {
				current.inFlight = false
				a.orgs[orgID] = current
			}
			a.mu.Unlock()
			<-a.slots
		})
	}, true
}

func callAIConnectionAdmissionClock(now func() time.Time) (value time.Time, ok bool) {
	defer func() {
		if recover() != nil {
			value = time.Time{}
			ok = false
		}
	}()
	if now == nil {
		return time.Time{}, false
	}
	return now(), true
}
