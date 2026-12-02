package api

import (
	"testing"
	"time"
)

func TestAIConnectionAdmissionEnforcesGlobalSlotsAndPerOrgCooldown(t *testing.T) {
	now := time.Date(2026, 8, 26, 1, 2, 3, 0, time.UTC)
	a := newAIConnectionAdmission(2, func() time.Time { return now })
	releaseA, ok := a.tryAcquire("10000000-0000-4000-8000-000000000001")
	if !ok {
		t.Fatal("first organization was not admitted")
	}
	if _, ok := a.tryAcquire("10000000-0000-4000-8000-000000000001"); ok {
		t.Fatal("same organization obtained a second in-flight slot")
	}
	releaseB, ok := a.tryAcquire("10000000-0000-4000-8000-000000000002")
	if !ok {
		t.Fatal("second organization was not admitted")
	}
	if _, ok := a.tryAcquire("10000000-0000-4000-8000-000000000003"); ok {
		t.Fatal("global concurrency budget was exceeded")
	}
	releaseA()
	releaseB()
	if _, ok := a.tryAcquire("10000000-0000-4000-8000-000000000001"); ok {
		t.Fatal("cooldown was bypassed after release")
	}
	now = now.Add(aiConnectionTestCooldown)
	releaseA, ok = a.tryAcquire("10000000-0000-4000-8000-000000000001")
	if !ok {
		t.Fatal("organization was not admitted after cooldown")
	}
	releaseA()
}

func TestAIConnectionAdmissionClockPanicFailsClosedWithoutLeakingSlot(t *testing.T) {
	a := newAIConnectionAdmission(1, func() time.Time { panic("clock-secret") })
	if _, ok := a.tryAcquire("10000000-0000-4000-8000-000000000001"); ok {
		t.Fatal("panicking clock was admitted")
	}
	a.now = time.Now
	release, ok := a.tryAcquire("10000000-0000-4000-8000-000000000001")
	if !ok {
		t.Fatal("global slot leaked after clock panic")
	}
	release()
}
