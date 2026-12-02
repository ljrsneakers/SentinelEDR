package pipeline

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestReportScheduleLeaseIsGlobalAndExpires(t *testing.T) {
	mr := miniredis.RunT(t)
	clientA := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	clientB := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = clientA.Close()
		_ = clientB.Close()
	})

	ctx := context.Background()
	var start sync.WaitGroup
	start.Add(1)
	results := make(chan bool, 2)
	errs := make(chan error, 2)
	for _, client := range []consumerRedis{clientA, clientB} {
		go func(rdb consumerRedis) {
			start.Wait()
			acquired, err := callAcquireReportScheduleLease(ctx, rdb, DefaultStream, time.Hour)
			results <- acquired
			errs <- err
		}(client)
	}
	start.Done()
	winners := 0
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent acquire error = %v", err)
		}
		if <-results {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent winners = %d, want 1", winners)
	}

	if acquired, err := callAcquireReportScheduleLease(ctx, clientA, DefaultStream, time.Hour); err != nil || acquired {
		t.Fatalf("second acquire within cadence = (%v,%v), want false,nil", acquired, err)
	}
	mr.FastForward(time.Hour + time.Millisecond)
	if acquired, err := callAcquireReportScheduleLease(ctx, clientB, DefaultStream, time.Hour); err != nil || !acquired {
		t.Fatalf("acquire after expiry = (%v,%v), want true,nil", acquired, err)
	}
}

func TestReportScheduleLeaseRoundsFractionalMillisecondsUp(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	schedule := time.Hour + time.Nanosecond
	if acquired, err := callAcquireReportScheduleLease(context.Background(), client, DefaultStream, schedule); err != nil || !acquired {
		t.Fatalf("acquire = (%v,%v)", acquired, err)
	}
	ttl := mr.TTL(reportScheduleLeaseKey(DefaultStream))
	if ttl < schedule || ttl > schedule+time.Millisecond {
		t.Fatalf("TTL = %s, want [%s,%s]", ttl, schedule, schedule+time.Millisecond)
	}
}

func TestReportScheduleLeaseRejectsPermanentKey(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	if err := client.Set(ctx, reportScheduleLeaseKey(DefaultStream), "tampered", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if acquired, err := callAcquireReportScheduleLease(ctx, client, DefaultStream, time.Hour); !errors.Is(err, errInvalidRedisResult) || acquired {
		t.Fatalf("permanent lease = (%v,%v), want false/fixed invalid result", acquired, err)
	}
}

type adversarialReportLeaseRedis struct {
	consumerRedis
	result any
	err    error
	panicV any
}

func (r adversarialReportLeaseRedis) Eval(ctx context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	if r.panicV != nil {
		panic(r.panicV)
	}
	cmd := redis.NewCmd(ctx)
	cmd.SetVal(r.result)
	cmd.SetErr(r.err)
	return cmd
}

func TestReportScheduleLeaseAdversarialRedisIsSynthetic(t *testing.T) {
	const secret = "secret-report-lease-sentinel"
	tests := []struct {
		name string
		rdb  consumerRedis
	}{
		{name: "error", rdb: adversarialReportLeaseRedis{err: errors.New(secret)}},
		{name: "panic", rdb: adversarialReportLeaseRedis{panicV: secret}},
		{name: "wrong type", rdb: adversarialReportLeaseRedis{result: secret}},
		{name: "bad status", rdb: adversarialReportLeaseRedis{result: []any{int64(9), int64(1)}}},
		{name: "bad acquired ttl", rdb: adversarialReportLeaseRedis{result: []any{int64(1), int64(1)}}},
		{name: "oversized existing ttl", rdb: adversarialReportLeaseRedis{result: []any{int64(0), int64(maxReportScheduleLease/time.Millisecond) + 1}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			acquired, err := callAcquireReportScheduleLease(context.Background(), tc.rdb, DefaultStream, time.Hour)
			if err == nil || acquired || err.Error() == secret {
				t.Fatalf("result = (%v,%v), want false/synthetic error", acquired, err)
			}
		})
	}
}

func TestConsumerReportScheduleLeaseValidatesBeforeRedis(t *testing.T) {
	consumer := &Consumer{}
	for _, schedule := range []time.Duration{0, minReportScheduleLease - time.Nanosecond, maxReportScheduleLease + time.Nanosecond} {
		if acquired, err := consumer.TryAcquireReportSchedule(context.Background(), schedule); !errors.Is(err, errInvalidConsumerConfig) || acquired {
			t.Fatalf("schedule %s = (%v,%v), want fixed config error", schedule, acquired, err)
		}
	}
}
