package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/alerting/alertconfig"
	"github.com/sentineledr/center/internal/storage"
)

const (
	alertChannelTestPollInterval = 2 * time.Second
	alertChannelTestSendTimeout  = 10 * time.Second
	alertChannelTestMessage      = "SentinelEDR 告警通道连接测试：收到此消息表示当前 Worker 凭据与通道连通。"
)

type alertChannelTestSender interface {
	Send(context.Context, string) error
}

type versionedAlertChannelTestSender interface {
	SendForOrgVersion(context.Context, string, int64, string) error
}

func startAlertChannelTests(ctx context.Context, store storage.Store,
	senders map[string]alertChannelTestSender, log *slog.Logger,
) {
	tests, ok := store.(storage.AlertChannelTestWorkerStore)
	if !ok || ctx == nil {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	go runAlertChannelTests(ctx, tests, senders, alertChannelTestPollInterval,
		alertChannelTestSendTimeout, log)
}

func runAlertChannelTests(ctx context.Context, store storage.AlertChannelTestWorkerStore,
	senders map[string]alertChannelTestSender, interval, sendTimeout time.Duration, log *slog.Logger,
) {
	if ctx == nil || store == nil || interval <= 0 || sendTimeout <= 0 {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	processAlertChannelTest(ctx, store, senders, sendTimeout, log)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			processAlertChannelTest(ctx, store, senders, sendTimeout, log)
		}
	}
}

func processAlertChannelTest(ctx context.Context, store storage.AlertChannelTestWorkerStore,
	senders map[string]alertChannelTestSender, sendTimeout time.Duration, log *slog.Logger,
) {
	test, claimed, failed := callAlertChannelTestClaim(ctx, store)
	if failed {
		log.Warn("alert channel test claim failed")
		return
	}
	if !claimed {
		return
	}
	if storage.ValidateAlertChannelTest(test) != nil || test.Status != storage.AlertChannelTestRunning {
		log.Warn("alert channel test claim invalid")
		return
	}

	status := storage.AlertChannelTestUnavailable
	if sender := senders[test.Kind]; sender != nil {
		sendCtx, cancel := context.WithTimeout(ctx, sendTimeout)
		ok, unavailable := callAlertChannelTestSender(sendCtx, sender, test.OrgID, test.TestedVersion)
		cancel()
		status = storage.AlertChannelTestUnknown
		if unavailable {
			status = storage.AlertChannelTestUnavailable
		}
		if ok {
			status = storage.AlertChannelTestSucceeded
		}
	}

	// 即使父 context 正在停机，也要用独立短窗口诚实提交 unknown/unavailable；
	// 提交失败时行保持 running，后续 Worker 只会过期为 unknown，不会重发。
	completeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	failed = callAlertChannelTestComplete(completeCtx, store, test.RequestID, status)
	cancel()
	if failed {
		log.Warn("alert channel test completion unknown", "request_id", test.RequestID, "kind", test.Kind)
		return
	}
	log.Info("alert channel test completed", "request_id", test.RequestID, "kind", test.Kind, "status", status)
}

func callAlertChannelTestClaim(ctx context.Context, store storage.AlertChannelTestWorkerStore) (
	test storage.AlertChannelTest, claimed bool, failed bool,
) {
	defer func() {
		if recover() != nil {
			test = storage.AlertChannelTest{}
			claimed = false
			failed = true
		}
	}()
	test, claimed, err := store.ClaimAlertChannelTest(ctx)
	return test, claimed, err != nil
}

func callAlertChannelTestComplete(ctx context.Context, store storage.AlertChannelTestWorkerStore,
	requestID, status string,
) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store.CompleteAlertChannelTest(ctx, requestID, status) != nil
}

func callAlertChannelTestSender(ctx context.Context, sender alertChannelTestSender,
	orgID string, version int64,
) (ok bool, unavailable bool) {
	defer func() {
		if recover() != nil {
			ok = false
			unavailable = false
		}
	}()
	if ctx == nil || sender == nil {
		return false, true
	}
	var err error
	if scoped, matched := sender.(versionedAlertChannelTestSender); matched {
		err = scoped.SendForOrgVersion(ctx, orgID, version, alertChannelTestMessage)
	} else {
		err = sender.Send(ctx, alertChannelTestMessage)
	}
	return err == nil, err == alertconfig.ErrUnavailable
}
