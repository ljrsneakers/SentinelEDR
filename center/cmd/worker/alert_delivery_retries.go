package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/sentineledr/center/internal/alerting/alertconfig"
	"github.com/sentineledr/center/internal/alerting/outbox"
	"github.com/sentineledr/center/internal/storage"
)

const (
	alertDeliveryRetryPollInterval = 2 * time.Second
	alertDeliveryRetrySendTimeout  = 10 * time.Second
	alertDeliveryRetryStoreTimeout = 5 * time.Second
)

type alertDeliveryRetrySender interface {
	Send(context.Context, string) error
}

type tenantAlertDeliveryRetrySender interface {
	SendForOrg(context.Context, string, string) error
}

func startAlertDeliveryRetries(ctx context.Context, store storage.Store, service *outbox.Service,
	senders map[string]alertDeliveryRetrySender, log *slog.Logger,
) {
	retries, ok := store.(storage.AlertDeliveryRetryWorkerStore)
	if !ok || ctx == nil || service == nil {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	go runAlertDeliveryRetries(ctx, retries, service, senders,
		alertDeliveryRetryPollInterval, alertDeliveryRetrySendTimeout, log)
}

func runAlertDeliveryRetries(ctx context.Context, store storage.AlertDeliveryRetryWorkerStore,
	service *outbox.Service, senders map[string]alertDeliveryRetrySender,
	interval, sendTimeout time.Duration, log *slog.Logger,
) {
	if ctx == nil || store == nil || service == nil || interval <= 0 || sendTimeout <= 0 {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	processAlertDeliveryRetry(ctx, store, service, senders, sendTimeout, log)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			processAlertDeliveryRetry(ctx, store, service, senders, sendTimeout, log)
		}
	}
}

func processAlertDeliveryRetry(ctx context.Context, store storage.AlertDeliveryRetryWorkerStore,
	service *outbox.Service, senders map[string]alertDeliveryRetrySender,
	sendTimeout time.Duration, log *slog.Logger,
) {
	claim, claimed, failed := callAlertDeliveryRetryClaim(ctx, store)
	if failed {
		log.Warn("alert delivery retry claim failed")
		return
	}
	if !claimed {
		return
	}
	if storage.ValidateAlertDeliveryRetryClaim(claim) != nil {
		markAlertDeliveryRetryUnavailable(store, claim.AttemptID, log)
		return
	}
	sender := senders[claim.Kind]
	if sender == nil {
		markAlertDeliveryRetryUnavailable(store, claim.AttemptID, log)
		return
	}

	text, err := service.OpenClaim(claim)
	if err != nil {
		markAlertDeliveryRetryUnavailable(store, claim.AttemptID, log)
		return
	}
	payload, err := service.SealRetry(claim, text)
	if err != nil {
		markAlertDeliveryRetryUnavailable(store, claim.AttemptID, log)
		return
	}
	startCtx, cancel := context.WithTimeout(context.Background(), alertDeliveryRetryStoreTimeout)
	failed = callAlertDeliveryRetryStart(startCtx, store, payload, claim.SourceAttemptID)
	cancel()
	if failed {
		// materializing 不会被重新领取；陈旧行只会被数据库边界收敛为 unavailable。
		log.Warn("alert delivery retry start unknown", "request_id", claim.RequestID, "kind", claim.Kind)
		return
	}

	status := storage.AlertDeliveryUnknown
	sendCtx, sendCancel := context.WithTimeout(ctx, sendTimeout)
	accepted, unavailable := callAlertDeliveryRetrySender(sendCtx, sender, claim.OrgID, text)
	sendCancel()
	if accepted {
		status = storage.AlertDeliveryAccepted
	} else if unavailable {
		status = storage.AlertOutboxUnavailable
	}

	completeCtx, completeCancel := context.WithTimeout(context.Background(), alertDeliveryRetryStoreTimeout)
	failed = callAlertDeliveryRetryComplete(completeCtx, store, claim.AttemptID, status)
	completeCancel()
	if failed {
		log.Warn("alert delivery retry completion unknown", "request_id", claim.RequestID, "kind", claim.Kind)
		return
	}
	log.Info("alert delivery retry completed", "request_id", claim.RequestID,
		"kind", claim.Kind, "status", status)
}

func markAlertDeliveryRetryUnavailable(store storage.AlertDeliveryRetryWorkerStore,
	attemptID string, log *slog.Logger,
) {
	if !storage.ValidLoginUUID(attemptID) {
		log.Warn("alert delivery retry claim invalid")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), alertDeliveryRetryStoreTimeout)
	failed := callAlertDeliveryRetryUnavailable(ctx, store, attemptID)
	cancel()
	if failed {
		log.Warn("alert delivery retry unavailable completion unknown", "request_id", attemptID)
		return
	}
	log.Info("alert delivery retry unavailable", "request_id", attemptID)
}

func callAlertDeliveryRetryClaim(ctx context.Context, store storage.AlertDeliveryRetryWorkerStore) (
	claim storage.AlertDeliveryRetryClaim, claimed bool, failed bool,
) {
	defer func() {
		if recover() != nil {
			claim = storage.AlertDeliveryRetryClaim{}
			claimed = false
			failed = true
		}
	}()
	claim, claimed, err := store.ClaimAlertDeliveryRetry(ctx)
	return claim, claimed, err != nil
}

func callAlertDeliveryRetryStart(ctx context.Context, store storage.AlertDeliveryRetryWorkerStore,
	payload storage.AlertDeliveryPayload, sourceAttemptID string,
) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store.StartAlertDeliveryRetry(ctx, payload, sourceAttemptID) != nil
}

func callAlertDeliveryRetryComplete(ctx context.Context, store storage.AlertDeliveryRetryWorkerStore,
	attemptID, status string,
) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store.CompleteAlertDeliveryRetry(ctx, attemptID, status) != nil
}

func callAlertDeliveryRetryUnavailable(ctx context.Context, store storage.AlertDeliveryRetryWorkerStore,
	attemptID string,
) (failed bool) {
	defer func() {
		if recover() != nil {
			failed = true
		}
	}()
	return store.MarkAlertDeliveryRetryUnavailable(ctx, attemptID) != nil
}

func callAlertDeliveryRetrySender(ctx context.Context, sender alertDeliveryRetrySender,
	orgID, text string,
) (accepted bool, unavailable bool) {
	defer func() {
		if recover() != nil {
			accepted = false
			unavailable = false
		}
	}()
	if ctx == nil || sender == nil {
		return false, true
	}
	var err error
	if scoped, ok := sender.(tenantAlertDeliveryRetrySender); ok {
		err = scoped.SendForOrg(ctx, orgID, text)
	} else {
		err = sender.Send(ctx, text)
	}
	return err == nil, safeAlertRetryUnavailable(err)
}

func safeAlertRetryUnavailable(err error) (matched bool) {
	defer func() {
		if recover() != nil {
			matched = false
		}
	}()
	return err == alertconfig.ErrUnavailable
}
