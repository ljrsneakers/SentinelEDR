package ingest

import (
	"context"
	"errors"
	"log/slog"

	"github.com/sentineledr/center/internal/storage"
)

func safeDiagnosticLog(log *slog.Logger, level slog.Level, message string, args ...any) (completed bool) {
	if log == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	log.Log(context.Background(), level, message, args...)
	return true
}

func callTokenClaim(ctx context.Context, store TokenStore, token, hostname, proposedAgentID, keyFingerprint string) (grant storage.EnrollmentGrant, claimed, completed bool) {
	defer func() {
		if recover() != nil {
			grant = storage.EnrollmentGrant{}
			claimed = false
			completed = false
		}
	}()
	if store == nil {
		return storage.EnrollmentGrant{}, false, false
	}
	grant, claimed, err := store.Claim(ctx, token, hostname, proposedAgentID, keyFingerprint)
	return grant, claimed, err == nil
}

func callProvisionAgent(ctx context.Context, store AgentStore, input storage.ProvisionInput) (completed bool) {
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	if store == nil {
		return false
	}
	_, err := store.ProvisionAgent(ctx, input)
	return err == nil
}

type agentAuthorization uint8

const (
	agentAuthorizationUnavailable agentAuthorization = iota
	agentAuthorized
	agentUnknown
	agentDenied
)

func callAuthorizeAgent(ctx context.Context, store AgentStore, agentID, fingerprint string) (result agentAuthorization) {
	defer func() {
		if recover() != nil {
			result = agentAuthorizationUnavailable
		}
	}()
	if ctx == nil || store == nil {
		return agentAuthorizationUnavailable
	}
	err := store.AuthorizeAgent(ctx, agentID, fingerprint)
	switch {
	case err == nil:
		return agentAuthorized
	case errors.Is(err, storage.ErrNotFound):
		return agentUnknown
	case errors.Is(err, storage.ErrAgentUnauthorized):
		return agentDenied
	default:
		return agentAuthorizationUnavailable
	}
}

func callUpdateHeartbeat(ctx context.Context, store AgentStore, agentID, version, fingerprint string) (missing, denied, completed bool) {
	defer func() {
		if recover() != nil {
			missing = false
			denied = false
			completed = false
		}
	}()
	if store == nil {
		return false, false, false
	}
	err := store.UpdateHeartbeat(ctx, agentID, version, fingerprint)
	if err == nil {
		return false, false, true
	}
	if errors.Is(err, storage.ErrNotFound) {
		return true, false, true
	}
	if errors.Is(err, storage.ErrAgentUnauthorized) {
		return false, true, true
	}
	return false, false, false
}

func callSinkIngest(ctx context.Context, sink Sink, agentID string, events []Event) (completed bool) {
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	if sink == nil {
		return false
	}
	return sink.Ingest(ctx, agentID, events) == nil
}

func callAtomicBatchAccept(ctx context.Context, acceptor AtomicBatchAcceptor, agentID string,
	events []Event, maxSeq uint64,
) (response BatchResponse, completed bool) {
	defer func() {
		if recover() != nil {
			response = BatchResponse{}
			completed = false
		}
	}()
	if acceptor == nil {
		return BatchResponse{}, false
	}
	acked, accepted, err := acceptor.AcceptBatch(ctx, agentID, events)
	if err != nil || acked < maxSeq || accepted < 0 || accepted > len(events) {
		return BatchResponse{}, false
	}
	return BatchResponse{AckedSeq: acked, Accepted: accepted}, true
}

func callSeqHighest(tracker SeqTracker, agentID string) (highest uint64, completed bool) {
	defer func() {
		if recover() != nil {
			highest = 0
			completed = false
		}
	}()
	if tracker == nil {
		return 0, false
	}
	return tracker.Highest(agentID), true
}

func callSeqAdvance(tracker SeqTracker, agentID string, seq uint64) (completed bool) {
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	if tracker == nil {
		return false
	}
	tracker.Advance(agentID, seq)
	return true
}

func callAckCommand(ctx context.Context, store storage.CommandStore, agentID string, result storage.CommandResult) (completed bool) {
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	if store == nil {
		return false
	}
	return store.AckCommand(ctx, agentID, result) == nil
}

func callPendingCommands(ctx context.Context, store storage.CommandStore, agentID string) (commands []storage.Command, completed bool) {
	defer func() {
		if recover() != nil {
			commands = nil
			completed = false
		}
	}()
	if store == nil {
		return nil, false
	}
	commands, err := store.PendingCommands(ctx, agentID, maxCommandsPerBeat)
	if err != nil || len(commands) > maxCommandsPerBeat {
		return nil, false
	}
	return append([]storage.Command(nil), commands...), true
}

func callAckAgentUpgrade(ctx context.Context, store storage.AgentUpgradeStore, agentID, version string,
	ack storage.AgentUpgradeAck) (completed bool) {
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	return store != nil && store.AckAgentUpgrade(ctx, agentID, version, ack) == nil
}

func callPendingAgentUpgrade(ctx context.Context, store storage.AgentUpgradeStore, agentID string) (job *storage.AgentUpgradeJob, completed bool) {
	defer func() {
		if recover() != nil {
			job = nil
			completed = false
		}
	}()
	if store == nil {
		return nil, false
	}
	job, err := store.PendingAgentUpgrade(ctx, agentID)
	return job, err == nil
}

func callAuthorizeAgentRelease(ctx context.Context, store storage.AgentUpgradeStore, agentID, digest string) (authorized, completed bool) {
	defer func() {
		if recover() != nil {
			authorized = false
			completed = false
		}
	}()
	if store == nil {
		return false, false
	}
	authorized, err := store.AuthorizeAgentRelease(ctx, agentID, digest)
	return authorized, err == nil
}

func callAckMaintenanceUpgrade(ctx context.Context, store storage.MaintenanceUpgradeStore, agentID string,
	ack storage.MaintenanceUpgradeAck) (completed bool) {
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	return store != nil && store.AckMaintenanceUpgrade(ctx, agentID, ack) == nil
}

func callPendingMaintenanceUpgrade(ctx context.Context, store storage.MaintenanceUpgradeStore,
	agentID string) (job *storage.MaintenanceUpgradeJob, completed bool) {
	defer func() {
		if recover() != nil {
			job = nil
			completed = false
		}
	}()
	if store == nil {
		return nil, false
	}
	job, err := store.PendingMaintenanceUpgrade(ctx, agentID)
	if err != nil || job != nil && (job.AgentID != agentID || storage.ValidateMaintenanceUpgradeJob(*job) != nil) {
		return nil, false
	}
	return job, true
}

func callAuthorizeMaintenanceRelease(ctx context.Context, store storage.MaintenanceUpgradeStore,
	agentID, digest string) (authorized, completed bool) {
	defer func() {
		if recover() != nil {
			authorized = false
			completed = false
		}
	}()
	if store == nil {
		return false, false
	}
	authorized, err := store.AuthorizeMaintenanceRelease(ctx, agentID, digest)
	return authorized, err == nil
}

func callAckAgentConfig(ctx context.Context, store storage.AgentConfigStore, agentID string,
	ack storage.AgentConfigAck) (completed bool) {
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	return store != nil && store.AckAgentConfig(ctx, agentID, ack) == nil
}

func callPendingAgentConfig(ctx context.Context, store storage.AgentConfigStore, agentID string) (job *storage.AgentConfigJob, completed bool) {
	defer func() {
		if recover() != nil {
			job = nil
			completed = false
		}
	}()
	if store == nil {
		return nil, false
	}
	job, err := store.PendingAgentConfig(ctx, agentID)
	if err != nil || job != nil && (job.AgentID != agentID || storage.ValidateAgentConfigJob(*job) != nil ||
		(job.Status != "pending" && job.Status != "delivered" && job.Status != "staged")) {
		return nil, false
	}
	return job, true
}

func callAuthorizeAgentConfig(ctx context.Context, store storage.AgentConfigStore, agentID, digest string) (authorized, completed bool) {
	defer func() {
		if recover() != nil {
			authorized = false
			completed = false
		}
	}()
	if store == nil {
		return false, false
	}
	authorized, err := store.AuthorizeAgentConfig(ctx, agentID, digest)
	return authorized, err == nil
}
