package ingest

import (
	"context"
	"strconv"

	"github.com/sentineledr/center/internal/storage"
)

func (s *Server) ackHostResponses(ctx context.Context, agentID string, acks []HostResponseAck) bool {
	for _, ack := range acks {
		if !callAckHostResponse(ctx, s.hostResponses, agentID, storage.HostResponseAck{
			RequestID: ack.RequestID,
			Status:    ack.Status,
		}) {
			return false
		}
	}
	return true
}

func (s *Server) claimHostResponse(ctx context.Context, agentID string) (*HostResponseCommand, bool) {
	job, completed := callClaimHostResponse(ctx, s.hostResponses, agentID)
	if !completed {
		return nil, false
	}
	if job == nil {
		return nil, true
	}
	command, valid := hostResponseCommandFromJob(*job)
	if !valid {
		return nil, false
	}
	return &command, true
}

func callAckHostResponse(ctx context.Context, store HostResponseDeliveryStore, agentID string,
	ack storage.HostResponseAck) (completed bool) {
	if store == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			completed = false
		}
	}()
	return store.AckHostResponse(ctx, agentID, ack) == nil
}

func callClaimHostResponse(ctx context.Context, store HostResponseDeliveryStore,
	agentID string) (job *storage.HostResponseJob, completed bool) {
	if store == nil {
		return nil, false
	}
	defer func() {
		if recover() != nil {
			job = nil
			completed = false
		}
	}()
	job, err := store.ClaimHostResponse(ctx, agentID)
	if err != nil {
		return nil, false
	}
	if job != nil && (storage.ValidateHostResponseJob(*job) != nil || job.AgentID != agentID ||
		(job.Status != storage.HostResponseDelivered && job.Status != storage.HostResponseExecuting)) {
		return nil, false
	}
	return job, true
}

func hostResponseCommandFromJob(job storage.HostResponseJob) (HostResponseCommand, bool) {
	if storage.ValidateHostResponseJob(job) != nil {
		return HostResponseCommand{}, false
	}
	command := HostResponseCommand{
		RequestID: job.ID,
		Action:    job.Action,
		Escalate:  job.Escalate,
	}
	var valid bool
	switch job.Action {
	case storage.HostResponseQuarantineFile:
		command.SourceEventID = job.WireSourceID
		command.RootID = job.Identity.RootID
		command.RelativePath = job.Identity.RelativePath
		command.ExpectedSHA256 = job.Identity.FileSHA256
		command.ExpectedDevice, valid = parseHostUint(job.Identity.FileDevice, 64)
		if !valid {
			return HostResponseCommand{}, false
		}
		command.ExpectedInode, valid = parseHostUint(job.Identity.FileInode, 64)
		if !valid {
			return HostResponseCommand{}, false
		}
		command.ExpectedNlink, valid = parseHostUint(job.Identity.FileNlink, 64)
		if !valid {
			return HostResponseCommand{}, false
		}
		size, err := strconv.ParseInt(job.Identity.FileSize, 10, 64)
		if err != nil {
			return HostResponseCommand{}, false
		}
		command.ExpectedSize = size
	case storage.HostResponseTerminateProcess:
		command.SourceEventID = job.WireSourceID
		command.BootID = job.Identity.BootID
		pid, err := strconv.ParseInt(job.Identity.PID, 10, 32)
		if err != nil {
			return HostResponseCommand{}, false
		}
		command.PID = int(pid)
		command.ExpectedStartTicks, valid = parseHostUint(job.Identity.StartTicks, 64)
		if !valid {
			return HostResponseCommand{}, false
		}
		command.ExpectedExecutableDevice, valid = parseHostUint(job.Identity.ExeDevice, 64)
		if !valid {
			return HostResponseCommand{}, false
		}
		command.ExpectedExecutableInode, valid = parseHostUint(job.Identity.ExeInode, 64)
		if !valid {
			return HostResponseCommand{}, false
		}
		uid, err := strconv.ParseUint(job.Identity.UID, 10, 32)
		if err != nil {
			return HostResponseCommand{}, false
		}
		command.ExpectedUID = uint32(uid)
	case storage.HostResponseRestoreFile:
		command.QuarantineRequestID = job.QuarantineRequestID
		command.RootID = job.Identity.RootID
	default:
		return HostResponseCommand{}, false
	}
	return command, true
}

func parseHostUint(value string, bits int) (uint64, bool) {
	parsed, err := strconv.ParseUint(value, 10, bits)
	return parsed, err == nil
}
