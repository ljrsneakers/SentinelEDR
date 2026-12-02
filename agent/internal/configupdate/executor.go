package configupdate

import (
	"context"
	"io"
)

const (
	StatusStaged     = "staged"
	StatusSucceeded  = "succeeded"
	StatusFailed     = "failed"
	StatusRolledBack = "rolled_back"
)

type Command struct {
	JobID      string
	ClaimEpoch int64
	Bundle     Bundle
}

type Ack struct {
	JobID      string
	ClaimEpoch int64
	SHA256     string
	Status     string
	Restart    bool
	Report     bool
}

type Fetcher interface {
	FetchConfig(ctx context.Context, sha256 string, size int64, consume func(io.Reader) error) error
}

type Executor struct {
	Manager Manager
	Fetcher Fetcher
}

func (e *Executor) Run(ctx context.Context, command Command) (ack Ack) {
	validIdentity := e != nil && validUUID(command.JobID) && command.ClaimEpoch > 0 &&
		validateBundle(command.Bundle) == nil
	ack = Ack{JobID: safeJobID(command.JobID), ClaimEpoch: command.ClaimEpoch,
		SHA256: command.Bundle.SHA256, Status: StatusFailed, Report: validIdentity}
	defer func() {
		if recover() != nil {
			ack = Ack{JobID: safeJobID(command.JobID), ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Bundle.SHA256, Status: StatusFailed, Report: validIdentity}
		}
	}()
	if e == nil || e.Fetcher == nil || ctx == nil || !validIdentity {
		return ack
	}
	if e.Manager.hasLegacyState(command.JobID, command.Bundle) {
		ack.Report = false
		return ack
	}
	if state, ok := e.Manager.StateFor(command.JobID, command.ClaimEpoch); ok {
		if !sameBundle(state.Bundle, command.Bundle) {
			return ack
		}
		switch state.Status {
		case "pending":
			return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Bundle.SHA256, Status: StatusStaged, Restart: true, Report: true}
		case "booting":
			return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Bundle.SHA256, Status: StatusStaged, Report: true}
		case "succeeded":
			return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Bundle.SHA256, Status: StatusSucceeded, Report: true}
		case "rolled_back":
			return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Bundle.SHA256, Status: StatusRolledBack, Report: true}
		default:
			return ack
		}
	}
	err := e.Fetcher.FetchConfig(ctx, command.Bundle.SHA256, command.Bundle.Size, func(src io.Reader) error {
		return e.Manager.Stage(ctx, command.JobID, command.ClaimEpoch, command.Bundle, src)
	})
	if err != nil {
		return ack
	}
	return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
		SHA256: command.Bundle.SHA256, Status: StatusStaged, Restart: true, Report: true}
}

func safeJobID(value string) string {
	if validUUID(value) {
		return value
	}
	return ""
}
