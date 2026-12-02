package upgrade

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
	Release    Release
}

type Ack struct {
	JobID      string
	ClaimEpoch int64
	SHA256     string
	Status     string
	Restart    bool
	Report     bool
}

// Fetcher retrieves only the digest-addressed artifact from the already
// authenticated Center connection. Implementations must not accept arbitrary
// URLs or redirects.
type Fetcher interface {
	FetchRelease(ctx context.Context, sha256 string, size int64, consume func(io.Reader) error) error
}

type Executor struct {
	Manager Manager
	Fetcher Fetcher
}

func (e *Executor) Run(ctx context.Context, command Command) (ack Ack) {
	validIdentity := e != nil && validUUID(command.JobID) && command.ClaimEpoch > 0 &&
		validateRelease(command.Release, e.Manager.architecture()) == nil
	ack = Ack{JobID: safeJobID(command.JobID), ClaimEpoch: command.ClaimEpoch,
		SHA256: command.Release.SHA256, Status: StatusFailed, Report: validIdentity}
	defer func() {
		if recover() != nil {
			ack = Ack{JobID: safeJobID(command.JobID), ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Release.SHA256, Status: StatusFailed, Report: validIdentity}
		}
	}()
	if e == nil || e.Fetcher == nil || ctx == nil || !validIdentity {
		return ack
	}
	if e.Manager.hasLegacyState(command.JobID, command.Release) {
		ack.Report = false
		return ack
	}
	if state, ok := e.Manager.StateFor(command.JobID, command.ClaimEpoch); ok {
		if !sameRelease(state.Release, command.Release) {
			return ack
		}
		switch state.Status {
		case "pending":
			return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Release.SHA256, Status: StatusStaged, Restart: true, Report: true}
		case "booting":
			return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Release.SHA256, Status: StatusStaged, Report: true}
		case "succeeded":
			return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Release.SHA256, Status: StatusSucceeded, Report: true}
		case "rolled_back":
			return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
				SHA256: command.Release.SHA256, Status: StatusRolledBack, Report: true}
		default:
			return ack
		}
	}
	err := e.Fetcher.FetchRelease(ctx, command.Release.SHA256, command.Release.Size, func(src io.Reader) error {
		return e.Manager.Stage(ctx, command.JobID, command.ClaimEpoch, command.Release, src)
	})
	if err != nil {
		return ack
	}
	return Ack{JobID: command.JobID, ClaimEpoch: command.ClaimEpoch,
		SHA256: command.Release.SHA256, Status: StatusStaged, Restart: true, Report: true}
}

func safeJobID(id string) string {
	if validUUID(id) {
		return id
	}
	return ""
}
