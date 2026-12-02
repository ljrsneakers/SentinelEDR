package toolupgrade

import (
	"context"
	"io"
)

const (
	StatusStaged           = "staged"
	StatusActivated        = "activated"
	StatusSucceeded        = "succeeded"
	StatusFailed           = "failed"
	StatusRolledBack       = "rolled_back"
	StatusExecutionUnknown = "execution_unknown"
)

type Command struct {
	JobID   string
	Release Release
}

type Ack struct {
	JobID  string
	Status string
}

type Fetcher interface {
	FetchMaintenanceRelease(context.Context, string, int64, func(io.Reader) error) error
}

type HealthChecker interface {
	Check(context.Context, string) error
}

type Executor struct {
	Manager Manager
	Fetcher Fetcher
	Checker HealthChecker
}

func (e *Executor) Run(ctx context.Context, command Command) (ack Ack) {
	ack = Ack{JobID: safeJobID(command.JobID), Status: StatusFailed}
	defer func() {
		if recover() != nil {
			ack = Ack{JobID: safeJobID(command.JobID), Status: StatusExecutionUnknown}
		}
	}()
	if e == nil || e.Fetcher == nil || e.Checker == nil || ctx == nil || !validUUID(command.JobID) ||
		validateRelease(command.Release, e.Manager.architecture()) != nil {
		return ack
	}
	state, exists := e.Manager.StateFor(command.JobID)
	if !exists {
		err := e.Fetcher.FetchMaintenanceRelease(ctx, command.Release.SHA256, command.Release.Size,
			func(src io.Reader) error {
				return e.Manager.Stage(ctx, command.JobID, command.Release, src)
			})
		if err != nil {
			return ack
		}
		return Ack{JobID: command.JobID, Status: StatusStaged}
	}
	if !sameRelease(state.Release, command.Release) {
		return ack
	}
	switch state.Status {
	case "pending":
		if err := e.Manager.Prepare(); err != nil {
			return e.rollbackOutcome(command.JobID)
		}
		return e.stateOutcome(command.JobID)
	case "switching":
		if err := e.Manager.Prepare(); err != nil {
			return Ack{JobID: command.JobID, Status: StatusExecutionUnknown}
		}
		return e.stateOutcome(command.JobID)
	case "activated":
		if err := callHealthCheck(ctx, e.Checker, e.Manager.ToolPath); err != nil {
			return e.rollbackOutcome(command.JobID)
		}
		if err := e.Manager.Commit(); err != nil {
			if current, ok := e.Manager.StateFor(command.JobID); ok && current.Status == "succeeded" {
				return Ack{JobID: command.JobID, Status: StatusSucceeded}
			}
			return e.rollbackOutcome(command.JobID)
		}
		return Ack{JobID: command.JobID, Status: StatusSucceeded}
	case "succeeded":
		// The terminal state is durable before the known-good copy is retired.
		// Replays keep the proven success result while retrying that bounded
		// cleanup window after a crash or filesystem error.
		_ = e.Manager.Commit()
		return Ack{JobID: command.JobID, Status: StatusSucceeded}
	case "rolled_back":
		return Ack{JobID: command.JobID, Status: StatusRolledBack}
	default:
		return Ack{JobID: command.JobID, Status: StatusExecutionUnknown}
	}
}

func (e *Executor) rollbackOutcome(jobID string) Ack {
	if err := e.Manager.Rollback(); err != nil {
		return Ack{JobID: jobID, Status: StatusExecutionUnknown}
	}
	return e.stateOutcome(jobID)
}

func (e *Executor) stateOutcome(jobID string) Ack {
	state, ok := e.Manager.StateFor(jobID)
	if !ok {
		return Ack{JobID: jobID, Status: StatusExecutionUnknown}
	}
	switch state.Status {
	case "pending":
		return Ack{JobID: jobID, Status: StatusStaged}
	case "activated":
		return Ack{JobID: jobID, Status: StatusActivated}
	case "succeeded":
		return Ack{JobID: jobID, Status: StatusSucceeded}
	case "rolled_back":
		return Ack{JobID: jobID, Status: StatusRolledBack}
	default:
		return Ack{JobID: jobID, Status: StatusExecutionUnknown}
	}
}

func callHealthCheck(ctx context.Context, checker HealthChecker, path string) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrToolUpgradeFailed
		}
	}()
	if ctx == nil || checker == nil {
		return ErrToolUpgradeFailed
	}
	if err := checker.Check(ctx, path); err != nil {
		return ErrToolUpgradeFailed
	}
	return nil
}

func safeJobID(id string) string {
	if validUUID(id) {
		return id
	}
	return ""
}
