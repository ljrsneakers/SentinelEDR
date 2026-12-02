// Package hostcontrol coordinates the two-heartbeat commit protocol for
// independently approved host response actions.
package hostcontrol

import (
	"github.com/sentineledr/agent/internal/core/transport"
	"github.com/sentineledr/agent/internal/response/hostaction"
)

const (
	StatusExecuting        = "executing"
	StatusSucceeded        = "succeeded"
	StatusFailed           = "failed"
	StatusStale            = "stale"
	StatusExecutionUnknown = "execution_unknown"
)

type fileExecutor interface {
	Execute(hostaction.FileRequest) hostaction.FileResult
	Restore(hostaction.RestoreFileRequest) hostaction.FileResult
}

type processExecutor interface {
	Execute(hostaction.ProcessRequest) hostaction.ProcessResult
}

// Coordinator retains one exact command until Center has committed an
// executing ACK and redelivered that same immutable identity. Terminal ACKs
// are likewise retained until a successful heartbeat accepts them.
type Coordinator struct {
	file    fileExecutor
	process processExecutor
	command *transport.HostResponseCommand
	ack     *transport.HostResponseAck
}

func New(file fileExecutor, processes ...processExecutor) *Coordinator {
	coordinator := &Coordinator{file: file}
	if len(processes) == 1 {
		coordinator.process = processes[0]
	}
	return coordinator
}

func (c *Coordinator) PendingAcks() []transport.HostResponseAck {
	if c == nil || c.ack == nil {
		return nil
	}
	return []transport.HostResponseAck{*c.ack}
}

// AcceptSuccess advances local state only after the transport reports a
// successful heartbeat. false means the response violated the expected exact
// redelivery sequence; existing state is retained for a retry.
func (c *Coordinator) AcceptSuccess(received *transport.HostResponseCommand) bool {
	if c == nil {
		return received == nil
	}
	if c.ack == nil {
		return c.stage(received)
	}
	switch c.ack.Status {
	case StatusExecuting:
		if received == nil || c.command == nil || *received != *c.command {
			return false
		}
		status := c.execute(*received)
		c.ack = &transport.HostResponseAck{RequestID: received.RequestID, Status: status}
		return true
	case StatusSucceeded, StatusFailed, StatusStale, StatusExecutionUnknown:
		c.command = nil
		c.ack = nil
		return c.stage(received)
	default:
		return false
	}
}

func (c *Coordinator) stage(command *transport.HostResponseCommand) bool {
	if command == nil {
		return true
	}
	copyCommand := *command
	c.command = &copyCommand
	c.ack = &transport.HostResponseAck{RequestID: command.RequestID, Status: StatusExecuting}
	return true
}

func (c *Coordinator) execute(command transport.HostResponseCommand) (status string) {
	status = StatusExecutionUnknown
	defer func() {
		if recover() != nil {
			status = StatusExecutionUnknown
		}
	}()
	var outcome string
	switch command.Action {
	case hostaction.ActionQuarantineFile:
		if c.file == nil {
			return StatusFailed
		}
		outcome = c.file.Execute(hostaction.FileRequest{
			RequestID: command.RequestID, SourceEventID: command.SourceEventID, Action: command.Action,
			RootID: command.RootID, RelativePath: command.RelativePath,
			ExpectedDevice: command.ExpectedDevice, ExpectedInode: command.ExpectedInode,
			ExpectedNlink: command.ExpectedNlink, ExpectedSize: command.ExpectedSize,
			ExpectedSHA256: command.ExpectedSHA256,
		}).Outcome
	case hostaction.ActionRestoreFile:
		if c.file == nil {
			return StatusFailed
		}
		outcome = c.file.Restore(hostaction.RestoreFileRequest{
			RequestID: command.RequestID, QuarantineRequestID: command.QuarantineRequestID,
			Action: command.Action, RootID: command.RootID,
		}).Outcome
	case hostaction.ActionTerminateProcess:
		if c.process == nil {
			return StatusFailed
		}
		outcome = c.process.Execute(hostaction.ProcessRequest{
			RequestID: command.RequestID, SourceEventID: command.SourceEventID, Action: command.Action,
			BootID: command.BootID, PID: command.PID, ExpectedStartTicks: command.ExpectedStartTicks,
			ExpectedExecutableDevice: command.ExpectedExecutableDevice,
			ExpectedExecutableInode:  command.ExpectedExecutableInode,
			ExpectedUID:              command.ExpectedUID, Escalate: command.Escalate,
		}).Outcome
	default:
		return StatusFailed
	}
	switch outcome {
	case hostaction.OutcomeSucceeded:
		return StatusSucceeded
	case hostaction.OutcomeStaleOrUnsafe:
		return StatusStale
	case hostaction.OutcomeExecutionUnknown:
		return StatusExecutionUnknown
	default:
		return StatusFailed
	}
}
