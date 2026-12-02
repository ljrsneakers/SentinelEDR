package hostcontrol

import (
	"testing"

	"github.com/sentineledr/agent/internal/core/transport"
	"github.com/sentineledr/agent/internal/response/hostaction"
)

type fakeFileExecutor struct {
	calls        int
	restoreCalls int
	outcome      string
	panicV       any
}

type fakeProcessExecutor struct {
	calls   int
	outcome string
	panicV  any
}

func (f *fakeProcessExecutor) Execute(req hostaction.ProcessRequest) hostaction.ProcessResult {
	f.calls++
	if f.panicV != nil {
		panic(f.panicV)
	}
	return hostaction.ProcessResult{RequestID: req.RequestID, Outcome: f.outcome}
}

func (f *fakeFileExecutor) Execute(req hostaction.FileRequest) hostaction.FileResult {
	f.calls++
	if f.panicV != nil {
		panic(f.panicV)
	}
	return hostaction.FileResult{RequestID: req.RequestID, Outcome: f.outcome}
}

func (f *fakeFileExecutor) Restore(req hostaction.RestoreFileRequest) hostaction.FileResult {
	f.restoreCalls++
	if f.panicV != nil {
		panic(f.panicV)
	}
	return hostaction.FileResult{RequestID: req.RequestID, Outcome: f.outcome}
}

func validFileCommand() transport.HostResponseCommand {
	return transport.HostResponseCommand{
		RequestID: "00000000-0000-4000-8000-000000000001", SourceEventID: "00000000-0000-4000-8000-000000000002",
		Action: hostaction.ActionQuarantineFile, RootID: "fim-0123456789abcdef0123456789abcdef",
		RelativePath: "public/shell.php", ExpectedDevice: 1, ExpectedInode: 2, ExpectedNlink: 1,
		ExpectedSize: 3, ExpectedSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
}

func validRestoreCommand() transport.HostResponseCommand {
	return transport.HostResponseCommand{
		RequestID:           "00000000-0000-4000-8000-000000000004",
		QuarantineRequestID: "00000000-0000-4000-8000-000000000001",
		Action:              hostaction.ActionRestoreFile, RootID: "fim-0123456789abcdef0123456789abcdef",
	}
}

func TestCoordinatorRestoresOnlyAfterExecutingAckAndExactRedelivery(t *testing.T) {
	executor := &fakeFileExecutor{outcome: hostaction.OutcomeSucceeded}
	coordinator := New(executor)
	command := validRestoreCommand()
	if !coordinator.AcceptSuccess(&command) || executor.calls != 0 || executor.restoreCalls != 0 {
		t.Fatal("first restore delivery executed before executing ACK commit")
	}
	changed := command
	changed.QuarantineRequestID = "00000000-0000-4000-8000-000000000005"
	if coordinator.AcceptSuccess(&changed) || executor.restoreCalls != 0 {
		t.Fatal("changed quarantine identity advanced restore")
	}
	if !coordinator.AcceptSuccess(&command) || executor.restoreCalls != 1 || executor.calls != 0 ||
		coordinator.PendingAcks()[0].Status != StatusSucceeded {
		t.Fatalf("restore terminal ACK = %#v calls=%d/%d", coordinator.PendingAcks(), executor.calls, executor.restoreCalls)
	}
}

func TestCoordinatorRequiresExecutingAckCommitAndExactRedelivery(t *testing.T) {
	executor := &fakeFileExecutor{outcome: hostaction.OutcomeSucceeded}
	coordinator := New(executor)
	command := validFileCommand()
	if !coordinator.AcceptSuccess(&command) || executor.calls != 0 {
		t.Fatal("first delivery executed before executing ACK was committed")
	}
	acks := coordinator.PendingAcks()
	if len(acks) != 1 || acks[0].Status != StatusExecuting || acks[0].RequestID != command.RequestID {
		t.Fatalf("executing ACK = %#v", acks)
	}
	changed := command
	changed.ExpectedInode++
	if coordinator.AcceptSuccess(&changed) || executor.calls != 0 || coordinator.PendingAcks()[0].Status != StatusExecuting {
		t.Fatal("mismatched redelivery advanced coordinator")
	}
	if !coordinator.AcceptSuccess(&command) || executor.calls != 1 || coordinator.PendingAcks()[0].Status != StatusSucceeded {
		t.Fatal("exact redelivery did not execute once")
	}
	if !coordinator.AcceptSuccess(nil) || coordinator.PendingAcks() != nil {
		t.Fatal("terminal ACK success did not retire local state")
	}
}

func TestCoordinatorRetainsAcksAcrossNoTransportSuccess(t *testing.T) {
	coordinator := New(&fakeFileExecutor{outcome: hostaction.OutcomeSucceeded})
	command := validFileCommand()
	coordinator.AcceptSuccess(&command)
	first := coordinator.PendingAcks()
	second := coordinator.PendingAcks()
	if len(first) != 1 || len(second) != 1 || first[0] != second[0] {
		t.Fatalf("pending ACK changed without success: %#v %#v", first, second)
	}
}

func TestCoordinatorMapsSafeTerminalStatesAndPanic(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome string
		panicV  any
		want    string
	}{
		{name: "stale", outcome: hostaction.OutcomeStaleOrUnsafe, want: StatusStale},
		{name: "failed", outcome: hostaction.OutcomeRejected, want: StatusFailed},
		{name: "unknown", outcome: hostaction.OutcomeExecutionUnknown, want: StatusExecutionUnknown},
		{name: "panic", panicV: "sensitive-executor-panic", want: StatusExecutionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coordinator := New(&fakeFileExecutor{outcome: tc.outcome, panicV: tc.panicV})
			command := validFileCommand()
			coordinator.AcceptSuccess(&command)
			if !coordinator.AcceptSuccess(&command) || coordinator.PendingAcks()[0].Status != tc.want {
				t.Fatalf("terminal ACK = %#v, want %s", coordinator.PendingAcks(), tc.want)
			}
		})
	}
}

func TestCoordinatorFailsClosedForProductionProcessRequest(t *testing.T) {
	executor := &fakeFileExecutor{outcome: hostaction.OutcomeSucceeded}
	coordinator := New(executor)
	command := transport.HostResponseCommand{
		RequestID: "00000000-0000-4000-8000-000000000001", SourceEventID: "00000000-0000-4000-8000-000000000002",
		Action: hostaction.ActionTerminateProcess, BootID: "00000000-0000-4000-8000-000000000003",
		PID: 4321, ExpectedStartTicks: 5, ExpectedExecutableDevice: 6, ExpectedExecutableInode: 7,
	}
	coordinator.AcceptSuccess(&command)
	if !coordinator.AcceptSuccess(&command) || coordinator.PendingAcks()[0].Status != StatusFailed || executor.calls != 0 {
		t.Fatalf("process request was not locally rejected: acks=%#v calls=%d", coordinator.PendingAcks(), executor.calls)
	}
}

func TestCoordinatorExecutesConfiguredProcessOnlyAfterExactRedelivery(t *testing.T) {
	process := &fakeProcessExecutor{outcome: hostaction.OutcomeSucceeded}
	coordinator := New(nil, process)
	command := transport.HostResponseCommand{
		RequestID: "00000000-0000-4000-8000-000000000001", SourceEventID: "00000000-0000-4000-8000-000000000002",
		Action: hostaction.ActionTerminateProcess, BootID: "00000000-0000-4000-8000-000000000003",
		PID: 4321, ExpectedStartTicks: 5, ExpectedExecutableDevice: 6, ExpectedExecutableInode: 7,
	}
	if !coordinator.AcceptSuccess(&command) || process.calls != 0 {
		t.Fatal("process executed before executing ACK commit")
	}
	if !coordinator.AcceptSuccess(&command) || process.calls != 1 ||
		coordinator.PendingAcks()[0].Status != StatusSucceeded {
		t.Fatalf("process terminal ACK = %#v calls=%d", coordinator.PendingAcks(), process.calls)
	}

	panicking := New(nil, &fakeProcessExecutor{panicV: "sensitive-process-panic"})
	panicking.AcceptSuccess(&command)
	if !panicking.AcceptSuccess(&command) || panicking.PendingAcks()[0].Status != StatusExecutionUnknown {
		t.Fatalf("process panic ACK = %#v", panicking.PendingAcks())
	}
}

func TestCoordinatorCanStageNextRequestAfterTerminalAck(t *testing.T) {
	coordinator := New(&fakeFileExecutor{outcome: hostaction.OutcomeSucceeded})
	first := validFileCommand()
	coordinator.AcceptSuccess(&first)
	coordinator.AcceptSuccess(&first)
	second := first
	second.RequestID = "00000000-0000-4000-8000-000000000003"
	if !coordinator.AcceptSuccess(&second) {
		t.Fatal("next request was rejected after terminal ACK")
	}
	acks := coordinator.PendingAcks()
	if len(acks) != 1 || acks[0].RequestID != second.RequestID || acks[0].Status != StatusExecuting {
		t.Fatalf("next ACK = %#v", acks)
	}
}
