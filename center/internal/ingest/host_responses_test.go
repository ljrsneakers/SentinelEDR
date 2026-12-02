package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/center/internal/storage"
)

const (
	testHostResponseRequest = "37800000-0000-4000-8000-000000000001"
	testHostResponseOrg     = "37800000-0000-4000-8000-000000000002"
	testHostResponseServer  = "37800000-0000-4000-8000-000000000003"
	testHostResponseAgent   = "37800000-0000-4000-8000-000000000004"
	testHostResponseActor   = "37800000-0000-4000-8000-000000000005"
	testHostResponseWire    = "37800000-0000-4000-8000-000000000006"
	testHostResponseBoot    = "37800000-0000-4000-8000-000000000007"
)

type fakeHostResponseDelivery struct {
	job      *storage.HostResponseJob
	ack      storage.HostResponseAck
	ackErr   error
	claimErr error
	panicAck bool
	panicGet bool
}

func (f *fakeHostResponseDelivery) ClaimHostResponse(context.Context, string) (*storage.HostResponseJob, error) {
	if f.panicGet {
		panic("secret host response claim panic")
	}
	return f.job, f.claimErr
}

func (f *fakeHostResponseDelivery) AckHostResponse(_ context.Context, _ string, ack storage.HostResponseAck) error {
	if f.panicAck {
		panic("secret host response ack panic")
	}
	f.ack = ack
	return f.ackErr
}

func validDeliveredHostResponse(action string) storage.HostResponseJob {
	now := time.Now().UTC().Truncate(time.Microsecond)
	job := storage.HostResponseJob{
		ID: testHostResponseRequest, OrgID: testHostResponseOrg, ServerID: testHostResponseServer,
		AgentID: testHostResponseAgent, SourceEventID: 378, SourceEventCreatedAt: now.Add(-time.Minute),
		WireSourceID: testHostResponseWire, Action: action, Status: storage.HostResponseDelivered,
		PreparedBy: testHostResponseActor, ApprovedBy: testHostResponseActor,
		CreatedAt: now.Add(-time.Second), ApprovalExpiresAt: now.Add(4 * time.Minute),
		ApprovedAt: &now, DeliveredAt: &now,
	}
	switch action {
	case storage.HostResponseQuarantineFile:
		job.Identity = storage.HostResponseIdentity{
			TargetKind: "file", RootID: "fim-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			RelativePath: "site/index.php", FileDevice: "11", FileInode: "12",
			FileNlink: "1", FileSize: "13",
			FileSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}
	case storage.HostResponseRestoreFile:
		job.QuarantineRequestID = testHostResponseWire
		job.WireSourceID = "37800000-0000-4000-8000-000000000008"
		job.Identity = storage.HostResponseIdentity{
			TargetKind: "file", RootID: "fim-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}
	default:
		job.Identity = storage.HostResponseIdentity{
			TargetKind: "process", BootID: testHostResponseBoot, PID: "42", StartTicks: "43",
			ExeDevice: "44", ExeInode: "45", UID: "1000",
		}
	}
	return job
}

func TestHostResponseCommandConversionFreezesExactIdentity(t *testing.T) {
	file, ok := hostResponseCommandFromJob(validDeliveredHostResponse(storage.HostResponseQuarantineFile))
	if !ok || file.SourceEventID != testHostResponseWire || file.ExpectedDevice != 11 ||
		file.ExpectedInode != 12 || file.ExpectedNlink != 1 || file.ExpectedSize != 13 || file.PID != 0 {
		t.Fatalf("file command = %+v, valid=%v", file, ok)
	}
	process, ok := hostResponseCommandFromJob(validDeliveredHostResponse(storage.HostResponseTerminateProcess))
	if !ok || process.BootID != testHostResponseBoot || process.PID != 42 ||
		process.ExpectedStartTicks != 43 || process.ExpectedExecutableDevice != 44 ||
		process.ExpectedExecutableInode != 45 || process.ExpectedUID != 1000 || process.RootID != "" {
		t.Fatalf("process command = %+v, valid=%v", process, ok)
	}
	restore, ok := hostResponseCommandFromJob(validDeliveredHostResponse(storage.HostResponseRestoreFile))
	if !ok || restore.QuarantineRequestID != testHostResponseWire || restore.SourceEventID != "" ||
		restore.RootID == "" || restore.RelativePath != "" || restore.ExpectedSHA256 != "" || restore.PID != 0 {
		t.Fatalf("restore command = %+v, valid=%v", restore, ok)
	}
	restoreRaw, err := json.Marshal(restore)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"source_event_id", "relative_path", "expected_sha256", "pid", "boot_id"} {
		if strings.Contains(string(restoreRaw), forbidden) {
			t.Fatalf("restore wire contains forbidden field %q: %s", forbidden, restoreRaw)
		}
	}
	raw, err := json.Marshal(process)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"absolute_path", "command_line", "shell", "signal", "environment", "detail"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("host response wire contains forbidden field %q: %s", forbidden, raw)
		}
	}
}

func TestHostResponseDeliveryBoundaryFailsClosed(t *testing.T) {
	job := validDeliveredHostResponse(storage.HostResponseTerminateProcess)
	store := &fakeHostResponseDelivery{job: &job}
	server := (&Server{}).WithHostResponses(store)
	if !server.ackHostResponses(t.Context(), testHostResponseAgent, []HostResponseAck{{
		RequestID: testHostResponseRequest, Status: storage.HostResponseExecuting,
	}}) || store.ack.Status != storage.HostResponseExecuting {
		t.Fatalf("ack not persisted: %+v", store.ack)
	}
	command, completed := server.claimHostResponse(t.Context(), testHostResponseAgent)
	if !completed || command == nil || command.RequestID != testHostResponseRequest {
		t.Fatalf("claim = %+v, completed=%v", command, completed)
	}

	store.ackErr = errors.New("secret ack error")
	if server.ackHostResponses(t.Context(), testHostResponseAgent, []HostResponseAck{{
		RequestID: testHostResponseRequest, Status: storage.HostResponseFailed,
	}}) {
		t.Fatal("ack error accepted")
	}
	store.ackErr, store.panicAck = nil, true
	if server.ackHostResponses(t.Context(), testHostResponseAgent, []HostResponseAck{{
		RequestID: testHostResponseRequest, Status: storage.HostResponseFailed,
	}}) {
		t.Fatal("ack panic accepted")
	}
	store.panicAck, store.panicGet = false, true
	if command, completed := server.claimHostResponse(t.Context(), testHostResponseAgent); completed || command != nil {
		t.Fatalf("claim panic = %+v, completed=%v", command, completed)
	}
	store.panicGet = false
	job.WireSourceID = "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"
	if command, completed := server.claimHostResponse(t.Context(), testHostResponseAgent); completed || command != nil {
		t.Fatalf("invalid success value = %+v, completed=%v", command, completed)
	}
}

func TestHeartbeatHostResponseAckBoundary(t *testing.T) {
	valid := HeartbeatRequest{HostResponseAcks: []HostResponseAck{{
		RequestID: testHostResponseRequest, Status: storage.HostResponseExecutionUnknown,
	}}}
	if !validHeartbeatRequest(valid) {
		t.Fatal("valid host response ack rejected")
	}
	valid.HostResponseAcks[0].Status = storage.HostResponsePrepared
	if validHeartbeatRequest(valid) {
		t.Fatal("unsafe host response status accepted")
	}
	valid.HostResponseAcks[0].Status = storage.HostResponseFailed
	valid.HostResponseAcks[0].RequestID = "ABCDEFAB-CDEF-4ABC-8DEF-ABCDEFABCDEF"
	if validHeartbeatRequest(valid) {
		t.Fatal("non-canonical request identity accepted")
	}
}
