package storage

import (
	"testing"
	"time"
)

const (
	testHostResponseID     = "95000000-0000-4000-8000-000000000001"
	testHostResponseOrg    = "95000000-0000-4000-8000-000000000002"
	testHostResponseServer = "95000000-0000-4000-8000-000000000003"
	testHostResponseAgent  = "95000000-0000-4000-8000-000000000004"
	testHostResponseActor  = "95000000-0000-4000-8000-000000000005"
	testHostResponseBoot   = "95000000-0000-4000-8000-000000000006"
	testHostResponseWire   = "95000000-0000-4000-8000-000000000007"
	testHostResponseSource = "95000000-0000-4000-8000-000000000008"
	testHostResponseDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testHostResponseRootID = "fim-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testHostResponseHost   = "edge-01.example.internal"
)

func validHostResponseJobForTest(action string) HostResponseJob {
	now := time.Now().UTC().Truncate(time.Microsecond)
	job := HostResponseJob{
		ID: testHostResponseID, OrgID: testHostResponseOrg, ServerID: testHostResponseServer,
		AgentID: testHostResponseAgent, SourceEventID: 95, SourceEventCreatedAt: now.Add(-time.Minute),
		WireSourceID: testHostResponseWire,
		Action:       action, Status: HostResponsePrepared, PreparedBy: testHostResponseActor,
		CreatedAt: now, ApprovalExpiresAt: now.Add(5 * time.Minute),
	}
	switch action {
	case HostResponseQuarantineFile:
		job.Identity = HostResponseIdentity{
			TargetKind: "file", RootID: testHostResponseRootID, RelativePath: "site/index.php",
			FileDevice: "1", FileInode: "2", FileNlink: "1", FileSize: "7",
			FileSHA256: testHostResponseDigest,
		}
	case HostResponseRestoreFile:
		job.QuarantineRequestID = testHostResponseSource
		job.Identity = HostResponseIdentity{TargetKind: "file", RootID: testHostResponseRootID}
	default:
		job.Identity = HostResponseIdentity{
			TargetKind: "process", BootID: testHostResponseBoot, PID: "42", StartTicks: "7",
			ExeDevice: "8", ExeInode: "9", UID: "1000",
		}
	}
	return job
}

func TestValidateHostResponseJobIdentitiesAndStates(t *testing.T) {
	for _, action := range []string{HostResponseQuarantineFile, HostResponseRestoreFile, HostResponseTerminateProcess} {
		job := validHostResponseJobForTest(action)
		if err := ValidateHostResponseJob(job); err != nil {
			t.Fatalf("valid %s job rejected: %v", action, err)
		}
	}

	tests := []struct {
		name string
		edit func(*HostResponseJob)
	}{
		{name: "absolute path", edit: func(j *HostResponseJob) { j.Identity.RelativePath = "/site/index.php" }},
		{name: "hard link", edit: func(j *HostResponseJob) { j.Identity.FileNlink = "2" }},
		{name: "oversized file", edit: func(j *HostResponseJob) { j.Identity.FileSize = "134217729" }},
		{name: "mixed identity", edit: func(j *HostResponseJob) { j.Identity.PID = "42" }},
		{name: "long approval", edit: func(j *HostResponseJob) { j.ApprovalExpiresAt = j.CreatedAt.Add(601 * time.Second) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			job := validHostResponseJobForTest(HostResponseQuarantineFile)
			tc.edit(&job)
			if err := ValidateHostResponseJob(job); err != ErrInvalidHostResponse {
				t.Fatalf("validation error = %v", err)
			}
		})
	}

	job := validHostResponseJobForTest(HostResponseTerminateProcess)
	now := time.Now().UTC()
	job.Status = HostResponseExecutionUnknown
	job.ApprovedBy = testHostResponseActor
	job.ApprovedAt, job.DeliveredAt, job.ExecutingAt, job.CompletedAt = &now, &now, &now, &now
	if err := ValidateHostResponseJob(job); err != nil {
		t.Fatalf("valid unknown terminal rejected: %v", err)
	}
}

func TestValidateHostResponseRequests(t *testing.T) {
	prepare := HostResponsePrepare{
		RequestID: testHostResponseID, OrgID: testHostResponseOrg, SourceEventID: 95,
		ActorUserID: testHostResponseActor, Action: HostResponseTerminateProcess,
		ApprovalTTLSeconds: 600,
	}
	if err := ValidateHostResponsePrepare(prepare); err != nil {
		t.Fatalf("valid prepare rejected: %v", err)
	}
	restore := HostRestorePrepare{RequestID: testHostResponseID, OrgID: testHostResponseOrg,
		QuarantineRequestID: testHostResponseSource, ActorUserID: testHostResponseActor,
		ApprovalTTLSeconds: 300}
	if err := ValidateHostRestorePrepare(restore); err != nil {
		t.Fatalf("valid restore prepare rejected: %v", err)
	}
	restore.QuarantineRequestID = restore.RequestID
	if err := ValidateHostRestorePrepare(restore); err != ErrInvalidHostResponse {
		t.Fatalf("self restore source error = %v", err)
	}
	approval := HostResponseApproval{OrgID: testHostResponseOrg, RequestID: testHostResponseID,
		ActorUserID: testHostResponseActor, ConfirmHostname: testHostResponseHost}
	if err := ValidateHostResponseApproval(approval); err != nil {
		t.Fatalf("valid approval rejected: %v", err)
	}
	approval.ConfirmHostname = ""
	if err := ValidateHostResponseApproval(approval); err != ErrInvalidHostResponse {
		t.Fatalf("empty hostname approval error = %v", err)
	}
	prepare.Action = HostResponseQuarantineFile
	prepare.Escalate = true
	if err := ValidateHostResponsePrepare(prepare); err != ErrInvalidHostResponse {
		t.Fatalf("file escalation error = %v", err)
	}
	if err := ValidateHostResponseAck(testHostResponseAgent, HostResponseAck{
		RequestID: testHostResponseID, Status: HostResponseExecutionUnknown,
	}); err != nil {
		t.Fatalf("valid ack rejected: %v", err)
	}
	if err := ValidateHostResponseAck(testHostResponseAgent, HostResponseAck{
		RequestID: testHostResponseID, Status: HostResponsePrepared,
	}); err != ErrInvalidHostResponse {
		t.Fatalf("unsafe ack error = %v", err)
	}
}
