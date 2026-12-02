package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v4"
)

var hostResponseJobColumns = []string{
	"id", "org_id", "server_id", "agent_id", "source_event_id", "source_event_created_at",
	"action", "target_kind", "root_id", "relative_path", "file_device", "file_inode",
	"file_nlink", "file_size", "file_sha256", "boot_id", "pid", "start_ticks",
	"exe_device", "exe_inode", "uid", "escalate", "status", "prepared_by", "approved_by",
	"created_at", "approval_expires_at", "approved_at", "delivered_at", "executing_at", "completed_at",
	"wire_source_id",
	"quarantine_request_id",
}

func hostResponseJobRow(job HostResponseJob) *pgxmock.Rows {
	var approvedBy any
	if job.ApprovedBy != "" {
		approvedBy = job.ApprovedBy
	}
	// 生产中 quarantine_request_id 仅 restore_file 非空;quarantine_file/terminate_process
	// 行为真正的 SQL NULL(UUID 列,"" 非合法 UUID 更不可能)。用 nil 而非 "" 建行,才能
	// 让 prepare/approve/claim 测试复现生产的 NULL 行形状(承 approved_by 同一约定)。
	var quarantineRequestID any
	if job.QuarantineRequestID != "" {
		quarantineRequestID = job.QuarantineRequestID
	}
	return pgxmock.NewRows(hostResponseJobColumns).AddRow(
		job.ID, job.OrgID, job.ServerID, job.AgentID, job.SourceEventID, job.SourceEventCreatedAt,
		job.Action, job.Identity.TargetKind, job.Identity.RootID, job.Identity.RelativePath,
		job.Identity.FileDevice, job.Identity.FileInode, job.Identity.FileNlink, job.Identity.FileSize,
		job.Identity.FileSHA256, job.Identity.BootID, job.Identity.PID, job.Identity.StartTicks,
		job.Identity.ExeDevice, job.Identity.ExeInode, job.Identity.UID, job.Escalate, job.Status,
		job.PreparedBy, approvedBy, job.CreatedAt, job.ApprovalExpiresAt, job.ApprovedAt,
		job.DeliveredAt, job.ExecutingAt, job.CompletedAt, job.WireSourceID,
		quarantineRequestID,
	)
}

func TestPrepareHostRestoreUsesOnlySourceRequestIdentity(t *testing.T) {
	mock, pg := newMock(t)
	job := validHostResponseJobForTest(HostResponseRestoreFile)
	request := HostRestorePrepare{RequestID: job.ID, OrgID: job.OrgID,
		QuarantineRequestID: job.QuarantineRequestID, ActorUserID: job.PreparedBy,
		ApprovalTTLSeconds: 300}
	mock.ExpectQuery(`sentineledr_prepare_host_restore`).
		WithArgs(request.RequestID, request.OrgID, request.QuarantineRequestID,
			request.ActorUserID, request.ApprovalTTLSeconds).
		WillReturnRows(hostResponseJobRow(job))
	prepared, err := pg.PrepareHostRestore(context.Background(), request)
	if err != nil || prepared.Action != HostResponseRestoreFile ||
		prepared.QuarantineRequestID != request.QuarantineRequestID {
		t.Fatalf("PrepareHostRestore = %+v, %v", prepared, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestPrepareAndApproveHostResponseUseNarrowFunctions(t *testing.T) {
	mock, pg := newMock(t)
	job := validHostResponseJobForTest(HostResponseQuarantineFile)
	prepare := HostResponsePrepare{
		RequestID: job.ID, OrgID: job.OrgID, SourceEventID: job.SourceEventID,
		ActorUserID: job.PreparedBy, Action: job.Action, ApprovalTTLSeconds: 300,
	}
	mock.ExpectQuery(`sentineledr_prepare_host_response`).
		WithArgs(prepare.RequestID, prepare.OrgID, prepare.SourceEventID, prepare.ActorUserID,
			prepare.Action, false, 300).
		WillReturnRows(hostResponseJobRow(job))
	prepared, err := pg.PrepareHostResponse(context.Background(), prepare)
	if err != nil || prepared.ID != job.ID || prepared.Status != HostResponsePrepared {
		t.Fatalf("PrepareHostResponse = %+v, %v", prepared, err)
	}

	now := time.Now().UTC()
	job.Status = HostResponseApproved
	job.ApprovedBy = testHostResponseActor
	job.ApprovedAt = &now
	mock.ExpectQuery(`sentineledr_approve_host_response`).
		WithArgs(job.OrgID, job.ID, testHostResponseActor, testHostResponseHost).
		WillReturnRows(hostResponseJobRow(job))
	approved, err := pg.ApproveHostResponse(context.Background(), HostResponseApproval{
		OrgID: job.OrgID, RequestID: job.ID, ActorUserID: testHostResponseActor,
		ConfirmHostname: testHostResponseHost,
	})
	if err != nil || approved.Status != HostResponseApproved || approved.ApprovedBy != testHostResponseActor {
		t.Fatalf("ApproveHostResponse = %+v, %v", approved, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

func TestClaimAndAckHostResponse(t *testing.T) {
	mock, pg := newMock(t)
	job := validHostResponseJobForTest(HostResponseTerminateProcess)
	now := time.Now().UTC()
	job.Status = HostResponseDelivered
	job.ApprovedBy = testHostResponseActor
	job.ApprovedAt, job.DeliveredAt = &now, &now
	mock.ExpectQuery(`FROM public\.sentineledr_claim_host_response\(\$1::uuid\)`).
		WithArgs(job.AgentID).WillReturnRows(hostResponseJobRow(job))
	claimed, err := pg.ClaimHostResponse(context.Background(), job.AgentID)
	if err != nil || claimed == nil || claimed.ID != job.ID || claimed.Status != HostResponseDelivered {
		t.Fatalf("ClaimHostResponse = %+v, %v", claimed, err)
	}
	mock.ExpectQuery(`sentineledr_ack_host_response`).
		WithArgs(job.AgentID, job.ID, HostResponseExecutionUnknown).
		WillReturnRows(pgxmock.NewRows([]string{"accepted"}).AddRow(true))
	if err := pg.AckHostResponse(context.Background(), job.AgentID, HostResponseAck{
		RequestID: job.ID, Status: HostResponseExecutionUnknown,
	}); err != nil {
		t.Fatalf("AckHostResponse: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectations: %v", err)
	}
}

// TestScanHostResponseJobAcceptsNullQuarantineRequestID 锁定写回路径回归:
// quarantine_file / terminate_process 作业的 quarantine_request_id 在生产恒为 SQL NULL
// (CHECK@0100),而 prepare 只接受这两种动作。scanHostResponseJob 若把该 NULL 列扫进裸
// *string,pgx 会报 "cannot scan NULL into *string" → PrepareHostResponse /
// ApproveHostResponse / ClaimHostResponse 整条 500(claim 更在 agent 命令投递 ingest
// 路径)。此处覆盖两条不同的 rowtype 展开形状:(func()).*(prepare/approve)与
// SETOF(claim)。注意:与 M4.481a 同理,pgxmock 对 NULL→裸标量不可证伪(这正是 bug
// 得以上线之因);真正的 falsifying 守卫是同包 TestPgxNullUUIDScanSemantics(真 pgx
// pgtype.Map 断言 NULL→*string 必报错、NULL→pgtype.Text 成功)。
func TestScanHostResponseJobAcceptsNullQuarantineRequestID(t *testing.T) {
	// prepare:quarantine_file 作业,quarantine_request_id 恒 NULL((func()).* 展开)。
	t.Run("prepare quarantine_file", func(t *testing.T) {
		mock, pg := newMock(t)
		job := validHostResponseJobForTest(HostResponseQuarantineFile)
		if job.QuarantineRequestID != "" {
			t.Fatalf("fixture invariant broken: quarantine_file job must have empty qri")
		}
		request := HostResponsePrepare{
			RequestID: job.ID, OrgID: job.OrgID, SourceEventID: job.SourceEventID,
			ActorUserID: job.PreparedBy, Action: job.Action, ApprovalTTLSeconds: 300,
		}
		mock.ExpectQuery(`sentineledr_prepare_host_response`).
			WithArgs(request.RequestID, request.OrgID, request.SourceEventID, request.ActorUserID,
				request.Action, false, 300).
			WillReturnRows(hostResponseJobRow(job))
		prepared, err := pg.PrepareHostResponse(context.Background(), request)
		if err != nil {
			t.Fatalf("PrepareHostResponse errored on NULL quarantine_request_id: %v", err)
		}
		if prepared.QuarantineRequestID != "" {
			t.Fatalf("QuarantineRequestID = %q, want empty for NULL", prepared.QuarantineRequestID)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("expectations: %v", err)
		}
	})

	// claim:terminate_process 作业,quarantine_request_id 恒 NULL(SETOF 展开)。
	t.Run("claim terminate_process", func(t *testing.T) {
		mock, pg := newMock(t)
		job := validHostResponseJobForTest(HostResponseTerminateProcess)
		if job.QuarantineRequestID != "" {
			t.Fatalf("fixture invariant broken: terminate_process job must have empty qri")
		}
		now := time.Now().UTC()
		job.Status = HostResponseDelivered
		job.ApprovedBy = testHostResponseActor
		job.ApprovedAt, job.DeliveredAt = &now, &now
		mock.ExpectQuery(`FROM public\.sentineledr_claim_host_response\(\$1::uuid\)`).
			WithArgs(job.AgentID).WillReturnRows(hostResponseJobRow(job))
		claimed, err := pg.ClaimHostResponse(context.Background(), job.AgentID)
		if err != nil {
			t.Fatalf("ClaimHostResponse errored on NULL quarantine_request_id: %v", err)
		}
		if claimed == nil || claimed.QuarantineRequestID != "" {
			t.Fatalf("ClaimHostResponse = %+v, want non-nil with empty qri", claimed)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Fatalf("expectations: %v", err)
		}
	})
}

func TestHostResponseErrorsAreClassified(t *testing.T) {
	mock, pg := newMock(t)
	job := validHostResponseJobForTest(HostResponseQuarantineFile)
	request := HostResponsePrepare{
		RequestID: job.ID, OrgID: job.OrgID, SourceEventID: job.SourceEventID,
		ActorUserID: job.PreparedBy, Action: job.Action, ApprovalTTLSeconds: 300,
	}
	mock.ExpectQuery(`sentineledr_prepare_host_response`).
		WithArgs(request.RequestID, request.OrgID, request.SourceEventID, request.ActorUserID,
			request.Action, false, 300).
		WillReturnError(&pgconn.PgError{Code: "23505", Message: "secret collision"})
	if _, err := pg.PrepareHostResponse(context.Background(), request); !errors.Is(err, ErrHostResponseConflict) {
		t.Fatalf("collision error = %v", err)
	}
	mock.ExpectQuery(`sentineledr_ack_host_response`).
		WithArgs(job.AgentID, job.ID, HostResponseFailed).
		WillReturnRows(pgxmock.NewRows([]string{"accepted"}).AddRow(false))
	if err := pg.AckHostResponse(context.Background(), job.AgentID, HostResponseAck{
		RequestID: job.ID, Status: HostResponseFailed,
	}); !errors.Is(err, ErrHostResponseConflict) {
		t.Fatalf("ack conflict error = %v", err)
	}
}
