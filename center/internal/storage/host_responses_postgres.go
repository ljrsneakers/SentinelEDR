package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

var (
	_ HostResponseStore                 = (*Postgres)(nil)
	_ HostResponseSourceEventTimeReader = (*Postgres)(nil)
)

type hostResponseRow interface {
	Scan(dest ...any) error
}

func (p *Postgres) GetHostResponseCandidate(ctx context.Context, orgID string, sourceEventID int64) (HostResponseCandidate, error) {
	if !ValidLoginUUID(orgID) || sourceEventID <= 0 {
		return HostResponseCandidate{}, ErrInvalidHostResponse
	}
	var candidate HostResponseCandidate
	err := p.pool.QueryRow(ctx,
		`SELECT * FROM public.sentineledr_get_host_response_candidate($1::uuid,$2::bigint)`,
		orgID, sourceEventID).Scan(&candidate.SourceEventID, &candidate.ServerID, &candidate.AgentID,
		&candidate.Hostname, &candidate.ObservedAt, &candidate.TargetKind, &candidate.Action)
	if errors.Is(err, pgx.ErrNoRows) {
		return HostResponseCandidate{}, ErrNotFound
	}
	if err != nil {
		return HostResponseCandidate{}, fmt.Errorf("storage: get host response candidate: %w", err)
	}
	if ValidateHostResponseCandidate(candidate, orgID, sourceEventID) != nil {
		return HostResponseCandidate{}, ErrInvalidHostResponse
	}
	return candidate, nil
}

func (p *Postgres) PrepareHostResponse(ctx context.Context, request HostResponsePrepare) (HostResponseJob, error) {
	if ValidateHostResponsePrepare(request) != nil {
		return HostResponseJob{}, ErrInvalidHostResponse
	}
	job, err := scanHostResponseJob(p.pool.QueryRow(ctx,
		`SELECT (public.sentineledr_prepare_host_response(
			$1::uuid,$2::uuid,$3::bigint,$4::uuid,$5::text,$6::boolean,$7::integer)).*`,
		request.RequestID, request.OrgID, request.SourceEventID, request.ActorUserID,
		request.Action, request.Escalate, request.ApprovalTTLSeconds))
	if err != nil {
		return HostResponseJob{}, classifyHostResponseWriteError("prepare", err)
	}
	return job, nil
}

func (p *Postgres) PrepareHostRestore(ctx context.Context, request HostRestorePrepare) (HostResponseJob, error) {
	if ValidateHostRestorePrepare(request) != nil {
		return HostResponseJob{}, ErrInvalidHostResponse
	}
	job, err := scanHostResponseJob(p.pool.QueryRow(ctx,
		`SELECT (public.sentineledr_prepare_host_restore(
			$1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::integer)).*`,
		request.RequestID, request.OrgID, request.QuarantineRequestID,
		request.ActorUserID, request.ApprovalTTLSeconds))
	if err != nil {
		return HostResponseJob{}, classifyHostResponseWriteError("prepare restore", err)
	}
	return job, nil
}

func (p *Postgres) ApproveHostResponse(ctx context.Context, approval HostResponseApproval) (HostResponseJob, error) {
	if ValidateHostResponseApproval(approval) != nil {
		return HostResponseJob{}, ErrInvalidHostResponse
	}
	job, err := scanHostResponseJob(p.pool.QueryRow(ctx,
		`SELECT (public.sentineledr_approve_host_response($1::uuid,$2::uuid,$3::uuid,$4::text)).*`,
		approval.OrgID, approval.RequestID, approval.ActorUserID, approval.ConfirmHostname))
	if err != nil {
		return HostResponseJob{}, classifyHostResponseWriteError("approve", err)
	}
	return job, nil
}

func (p *Postgres) GetHostResponse(ctx context.Context, orgID, requestID string) (HostResponseView, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(requestID) {
		return HostResponseView{}, ErrInvalidHostResponse
	}
	var view HostResponseView
	// source_request_id(=quarantine_request_id)与 restore_request_id(=派生 restore 行的 id)
	// 是可空 UUID 列:quarantine_file/terminate_process 行前者恒 NULL、restore_file 行后者恒
	// NULL(restore 只能派生自 quarantine_file,故 restore 之下永无 restore)。pgx 把 SQL NULL
	// 扫进裸 *string 会报 "cannot scan NULL into *string"→整个读 500,故必须经 pgtype.Text 承接
	// (与上方 approved_by 同一约定),NULL→"" 由校验器按动作类型判定合法。
	var sourceRequestID, restoreRequestID pgtype.Text
	err := p.pool.QueryRow(ctx,
		`SELECT * FROM public.sentineledr_get_host_response($1::uuid,$2::uuid)`,
		orgID, requestID).Scan(&view.ID, &view.SourceEventID, &view.ServerID, &view.AgentID,
		&view.Hostname, &view.Action, &view.Escalate, &view.Status, &view.CreatedAt,
		&view.ApprovalExpiresAt, &view.ApprovedAt, &view.DeliveredAt, &view.ExecutingAt,
		&view.CompletedAt, &sourceRequestID, &restoreRequestID)
	if errors.Is(err, pgx.ErrNoRows) {
		return HostResponseView{}, ErrNotFound
	}
	if err != nil {
		return HostResponseView{}, fmt.Errorf("storage: get host response: %w", err)
	}
	if sourceRequestID.Valid {
		view.SourceRequestID = sourceRequestID.String
	}
	if restoreRequestID.Valid {
		view.RestoreRequestID = restoreRequestID.String
	}
	if ValidateHostResponseView(view, orgID, requestID) != nil {
		return HostResponseView{}, ErrInvalidHostResponse
	}
	return view, nil
}

// GetHostResponseSourceEventTime 为状态页“返回原始事件”链接取得来源事件的分区时间。
// 只读 API capability 早已可读的 0051 安全屏障视图 api_event_assets（不新增权限，也不
// 改 host_response_jobs 的 SECURITY DEFINER 读取函数）。单独 BIGINT 不是全局事件地址
// （见 GetEventAsset），故同时限定组织与账本冻结的 Server，并以 LIMIT 2 证明恰好一行：
// 零行（事件已不可见）为 ErrNotFound；多行（分区间重复 ID）或不可作为 at 的时间失败关闭。
func (p *Postgres) GetHostResponseSourceEventTime(ctx context.Context, orgID, serverID string,
	sourceEventID int64) (time.Time, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(serverID) || sourceEventID <= 0 {
		return time.Time{}, ErrInvalidHostResponse
	}
	rows, err := p.pool.Query(ctx,
		`SELECT created_at FROM api_event_assets
		  WHERE org_id=$1::uuid AND server_id=$2::uuid AND id=$3::bigint
		  LIMIT 2`,
		orgID, serverID, sourceEventID)
	if err != nil {
		return time.Time{}, fmt.Errorf("storage: get host response source event time: %w", err)
	}
	defer rows.Close()
	var createdAt time.Time
	count := 0
	for rows.Next() {
		count++
		if scanErr := rows.Scan(&createdAt); scanErr != nil {
			return time.Time{}, fmt.Errorf("storage: get host response source event time: scan: %w", scanErr)
		}
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, fmt.Errorf("storage: get host response source event time: rows: %w", err)
	}
	switch {
	case count == 0:
		return time.Time{}, ErrNotFound
	case count != 1 || !ValidHostResponseSourceEventTime(createdAt):
		return time.Time{}, ErrInvalidHostResponse
	}
	return createdAt.UTC(), nil
}

func (p *Postgres) ClaimHostResponse(ctx context.Context, agentID string) (*HostResponseJob, error) {
	if !ValidLoginUUID(agentID) {
		return nil, ErrInvalidHostResponse
	}
	job, err := scanHostResponseJob(p.pool.QueryRow(ctx,
		`SELECT * FROM public.sentineledr_claim_host_response($1::uuid)`, agentID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: claim host response: %w", err)
	}
	if job.AgentID != agentID || (job.Status != HostResponseDelivered && job.Status != HostResponseExecuting) {
		return nil, ErrInvalidHostResponse
	}
	return &job, nil
}

func (p *Postgres) AckHostResponse(ctx context.Context, agentID string, ack HostResponseAck) error {
	if ValidateHostResponseAck(agentID, ack) != nil {
		return ErrInvalidHostResponse
	}
	var accepted bool
	err := p.pool.QueryRow(ctx,
		`SELECT public.sentineledr_ack_host_response($1::uuid,$2::uuid,$3::text)`,
		agentID, ack.RequestID, ack.Status).Scan(&accepted)
	if err != nil {
		return fmt.Errorf("storage: ack host response: %w", err)
	}
	if !accepted {
		return ErrHostResponseConflict
	}
	return nil
}

func scanHostResponseJob(row hostResponseRow) (HostResponseJob, error) {
	var job HostResponseJob
	var approvedBy pgtype.Text
	// quarantine_request_id 仅 restore_file 作业非空:CHECK(0100)令 quarantine_file 与
	// terminate_process 行恒 NULL,而 prepare 只接受这两种动作 → prepare 返回行必 NULL、
	// approve/claim 这两类作业亦必 NULL。pgx v5 把 SQL NULL 扫进裸 *string 报
	// "cannot scan NULL into *string" → PrepareHostResponse/ApproveHostResponse/
	// ClaimHostResponse 整条 500(claim 更在 agent 命令投递 ingest 路径上),故必须经
	// pgtype.Text 承接(与上方 approved_by 同一约定),NULL→"" 由 ValidateHostResponseJob
	// 按动作类型判定合法(restore_file 要求非空、其余要求空)。
	var quarantineRequestID pgtype.Text
	err := row.Scan(
		&job.ID, &job.OrgID, &job.ServerID, &job.AgentID,
		&job.SourceEventID, &job.SourceEventCreatedAt, &job.Action, &job.Identity.TargetKind,
		&job.Identity.RootID, &job.Identity.RelativePath, &job.Identity.FileDevice,
		&job.Identity.FileInode, &job.Identity.FileNlink, &job.Identity.FileSize,
		&job.Identity.FileSHA256, &job.Identity.BootID, &job.Identity.PID,
		&job.Identity.StartTicks, &job.Identity.ExeDevice, &job.Identity.ExeInode,
		&job.Identity.UID, &job.Escalate, &job.Status, &job.PreparedBy, &approvedBy,
		&job.CreatedAt, &job.ApprovalExpiresAt, &job.ApprovedAt, &job.DeliveredAt,
		&job.ExecutingAt, &job.CompletedAt, &job.WireSourceID,
		&quarantineRequestID,
	)
	if err != nil {
		return HostResponseJob{}, err
	}
	if approvedBy.Valid {
		job.ApprovedBy = approvedBy.String
	}
	if quarantineRequestID.Valid {
		job.QuarantineRequestID = quarantineRequestID.String
	}
	if ValidateHostResponseJob(job) != nil {
		return HostResponseJob{}, ErrInvalidHostResponse
	}
	return job, nil
}

func classifyHostResponseWriteError(operation string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P0002":
			return ErrNotFound
		case "23505", "22023":
			return ErrHostResponseConflict
		}
	}
	return fmt.Errorf("storage: %s host response: %w", operation, err)
}
