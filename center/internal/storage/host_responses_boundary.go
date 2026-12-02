package storage

import (
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func ValidateHostResponsePrepare(request HostResponsePrepare) error {
	if !ValidLoginUUID(request.RequestID) || !ValidLoginUUID(request.OrgID) ||
		!ValidLoginUUID(request.ActorUserID) || request.SourceEventID <= 0 ||
		(request.Action != HostResponseQuarantineFile && request.Action != HostResponseTerminateProcess) ||
		(request.Action == HostResponseQuarantineFile && request.Escalate) ||
		request.ApprovalTTLSeconds < 1 || request.ApprovalTTLSeconds > MaxHostResponseApprovalTTLSeconds {
		return ErrInvalidHostResponse
	}
	return nil
}

func ValidateHostResponseApproval(approval HostResponseApproval) error {
	if !ValidLoginUUID(approval.OrgID) || !ValidLoginUUID(approval.RequestID) ||
		!ValidLoginUUID(approval.ActorUserID) ||
		!validAssetText(approval.ConfirmHostname, MaxAssetHostnameBytes, false) {
		return ErrInvalidHostResponse
	}
	return nil
}

func ValidateHostRestorePrepare(request HostRestorePrepare) error {
	if !ValidLoginUUID(request.RequestID) || !ValidLoginUUID(request.OrgID) ||
		!ValidLoginUUID(request.QuarantineRequestID) || request.RequestID == request.QuarantineRequestID ||
		!ValidLoginUUID(request.ActorUserID) || request.ApprovalTTLSeconds < 1 ||
		request.ApprovalTTLSeconds > MaxHostResponseApprovalTTLSeconds {
		return ErrInvalidHostResponse
	}
	return nil
}

func ValidateHostResponseCandidate(candidate HostResponseCandidate, orgID string, sourceEventID int64) error {
	if !ValidLoginUUID(orgID) || sourceEventID <= 0 || candidate.SourceEventID != sourceEventID ||
		!ValidLoginUUID(candidate.ServerID) || !ValidLoginUUID(candidate.AgentID) ||
		!validAssetText(candidate.Hostname, MaxAssetHostnameBytes, false) ||
		!validFindingTime(candidate.ObservedAt) ||
		(candidate.TargetKind != "file" && candidate.TargetKind != "process") ||
		(candidate.Action != HostResponseQuarantineFile && candidate.Action != HostResponseTerminateProcess) ||
		(candidate.TargetKind == "file" && candidate.Action != HostResponseQuarantineFile) ||
		(candidate.TargetKind == "process" && candidate.Action != HostResponseTerminateProcess) {
		return ErrInvalidHostResponse
	}
	return nil
}

func ValidateHostResponseView(view HostResponseView, orgID, requestID string) error {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(requestID) || view.ID != requestID ||
		!ValidLoginUUID(view.ServerID) || !ValidLoginUUID(view.AgentID) || view.SourceEventID <= 0 ||
		!validAssetText(view.Hostname, MaxAssetHostnameBytes, false) ||
		!validFindingTime(view.CreatedAt) || !validFindingTime(view.ApprovalExpiresAt) ||
		!view.ApprovalExpiresAt.After(view.CreatedAt) ||
		view.ApprovalExpiresAt.Sub(view.CreatedAt) > time.Duration(MaxHostResponseApprovalTTLSeconds)*time.Second ||
		(view.Action != HostResponseQuarantineFile && view.Action != HostResponseRestoreFile &&
			view.Action != HostResponseTerminateProcess) ||
		(view.Action == HostResponseQuarantineFile && view.Escalate) {
		return ErrInvalidHostResponse
	}
	if view.Action == HostResponseRestoreFile {
		if view.Escalate || !ValidLoginUUID(view.SourceRequestID) || view.RestoreRequestID != "" {
			return ErrInvalidHostResponse
		}
	} else if view.SourceRequestID != "" {
		return ErrInvalidHostResponse
	}
	if view.RestoreRequestID != "" &&
		(view.Action != HostResponseQuarantineFile || !ValidLoginUUID(view.RestoreRequestID)) {
		return ErrInvalidHostResponse
	}
	approved := validOptionalHostResponseTime(view.ApprovedAt)
	delivered := validOptionalHostResponseTime(view.DeliveredAt)
	executing := validOptionalHostResponseTime(view.ExecutingAt)
	completed := validOptionalHostResponseTime(view.CompletedAt)
	switch view.Status {
	case HostResponsePrepared:
		if approved || delivered || executing || completed {
			return ErrInvalidHostResponse
		}
	case HostResponseApproved:
		if !approved || delivered || executing || completed {
			return ErrInvalidHostResponse
		}
	case HostResponseDelivered:
		if !approved || !delivered || executing || completed {
			return ErrInvalidHostResponse
		}
	case HostResponseExecuting:
		if !approved || !delivered || !executing || completed {
			return ErrInvalidHostResponse
		}
	case HostResponseSucceeded, HostResponseFailed, HostResponseStale, HostResponseExecutionUnknown:
		if !approved || !delivered || !executing || !completed {
			return ErrInvalidHostResponse
		}
	case HostResponseExpired:
		if delivered || executing || !completed {
			return ErrInvalidHostResponse
		}
	default:
		return ErrInvalidHostResponse
	}
	return nil
}

func ValidateHostResponseAck(agentID string, ack HostResponseAck) error {
	if !ValidLoginUUID(agentID) || !ValidLoginUUID(ack.RequestID) {
		return ErrInvalidHostResponse
	}
	switch ack.Status {
	case HostResponseExecuting, HostResponseSucceeded, HostResponseFailed,
		HostResponseStale, HostResponseExecutionUnknown:
		return nil
	default:
		return ErrInvalidHostResponse
	}
}

func ValidateHostResponseJob(job HostResponseJob) error {
	if !ValidLoginUUID(job.ID) || !ValidLoginUUID(job.OrgID) ||
		!ValidLoginUUID(job.ServerID) || !ValidLoginUUID(job.AgentID) ||
		!ValidLoginUUID(job.WireSourceID) ||
		!ValidLoginUUID(job.PreparedBy) || job.SourceEventID <= 0 ||
		!validFindingTime(job.SourceEventCreatedAt) || !validFindingTime(job.CreatedAt) ||
		!validFindingTime(job.ApprovalExpiresAt) || !job.ApprovalExpiresAt.After(job.CreatedAt) ||
		job.ApprovalExpiresAt.Sub(job.CreatedAt) > time.Duration(MaxHostResponseApprovalTTLSeconds)*time.Second ||
		!validHostResponseIdentity(job.Action, job.Identity, job.Escalate) {
		return ErrInvalidHostResponse
	}
	if job.Action == HostResponseRestoreFile {
		if !ValidLoginUUID(job.QuarantineRequestID) || job.QuarantineRequestID == job.ID {
			return ErrInvalidHostResponse
		}
	} else if job.QuarantineRequestID != "" {
		return ErrInvalidHostResponse
	}
	if job.ApprovedBy != "" && !ValidLoginUUID(job.ApprovedBy) {
		return ErrInvalidHostResponse
	}
	approved := job.ApprovedBy != "" && validOptionalHostResponseTime(job.ApprovedAt)
	delivered := validOptionalHostResponseTime(job.DeliveredAt)
	executing := validOptionalHostResponseTime(job.ExecutingAt)
	completed := validOptionalHostResponseTime(job.CompletedAt)
	switch job.Status {
	case HostResponsePrepared:
		if job.ApprovedBy != "" || job.ApprovedAt != nil || delivered || executing || completed {
			return ErrInvalidHostResponse
		}
	case HostResponseApproved:
		if !approved || delivered || executing || completed {
			return ErrInvalidHostResponse
		}
	case HostResponseDelivered:
		if !approved || !delivered || executing || completed {
			return ErrInvalidHostResponse
		}
	case HostResponseExecuting:
		if !approved || !delivered || !executing || completed {
			return ErrInvalidHostResponse
		}
	case HostResponseSucceeded, HostResponseFailed, HostResponseStale, HostResponseExecutionUnknown:
		if !approved || !delivered || !executing || !completed {
			return ErrInvalidHostResponse
		}
	case HostResponseExpired:
		if delivered || executing || !completed {
			return ErrInvalidHostResponse
		}
	default:
		return ErrInvalidHostResponse
	}
	return nil
}

// ValidHostResponseSourceEventTime 验证来源事件分区时间可作为事件详情 at：非零、可由
// JSON/RFC3339 表示，且没有 PostgreSQL TIMESTAMPTZ 无法保存的亚微秒分量（否则
// 事件详情会在 API 边界按 at 不可能精确相等固定 400）。
func ValidHostResponseSourceEventTime(value time.Time) bool {
	return validFindingTime(value) && value.Nanosecond()%int(time.Microsecond) == 0
}

func validOptionalHostResponseTime(value *time.Time) bool {
	return value != nil && validFindingTime(*value)
}

func validHostResponseIdentity(action string, identity HostResponseIdentity, escalate bool) bool {
	switch action {
	case HostResponseQuarantineFile:
		return !escalate && identity.TargetKind == "file" && validHostRootID(identity.RootID) &&
			validHostRelativePath(identity.RelativePath) && validPositiveDecimal(identity.FileDevice, 64) &&
			validPositiveDecimal(identity.FileInode, 64) && identity.FileNlink == "1" &&
			validBoundedDecimal(identity.FileSize, 134217728) && validLowerHex(identity.FileSHA256, 64) &&
			identity.BootID == "" && identity.PID == "" && identity.StartTicks == "" &&
			identity.ExeDevice == "" && identity.ExeInode == "" && identity.UID == ""
	case HostResponseRestoreFile:
		return !escalate && identity.TargetKind == "file" && validHostRootID(identity.RootID) &&
			identity.RelativePath == "" && identity.FileDevice == "" && identity.FileInode == "" &&
			identity.FileNlink == "" && identity.FileSize == "" && identity.FileSHA256 == "" &&
			identity.BootID == "" && identity.PID == "" && identity.StartTicks == "" &&
			identity.ExeDevice == "" && identity.ExeInode == "" && identity.UID == ""
	case HostResponseTerminateProcess:
		return identity.TargetKind == "process" && identity.RootID == "" && identity.RelativePath == "" &&
			identity.FileDevice == "" && identity.FileInode == "" && identity.FileNlink == "" &&
			identity.FileSize == "" && identity.FileSHA256 == "" && ValidLoginUUID(identity.BootID) &&
			validBoundedDecimalRange(identity.PID, 2, 2147483647) &&
			validPositiveDecimal(identity.StartTicks, 64) && validPositiveDecimal(identity.ExeDevice, 64) &&
			validPositiveDecimal(identity.ExeInode, 64) && validBoundedDecimal(identity.UID, 4294967295)
	default:
		return false
	}
}

func validHostRootID(value string) bool {
	return strings.HasPrefix(value, "fim-") && validLowerHex(strings.TrimPrefix(value, "fim-"), 32)
}

func validHostRelativePath(value string) bool {
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) || strings.Contains(value, "\\") ||
		strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") || path.Clean(value) != value {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
		for _, r := range component {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return true
}

func validLowerHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for i := range value {
		if (value[i] < '0' || value[i] > '9') && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}
	return true
}

func validPositiveDecimal(value string, bits int) bool {
	if value == "" || value[0] == '0' {
		return false
	}
	_, err := strconv.ParseUint(value, 10, bits)
	return err == nil
}

func validBoundedDecimal(value string, maximum uint64) bool {
	if value == "" || len(value) > 1 && value[0] == '0' {
		return false
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return err == nil && parsed <= maximum
}

func validBoundedDecimalRange(value string, minimum, maximum uint64) bool {
	if !validBoundedDecimal(value, maximum) {
		return false
	}
	parsed, _ := strconv.ParseUint(value, 10, 64)
	return parsed >= minimum
}
