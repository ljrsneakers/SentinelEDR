package storage

import (
	"context"
	"errors"
)

// MaxFindingWorkloadCount 是浏览器可无损表示的最大整数。PostgreSQL COUNT(*)
// 返回 int64，但管理 API 不得把超过 JavaScript 安全整数范围的成功值写成 JSON number。
const MaxFindingWorkloadCount int64 = 1<<53 - 1

// ErrInvalidFindingWorkload 表示工作量统计请求身份或数据库成功值不满足固定边界。
var ErrInvalidFindingWorkload = errors.New("storage: invalid finding workload")

// FindingWorkload 是 Dashboard 当前用户与团队待认领队列的精确统计。两个值由
// PostgreSQL 同一条语句计算，活动状态固定为 open/investigating/contained。
type FindingWorkload struct {
	MyActive         int64
	UnassignedActive int64
}

// ValidateFindingWorkload 验证任意替代 Reader 的成功值可安全进入管理 API。
func ValidateFindingWorkload(value FindingWorkload) error {
	if value.MyActive < 0 || value.MyActive > MaxFindingWorkloadCount ||
		value.UnassignedActive < 0 || value.UnassignedActive > MaxFindingWorkloadCount {
		return ErrInvalidFindingWorkload
	}
	return nil
}

// FindingWorkloadReader 是 JWT Dashboard 的窄统计面。userID 必须来自已验证
// Claims，不能由客户端 query 指定。
type FindingWorkloadReader interface {
	GetFindingWorkload(ctx context.Context, orgID, userID string) (FindingWorkload, error)
}
