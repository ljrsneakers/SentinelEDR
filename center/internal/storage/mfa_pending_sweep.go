package storage

// 过期 pending TOTP 密文的后台物理清扫。数据库函数把候选、锁定、当前状态
// 重检与清空放在同一条语句中；本层只暴露一次固定批量调用，禁止调用方放大批次。

import (
	"context"
	"fmt"
)

// MFAPendingSweepBatch 是数据库函数每拍最多清理的行数。它同时是成功计数的
// 上界，替代 Store 返回负数或超量值时后台循环必须失败关闭。
const MFAPendingSweepBatch int64 = 256

// MFAPendingSweeper 是 Worker 后台维护所需的唯一能力。实现不得返回或物化
// ciphertext/nonce，只报告本拍实际清除的行数。
type MFAPendingSweeper interface {
	SweepExpiredMFAPending(context.Context) (int64, error)
}

var _ MFAPendingSweeper = (*Postgres)(nil)

// SweepExpiredMFAPending 调用迁移0040定义的受限SECURITY DEFINER函数。Worker
// 只有该函数的EXECUTE权，不能直接读写users或MFA秘密列。
func (p *Postgres) SweepExpiredMFAPending(ctx context.Context) (int64, error) {
	var cleared int64
	if err := p.pool.QueryRow(ctx,
		`SELECT public.sentineledr_sweep_expired_mfa_pending()`,
	).Scan(&cleared); err != nil {
		return 0, fmt.Errorf("storage: sweep expired mfa pending: %w", err)
	}
	if cleared < 0 || cleared > MFAPendingSweepBatch {
		return 0, fmt.Errorf("storage: invalid mfa pending sweep result")
	}
	return cleared, nil
}
