package storage

// threat_intel 过期信誉的后台物理清扫(M2.8 补口)。读取侧(GetThreatIntel)只用
// WHERE expires_at > now() 惰性过滤掉过期行 —— 过期行永不返回,却也永不删除,长期累积
// 会持续撑大表。本文件补上"物理删除"这一面:由后台循环(internal/reputation)周期调用,
// 把已过期的行真正从表中删掉。方法挂在 *Postgres 上,复用 p.pool 的 Exec 风格
// (同 threatintel_postgres.go),不重定义任何符号。

import (
	"context"
	"fmt"
)

// ReputationSweeper 是信誉清扫循环运行所需的唯一写入依赖:执行一次过期清扫并返回被删除
// 的行数。刻意窄到单方法,便于用伪实现驱动循环行为测试(节拍、容错、优雅退出);真正的
// DELETE 语义(过期判定、幂等)在本文件的实现与其单测中覆盖。与 liveness.Sweeper 是同一
// 风格的最窄写入契约,供后台扫描循环消费,不耦合读面。
type ReputationSweeper interface {
	SweepExpiredReputation(ctx context.Context) (int64, error)
}

// 编译期断言:*Postgres 满足信誉清扫契约。
var _ ReputationSweeper = (*Postgres)(nil)

// SweepExpiredReputation 物理删除所有已过期的信誉行,返回被删除的行数(取
// CommandTag.RowsAffected())。判定条件 expires_at <= now():仅命中确已过期的行 ——
// expires_at 为 NULL 的"永不过期"行因 NULL <= now() 结果为 NULL(非真)而被自动排除,
// 存活行绝不会被误删。单条 DELETE 语句天然幂等且并发安全(重复或并发执行只是删不到更多
// 行,不会互相干扰),与读取侧的 expires_at > now() 过滤严格互补:读隐藏过期行,本方法
// 回收过期行。
func (p *Postgres) SweepExpiredReputation(ctx context.Context) (int64, error) {
	tag, err := p.pool.Exec(ctx,
		`DELETE FROM threat_intel WHERE expires_at <= now()`)
	if err != nil {
		return 0, fmt.Errorf("storage: sweep expired reputation: %w", err)
	}
	return tag.RowsAffected(), nil
}
