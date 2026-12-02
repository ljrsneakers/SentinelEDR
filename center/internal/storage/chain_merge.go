package storage

// 攻击链合并的存储侧再挂靠(reconciliation)。当内存关联器因一条新信号把两条此前独立的
// 链桥接为一条时,DB 侧需把被并链的时间线迁到存活链、重排 seq、清掉空壳链 —— 这一步刻意
// 不放进 ChainWriter/ChainStore 契约(那两个已被存储/worker 冻结实现),而是独立成
// ChainMerger,只有 worker 的合并路径依赖它,符合"按消费者切分接口"的一贯做法。
//
// 关联的"身份"(哪些事件属于同一条链)始终由内存关联器持有;本层只做无状态的搬迁与清理,
// 且全部在单个事务内完成,保证"迁移-重排-删除"要么全成、要么全不动。

import (
	"context"
	"fmt"
)

// ChainMerger 是分析 worker 的攻击链合并落库面。survivorID 与 absorbedIDs 必须同属 orgID,
// 且 survivorID 不出现在 absorbedIDs 内(由调用方保证)。空 absorbedIDs 为快路径 no-op。
type ChainMerger interface {
	// MergeChains 把 absorbedIDs 各链的时间线事件全部再挂靠到 survivorID,按 occurred_at
	// 升序整体重排 survivor 时间线的 seq,再删除已清空的 absorbed 链,全部在一个事务内完成。
	// 返回合并后 survivor 的事件总数(= 新 seq 上界),供调用方推进本地 seq 计数。
	MergeChains(ctx context.Context, orgID, survivorID string, absorbedIDs []string) (int64, error)
}

// ChainCorrelationStore 是分析 worker 做攻击链关联所需的完整存储面:ChainWriter(建链 /
// 追加事件 / 刷新汇总)+ ChainMerger(桥接合并的再挂靠)。刻意不并进 Store 联合体 —— 那样
// 会迫使每个 Store 伪实现都补齐链方法;此处独立成面,worker 用类型断言从 storage.Store 取到
// 它(*Postgres 满足)即启用关联,bring-up 的 nil store 断言失败便自然禁用,互不牵连。
type ChainCorrelationStore interface {
	ChainWriter
	ChainMerger
}

// MergeChains 实现 ChainMerger。步骤(单事务):
//  1. 再挂靠:UPDATE 把被并链的全部事件的 chain_id 改为 survivor。必须"先迁后删" ——
//     attack_chain_events 对 attack_chains 是 ON DELETE CASCADE,若先删父链会连带删掉其事件。
//  2. 重排 seq:合并后 survivor 汇集了多条各自独立编号的链,按 occurred_at 升序(同刻以 id
//     稳定)整体重编 1..N,使 GetChain 的 ORDER BY seq 呈现真实攻击推进顺序。ix_chainev_chain
//     为非唯一索引,重排过程中的临时重复 seq 不会触发唯一约束冲突。
//  3. 删除空壳:DELETE 掉事件已迁走的被并链;org 作用域兜底,杜绝跨租户误删。
//  4. 点算 survivor 合并后的事件总数(事务内,读到的是迁移+重排后的真值)。
//
// absorbedIDs 为空时无并链可做,走快路径直接点算 survivor 现有事件数,避免空开一个事务。
func (p *Postgres) MergeChains(ctx context.Context, orgID, survivorID string, absorbedIDs []string) (int64, error) {
	if len(absorbedIDs) == 0 {
		return p.chainEventCount(ctx, survivorID)
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("storage: merge chains: begin: %w", err)
	}
	// 提交成功后 Rollback 为 no-op;错误刻意丢弃,避免干净提交路径上抛出伪失败。
	defer func() { _ = tx.Rollback(ctx) }()

	// 1) 再挂靠:被并链事件全部迁到 survivor(先迁后删,规避 CASCADE)。
	if _, err := tx.Exec(ctx,
		`UPDATE attack_chain_events SET chain_id=$1::uuid WHERE chain_id = ANY($2::uuid[])`,
		survivorID, absorbedIDs,
	); err != nil {
		return 0, fmt.Errorf("storage: merge chains: reparent events: %w", err)
	}

	// 2) 重排 seq:survivor 全量时间线按 occurred_at 升序重编 1..N。
	if _, err := tx.Exec(ctx,
		`UPDATE attack_chain_events e SET seq = r.rn
		   FROM (
		     SELECT id, row_number() OVER (ORDER BY occurred_at ASC, id ASC) AS rn
		       FROM attack_chain_events WHERE chain_id=$1::uuid
		   ) r
		  WHERE e.id = r.id`,
		survivorID,
	); err != nil {
		return 0, fmt.Errorf("storage: merge chains: renumber: %w", err)
	}

	// 3) 删除已清空的被并链(其事件已全部迁走,CASCADE 无事可做);org 作用域防跨租户误删。
	if _, err := tx.Exec(ctx,
		`DELETE FROM attack_chains WHERE id = ANY($2::uuid[]) AND org_id=$1`,
		orgID, absorbedIDs,
	); err != nil {
		return 0, fmt.Errorf("storage: merge chains: delete absorbed: %w", err)
	}

	// 4) 事务内点算合并后的事件总数(= 新 seq 上界)。
	var count int64
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM attack_chain_events WHERE chain_id=$1::uuid`,
		survivorID,
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("storage: merge chains: count: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("storage: merge chains: commit: %w", err)
	}
	return count, nil
}

// chainEventCount 点算某链当前时间线事件数。MergeChains 无被并链时的快路径,也可被合并前的
// 调用方用于探链头是否已存在事件。走连接池直连(非事务),因为只是一次只读点算。
func (p *Postgres) chainEventCount(ctx context.Context, chainID string) (int64, error) {
	var count int64
	if err := p.pool.QueryRow(ctx,
		`SELECT count(*) FROM attack_chain_events WHERE chain_id=$1::uuid`,
		chainID,
	).Scan(&count); err != nil {
		return 0, fmt.Errorf("storage: chain event count: %w", err)
	}
	return count, nil
}
