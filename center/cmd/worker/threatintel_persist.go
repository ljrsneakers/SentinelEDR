package main

// persistentIntelStore 把 storage 的威胁情报读写面(storage.ThreatIntelStore)适配成
// analysis 层的端口 threatintel.Store。这两个包刻意互不依赖 —— storage 不 import
// analysis、analysis 不 import storage —— 由既已同时依赖两者的装配层(本命令)做互转,
// 与 scan.Alerter 在此处被适配的风格一致。
//
// 互转要点:
//   - storage.ThreatIntel <-> threatintel.Verdict 字段一一对应(IP/Score/Categories/
//     Sources/Country);expires_at 作为独立的过期边界在两侧以 time.Time 传递。
//   - storage.ErrNotFound 在读取侧映射为 found=false(而非 err),让读穿逻辑正确区分
//     "未命中/已过期"(回落到查询提供方)与"真故障"(记日志、best-effort 吞掉)。
//   - Verdict.Reserved 不参与持久化:保留/私有地址在 Score 里已短路,绝不进出存储层;
//     从库中读回的裁决其 Reserved 恒为 false,语义正确。

import (
	"context"
	"errors"
	"time"

	"github.com/sentineledr/center/internal/analysis/threatintel"
	"github.com/sentineledr/center/internal/storage"
)

// 编译期断言:适配器满足 threatintel.Store 端口。
var _ threatintel.Store = (*persistentIntelStore)(nil)

type persistentIntelStore struct {
	store storage.ThreatIntelStore
}

// newPersistentIntelStore 包装一个具体的 storage 读写面为 threatintel.Store。
func newPersistentIntelStore(store storage.ThreatIntelStore) *persistentIntelStore {
	return &persistentIntelStore{store: store}
}

// Get 按 IP 取一条未过期的持久化信誉。未命中/已过期(storage.ErrNotFound)返回 found=false
// 且不带错误;其它错误原样上抛由调用方 best-effort 处理。
func (p *persistentIntelStore) Get(ctx context.Context, ip string) (threatintel.Verdict, time.Time, bool, error) {
	ti, err := p.store.GetThreatIntel(ctx, ip)
	switch {
	case err == nil:
		// 继续组装。
	case errors.Is(err, storage.ErrNotFound):
		return threatintel.Verdict{}, time.Time{}, false, nil
	default:
		return threatintel.Verdict{}, time.Time{}, false, err
	}
	v := threatintel.Verdict{
		IP:         ti.IP,
		Score:      ti.Score,
		Categories: ti.Categories,
		Sources:    ti.Sources,
		Country:    ti.Country,
	}
	return v, ti.ExpiresAt, true, nil
}

// Put 幂等写入/刷新一条信誉。仅由富化的写穿路径在得到完整且有观点(Score>0)的裁决时调用;
// expiresAt 为该记录的新鲜度边界。
func (p *persistentIntelStore) Put(ctx context.Context, v threatintel.Verdict, expiresAt time.Time) error {
	return p.store.UpsertThreatIntel(ctx, storage.ThreatIntel{
		IP:         v.IP,
		Score:      v.Score,
		Categories: v.Categories,
		Sources:    v.Sources,
		Country:    v.Country,
		ExpiresAt:  expiresAt,
	})
}
