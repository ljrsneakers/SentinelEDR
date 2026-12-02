package storage

// 威胁情报持久化契约(M2.8)。底层 threat_intel 表在 0001 基线迁移里已存在,是一张
// 全局(无 org_id)信誉表:一个 IP 的信誉与租户无关,故不做租户过滤。实现见
// threatintel_postgres.go(方法挂在 *Postgres 上)。
//
// 说明:这里的 ThreatIntel 是 storage 层自有的行投影,刻意不引用
// internal/analysis/threatintel 的 Verdict —— 保持两个包互不依赖(storage 不 import
// analysis,threatintel 不 import storage),二者的互转由既已同时依赖两者的装配层
// (cmd/worker)用一个小适配器完成。这与 api 层只依赖窄读接口的解耦风格一致。

import (
	"context"
	"time"
)

// ThreatIntel 是 threat_intel 表的一行:某 IP 的聚合信誉。ExpiresAt 为该记录的新鲜度
// 边界(读取只返回未过期的行);零值表示无过期(读取侧不会返回这种由写入侧产生的行,
// 但手工/外部写入可能存在,故读取用 expires_at IS NULL OR expires_at > now() 兼容)。
type ThreatIntel struct {
	IP         string         `json:"ip"`
	Score      int            `json:"score"`      // 0-100 聚合分
	Categories []string       `json:"categories"` // 类别并集
	Sources    map[string]int `json:"sources"`    // 来源名 -> 其给出的分
	Country    string         `json:"country,omitempty"`
	ExpiresAt  time.Time      `json:"expires_at,omitempty"`
}

// ThreatIntelReader 是 api 只读端点的窄读面:按 IP 取一条未过期的持久化信誉。
type ThreatIntelReader interface {
	// GetThreatIntel 返回 ip(规范化文本)对应的、未过期的持久化信誉;不存在或已过期
	// 返回 ErrNotFound,供 api 层据此回 404 而非 500。
	GetThreatIntel(ctx context.Context, ip string) (ThreatIntel, error)
}

// ThreatIntelStore 是 worker 读穿/写穿所需的读写面:在 Reader 之上加一个幂等 upsert。
type ThreatIntelStore interface {
	ThreatIntelReader
	// UpsertThreatIntel 写入/刷新一条信誉(ON CONFLICT (ip) DO UPDATE),并把 last_seen/
	// updated_at 戳为 now()。由富化的写穿路径在得到完整且有观点的裁决时调用。
	UpsertThreatIntel(ctx context.Context, ti ThreatIntel) error
}
