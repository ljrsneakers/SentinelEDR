package storage

// threatintel.go 契约的 pgx 实现(契约见 threatintel.go)。方法挂在 *Postgres 上,复用
// p.pool、marshalJSONObject、nullStr、nullTime、decodeThreatSources 等既有/本文件符号,
// 不重定义。底层 threat_intel 表在 0001 基线迁移里已存在,是全局(无 org_id)信誉表。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// 编译期断言:*Postgres 满足信誉读写契约。
var _ ThreatIntelStore = (*Postgres)(nil)

// GetThreatIntel 按 IP 取一条未过期的持久化信誉。ip 以 ::inet 转型比较,故 "45.9.148.99"
// 与其规范化文本一致命中;WHERE 里 expires_at IS NULL OR expires_at > now() 过滤掉已过期
// 的行,使陈旧信誉自然老化(读不到即回落到重新查询提供方)。pgx.ErrNoRows(不存在或已
// 过期)映射为 ErrNotFound。sources 为 JSONB,扫成 []byte 再反序列化为 map;categories
// 为 TEXT[],pgx 直接扫成 []string;country/expires_at 可空。
func (p *Postgres) GetThreatIntel(ctx context.Context, ip string) (ThreatIntel, error) {
	var (
		ti       ThreatIntel
		srcRaw   []byte
		expires  *time.Time // 可空 TIMESTAMPTZ:NULL => nil
		fieldsOK bool
	)
	// categories 先按 cardinality 限到 64 项，再只展开这至多 64 项检查单项字节；
	// sources 按 JSONB 逻辑文本而非压缩磁盘尺寸计费。坏字段只返回空常量与 false，
	// 防止 pgx 先物化无界旧行。expires_at 保留 NULL 语义交给 *time.Time。
	err := p.pool.QueryRow(ctx,
		`SELECT host(t.ip), t.score,
                CASE WHEN bounds.categories_ok THEN t.categories ELSE ARRAY[]::text[] END,
                CASE WHEN bounds.sources_ok THEN t.sources ELSE '{}'::jsonb END,
                CASE WHEN bounds.country_ok THEN COALESCE(t.country, '') ELSE '' END,
                t.expires_at,
                bounds.categories_ok AND bounds.sources_ok AND bounds.country_ok
           FROM threat_intel AS t
           CROSS JOIN LATERAL (
             SELECT
               CASE WHEN cardinality(t.categories) <= $2 THEN
                 NOT EXISTS (
                   SELECT 1 FROM unnest(t.categories) AS category(value)
                    WHERE octet_length(category.value) NOT BETWEEN 1 AND $3
                 )
               ELSE FALSE END AS categories_ok,
			   CASE WHEN jsonb_typeof(t.sources)='object'
			          AND octet_length(t.sources::text) <= $5 THEN
			     NOT EXISTS (
			       SELECT 1 FROM jsonb_object_keys(t.sources) AS source_key
			        OFFSET $4 LIMIT 1
			     )
			   ELSE FALSE END AS sources_ok,
               t.country IS NULL OR octet_length(t.country) <= $6 AS country_ok
           ) AS bounds
          WHERE t.ip = $1::inet AND (t.expires_at IS NULL OR t.expires_at > now())`,
		ip, MaxThreatIntelCategories, MaxThreatIntelCategoryBytes, MaxThreatIntelSources,
		MaxThreatIntelSourcesJSONBytes, MaxThreatIntelCountryBytes,
	).Scan(&ti.IP, &ti.Score, &ti.Categories, &srcRaw, &ti.Country, &expires, &fieldsOK)
	switch {
	case err == nil:
		// 继续组装。
	case errors.Is(err, pgx.ErrNoRows):
		return ThreatIntel{}, ErrNotFound
	default:
		return ThreatIntel{}, fmt.Errorf("storage: get threat intel: %w", err)
	}
	if !fieldsOK {
		return ThreatIntel{}, ErrInvalidThreatIntelResult
	}

	sources, err := decodeThreatSources(srcRaw)
	if err != nil {
		return ThreatIntel{}, ErrInvalidThreatIntelResult
	}
	ti.Sources = sources
	if expires != nil {
		ti.ExpiresAt = *expires
	}
	// 空的 TEXT[] 扫成非 nil 空切片;归一为 nil 让 JSON 的 omitempty 生效、与呈现层一致。
	if len(ti.Categories) == 0 {
		ti.Categories = nil
	}
	if err := ValidateThreatIntel(ti, ip); err != nil {
		return ThreatIntel{}, err
	}
	return ti, nil
}

// UpsertThreatIntel 幂等写入/刷新一条信誉。ip 显式 ::inet、sources 经 marshalJSONObject
// 渲染为 JSONB 文本后 ::jsonb 转型;categories 的 nil 归一为空切片(列为 TEXT[] NOT NULL,
// 传 nil 会当 SQL NULL 违反约束);country 空串映射为 NULL;expires_at 零值映射为 NULL。
// last_seen/updated_at 一律戳 now()。ON CONFLICT (ip) 命中主键即整行刷新。
func (p *Postgres) UpsertThreatIntel(ctx context.Context, ti ThreatIntel) error {
	sources, err := marshalJSONObject(ti.Sources)
	if err != nil {
		return fmt.Errorf("storage: upsert threat intel: marshal sources: %w", err)
	}
	cats := ti.Categories
	if cats == nil {
		cats = []string{}
	}
	_, err = p.pool.Exec(ctx,
		`INSERT INTO threat_intel (ip, score, categories, sources, country, last_seen, expires_at, updated_at)
		 VALUES ($1::inet, $2, $3, $4::jsonb, $5, now(), $6, now())
		 ON CONFLICT (ip) DO UPDATE SET
		     score       = EXCLUDED.score,
		     categories  = EXCLUDED.categories,
		     sources     = EXCLUDED.sources,
		     country     = EXCLUDED.country,
		     last_seen   = EXCLUDED.last_seen,
		     expires_at  = EXCLUDED.expires_at,
		     updated_at  = EXCLUDED.updated_at`,
		ti.IP,
		ti.Score,
		cats,
		sources,
		nullStr(ti.Country),
		nullTime(ti.ExpiresAt),
	)
	if err != nil {
		return fmt.Errorf("storage: upsert threat intel: %w", err)
	}
	return nil
}

// decodeThreatSources 把 sources JSONB 反序列化为 map[string]int。空字节(理论上不会,
// 列 NOT NULL DEFAULT '{}')与空对象一律归一为 nil,借 omitempty 省掉键。
func decodeThreatSources(b []byte) (map[string]int, error) {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || len(trimmed) > MaxThreatIntelSourcesJSONBytes {
		if len(trimmed) == 0 {
			return nil, nil
		}
		return nil, ErrInvalidThreatIntelResult
	}
	if trimmed[0] != '{' {
		return nil, ErrInvalidThreatIntelResult
	}
	m := make(map[string]int)
	if err := json.Unmarshal(trimmed, &m); err != nil || len(m) > MaxThreatIntelSources {
		return nil, ErrInvalidThreatIntelResult
	}
	if len(m) == 0 {
		return nil, nil
	}
	return m, nil
}
