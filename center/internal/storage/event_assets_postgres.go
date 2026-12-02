package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ EventAssetReader = (*Postgres)(nil)

const eventAssetColumns = `id::text,server_id::text,hostname,
	COALESCE(site_id::text,''),site_domain,type::text,severity,score,title,created_at,fields_ok`

func scanEventAsset(row pgx.Row) (EventAsset, error) {
	var item EventAsset
	var fieldsOK bool
	if err := row.Scan(&item.ID, &item.ServerID, &item.Hostname, &item.SiteID,
		&item.SiteDomain, &item.Type, &item.Severity, &item.Score, &item.Title,
		&item.CreatedAt, &fieldsOK); err != nil {
		return EventAsset{}, err
	}
	if !fieldsOK || ValidateEventAsset(item) != nil {
		return EventAsset{}, ErrInvalidEventAssetResult
	}
	return item, nil
}

// ListEventAssets 只查询0051创建的安全投影视图；基础表正文列不授予API capability。
func (p *Postgres) ListEventAssets(ctx context.Context, q EventAssetQuery) ([]EventAsset, error) {
	if ValidateEventAssetQuery(q) != nil {
		return nil, ErrInvalidEventAssetResult
	}
	var sb strings.Builder
	sb.WriteString(`SELECT ` + eventAssetColumns + ` FROM api_event_assets WHERE org_id=$1::uuid`)
	args := []any{q.OrgID}
	add := func(value any) int {
		args = append(args, value)
		return len(args)
	}
	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND server_id=$%d::uuid", add(q.ServerID))
	}
	if q.SiteID != "" {
		fmt.Fprintf(&sb, " AND site_id=$%d::uuid", add(q.SiteID))
	}
	if q.Type != "" {
		fmt.Fprintf(&sb, " AND type=$%d::event_type_t", add(q.Type))
	}
	if !q.From.IsZero() {
		fmt.Fprintf(&sb, " AND created_at>=$%d", add(q.From))
	}
	if !q.Until.IsZero() {
		fmt.Fprintf(&sb, " AND created_at<$%d", add(q.Until))
	}
	if !q.Before.IsZero() {
		beforeArg := add(q.Before)
		idArg := add(q.BeforeID)
		fmt.Fprintf(&sb, " AND (created_at<$%d OR (created_at=$%d AND id<$%d::bigint))",
			beforeArg, beforeArg, idArg)
	}
	limit := ClampEventAssetLimit(q.Limit)
	fmt.Fprintf(&sb, " ORDER BY created_at DESC,id DESC LIMIT $%d", add(limit))

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list event assets: %w", err)
	}
	defer rows.Close()
	items := make([]EventAsset, 0, limit)
	for rows.Next() {
		item, scanErr := scanEventAsset(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("storage: list event assets: scan: %w", scanErr)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list event assets: rows: %w", err)
	}
	if err := ValidateEventAssetList(items, limit); err != nil {
		return nil, err
	}
	return items, nil
}

// GetEventAsset 使用分区主键的完整(id,created_at)定位，避免把单独BIGINT误当全局
// 唯一地址。未知与跨租户统一404；异常资产血缘由fields_ok失败关闭。
func (p *Postgres) GetEventAsset(ctx context.Context, orgID, eventID string, createdAt time.Time) (EventAsset, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return EventAsset{}, ErrInvalidEventAssetResult
	}
	item, err := scanEventAsset(p.pool.QueryRow(ctx,
		`SELECT `+eventAssetColumns+` FROM api_event_assets`+
			` WHERE org_id=$1::uuid AND id=$2::bigint AND created_at=$3`,
		orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return EventAsset{}, ErrNotFound
	default:
		return EventAsset{}, fmt.Errorf("storage: get event asset: %w", err)
	}
}
