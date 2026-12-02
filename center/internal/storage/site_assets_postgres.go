package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

var _ SiteAssetReader = (*Postgres)(nil)

// siteAssetColumns 是列表/详情共用的受限投影。labels 完全不参与 SELECT；所有无 CHECK
// 的动态文本在进入 pgx 前以 CASE+fields_ok 保持整行失败语义。
var siteAssetColumns = fmt.Sprintf(`st.id::text, st.server_id::text,
	CASE WHEN srv.org_id=st.org_id
	          AND octet_length(srv.hostname) BETWEEN 1 AND %[1]d
	     THEN srv.hostname ELSE '' END,
	CASE WHEN octet_length(st.domain) BETWEEN 1 AND %[2]d THEN st.domain ELSE '' END,
	CASE WHEN octet_length(st.doc_root) BETWEEN 1 AND %[3]d THEN st.doc_root ELSE '' END,
	CASE WHEN octet_length(COALESCE(st."system_user",'')) <= %[4]d THEN COALESCE(st."system_user",'') ELSE '' END,
	CASE WHEN octet_length(COALESCE(st.cms,'')) <= %[5]d THEN COALESCE(st.cms,'') ELSE '' END,
	CASE WHEN octet_length(COALESCE(st.php_version,'')) <= %[6]d THEN COALESCE(st.php_version,'') ELSE '' END,
	st.created_at,
	(srv.org_id=st.org_id
	 AND octet_length(srv.hostname) BETWEEN 1 AND %[1]d
	 AND octet_length(st.domain) BETWEEN 1 AND %[2]d
	 AND octet_length(st.doc_root) BETWEEN 1 AND %[3]d
	 AND octet_length(COALESCE(st."system_user",'')) <= %[4]d
	 AND octet_length(COALESCE(st.cms,'')) <= %[5]d
	 AND octet_length(COALESCE(st.php_version,'')) <= %[6]d) AS fields_ok`,
	MaxAssetHostnameBytes, MaxSiteDomainBytes, MaxSiteDocRootBytes, MaxSiteSystemUserBytes,
	MaxSiteCMSBytes, MaxSitePHPVersionBytes)

func scanSiteAsset(row pgx.Row) (SiteAsset, error) {
	var item SiteAsset
	var fieldsOK bool
	if err := row.Scan(&item.ID, &item.ServerID, &item.Hostname, &item.Domain, &item.DocRoot,
		&item.SystemUser, &item.CMS, &item.PHPVersion, &item.CreatedAt, &fieldsOK); err != nil {
		return SiteAsset{}, err
	}
	if !fieldsOK || ValidateSiteAsset(item) != nil {
		return SiteAsset{}, ErrInvalidSiteAssetResult
	}
	return item, nil
}

// ListSiteAssets 只返回同组织、父 Server 未软删的活跃站点，并按(created_at,id)倒序。
func (p *Postgres) ListSiteAssets(ctx context.Context, q SiteAssetQuery) ([]SiteAsset, error) {
	if ValidateSiteAssetPagination(q) != nil {
		return nil, ErrInvalidSiteAssetResult
	}
	var sb strings.Builder
	sb.WriteString(`SELECT ` + siteAssetColumns +
		` FROM sites st JOIN servers srv ON srv.id=st.server_id` +
		` WHERE st.org_id=$1 AND st.deleted_at IS NULL AND srv.deleted_at IS NULL`)
	args := []any{q.OrgID}
	add := func(value any) int {
		args = append(args, value)
		return len(args)
	}
	if q.ServerID != "" {
		fmt.Fprintf(&sb, " AND st.server_id=$%d::uuid", add(q.ServerID))
	}
	if !q.Before.IsZero() {
		beforeArg := add(q.Before)
		idArg := add(q.BeforeID)
		fmt.Fprintf(&sb, " AND (st.created_at<$%d OR (st.created_at=$%d AND st.id<$%d::uuid))",
			beforeArg, beforeArg, idArg)
	}
	limit := ClampSiteAssetLimit(q.Limit)
	fmt.Fprintf(&sb, " ORDER BY st.created_at DESC,st.id DESC LIMIT $%d", add(limit))
	if q.Before.IsZero() {
		fmt.Fprintf(&sb, " OFFSET $%d", add(clampSiteAssetOffset(q.Offset)))
	}

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list site assets: %w", err)
	}
	defer rows.Close()
	items := make([]SiteAsset, 0, limit)
	for rows.Next() {
		item, scanErr := scanSiteAsset(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("storage: list site assets: scan: %w", scanErr)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list site assets: rows: %w", err)
	}
	if err := ValidateSiteAssetList(items, limit); err != nil {
		return nil, err
	}
	return items, nil
}

// GetSiteAsset 按组织与站点UUID读取单条活跃详情；未知、跨租户、站点软删或父Server
// 软删统一映射为 ErrNotFound，异常父组织由 fields_ok 失败关闭。
func (p *Postgres) GetSiteAsset(ctx context.Context, orgID, siteID string) (SiteAsset, error) {
	if !ValidLoginUUID(orgID) || !ValidLoginUUID(siteID) {
		return SiteAsset{}, ErrInvalidSiteAssetResult
	}
	row := p.pool.QueryRow(ctx, `SELECT `+siteAssetColumns+
		` FROM sites st JOIN servers srv ON srv.id=st.server_id`+
		` WHERE st.org_id=$1 AND st.id=$2::uuid AND st.deleted_at IS NULL AND srv.deleted_at IS NULL`,
		orgID, siteID)
	item, err := scanSiteAsset(row)
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return SiteAsset{}, ErrNotFound
	default:
		return SiteAsset{}, fmt.Errorf("storage: get site asset: %w", err)
	}
}
