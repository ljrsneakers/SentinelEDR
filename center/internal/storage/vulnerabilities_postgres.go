package storage

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

var (
	_ VulnerabilityStore  = (*Postgres)(nil)
	_ VulnerabilityReader = (*Postgres)(nil)
)

// ReplaceVulnerabilities 在一个事务内完成“完整快照关闭旧项 + 当前命中重开”。
func (p *Postgres) ReplaceVulnerabilities(ctx context.Context, orgID, serverID, source string, complete bool, facts []VulnerabilityFactInput) (VulnerabilityReplaceResult, error) {
	var result VulnerabilityReplaceResult
	frozen, err := freezeVulnerabilityFacts(orgID, serverID, source, facts)
	if err != nil {
		return result, ErrInvalidVulnerabilityFacts
	}
	candidates := make(map[string]string)
	conflicted := make(map[string]struct{})
	for i := range frozen {
		fact := &frozen[i]
		if fact.SiteID == "" {
			if fact.SiteDocRootProof != "" {
				fact.SiteDocRootProof = ""
				result.SiteLineageDowngraded = true
			}
			continue
		}
		if fact.SiteID != strings.ToLower(fact.SiteID) || !validFindingUUID(fact.SiteID) ||
			!validSiteDocRoot(fact.SiteDocRootProof) || !validSiteDocRoot(fact.InstanceKey) ||
			!sitePathWithin(fact.SiteDocRootProof, fact.InstanceKey) {
			fact.SiteID, fact.SiteDocRootProof = "", ""
			result.SiteLineageDowngraded = true
			continue
		}
		if previous, exists := candidates[fact.SiteID]; exists && previous != fact.SiteDocRootProof {
			conflicted[fact.SiteID] = struct{}{}
		} else {
			candidates[fact.SiteID] = fact.SiteDocRootProof
		}
	}
	if len(candidates) > MaxSiteCensusRecords {
		for i := range frozen {
			if frozen[i].SiteID != "" {
				frozen[i].SiteID, frozen[i].SiteDocRootProof = "", ""
				result.SiteLineageDowngraded = true
			}
		}
		candidates = nil
		conflicted = nil
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Server 是漏洞快照的强制父事实。事务第一拍先锁定并证明其当前组织归属，
	// 防止 owner/direct SQL 在 Event 已提交、漏洞补偿尚未提交的窗口换绑 org，
	// 进而让 complete=true 关闭或写入跨租户事实。吊销/软删除状态刻意不参与：
	// 吊销前已经接受的 inventory backlog 仍须按既有租户映射完成。
	if err := lockVulnerabilityParent(ctx, tx, orgID, serverID); err != nil {
		return VulnerabilityReplaceResult{}, err
	}

	validSites := make(map[string]struct{}, len(candidates))
	if len(candidates) > 0 {
		ids := make([]string, 0, len(candidates))
		for id := range candidates {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		rows, queryErr := tx.Query(ctx,
			`SELECT id::text,
			        CASE WHEN octet_length(doc_root) BETWEEN 1 AND $4 THEN doc_root ELSE '' END,
			        octet_length(doc_root) BETWEEN 1 AND $4
			   FROM sites
			  WHERE id=ANY($1::uuid[]) AND org_id=$2::uuid AND server_id=$3::uuid
			    AND deleted_at IS NULL
			  ORDER BY id
			  FOR UPDATE`,
			ids, orgID, serverID, MaxSiteDocRootBytes,
		)
		if queryErr != nil {
			return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: lock site lineage: %w", queryErr)
		}
		seenRows := make(map[string]struct{}, len(candidates))
		for rows.Next() {
			var id, docRoot string
			var fieldsOK bool
			if scanErr := rows.Scan(&id, &docRoot, &fieldsOK); scanErr != nil {
				rows.Close()
				return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: scan site lineage: %w", scanErr)
			}
			proof, expected := candidates[id]
			_, duplicate := seenRows[id]
			if !expected || duplicate || id != strings.ToLower(id) || !validFindingUUID(id) {
				rows.Close()
				return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: invalid site lineage result")
			}
			seenRows[id] = struct{}{}
			if _, bad := conflicted[id]; fieldsOK && !bad && validSiteDocRoot(docRoot) && docRoot == proof {
				validSites[id] = struct{}{}
			}
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			rows.Close()
			return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: site lineage rows: %w", rowsErr)
		}
		rows.Close()
	}
	for i := range frozen {
		if frozen[i].SiteID == "" {
			continue
		}
		if _, valid := validSites[frozen[i].SiteID]; !valid {
			frozen[i].SiteID, frozen[i].SiteDocRootProof = "", ""
			result.SiteLineageDowngraded = true
		}
	}

	if complete {
		if _, err := tx.Exec(ctx,
			`UPDATE vulnerabilities
			    SET fixed=TRUE, fixed_at=COALESCE(fixed_at,now())
			  WHERE org_id=$1 AND server_id=$2 AND source=$3 AND NOT fixed`,
			orgID, serverID, source,
		); err != nil {
			return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: close previous: %w", err)
		}
	}

	for _, fact := range frozen {
		detail, err := marshalJSONObject(map[string]any{
			"summary": fact.Summary,
			"aliases": fact.Aliases,
		})
		if err != nil {
			return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: marshal detail: %w", err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO vulnerabilities
			   (org_id,server_id,site_id,source,advisory_id,category,component,instance_key,version,cve,
			    fixed_version,severity,detail,fixed,last_seen_at,fixed_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::severity_t,$13,FALSE,now(),NULL)
			 ON CONFLICT (org_id,server_id,source,advisory_id,component,instance_key) DO UPDATE SET
			   site_id=EXCLUDED.site_id,
			   category=EXCLUDED.category,
			   version=EXCLUDED.version,
			   cve=EXCLUDED.cve,
			   fixed_version=EXCLUDED.fixed_version,
			   severity=EXCLUDED.severity,
			   detail=EXCLUDED.detail,
			   fixed=FALSE,
			   last_seen_at=now(),
			   fixed_at=NULL`,
			orgID, serverID, nullStr(fact.SiteID), source, fact.AdvisoryID, fact.Category,
			fact.Component, fact.InstanceKey, fact.Version, nullStr(fact.CVE), nullStr(fact.FixedVersion),
			fact.Severity, detail,
		); err != nil {
			return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: upsert %s: %w", fact.AdvisoryID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return VulnerabilityReplaceResult{}, fmt.Errorf("storage: replace vulnerabilities: commit: %w", err)
	}
	return result, nil
}

func sitePathWithin(root, target string) bool {
	if root == target {
		return true
	}
	return strings.HasPrefix(target, strings.TrimSuffix(root, "/")+"/")
}

func lockVulnerabilityParent(ctx context.Context, tx storeTx, orgID, serverID string) error {
	var ok bool
	err := tx.QueryRow(ctx,
		`SELECT true
		   FROM servers
		  WHERE id=$1::uuid AND org_id=$2::uuid
		  FOR UPDATE`,
		serverID, orgID,
	).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !ok {
		return ErrInvalidVulnerabilityLineage
	}
	if err != nil {
		return fmt.Errorf("storage: replace vulnerabilities: lock parent lineage: %w", err)
	}
	return nil
}

// ListVulnerabilities 返回租户范围内的漏洞事实，活动项优先、严重度降序。
func (p *Postgres) ListVulnerabilities(ctx context.Context, query VulnerabilityQuery) ([]Vulnerability, error) {
	var sb strings.Builder
	sb.WriteString(`SELECT id::text,server_id::text,COALESCE(site_id::text,''),
	 CASE WHEN octet_length(source)<=$2 THEN source ELSE '' END,
	 CASE WHEN octet_length(advisory_id)<=$3 THEN advisory_id ELSE '' END,
	 CASE WHEN octet_length(category)<=$4 THEN category ELSE '' END,
	 CASE WHEN component IS NULL OR octet_length(component)<=$5 THEN COALESCE(component,'') ELSE '' END,
	 CASE WHEN octet_length(instance_key)<=$6 THEN instance_key ELSE '' END,
	 CASE WHEN version IS NULL OR octet_length(version)<=$7 THEN COALESCE(version,'') ELSE '' END,
	 CASE WHEN cve IS NULL OR octet_length(cve)<=$8 THEN COALESCE(cve,'') ELSE '' END,
	 CASE WHEN fixed_version IS NULL OR octet_length(fixed_version)<=$7 THEN COALESCE(fixed_version,'') ELSE '' END,
	 severity::text,
	 CASE WHEN jsonb_typeof(detail)='object' AND octet_length(detail::text)<=$9 THEN detail ELSE '{}'::jsonb END,
	 fixed,created_at,last_seen_at,fixed_at,
	 octet_length(source)<=$2 AND octet_length(advisory_id)<=$3 AND octet_length(category)<=$4
	 AND (component IS NULL OR octet_length(component)<=$5) AND octet_length(instance_key)<=$6
	 AND (version IS NULL OR octet_length(version)<=$7) AND (cve IS NULL OR octet_length(cve)<=$8)
	 AND (fixed_version IS NULL OR octet_length(fixed_version)<=$7)
	 AND jsonb_typeof(detail)='object' AND octet_length(detail::text)<=$9
	 FROM vulnerabilities WHERE org_id=$1`)
	args := []any{
		query.OrgID,
		MaxVulnerabilitySourceBytes,
		MaxVulnerabilityAdvisoryBytes,
		MaxVulnerabilityCategoryBytes,
		MaxVulnerabilityComponentBytes,
		MaxVulnerabilityInstanceBytes,
		MaxVulnerabilityVersionBytes,
		MaxVulnerabilityCVEBytes,
		MaxVulnerabilityDetailJSONBytes,
	}
	n := len(args)
	add := func(value any) int {
		args = append(args, value)
		n++
		return n
	}
	if query.ServerID != "" {
		fmt.Fprintf(&sb, " AND server_id=$%d", add(query.ServerID))
	}
	if len(query.Severity) > 0 {
		fmt.Fprintf(&sb, " AND severity=ANY($%d::severity_t[])", add(query.Severity))
	}
	if query.Fixed != nil {
		fmt.Fprintf(&sb, " AND fixed=$%d", add(*query.Fixed))
	}
	limit := ClampVulnerabilityLimit(query.Limit)
	offset := query.Offset
	if offset < 0 {
		offset = 0
	}
	fmt.Fprintf(&sb, ` ORDER BY fixed ASC,
	 CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
	               WHEN 'low' THEN 2 ELSE 1 END DESC,
	 last_seen_at DESC, id DESC LIMIT $%d OFFSET $%d`, add(limit), add(offset))

	rows, err := p.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list vulnerabilities: %w", err)
	}
	defer rows.Close()
	items := make([]Vulnerability, 0, limit)
	for rows.Next() {
		var item Vulnerability
		var detail []byte
		var fieldsOK bool
		if err := rows.Scan(
			&item.ID, &item.ServerID, &item.SiteID, &item.Source, &item.AdvisoryID,
			&item.Category, &item.Component, &item.InstanceKey, &item.Version, &item.CVE, &item.FixedVersion,
			&item.Severity, &detail, &item.Fixed, &item.CreatedAt, &item.LastSeenAt, &item.FixedAt,
			&fieldsOK,
		); err != nil {
			return nil, fmt.Errorf("storage: list vulnerabilities: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidVulnerabilityList
		}
		item.Detail, err = decodeVulnerabilityDetail(detail)
		if err != nil {
			return nil, ErrInvalidVulnerabilityList
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list vulnerabilities: rows: %w", err)
	}
	if err := ValidateVulnerabilityList(items, limit); err != nil {
		return nil, ErrInvalidVulnerabilityList
	}
	return items, nil
}
