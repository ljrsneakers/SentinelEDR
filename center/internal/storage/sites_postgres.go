package storage

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Assert *Postgres implements the site-census surface. Site stamping is opt-in
// at the worker via this assertion (like ChainCorrelationStore/CommandStore), so
// a bring-up (nil) store simply lacks it and stamping stays disabled.
var _ SiteStore = (*Postgres)(nil)

// UpsertCensus replaces a server's live site census with sites, in one
// transaction. It is the center-side mirror of the agent collector's cross-scan
// alive-prune: a doc_root already present is refreshed in place (keeping its
// stable id, so events stamped with it stay valid), a new doc_root is inserted,
// and a live row whose doc_root is absent from this census is soft-deleted. Any
// pre-existing duplicate rows sharing a doc_root are collapsed to one (the extras
// soft-deleted), so the map converges to one row per root — the stamping resolver
// needs doc_root to be a function of site id. An empty sites slice is a no-op at
// both the caller and Store boundary, so a malformed/empty census can never purge a server.
func (p *Postgres) UpsertCensus(ctx context.Context, orgID, serverID string, sites []SiteInput) error {
	frozen, err := NormalizeAndValidateSiteCensus(sites)
	if err != nil {
		return err
	}
	if len(frozen) == 0 {
		return nil
	}
	if !validSiteLineageID(orgID) || !validSiteLineageID(serverID) {
		return ErrInvalidSiteLineage
	}
	sites = frozen

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("storage: upsert census: begin: %w", err)
	}
	// Rollback is a no-op after a successful commit; the error is intentionally
	// discarded so a clean commit path does not surface a spurious failure.
	defer func() { _ = tx.Rollback(ctx) }()

	// 父 Server 是本事务的串行围栏：它同时证明组织归属，并让所有经 SiteStore
	// 进入的清册替换按 Server 排队。不存在、软删除或跨组织一律不能伪装成空清册。
	if err := lockSiteParent(ctx, tx, orgID, serverID); err != nil {
		return err
	}

	// Load the server's live census so incoming roots can be matched to existing
	// rows (keeping their id) and rows to soft-delete can be detected.
	rows, err := tx.Query(ctx,
		`SELECT id::text, org_id::text,
		        CASE WHEN octet_length(doc_root) BETWEEN 1 AND $3 THEN doc_root ELSE '' END,
		        octet_length(doc_root) BETWEEN 1 AND $3
		          AND org_id=$2 AS fields_ok
		 FROM sites
		 WHERE server_id=$1 AND deleted_at IS NULL
		 ORDER BY id
		 LIMIT $4
		 FOR UPDATE`,
		serverID, orgID, MaxSiteDocRootBytes, MaxSiteCensusRecords+1,
	)
	if err != nil {
		return fmt.Errorf("storage: upsert census: load existing: %w", err)
	}
	existing := make(map[string]string) // doc_root -> id (first wins)
	var dupeIDs []string                // extra rows sharing a doc_root -> collapse to one
	loaded := 0
	for rows.Next() {
		var id, rowOrgID, root string
		var fieldsOK bool
		if err := rows.Scan(&id, &rowOrgID, &root, &fieldsOK); err != nil {
			rows.Close()
			return fmt.Errorf("storage: upsert census: scan existing: %w", err)
		}
		loaded++
		if rowOrgID != orgID {
			rows.Close()
			return ErrInvalidSiteLineage
		}
		if loaded > MaxSiteCensusRecords || !fieldsOK || id != strings.ToLower(id) ||
			!validFindingUUID(id) || !validSiteDocRoot(root) {
			rows.Close()
			return ErrInvalidSiteRootResult
		}
		if _, ok := existing[root]; ok {
			dupeIDs = append(dupeIDs, id)
		} else {
			existing[root] = id
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("storage: upsert census: rows: %w", err)
	}
	rows.Close()

	keep := make(map[string]bool, len(sites))
	for _, s := range sites {
		root := strings.TrimSpace(s.DocRoot)
		if root == "" || keep[root] {
			continue // a site needs a root; ignore a root duplicated within one census
		}
		keep[root] = true
		domain := strings.TrimSpace(s.Domain)
		if domain == "" {
			domain = root // schema requires a non-null domain; the root is a sane label
		}
		sysUser := nullStr(strings.TrimSpace(s.SystemUser))
		cms := nullStr(strings.TrimSpace(s.CMS))
		php := nullStr(strings.TrimSpace(s.PHPVersion))

		if id, ok := existing[root]; ok {
			tag, err := tx.Exec(ctx,
				`UPDATE sites SET domain=$1, "system_user"=$2, cms=$3, php_version=$4
				 WHERE id=$5 AND server_id=$6 AND org_id=$7 AND deleted_at IS NULL`,
				domain, sysUser, cms, php, id, serverID, orgID,
			)
			if err != nil {
				return fmt.Errorf("storage: upsert census: update site: %w", err)
			}
			if tag.RowsAffected() != 1 {
				return ErrInvalidSiteLineage
			}
		} else {
			if _, err := tx.Exec(ctx,
				`INSERT INTO sites (server_id, org_id, domain, doc_root, "system_user", cms, php_version)
				 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				serverID, orgID, domain, root, sysUser, cms, php,
			); err != nil {
				return fmt.Errorf("storage: upsert census: insert site: %w", err)
			}
		}
	}

	// Soft-delete rows absent from this census, plus the duplicates we collapsed,
	// so a removed site clears (and re-appears if re-added in a later scan).
	var absent []string
	for root, id := range existing {
		if !keep[root] {
			absent = append(absent, id)
		}
	}
	absent = append(absent, dupeIDs...)
	if len(absent) > 0 {
		sort.Strings(absent)
		tag, err := tx.Exec(ctx,
			`UPDATE sites SET deleted_at=now()
			 WHERE id = ANY($1::uuid[]) AND server_id=$2 AND org_id=$3 AND deleted_at IS NULL`,
			absent, serverID, orgID,
		)
		if err != nil {
			return fmt.Errorf("storage: upsert census: soft-delete absent: %w", err)
		}
		if tag.RowsAffected() != int64(len(absent)) {
			return ErrInvalidSiteLineage
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("storage: upsert census: commit: %w", err)
	}
	return nil
}

// ListSiteRoots returns the live (site_id, doc_root) rows for a server, longest
// doc_root first (tie-broken lexically for a stable order), for the worker's
// stamping resolver to load. The result is always a non-nil slice.
func (p *Postgres) ListSiteRoots(ctx context.Context, orgID, serverID string) ([]SiteRoot, error) {
	if !validSiteLineageID(orgID) || !validSiteLineageID(serverID) {
		return nil, ErrInvalidSiteLineage
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("storage: list site roots: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockSiteParent(ctx, tx, orgID, serverID); err != nil {
		return nil, err
	}

	rows, err := tx.Query(ctx,
		`SELECT id::text, org_id::text,
		        CASE WHEN octet_length(doc_root) BETWEEN 1 AND $3 THEN doc_root ELSE '' END,
		        CASE WHEN octet_length(domain) BETWEEN 1 AND $4 THEN domain ELSE '' END,
		        octet_length(doc_root) BETWEEN 1 AND $3
		          AND octet_length(domain) BETWEEN 1 AND $4
		          AND org_id=$2 AS fields_ok
		 FROM sites
		 WHERE server_id=$1 AND deleted_at IS NULL
		 ORDER BY length(doc_root) DESC, doc_root, id
		 LIMIT $5
		 FOR UPDATE`,
		serverID, orgID, MaxSiteDocRootBytes, MaxSiteDomainBytes, MaxSiteCensusRecords+1,
	)
	if err != nil {
		return nil, fmt.Errorf("storage: list site roots: %w", err)
	}
	defer rows.Close()

	out := make([]SiteRoot, 0, 8)
	for rows.Next() {
		var sr SiteRoot
		var rowOrgID string
		var fieldsOK bool
		if err := rows.Scan(&sr.SiteID, &rowOrgID, &sr.DocRoot, &sr.Domain, &fieldsOK); err != nil {
			return nil, fmt.Errorf("storage: list site roots: scan: %w", err)
		}
		if rowOrgID != orgID {
			return nil, ErrInvalidSiteLineage
		}
		if !fieldsOK {
			return nil, ErrInvalidSiteRootResult
		}
		out = append(out, sr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list site roots: rows: %w", err)
	}
	rows.Close()
	if err := ValidateSiteRootList(out); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("storage: list site roots: commit: %w", err)
	}
	return out, nil
}

func validSiteLineageID(value string) bool {
	return value == strings.ToLower(value) && validFindingUUID(value)
}

func lockSiteParent(ctx context.Context, tx storeTx, orgID, serverID string) error {
	var ok bool
	err := tx.QueryRow(ctx,
		`SELECT true
		   FROM servers
		  WHERE id=$1 AND org_id=$2 AND deleted_at IS NULL
		  FOR UPDATE`,
		serverID, orgID,
	).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidSiteLineage
	}
	if err != nil {
		return fmt.Errorf("storage: site lineage: parent: %w", err)
	}
	if !ok {
		return ErrInvalidSiteLineage
	}
	return nil
}
