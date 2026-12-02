package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ SiteIsolationEventEvidenceReader = (*Postgres)(nil)

// system_user is a PostgreSQL keyword-like information function; quoting is
// mandatory or the query would read the active database role instead of the
// source-sealed view column. Store validation would reject it, but the endpoint
// must not turn every valid ownership record into a synthetic 500.
const siteIsolationEventEvidenceColumns = `event_id::text,created_at,category,rule,attack_type,target_path,site_domain,peer_site,"system_user",mode,affected_site_count,fields_ok`

func scanSiteIsolationEventEvidence(row pgx.Row) (SiteIsolationEventEvidence, error) {
	var item SiteIsolationEventEvidence
	var fieldsOK bool
	if err := row.Scan(&item.EventID, &item.CreatedAt, &item.Category, &item.Rule, &item.AttackType,
		&item.TargetPath, &item.SiteDomain, &item.PeerSite, &item.SystemUser, &item.Mode,
		&item.AffectedSiteCount, &fieldsOK); err != nil {
		return SiteIsolationEventEvidence{}, err
	}
	if !fieldsOK || ValidateSiteIsolationEventEvidence(item) != nil {
		return SiteIsolationEventEvidence{}, ErrInvalidSiteIsolationEventEvidence
	}
	return item, nil
}

func (p *Postgres) GetSiteIsolationEventEvidence(ctx context.Context, orgID, eventID string, createdAt time.Time) (SiteIsolationEventEvidence, error) {
	if !ValidLoginUUID(orgID) || !ValidEventAssetID(eventID) || !validFindingTime(createdAt) {
		return SiteIsolationEventEvidence{}, ErrInvalidSiteIsolationEventEvidence
	}
	item, err := scanSiteIsolationEventEvidence(p.pool.QueryRow(ctx,
		`SELECT `+siteIsolationEventEvidenceColumns+` FROM api_event_site_isolation_evidence`+
			` WHERE org_id=$1::uuid AND event_id=$2::bigint AND created_at=$3`, orgID, eventID, createdAt))
	switch {
	case err == nil:
		return item, nil
	case errors.Is(err, pgx.ErrNoRows):
		return SiteIsolationEventEvidence{}, ErrNotFound
	default:
		return SiteIsolationEventEvidence{}, fmt.Errorf("storage: get site isolation event evidence: %w", err)
	}
}
