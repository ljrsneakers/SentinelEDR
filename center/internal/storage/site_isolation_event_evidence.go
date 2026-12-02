package storage

import "time"

const (
	SiteIsolationCategoryIsolation  = "isolation"
	SiteIsolationCategoryOwnership  = "ownership"
	SiteIsolationCategoryPermission = "permission"
)

// SiteIsolationEventEvidence is the minimum topology projection of one
// siteguard isolation finding. Vhost bytes, evidence text, resolved symlink
// targets and generic event JSON are intentionally absent.
type SiteIsolationEventEvidence struct {
	EventID           string    `json:"event_id"`
	CreatedAt         time.Time `json:"created_at"`
	Category          string    `json:"category"`
	Rule              string    `json:"rule"`
	AttackType        string    `json:"attack_type"`
	TargetPath        string    `json:"target_path,omitempty"`
	SiteDomain        string    `json:"site_domain,omitempty"`
	PeerSite          string    `json:"peer_site,omitempty"`
	SystemUser        string    `json:"system_user,omitempty"`
	Mode              string    `json:"mode,omitempty"`
	AffectedSiteCount int       `json:"affected_site_count,omitempty"`
}
