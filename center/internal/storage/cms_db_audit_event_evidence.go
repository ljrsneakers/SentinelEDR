package storage

import "time"

const (
	CMSDBAuditKindAccount      = "account"
	CMSDBAuditKindActivePlugin = "active_plugin"
	CMSDBAuditCMSWordPress     = "wordpress"
	CMSDBAuditCMSEyouCMS       = "eyoucms"
	CMSDBAuditObserved         = "observed"
	CMSDBAuditUnexpected       = "unexpected"
)

// CMSDBAuditEventEvidence is the minimum metadata-only projection of the
// explicitly enabled local CMS database audit. Database connection material,
// password columns, raw option/meta values, expected sets and account IDs are
// intentionally absent.
type CMSDBAuditEventEvidence struct {
	EventID            string    `json:"event_id"`
	CreatedAt          time.Time `json:"created_at"`
	Kind               string    `json:"kind"`
	CMS                string    `json:"cms"`
	Classification     string    `json:"classification"`
	AttackType         string    `json:"attack_type"`
	SiteRoot           string    `json:"site_root"`
	MatchesExpectedSet bool      `json:"matches_expected_set"`
	Account            string    `json:"account,omitempty"`
	Role               string    `json:"role,omitempty"`
	Enabled            *bool     `json:"enabled,omitempty"`
	Plugin             string    `json:"plugin,omitempty"`
}
