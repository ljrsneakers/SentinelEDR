package storage

import "time"

const (
	WordPressIntegrityCategoryCore      = "core"
	WordPressIntegrityCategoryContent   = "content"
	WordPressIntegrityCategoryExtension = "extension"
	WordPressIntegrityCategoryConfig    = "config"

	WordPressIntegrityBasisLocation        = "location"
	WordPressIntegrityBasisLocationContent = "location+content"
)

// WordPressIntegrityEventEvidence is the minimum typed projection of the
// WordPress structural security collector. PHP/config bytes, evidence snippets,
// credential marker names and generic event JSON are intentionally absent.
type WordPressIntegrityEventEvidence struct {
	EventID          string    `json:"event_id"`
	CreatedAt        time.Time `json:"created_at"`
	Category         string    `json:"category"`
	Rule             string    `json:"rule"`
	AttackType       string    `json:"attack_type"`
	SiteRoot         string    `json:"site_root"`
	WordPressVersion string    `json:"wordpress_version,omitempty"`
	ArtifactPath     string    `json:"artifact_path"`
	Basis            string    `json:"basis,omitempty"`
}
