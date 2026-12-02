package storage

import "time"

const (
	EyouCMSIntegrityCategoryCore      = "core"
	EyouCMSIntegrityCategoryContent   = "content"
	EyouCMSIntegrityCategoryExtension = "extension"
	EyouCMSIntegrityCategoryConfig    = "config"
)

// EyouCMSIntegrityEventEvidence is the minimum typed projection of the
// EyouCMS/ThinkPHP structural collector. Source bytes, evidence, credential
// markers and generic event JSON are intentionally absent.
type EyouCMSIntegrityEventEvidence struct {
	EventID         string    `json:"event_id"`
	CreatedAt       time.Time `json:"created_at"`
	Category        string    `json:"category"`
	Rule            string    `json:"rule"`
	AttackType      string    `json:"attack_type"`
	SiteRoot        string    `json:"site_root"`
	EyouCMSVersion  string    `json:"eyoucms_version,omitempty"`
	ArtifactPath    string    `json:"artifact_path"`
	AppTraceEnabled *bool     `json:"app_trace_enabled,omitempty"`
}
