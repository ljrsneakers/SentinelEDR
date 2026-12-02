package storage

import "time"

const (
	SecurityBaselineCategorySSH       = "ssh"
	SecurityBaselineCategoryDatastore = "datastore"
	SecurityBaselineCategoryPerms     = "perms"
)

// SecurityBaselineEventEvidence is the minimum typed projection of one
// vulnscan finding. Configuration bytes, directive values, credentials,
// password hashes, evidence and generic event JSON are intentionally absent.
type SecurityBaselineEventEvidence struct {
	EventID    string    `json:"event_id"`
	CreatedAt  time.Time `json:"created_at"`
	Category   string    `json:"category"`
	Rule       string    `json:"rule"`
	AttackType string    `json:"attack_type"`
	Service    string    `json:"service"`
	TargetPath string    `json:"target_path"`
	Mode       string    `json:"mode,omitempty"`
}
