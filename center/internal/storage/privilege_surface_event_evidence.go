package storage

import "time"

const (
	PrivilegeSurfaceCategorySUID       = "suid"
	PrivilegeSurfaceCategoryCapability = "capability"
	PrivilegeSurfaceCategorySudo       = "sudo"
)

// PrivilegeSurfaceEventEvidence is the minimum typed projection of one
// privesc posture finding. Sudo policy bytes, subjects, commands, evidence,
// generic event JSON and raw capability xattrs are intentionally absent.
type PrivilegeSurfaceEventEvidence struct {
	EventID      string    `json:"event_id"`
	CreatedAt    time.Time `json:"created_at"`
	Category     string    `json:"category"`
	Rule         string    `json:"rule"`
	AttackType   string    `json:"attack_type"`
	TargetPath   string    `json:"target_path"`
	Mode         string    `json:"mode,omitempty"`
	PathClass    string    `json:"path_class,omitempty"`
	Capabilities []string  `json:"capabilities,omitempty"`
	SubjectClass string    `json:"subject_class,omitempty"`
	CommandClass string    `json:"command_class,omitempty"`
	SourceLine   int       `json:"source_line,omitempty"`
}
