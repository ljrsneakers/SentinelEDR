package storage

import "time"

const (
	InventorySnapshotKindPackage = "package"
	InventorySnapshotKindCMS     = "cms"
)

// InventorySnapshotEventEvidence is the bounded envelope of one package or CMS
// census. Package/component identities, versions, site roots, OS metadata,
// digests and generic event JSON are intentionally absent.
type InventorySnapshotEventEvidence struct {
	EventID   string    `json:"event_id"`
	CreatedAt time.Time `json:"created_at"`
	Kind      string    `json:"kind"`
	Ecosystem string    `json:"ecosystem"`
	ItemCount int       `json:"item_count"`
	Complete  bool      `json:"complete"`
}
