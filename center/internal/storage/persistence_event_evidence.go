package storage

import "time"

const (
	PersistenceCategoryAccount  = "account"
	PersistenceCategoryPreload  = "preload"
	PersistenceCategorySchedule = "schedule"
	PersistenceCategoryStartup  = "startup"
)

type PersistenceEventEvidence struct {
	EventID      string    `json:"event_id"`
	CreatedAt    time.Time `json:"created_at"`
	Category     string    `json:"category"`
	Rule         string    `json:"rule"`
	AttackType   string    `json:"attack_type"`
	FilePath     string    `json:"file_path"`
	Account      string    `json:"account,omitempty"`
	LineNumber   *int      `json:"line_number,omitempty"`
	Signal       string    `json:"signal,omitempty"`
	LibraryCount *int64    `json:"library_count,omitempty"`
}

func ClonePersistenceEventEvidence(item PersistenceEventEvidence) PersistenceEventEvidence {
	if item.LineNumber != nil {
		value := *item.LineNumber
		item.LineNumber = &value
	}
	if item.LibraryCount != nil {
		value := *item.LibraryCount
		item.LibraryCount = &value
	}
	return item
}
