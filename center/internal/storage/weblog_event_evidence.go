package storage

import "time"

type WebLogEventEvidence struct {
	EventID       string     `json:"event_id"`
	CreatedAt     time.Time  `json:"created_at"`
	AttackType    string     `json:"attack_type"`
	Matched       []string   `json:"matched"`
	SourceIP      string     `json:"source_ip"`
	Method        string     `json:"method"`
	Status        int        `json:"status"`
	ResponseBytes int64      `json:"response_bytes"`
	LogTime       *time.Time `json:"log_time,omitempty"`
}

func CloneWebLogEventEvidence(item WebLogEventEvidence) WebLogEventEvidence {
	item.Matched = append([]string(nil), item.Matched...)
	if item.Matched == nil {
		item.Matched = []string{}
	}
	if item.LogTime != nil {
		value := *item.LogTime
		item.LogTime = &value
	}
	return item
}
