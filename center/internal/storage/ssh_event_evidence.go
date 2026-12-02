package storage

// SSH 专项读面只表达当前 Agent 已真实持久化的两种形状。parser 虽能解析用户名，
// 但 collector 没有把用户名写进 Event；本契约禁止推断或从原始日志旁路补齐。

import "time"

const (
	SSHEventKindAcceptedLogin = "accepted_login"
	SSHEventKindBruteForce    = "brute_force"
	SSHRecommendationBlockIP  = "block_ip"
)

type SSHEventEvidence struct {
	EventID        string    `json:"event_id"`
	CreatedAt      time.Time `json:"created_at"`
	Kind           string    `json:"kind"`
	SourceIP       string    `json:"source_ip"`
	Method         string    `json:"method,omitempty"`
	SourcePort     int       `json:"source_port,omitempty"`
	FailCount      int       `json:"fail_count,omitempty"`
	WindowSeconds  int64     `json:"window_seconds,omitempty"`
	InvalidUser    *bool     `json:"invalid_user,omitempty"`
	Recommendation string    `json:"recommendation,omitempty"`
}

func CloneSSHEventEvidence(in SSHEventEvidence) SSHEventEvidence {
	out := in
	if in.InvalidUser != nil {
		value := *in.InvalidUser
		out.InvalidUser = &value
	}
	return out
}
