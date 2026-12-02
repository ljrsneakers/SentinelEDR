package storage

import "time"

const (
	DefaultAuditActivityLimit   = 50
	MaxAuditActivityLimit       = 100
	MaxAuditActivityBatchBytes  = 1 << 20
	AuditActorKindUser          = "user"
	AuditActorKindSystem        = "system"
	AuditTargetTypeFinding      = "finding"
	AuditTargetTypeUser         = "user"
	AuditTargetTypeAgent        = "agent"
	AuditTargetTypeCommand      = "command"
	AuditTargetTypeSecurityRule = "security_rule"
	AuditTargetTypeAlertChannel = "alert_channel"
	AuditTargetTypeAISetting    = "ai_setting"
	AuditTargetTypeReport       = "report"
	AuditTargetTypeAgentUpgrade = "agent_upgrade"
	AuditTargetTypeAgentConfig  = "agent_config"
)

type AuditActivity struct {
	AuditID                string    `json:"audit_id"`
	ActorKind              string    `json:"actor_kind"`
	ActorUserID            string    `json:"actor_user_id,omitempty"`
	ActorUsername          string    `json:"actor_username,omitempty"`
	Action                 string    `json:"action"`
	TargetType             string    `json:"target_type"`
	TargetID               string    `json:"target_id"`
	TargetLabel            string    `json:"target_label,omitempty"`
	FromStatus             string    `json:"from_status,omitempty"`
	ToStatus               string    `json:"to_status,omitempty"`
	FromRole               string    `json:"from_role,omitempty"`
	ToRole                 string    `json:"to_role,omitempty"`
	FromActive             *bool     `json:"from_active,omitempty"`
	ToActive               *bool     `json:"to_active,omitempty"`
	FromAssigneeUserID     string    `json:"from_assignee_user_id,omitempty"`
	ToAssigneeUserID       string    `json:"to_assignee_user_id,omitempty"`
	Method                 string    `json:"method,omitempty"`
	ServerID               string    `json:"server_id,omitempty"`
	CommandAction          string    `json:"command_action,omitempty"`
	AgentID                string    `json:"agent_id,omitempty"`
	RuleEnabled            *bool     `json:"rule_enabled,omitempty"`
	RuleSeverity           string    `json:"rule_severity,omitempty"`
	RuleScore              *int      `json:"rule_score,omitempty"`
	FromRuleVersion        int64     `json:"from_rule_version,omitempty"`
	ResultRuleVersion      int64     `json:"result_rule_version,omitempty"`
	AlertChannelKind       string    `json:"alert_channel_kind,omitempty"`
	FromAlertEnabled       *bool     `json:"from_alert_enabled,omitempty"`
	ResultAlertEnabled     *bool     `json:"result_alert_enabled,omitempty"`
	FromAlertMinSeverity   string    `json:"from_alert_min_severity,omitempty"`
	ResultAlertMinSeverity string    `json:"result_alert_min_severity,omitempty"`
	FromAlertVersion       int64     `json:"from_alert_version,omitempty"`
	ResultAlertVersion     int64     `json:"result_alert_version,omitempty"`
	FromAIEnabled          *bool     `json:"from_ai_enabled,omitempty"`
	ResultAIEnabled        *bool     `json:"result_ai_enabled,omitempty"`
	FromAIProvider         string    `json:"from_ai_provider,omitempty"`
	ResultAIProvider       string    `json:"result_ai_provider,omitempty"`
	FromAIHasAPIKey        *bool     `json:"from_ai_has_api_key,omitempty"`
	ResultAIHasAPIKey      *bool     `json:"result_ai_has_api_key,omitempty"`
	FromAIVersion          int64     `json:"from_ai_version,omitempty"`
	ResultAIVersion        int64     `json:"result_ai_version,omitempty"`
	UpgradeStatus          string    `json:"upgrade_status,omitempty"`
	FromAgentVersion       string    `json:"from_agent_version,omitempty"`
	TargetAgentVersion     string    `json:"target_agent_version,omitempty"`
	ReleaseID              string    `json:"release_id,omitempty"`
	ConfigStatus           string    `json:"config_status,omitempty"`
	FromConfigRevision     int64     `json:"from_config_revision,omitempty"`
	TargetConfigRevision   int64     `json:"target_config_revision,omitempty"`
	ConfigID               string    `json:"config_id,omitempty"`
	CreatedAt              time.Time `json:"created_at"`
}

type AuditActivityQuery struct {
	OrgID         string
	TargetType    string
	Action        string
	Actor         string
	TargetID      string
	Limit         int
	BeforeAuditID int64
}

var auditActivityActionTargets = map[string]string{
	"finding.status_changed":              AuditTargetTypeFinding,
	"finding.assignee_changed":            AuditTargetTypeFinding,
	"user.created":                        AuditTargetTypeUser,
	"user.authorization_changed":          AuditTargetTypeUser,
	"user.password_reset":                 AuditTargetTypeUser,
	"user.deleted":                        AuditTargetTypeUser,
	"user.restored":                       AuditTargetTypeUser,
	"user.sessions_revoked":               AuditTargetTypeUser,
	"user.mfa_reset":                      AuditTargetTypeUser,
	"user.mfa_enabled":                    AuditTargetTypeUser,
	"user.mfa_disabled":                   AuditTargetTypeUser,
	"user.mfa_recovery_codes_regenerated": AuditTargetTypeUser,
	"agent.revoked":                       AuditTargetTypeAgent,
	"command.enqueued":                    AuditTargetTypeCommand,
	"security_rule.created":               AuditTargetTypeSecurityRule,
	"security_rule.updated":               AuditTargetTypeSecurityRule,
	"alert_policy.created":                AuditTargetTypeAlertChannel,
	"alert_policy.updated":                AuditTargetTypeAlertChannel,
	"ai_setting.created":                  AuditTargetTypeAISetting,
	"ai_setting.updated":                  AuditTargetTypeAISetting,
	"report.generated":                    AuditTargetTypeReport,
	"agent_upgrade.requested":             AuditTargetTypeAgentUpgrade,
	"agent_upgrade.succeeded":             AuditTargetTypeAgentUpgrade,
	"agent_upgrade.failed":                AuditTargetTypeAgentUpgrade,
	"agent_upgrade.rolled_back":           AuditTargetTypeAgentUpgrade,
	"agent_config.requested":              AuditTargetTypeAgentConfig,
	"agent_config.succeeded":              AuditTargetTypeAgentConfig,
	"agent_config.failed":                 AuditTargetTypeAgentConfig,
	"agent_config.rolled_back":            AuditTargetTypeAgentConfig,
}
