package storage

import (
	"errors"
	"strings"
)

var ErrInvalidAuditActivities = errors.New("invalid audit activities")

func ClampAuditActivityLimit(limit int) int {
	if limit <= 0 {
		return DefaultAuditActivityLimit
	}
	if limit > MaxAuditActivityLimit {
		return MaxAuditActivityLimit
	}
	return limit
}

func ValidateAuditActivityQuery(q AuditActivityQuery) error {
	if !ValidLoginUUID(q.OrgID) || q.BeforeAuditID < 0 ||
		(q.TargetType != "" && q.TargetType != AuditTargetTypeFinding &&
			q.TargetType != AuditTargetTypeUser && q.TargetType != AuditTargetTypeAgent &&
			q.TargetType != AuditTargetTypeCommand && q.TargetType != AuditTargetTypeSecurityRule &&
			q.TargetType != AuditTargetTypeAlertChannel && q.TargetType != AuditTargetTypeAISetting &&
			q.TargetType != AuditTargetTypeReport && q.TargetType != AuditTargetTypeAgentUpgrade &&
			q.TargetType != AuditTargetTypeAgentConfig) ||
		(q.Action != "" && auditActivityActionTargets[q.Action] == "") ||
		(q.Action != "" && q.TargetType != "" && auditActivityActionTargets[q.Action] != q.TargetType) ||
		(q.Actor != "" && q.Actor != AuditActorKindSystem && !ValidLoginUUID(q.Actor)) ||
		(q.TargetID != "" && !ValidLoginUUID(q.TargetID)) {
		return ErrInvalidAuditActivities
	}
	return nil
}

func ValidateAuditActivities(items []AuditActivity, limit int) error {
	return validateAuditActivities(items, ClampAuditActivityLimit(limit))
}

func validateAuditActivities(items []AuditActivity, limit int) error {
	if len(items) > limit {
		return ErrInvalidAuditActivities
	}
	used := 0
	var previous int64
	for i := range items {
		item := items[i]
		auditID, err := parseCanonicalPositiveInt64(item.AuditID)
		if err != nil || !validFindingTime(item.CreatedAt) || !ValidLoginUUID(item.TargetID) ||
			auditActivityActionTargets[item.Action] != item.TargetType || !validAuditActor(item) ||
			!validAuditTarget(item) || !validAuditActionShape(item) || i > 0 && auditID >= previous {
			return ErrInvalidAuditActivities
		}
		cost := 256 + len(item.AuditID) + len(item.ActorKind) + len(item.ActorUserID) +
			len(item.ActorUsername) + len(item.Action) + len(item.TargetType) + len(item.TargetID) +
			len(item.TargetLabel) + len(item.FromStatus) + len(item.ToStatus) + len(item.FromRole) +
			len(item.ToRole) + len(item.FromAssigneeUserID) + len(item.ToAssigneeUserID) +
			len(item.Method) + len(item.ServerID)
		cost += len(item.CommandAction) + len(item.AgentID) + len(item.RuleSeverity) +
			len(item.AlertChannelKind) + len(item.FromAlertMinSeverity) + len(item.ResultAlertMinSeverity) +
			len(item.FromAIProvider) + len(item.ResultAIProvider) + 128
		cost += len(item.UpgradeStatus) + len(item.FromAgentVersion) +
			len(item.TargetAgentVersion) + len(item.ReleaseID) + len(item.ConfigStatus) + len(item.ConfigID) + 16
		if cost > MaxAuditActivityBatchBytes-used {
			return ErrInvalidAuditActivities
		}
		used += cost
		previous = auditID
	}
	return nil
}

func validAuditActor(item AuditActivity) bool {
	switch item.ActorKind {
	case AuditActorKindUser:
		return ValidLoginUUID(item.ActorUserID) && validManagedUsername(item.ActorUsername)
	case AuditActorKindSystem:
		return item.ActorUserID == "" && item.ActorUsername == "" &&
			((item.Action == "user.mfa_reset" && item.Method == "adminctl_disaster_recovery") ||
				(item.Action == "report.generated" && item.Method == ReportGenerationScheduled) ||
				(item.TargetType == AuditTargetTypeAgentUpgrade && item.Action != "agent_upgrade.requested") ||
				(item.TargetType == AuditTargetTypeAgentConfig && item.Action != "agent_config.requested"))
	default:
		return false
	}
}

func validAuditTarget(item AuditActivity) bool {
	switch item.TargetType {
	case AuditTargetTypeUser:
		return validManagedUsername(item.TargetLabel)
	case AuditTargetTypeAgent:
		return validAssetText(item.TargetLabel, MaxAssetHostnameBytes, false)
	case AuditTargetTypeFinding:
		return item.TargetLabel == ""
	case AuditTargetTypeCommand:
		return validAssetText(item.TargetLabel, MaxAssetHostnameBytes, false)
	case AuditTargetTypeSecurityRule:
		return validSecurityRuleText(item.TargetLabel, 1, MaxSecurityRuleNameBytes)
	case AuditTargetTypeAlertChannel:
		return validAlertChannelName(item.TargetLabel)
	case AuditTargetTypeAISetting:
		return item.TargetLabel == "AI 设置"
	case AuditTargetTypeReport:
		return item.TargetLabel == "安全报告"
	case AuditTargetTypeAgentUpgrade:
		return validAssetText(item.TargetLabel, MaxAssetHostnameBytes, false)
	case AuditTargetTypeAgentConfig:
		return validAssetText(item.TargetLabel, MaxAssetHostnameBytes, false)
	default:
		return false
	}
}

func validAuditActionShape(item AuditActivity) bool {
	if item.FromActive != nil || item.ToActive != nil {
		if item.Action != "user.authorization_changed" || item.FromActive == nil || item.ToActive == nil {
			return false
		}
	}
	switch item.Action {
	case "finding.status_changed":
		_, fromOK := validFindingStatuses[item.FromStatus]
		_, toOK := validFindingStatuses[item.ToStatus]
		return fromOK && toOK && item.FromStatus != item.ToStatus && auditOptionalEmpty(item, "status")
	case "finding.assignee_changed":
		return validOptionalAuditUserID(item.FromAssigneeUserID) &&
			validOptionalAuditUserID(item.ToAssigneeUserID) &&
			item.FromAssigneeUserID != item.ToAssigneeUserID && auditOptionalEmpty(item, "assignment")
	case "user.created", "user.deleted", "user.restored":
		return validManagedRole(item.ToRole) && auditOptionalEmpty(item, "to_role")
	case "user.authorization_changed":
		return validManagedRole(item.FromRole) && validManagedRole(item.ToRole) &&
			item.FromActive != nil && item.ToActive != nil &&
			(item.FromRole != item.ToRole || *item.FromActive != *item.ToActive) &&
			auditOptionalEmpty(item, "authorization")
	case "user.password_reset", "user.sessions_revoked":
		return auditOptionalEmpty(item, "none")
	case "user.mfa_reset":
		return (item.Method == "owner_recovery" || item.Method == "adminctl_disaster_recovery") &&
			auditOptionalEmpty(item, "method")
	case "user.mfa_enabled", "user.mfa_recovery_codes_regenerated":
		return item.Method == "totp" && auditOptionalEmpty(item, "method")
	case "user.mfa_disabled":
		return (item.Method == "totp" || item.Method == "recovery") && auditOptionalEmpty(item, "method")
	case "agent.revoked":
		return ValidLoginUUID(item.ServerID) && auditOptionalEmpty(item, "server")
	case "command.enqueued":
		return (item.CommandAction == CmdBlockIP || item.CommandAction == CmdUnblockIP) &&
			ValidLoginUUID(item.AgentID) && auditOptionalEmpty(item, "command")
	case "security_rule.created":
		return validAuditRuleResult(item) && item.FromRuleVersion == 0 &&
			item.ResultRuleVersion == 1 && auditOptionalEmpty(item, "security_rule")
	case "security_rule.updated":
		return validAuditRuleResult(item) && item.FromRuleVersion > 0 &&
			item.ResultRuleVersion == item.FromRuleVersion+1 &&
			auditOptionalEmpty(item, "security_rule")
	case "alert_policy.created":
		return validAuditAlertResult(item) && item.FromAlertVersion == 0 &&
			item.ResultAlertVersion == 1 && item.FromAlertEnabled == nil &&
			item.FromAlertMinSeverity == "" && auditOptionalEmpty(item, "alert_channel")
	case "alert_policy.updated":
		return validAuditAlertResult(item) && item.FromAlertVersion > 0 &&
			item.ResultAlertVersion == item.FromAlertVersion+1 && item.FromAlertEnabled != nil &&
			validAuditSeverity(item.FromAlertMinSeverity) && auditOptionalEmpty(item, "alert_channel")
	case "ai_setting.created":
		return validAuditAIResult(item) && item.FromAIVersion == 0 && item.ResultAIVersion == 1 &&
			item.FromAIEnabled == nil && item.FromAIProvider == "" && item.FromAIHasAPIKey == nil &&
			auditOptionalEmpty(item, "ai_setting")
	case "ai_setting.updated":
		return validAuditAIResult(item) && item.FromAIVersion > 0 &&
			item.ResultAIVersion == item.FromAIVersion+1 && item.FromAIEnabled != nil &&
			validAuditAIProvider(item.FromAIProvider) && item.FromAIHasAPIKey != nil &&
			auditOptionalEmpty(item, "ai_setting")
	case "report.generated":
		return (item.Method == ReportGenerationManual || item.Method == ReportGenerationScheduled) &&
			validOptionalAuditUserID(item.ServerID) && auditOptionalEmpty(item, "report")
	case "agent_upgrade.requested", "agent_upgrade.succeeded", "agent_upgrade.failed", "agent_upgrade.rolled_back":
		wantStatus := strings.TrimPrefix(item.Action, "agent_upgrade.")
		return item.UpgradeStatus == wantStatus && ValidLoginUUID(item.AgentID) &&
			validAuditAgentVersion(item.FromAgentVersion, 128) && validUpgradeVersion(item.TargetAgentVersion) &&
			item.FromAgentVersion != item.TargetAgentVersion && item.ReleaseID != "" &&
			len(item.ReleaseID) <= 64 && safeUpgradeText(item.ReleaseID) && auditOptionalEmpty(item, "upgrade")
	case "agent_config.requested", "agent_config.succeeded", "agent_config.failed", "agent_config.rolled_back":
		wantStatus := strings.TrimPrefix(item.Action, "agent_config.")
		return item.ConfigStatus == wantStatus && ValidLoginUUID(item.AgentID) &&
			item.FromConfigRevision >= 0 && item.TargetConfigRevision > item.FromConfigRevision &&
			item.TargetConfigRevision <= MaxAgentConfigRevision && item.ConfigID != "" &&
			len(item.ConfigID) <= 64 && safeUpgradeText(item.ConfigID) && auditOptionalEmpty(item, "config")
	default:
		return false
	}
}

func validAuditAIResult(item AuditActivity) bool {
	return item.ResultAIEnabled != nil && validAuditAIProvider(item.ResultAIProvider) &&
		item.ResultAIHasAPIKey != nil && item.ResultAIVersion >= 1 &&
		item.ResultAIVersion <= MaxAISettingsVersion
}

func validAuditAIProvider(value string) bool {
	switch value {
	case "none", "deepseek", "anthropic", "local":
		return true
	default:
		return false
	}
}

func validAuditAlertResult(item AuditActivity) bool {
	return validAlertChannelKind(item.AlertChannelKind) && item.ResultAlertEnabled != nil &&
		validAuditSeverity(item.ResultAlertMinSeverity) && item.ResultAlertVersion >= 1 &&
		item.ResultAlertVersion <= MaxAlertPolicyVersion
}

func validAuditSeverity(value string) bool {
	_, ok := validSeverities[value]
	return ok
}

func validAuditRuleResult(item AuditActivity) bool {
	if item.RuleEnabled == nil || item.RuleScore == nil || *item.RuleScore < 0 || *item.RuleScore > 100 ||
		item.ResultRuleVersion < 1 || item.ResultRuleVersion > 2147483647 {
		return false
	}
	switch item.RuleSeverity {
	case "info", "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}

func validOptionalAuditUserID(value string) bool {
	return value == "" || ValidLoginUUID(value)
}

func validAuditAgentVersion(value string, max int) bool {
	return value != "" && len(value) <= max && safeUpgradeText(value)
}

func auditOptionalEmpty(item AuditActivity, keep string) bool {
	if keep != "status" && (item.FromStatus != "" || item.ToStatus != "") {
		return false
	}
	if keep != "to_role" && keep != "authorization" && item.ToRole != "" ||
		keep != "authorization" && item.FromRole != "" {
		return false
	}
	if keep != "authorization" && (item.FromActive != nil || item.ToActive != nil) {
		return false
	}
	if keep != "assignment" && (item.FromAssigneeUserID != "" || item.ToAssigneeUserID != "") {
		return false
	}
	if keep != "method" && keep != "report" && item.Method != "" {
		return false
	}
	if keep != "server" && keep != "report" && item.ServerID != "" {
		return false
	}
	if keep != "command" && keep != "upgrade" && keep != "config" && (item.CommandAction != "" || item.AgentID != "") {
		return false
	}
	if keep != "security_rule" && (item.RuleEnabled != nil || item.RuleSeverity != "" ||
		item.RuleScore != nil || item.FromRuleVersion != 0 || item.ResultRuleVersion != 0) {
		return false
	}
	if keep != "alert_channel" && (item.AlertChannelKind != "" || item.FromAlertEnabled != nil ||
		item.ResultAlertEnabled != nil || item.FromAlertMinSeverity != "" ||
		item.ResultAlertMinSeverity != "" || item.FromAlertVersion != 0 || item.ResultAlertVersion != 0) {
		return false
	}
	if keep != "ai_setting" && (item.FromAIEnabled != nil || item.ResultAIEnabled != nil ||
		item.FromAIProvider != "" || item.ResultAIProvider != "" || item.FromAIHasAPIKey != nil ||
		item.ResultAIHasAPIKey != nil || item.FromAIVersion != 0 || item.ResultAIVersion != 0) {
		return false
	}
	if keep != "upgrade" && (item.UpgradeStatus != "" || item.FromAgentVersion != "" ||
		item.TargetAgentVersion != "" || item.ReleaseID != "") {
		return false
	}
	if keep != "config" && (item.ConfigStatus != "" || item.FromConfigRevision != 0 ||
		item.TargetConfigRevision != 0 || item.ConfigID != "") {
		return false
	}
	if keep == "upgrade" && (item.CommandAction != "" || item.RuleEnabled != nil ||
		item.AlertChannelKind != "" || item.FromAIEnabled != nil || item.ResultAIEnabled != nil) {
		return false
	}
	if (keep == "security_rule" || keep == "alert_channel" || keep == "ai_setting") &&
		(item.CommandAction != "" || item.AgentID != "") {
		return false
	}
	if keep == "alert_channel" && (item.RuleEnabled != nil || item.RuleSeverity != "" ||
		item.RuleScore != nil || item.FromRuleVersion != 0 || item.ResultRuleVersion != 0) {
		return false
	}
	if keep == "ai_setting" && (item.RuleEnabled != nil || item.RuleSeverity != "" ||
		item.RuleScore != nil || item.FromRuleVersion != 0 || item.ResultRuleVersion != 0 ||
		item.AlertChannelKind != "" || item.FromAlertEnabled != nil || item.ResultAlertEnabled != nil ||
		item.FromAlertMinSeverity != "" || item.ResultAlertMinSeverity != "" ||
		item.FromAlertVersion != 0 || item.ResultAlertVersion != 0) {
		return false
	}
	return true
}
