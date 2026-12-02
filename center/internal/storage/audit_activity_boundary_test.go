package storage

import (
	"errors"
	"testing"
	"time"
)

const auditActivityTestOrg = "10000000-0000-4000-8000-000000000001"
const auditActivityTestUser = "20000000-0000-4000-8000-000000000001"
const auditActivityTestTarget = "30000000-0000-4000-8000-000000000001"

func sampleAuditActivity() AuditActivity {
	return AuditActivity{
		AuditID: "42", ActorKind: AuditActorKindUser, ActorUserID: auditActivityTestUser,
		ActorUsername: "owner", Action: "finding.status_changed", TargetType: AuditTargetTypeFinding,
		TargetID: auditActivityTestTarget, FromStatus: "open", ToStatus: "investigating",
		CreatedAt: time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC),
	}
}

func TestValidateAuditActivitiesAcceptsFixedShapes(t *testing.T) {
	base := sampleAuditActivity()
	active, inactive := true, false
	cases := []AuditActivity{base}
	appendCase := func(action, targetType string, mutate func(*AuditActivity)) {
		item := base
		item.Action, item.TargetType = action, targetType
		item.FromStatus, item.ToStatus = "", ""
		mutate(&item)
		cases = append(cases, item)
	}
	appendCase("finding.assignee_changed", AuditTargetTypeFinding, func(v *AuditActivity) {
		v.ToAssigneeUserID = auditActivityTestUser
	})
	appendCase("user.created", AuditTargetTypeUser, func(v *AuditActivity) { v.TargetLabel, v.ToRole = "alice", "viewer" })
	appendCase("user.authorization_changed", AuditTargetTypeUser, func(v *AuditActivity) {
		v.TargetLabel, v.FromRole, v.ToRole = "alice", "viewer", "analyst"
		v.FromActive, v.ToActive = &active, &inactive
	})
	for _, action := range []string{"user.password_reset", "user.sessions_revoked"} {
		appendCase(action, AuditTargetTypeUser, func(v *AuditActivity) { v.TargetLabel = "alice" })
	}
	for _, action := range []string{"user.deleted", "user.restored"} {
		appendCase(action, AuditTargetTypeUser, func(v *AuditActivity) { v.TargetLabel, v.ToRole = "alice", "viewer" })
	}
	for action, method := range map[string]string{
		"user.mfa_reset": "owner_recovery", "user.mfa_enabled": "totp",
		"user.mfa_disabled": "recovery", "user.mfa_recovery_codes_regenerated": "totp",
	} {
		appendCase(action, AuditTargetTypeUser, func(v *AuditActivity) { v.TargetLabel, v.Method = "alice", method })
	}
	appendCase("agent.revoked", AuditTargetTypeAgent, func(v *AuditActivity) {
		v.TargetLabel, v.ServerID = "host-1", auditActivityTestOrg
	})
	appendCase("command.enqueued", AuditTargetTypeCommand, func(v *AuditActivity) {
		v.TargetLabel, v.CommandAction, v.AgentID = "host-1", CmdBlockIP, auditActivityTestOrg
	})
	appendCase("security_rule.created", AuditTargetTypeSecurityRule, func(v *AuditActivity) {
		score, enabled := 85, true
		v.TargetLabel, v.RuleSeverity = "SSH escalation", "high"
		v.RuleScore, v.RuleEnabled, v.ResultRuleVersion = &score, &enabled, 1
	})
	appendCase("security_rule.updated", AuditTargetTypeSecurityRule, func(v *AuditActivity) {
		score, enabled := 65, false
		v.TargetLabel, v.RuleSeverity = "SSH escalation", "medium"
		v.RuleScore, v.RuleEnabled = &score, &enabled
		v.FromRuleVersion, v.ResultRuleVersion = 1, 2
	})
	appendCase("alert_policy.created", AuditTargetTypeAlertChannel, func(v *AuditActivity) {
		enabled := true
		v.TargetLabel, v.AlertChannelKind = "Telegram 值班", AlertChannelTelegram
		v.ResultAlertEnabled, v.ResultAlertMinSeverity, v.ResultAlertVersion = &enabled, "high", 1
	})
	appendCase("alert_policy.updated", AuditTargetTypeAlertChannel, func(v *AuditActivity) {
		fromEnabled, resultEnabled := true, false
		v.TargetLabel, v.AlertChannelKind = "Telegram 值班", AlertChannelTelegram
		v.FromAlertEnabled, v.ResultAlertEnabled = &fromEnabled, &resultEnabled
		v.FromAlertMinSeverity, v.ResultAlertMinSeverity = "high", "critical"
		v.FromAlertVersion, v.ResultAlertVersion = 1, 2
	})
	appendCase("ai_setting.created", AuditTargetTypeAISetting, func(v *AuditActivity) {
		enabled, hasKey := true, true
		v.TargetID, v.TargetLabel = auditActivityTestOrg, "AI 设置"
		v.ResultAIEnabled, v.ResultAIProvider = &enabled, "deepseek"
		v.ResultAIHasAPIKey, v.ResultAIVersion = &hasKey, 1
	})
	appendCase("ai_setting.updated", AuditTargetTypeAISetting, func(v *AuditActivity) {
		fromEnabled, resultEnabled, fromKey, resultKey := true, false, true, false
		v.TargetID, v.TargetLabel = auditActivityTestOrg, "AI 设置"
		v.FromAIEnabled, v.ResultAIEnabled = &fromEnabled, &resultEnabled
		v.FromAIProvider, v.ResultAIProvider = "deepseek", "none"
		v.FromAIHasAPIKey, v.ResultAIHasAPIKey = &fromKey, &resultKey
		v.FromAIVersion, v.ResultAIVersion = 1, 2
	})
	appendCase("report.generated", AuditTargetTypeReport, func(v *AuditActivity) {
		v.TargetLabel, v.Method, v.ServerID = "安全报告", ReportGenerationManual, auditActivityTestOrg
	})
	appendCase("report.generated", AuditTargetTypeReport, func(v *AuditActivity) {
		v.ActorKind, v.ActorUserID, v.ActorUsername = AuditActorKindSystem, "", ""
		v.TargetLabel, v.Method = "安全报告", ReportGenerationScheduled
	})
	appendCase("agent_upgrade.requested", AuditTargetTypeAgentUpgrade, func(v *AuditActivity) {
		v.TargetLabel, v.AgentID = "edge-prod-01", auditActivityTestOrg
		v.UpgradeStatus, v.FromAgentVersion = "requested", "1.9.0"
		v.TargetAgentVersion, v.ReleaseID = "2.0.0", "v2-linux-amd64"
	})
	for _, terminal := range []string{"succeeded", "failed", "rolled_back"} {
		appendCase("agent_upgrade."+terminal, AuditTargetTypeAgentUpgrade, func(v *AuditActivity) {
			v.ActorKind, v.ActorUserID, v.ActorUsername = AuditActorKindSystem, "", ""
			v.TargetLabel, v.AgentID = "edge-prod-01", auditActivityTestOrg
			v.UpgradeStatus, v.FromAgentVersion = terminal, "1.9.0"
			v.TargetAgentVersion, v.ReleaseID = "2.0.0", "v2-linux-amd64"
		})
	}
	for _, item := range cases {
		if err := ValidateAuditActivities([]AuditActivity{item}, 1); err != nil {
			t.Fatalf("item=%+v err=%v", item, err)
		}
	}
}

func TestValidateAuditActivitiesRejectsBadPagesAndQueries(t *testing.T) {
	base := sampleAuditActivity()
	bad := map[string]AuditActivity{
		"raw action":      func() AuditActivity { v := base; v.Action = "command.queued"; return v }(),
		"target mismatch": func() AuditActivity { v := base; v.TargetType = "user"; v.TargetLabel = "alice"; return v }(),
		"system impersonate": func() AuditActivity {
			v := base
			v.ActorKind = "system"
			v.ActorUserID = ""
			v.ActorUsername = ""
			return v
		}(),
		"secret field": func() AuditActivity { v := base; v.Method = "RAW_SECRET"; return v }(),
		"rule secret field": func() AuditActivity {
			v := base
			score, enabled := 85, true
			v.Action, v.TargetType, v.TargetLabel = "security_rule.created", AuditTargetTypeSecurityRule, "SSH escalation"
			v.FromStatus, v.ToStatus, v.RuleSeverity = "", "", "high"
			v.RuleScore, v.RuleEnabled, v.ResultRuleVersion, v.Method = &score, &enabled, 1, "RAW_SECRET"
			return v
		}(),
	}
	for name, item := range bad {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateAuditActivities([]AuditActivity{item}, 1), ErrInvalidAuditActivities) {
				t.Fatalf("item=%+v", item)
			}
		})
	}
	newer, older := base, base
	newer.AuditID, older.AuditID = "9", "10"
	if !errors.Is(ValidateAuditActivities([]AuditActivity{newer, older}, 2), ErrInvalidAuditActivities) {
		t.Fatal("ascending identity accepted")
	}
	for _, q := range []AuditActivityQuery{
		{OrgID: "bad"},
		{OrgID: auditActivityTestOrg, Action: "raw.action"},
		{OrgID: auditActivityTestOrg, Action: "agent.revoked", TargetType: "user"},
		{OrgID: auditActivityTestOrg, Actor: "root"},
		{OrgID: auditActivityTestOrg, BeforeAuditID: -1},
	} {
		if !errors.Is(ValidateAuditActivityQuery(q), ErrInvalidAuditActivities) {
			t.Fatalf("query=%+v", q)
		}
	}
}

// TestValidateAuditActivitiesAcceptsDefaultOrgAndFinalizeShapes 锁定 M4.494a 的 Go 读侧口径：
// 默认单租户组织 id 的版本位/变体位均为 0，既可作为查询组织与 target_id，也可作为
// ai_setting 审计的 target_id；0103 finalize 写入的 Owner 操作者升级终态（succeeded /
// rolled_back）与系统 ACK 终态投影相同，只是 actor 为同组织用户。0106 修正的是安全
// View；若 Go 二次校验退回 RFC 4122 版本位，同一默认安装仍会整页 500。
func TestValidateAuditActivitiesAcceptsDefaultOrgAndFinalizeShapes(t *testing.T) {
	base := sampleAuditActivity()
	base.FromStatus, base.ToStatus = "", ""
	enabled, disabled, noKey := true, false, false
	created := base
	created.Action, created.TargetType, created.TargetID, created.TargetLabel =
		"ai_setting.created", AuditTargetTypeAISetting, DefaultOrgID, "AI 设置"
	created.ResultAIEnabled, created.ResultAIProvider = &disabled, "none"
	created.ResultAIHasAPIKey, created.ResultAIVersion = &noKey, 1
	updated := created
	updated.Action = "ai_setting.updated"
	updated.FromAIEnabled, updated.ResultAIEnabled = &disabled, &enabled
	updated.FromAIProvider, updated.ResultAIProvider = "none", "deepseek"
	updated.FromAIHasAPIKey, updated.FromAIVersion, updated.ResultAIVersion = &noKey, 1, 2
	items := []AuditActivity{updated, created}
	for _, terminal := range []string{"succeeded", "rolled_back"} {
		item := base
		item.Action, item.TargetType = "agent_upgrade."+terminal, AuditTargetTypeAgentUpgrade
		item.TargetLabel, item.AgentID = "edge-prod-01", auditActivityTestOrg
		item.UpgradeStatus, item.FromAgentVersion = terminal, "1.9.0"
		item.TargetAgentVersion, item.ReleaseID = "2.0.0", "v2-linux-amd64"
		items = append(items, item)
	}
	for i := range items {
		items[i].AuditID = []string{"9", "8", "7", "6"}[i]
	}
	if err := ValidateAuditActivities(items, len(items)); err != nil {
		t.Fatalf("default org / finalize page: %v", err)
	}
	for _, q := range []AuditActivityQuery{
		{OrgID: DefaultOrgID},
		{OrgID: DefaultOrgID, TargetType: AuditTargetTypeAISetting, TargetID: DefaultOrgID},
		{OrgID: DefaultOrgID, Action: "ai_setting.updated", Actor: auditActivityTestUser},
		{OrgID: DefaultOrgID, Action: "agent_upgrade.succeeded", TargetType: AuditTargetTypeAgentUpgrade},
	} {
		if err := ValidateAuditActivityQuery(q); err != nil {
			t.Fatalf("query=%+v err=%v", q, err)
		}
	}
}

func TestValidateAuditActivitiesAcceptsMixedDescendingPage(t *testing.T) {
	base := sampleAuditActivity()
	base.AuditID = "10"
	base.Action, base.TargetType = "command.enqueued", AuditTargetTypeCommand
	base.TargetLabel, base.CommandAction, base.AgentID = "audit-command-probe", CmdUnblockIP, auditActivityTestOrg
	base.FromStatus, base.ToStatus = "", ""
	created := base.CreatedAt
	user := func(id, action string) AuditActivity {
		item := sampleAuditActivity()
		item.AuditID, item.Action, item.TargetType, item.TargetLabel = id, action, AuditTargetTypeUser, "auditprobe"
		item.FromStatus, item.ToStatus, item.CreatedAt = "", "", created.Add(-time.Minute)
		return item
	}
	deleted := user("9", "user.deleted")
	deleted.ToRole = "viewer"
	authorization := user("5", "user.authorization_changed")
	active := true
	authorization.FromRole, authorization.ToRole = "analyst", "viewer"
	authorization.FromActive, authorization.ToActive = &active, &active
	password := user("4", "user.password_reset")
	sessions := user("3", "user.sessions_revoked")
	createdUser := user("1", "user.created")
	createdUser.ToRole = "viewer"
	if err := ValidateAuditActivities([]AuditActivity{
		base, deleted, authorization, password, sessions, createdUser,
	}, 50); err != nil {
		t.Fatalf("mixed page: %v", err)
	}
}
