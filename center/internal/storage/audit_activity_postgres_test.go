package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v4"
)

var auditActivityRowColumns = []string{
	"audit_id", "actor_kind", "actor_user_id", "actor_username", "action", "target_type",
	"target_id", "target_label", "from_status", "to_status", "from_role", "to_role",
	"from_active", "to_active", "from_assignee_user_id", "to_assignee_user_id", "method",
	"server_id", "command_action", "agent_id", "rule_enabled", "rule_severity", "rule_score",
	"from_rule_version", "result_rule_version", "alert_channel_kind", "from_alert_enabled",
	"result_alert_enabled", "from_alert_min_severity", "result_alert_min_severity",
	"from_alert_version", "result_alert_version", "created_at", "fields_ok",
	"from_ai_enabled", "result_ai_enabled", "from_ai_provider", "result_ai_provider",
	"from_ai_has_api_key", "result_ai_has_api_key", "from_ai_version", "result_ai_version",
	"upgrade_status", "from_agent_version", "target_agent_version", "release_id",
	"config_status", "from_config_revision", "target_config_revision", "config_id",
}

func auditActivityRow(id string, fieldsOK bool) []any {
	return []any{id, "user", auditActivityTestUser, "owner", "finding.status_changed", "finding",
		auditActivityTestTarget, "", "open", "investigating", "", "", nil, nil, "", "", "", "", "", "",
		nil, "", nil, int64(0), int64(0), "", nil, nil, "", "", int64(0), int64(0),
		time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC), fieldsOK,
		nil, nil, "", "", nil, nil, int64(0), int64(0), "", "", "", "",
		"", int64(0), int64(0), ""}
}

func TestListAuditActivitiesUsesSafeViewAndStringIdentity(t *testing.T) {
	mock, store := newMock(t)
	mock.ExpectQuery(`(?s)FROM api_audit_activity AS activity.*ORDER BY activity.audit_id DESC`).
		WithArgs(auditActivityTestOrg, "finding", "finding.status_changed", auditActivityTestUser,
			auditActivityTestTarget, int64(100), 3).
		WillReturnRows(pgxmock.NewRows(auditActivityRowColumns).
			AddRow(auditActivityRow("99", true)...).AddRow(auditActivityRow("98", true)...))
	items, err := store.ListAuditActivities(t.Context(), AuditActivityQuery{
		OrgID: auditActivityTestOrg, TargetType: "finding", Action: "finding.status_changed",
		Actor: auditActivityTestUser, TargetID: auditActivityTestTarget, BeforeAuditID: 100, Limit: 2,
	})
	if err != nil || len(items) != 2 || items[0].AuditID != "99" || items[1].AuditID != "98" {
		t.Fatalf("items=%+v err=%v", items, err)
	}
}

func TestListAuditActivitiesRejectsMalformedKnownRow(t *testing.T) {
	for name, row := range map[string][]any{
		"view fields": auditActivityRow("42", false),
		"store value": func() []any { v := auditActivityRow("42", true); v[4] = "raw.action"; return v }(),
	} {
		t.Run(name, func(t *testing.T) {
			mock, store := newMock(t)
			mock.ExpectQuery(`(?s)FROM api_audit_activity`).
				WithArgs(auditActivityTestOrg, "", "", "", "", int64(0), 51).
				WillReturnRows(pgxmock.NewRows(auditActivityRowColumns).AddRow(row...))
			_, err := store.ListAuditActivities(t.Context(), AuditActivityQuery{OrgID: auditActivityTestOrg})
			if !errors.Is(err, ErrInvalidAuditActivities) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
