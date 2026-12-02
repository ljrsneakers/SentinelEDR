package storage

import (
	"context"
	"fmt"
)

var _ AuditActivityReader = (*Postgres)(nil)

func (p *Postgres) ListAuditActivities(ctx context.Context, q AuditActivityQuery) ([]AuditActivity, error) {
	if ValidateAuditActivityQuery(q) != nil {
		return nil, ErrInvalidAuditActivities
	}
	limit := ClampAuditActivityLimit(q.Limit)
	queryLimit := limit + 1
	rows, err := p.pool.Query(ctx, `SELECT activity.audit_id::text,actor_kind,actor_user_id,actor_username,
       action,target_type,target_id,target_label,from_status,to_status,from_role,to_role,
       from_active,to_active,from_assignee_user_id,to_assignee_user_id,method,server_id,
	       command_action,agent_id,rule_enabled,rule_severity,rule_score,
	       from_rule_version,result_rule_version,alert_channel_kind,from_alert_enabled,
	       result_alert_enabled,from_alert_min_severity,result_alert_min_severity,
	       from_alert_version,result_alert_version,created_at,fields_ok
	       ,from_ai_enabled,result_ai_enabled,from_ai_provider,result_ai_provider,
	       from_ai_has_api_key,result_ai_has_api_key,from_ai_version,result_ai_version,
	       upgrade_status,from_agent_version,target_agent_version,release_id,
	       config_status,from_config_revision,target_config_revision,config_id
  FROM api_audit_activity AS activity
 WHERE org_id=$1::uuid
   AND ($2::text='' OR target_type=$2::text)
   AND ($3::text='' OR action=$3::text)
   AND ($4::text='' OR ($4::text='system' AND actor_kind='system') OR actor_user_id=$4::text)
   AND ($5::text='' OR target_id=$5::text)
   AND ($6::bigint=0 OR audit_id<$6::bigint)
 ORDER BY activity.audit_id DESC
 LIMIT $7`, q.OrgID, q.TargetType, q.Action, q.Actor, q.TargetID, q.BeforeAuditID, queryLimit)
	if err != nil {
		return nil, fmt.Errorf("storage: list audit activities: query: %w", err)
	}
	defer rows.Close()

	items := make([]AuditActivity, 0, queryLimit)
	for rows.Next() {
		var item AuditActivity
		var fieldsOK bool
		if err := rows.Scan(&item.AuditID, &item.ActorKind, &item.ActorUserID, &item.ActorUsername,
			&item.Action, &item.TargetType, &item.TargetID, &item.TargetLabel,
			&item.FromStatus, &item.ToStatus, &item.FromRole, &item.ToRole,
			&item.FromActive, &item.ToActive, &item.FromAssigneeUserID, &item.ToAssigneeUserID,
			&item.Method, &item.ServerID, &item.CommandAction, &item.AgentID,
			&item.RuleEnabled, &item.RuleSeverity, &item.RuleScore,
			&item.FromRuleVersion, &item.ResultRuleVersion,
			&item.AlertChannelKind, &item.FromAlertEnabled, &item.ResultAlertEnabled,
			&item.FromAlertMinSeverity, &item.ResultAlertMinSeverity,
			&item.FromAlertVersion, &item.ResultAlertVersion,
			&item.CreatedAt, &fieldsOK, &item.FromAIEnabled, &item.ResultAIEnabled,
			&item.FromAIProvider, &item.ResultAIProvider, &item.FromAIHasAPIKey,
			&item.ResultAIHasAPIKey, &item.FromAIVersion, &item.ResultAIVersion,
			&item.UpgradeStatus, &item.FromAgentVersion, &item.TargetAgentVersion, &item.ReleaseID,
			&item.ConfigStatus, &item.FromConfigRevision, &item.TargetConfigRevision, &item.ConfigID); err != nil {
			return nil, fmt.Errorf("storage: list audit activities: scan: %w", err)
		}
		if !fieldsOK {
			return nil, ErrInvalidAuditActivities
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: list audit activities: rows: %w", err)
	}
	if err := validateAuditActivities(items, queryLimit); err != nil {
		return nil, err
	}
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}
