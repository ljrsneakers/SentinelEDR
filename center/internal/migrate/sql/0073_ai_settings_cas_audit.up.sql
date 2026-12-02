-- M4.324a: protect write-only AI configuration with version CAS and expose only
-- committed, credential-free state transitions through the safe audit view.
ALTER TABLE ai_settings
  ADD COLUMN version BIGINT NOT NULL DEFAULT 1,
  ADD CONSTRAINT ai_settings_version_check CHECK (version BETWEEN 1 AND 2147483647);

ALTER VIEW api_audit_activity RENAME TO api_audit_activity_v4;
REVOKE ALL ON api_audit_activity_v4 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v4 FROM "sentineledr-api";

CREATE VIEW api_audit_activity WITH (security_barrier=true) AS
SELECT org_id,audit_id,actor_kind,actor_user_id,actor_username,action,target_type,
       target_id,target_label,from_status,to_status,from_role,to_role,from_active,to_active,
       from_assignee_user_id,to_assignee_user_id,method,server_id,auth_version,lifecycle_version,
       from_version,to_version,from_assignment_version,to_assignment_version,created_at,fields_ok,
       command_action,agent_id,rule_enabled,rule_severity,rule_score,
       from_rule_version,result_rule_version,alert_channel_kind,from_alert_enabled,
       result_alert_enabled,from_alert_min_severity,result_alert_min_severity,
       from_alert_version,result_alert_version,
       NULL::boolean AS from_ai_enabled,NULL::boolean AS result_ai_enabled,
       ''::text AS from_ai_provider,''::text AS result_ai_provider,
       NULL::boolean AS from_ai_has_api_key,NULL::boolean AS result_ai_has_api_key,
       0::bigint AS from_ai_version,0::bigint AS result_ai_version
  FROM api_audit_activity_v4
UNION ALL
SELECT al.org_id,al.id AS audit_id,'user'::text AS actor_kind,al.user_id::text AS actor_user_id,
       CASE WHEN actor.username IS NOT NULL AND octet_length(actor.username)<=4096
            THEN actor.username ELSE '' END AS actor_username,
       al.action,al.target_type,al.target_id,'AI 设置'::text AS target_label,
       ''::text AS from_status,''::text AS to_status,''::text AS from_role,''::text AS to_role,
       NULL::boolean AS from_active,NULL::boolean AS to_active,
       ''::text AS from_assignee_user_id,''::text AS to_assignee_user_id,
       ''::text AS method,''::text AS server_id,
       0::bigint AS auth_version,0::bigint AS lifecycle_version,0::bigint AS from_version,
       0::bigint AS to_version,0::bigint AS from_assignment_version,0::bigint AS to_assignment_version,
       al.created_at,
       (al.id>0
        AND al.user_id IS NOT NULL
        AND al.action=ANY(ARRAY['ai_setting.created','ai_setting.updated']::text[])
        AND al.target_type='ai_setting'
        AND al.target_id=al.org_id::text
        AND al.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND al.created_at IS NOT NULL
        AND actor.id IS NOT NULL
        AND octet_length(actor.username) BETWEEN 1 AND 4096
        AND target_setting.org_id IS NOT NULL
        AND target_setting.version BETWEEN 1 AND 2147483647
        AND jsonb_typeof(al.detail)='object'
        AND octet_length(al.detail::text)<=4096
        AND (SELECT count(*) FROM jsonb_object_keys(
              CASE WHEN jsonb_typeof(al.detail)='object' THEN al.detail ELSE '{}'::jsonb END))=
              CASE al.action WHEN 'ai_setting.created' THEN 5 ELSE 9 END
        AND jsonb_typeof(al.detail->'version')='number'
        AND al.detail->>'version'='1'
        AND jsonb_typeof(al.detail->'result_version')='number'
        AND al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
        AND CASE WHEN al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
                 THEN (al.detail->>'result_version')::bigint ELSE 0 END BETWEEN 1 AND 2147483647
        AND target_setting.version>=CASE WHEN al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
                 THEN (al.detail->>'result_version')::bigint ELSE 2147483648 END
        AND jsonb_typeof(al.detail->'result_enabled')='boolean'
        AND jsonb_typeof(al.detail->'result_provider')='string'
        AND al.detail->>'result_provider'=ANY(ARRAY['none','deepseek','anthropic','local']::text[])
        AND jsonb_typeof(al.detail->'result_has_api_key')='boolean'
        AND CASE al.action
          WHEN 'ai_setting.created' THEN
            CASE WHEN al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
                 THEN (al.detail->>'result_version')::bigint ELSE 0 END=1
          WHEN 'ai_setting.updated' THEN
            jsonb_typeof(al.detail->'from_version')='number'
            AND al.detail->>'from_version' ~ '^[1-9][0-9]{0,9}$'
            AND CASE WHEN al.detail->>'from_version' ~ '^[1-9][0-9]{0,9}$'
                     THEN (al.detail->>'from_version')::bigint ELSE 0 END BETWEEN 1 AND 2147483646
            AND CASE WHEN al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
                     THEN (al.detail->>'result_version')::bigint ELSE 0 END=
                CASE WHEN al.detail->>'from_version' ~ '^[1-9][0-9]{0,9}$'
                     THEN (al.detail->>'from_version')::bigint ELSE 0 END+1
            AND jsonb_typeof(al.detail->'from_enabled')='boolean'
            AND jsonb_typeof(al.detail->'from_provider')='string'
            AND al.detail->>'from_provider'=ANY(ARRAY['none','deepseek','anthropic','local']::text[])
            AND jsonb_typeof(al.detail->'from_has_api_key')='boolean'
          ELSE false END
       ) AS fields_ok,
       ''::text AS command_action,''::text AS agent_id,
       NULL::boolean AS rule_enabled,''::text AS rule_severity,NULL::integer AS rule_score,
       0::bigint AS from_rule_version,0::bigint AS result_rule_version,
       ''::text AS alert_channel_kind,NULL::boolean AS from_alert_enabled,
       NULL::boolean AS result_alert_enabled,''::text AS from_alert_min_severity,
       ''::text AS result_alert_min_severity,0::bigint AS from_alert_version,
       0::bigint AS result_alert_version,
       CASE WHEN al.action='ai_setting.updated' AND jsonb_typeof(al.detail->'from_enabled')='boolean'
            THEN (al.detail->>'from_enabled')::boolean ELSE NULL END,
       CASE WHEN jsonb_typeof(al.detail->'result_enabled')='boolean'
            THEN (al.detail->>'result_enabled')::boolean ELSE NULL END,
       CASE WHEN al.action='ai_setting.updated' AND jsonb_typeof(al.detail->'from_provider')='string'
            THEN al.detail->>'from_provider' ELSE '' END,
       CASE WHEN jsonb_typeof(al.detail->'result_provider')='string'
            THEN al.detail->>'result_provider' ELSE '' END,
       CASE WHEN al.action='ai_setting.updated' AND jsonb_typeof(al.detail->'from_has_api_key')='boolean'
            THEN (al.detail->>'from_has_api_key')::boolean ELSE NULL END,
       CASE WHEN jsonb_typeof(al.detail->'result_has_api_key')='boolean'
            THEN (al.detail->>'result_has_api_key')::boolean ELSE NULL END,
       CASE WHEN al.action='ai_setting.updated' AND jsonb_typeof(al.detail->'from_version')='number'
                  AND al.detail->>'from_version' ~ '^[1-9][0-9]{0,9}$'
            THEN (al.detail->>'from_version')::bigint ELSE 0 END,
       CASE WHEN jsonb_typeof(al.detail->'result_version')='number'
                  AND al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
            THEN (al.detail->>'result_version')::bigint ELSE 0 END
  FROM audit_logs al
  LEFT JOIN users actor ON actor.id=al.user_id AND actor.org_id=al.org_id
  LEFT JOIN ai_settings target_setting
    ON al.target_type='ai_setting' AND target_setting.org_id=al.org_id
   AND al.target_id=target_setting.org_id::text
 WHERE al.action=ANY(ARRAY['ai_setting.created','ai_setting.updated']::text[]);

REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
