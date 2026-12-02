-- M4.322a: add committed tenant rule creation/update facts without exposing the
-- rule DSL, conditions, data_equals, request JSON or raw audit detail.
ALTER VIEW api_audit_activity RENAME TO api_audit_activity_v2;
REVOKE ALL ON api_audit_activity_v2 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v2 FROM "sentineledr-api";

CREATE VIEW api_audit_activity WITH (security_barrier=true) AS
SELECT org_id,audit_id,actor_kind,actor_user_id,actor_username,action,target_type,
       target_id,target_label,from_status,to_status,from_role,to_role,from_active,to_active,
       from_assignee_user_id,to_assignee_user_id,method,server_id,auth_version,lifecycle_version,
       from_version,to_version,from_assignment_version,to_assignment_version,created_at,fields_ok,
       command_action,agent_id,
       NULL::boolean AS rule_enabled,''::text AS rule_severity,NULL::integer AS rule_score,
       0::bigint AS from_rule_version,0::bigint AS result_rule_version
  FROM api_audit_activity_v2
UNION ALL
SELECT al.org_id,al.id AS audit_id,'user'::text AS actor_kind,al.user_id::text AS actor_user_id,
       CASE WHEN actor.username IS NOT NULL AND octet_length(actor.username)<=4096
            THEN actor.username ELSE '' END AS actor_username,
       al.action,al.target_type,al.target_id,
       CASE WHEN target_rule.name IS NOT NULL AND octet_length(target_rule.name)<=320
            THEN target_rule.name ELSE '' END AS target_label,
       ''::text AS from_status,''::text AS to_status,''::text AS from_role,''::text AS to_role,
       NULL::boolean AS from_active,NULL::boolean AS to_active,
       ''::text AS from_assignee_user_id,''::text AS to_assignee_user_id,
       ''::text AS method,''::text AS server_id,
       0::bigint AS auth_version,0::bigint AS lifecycle_version,0::bigint AS from_version,
       0::bigint AS to_version,0::bigint AS from_assignment_version,0::bigint AS to_assignment_version,
       al.created_at,
       (al.id>0
        AND al.user_id IS NOT NULL
        AND al.action=ANY(ARRAY['security_rule.created','security_rule.updated']::text[])
        AND al.target_type='security_rule'
        AND al.target_id=target_rule.id::text
        AND al.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND al.created_at IS NOT NULL
        AND actor.id IS NOT NULL
        AND octet_length(actor.username) BETWEEN 1 AND 4096
        AND target_rule.id IS NOT NULL
        AND target_rule.conditions->>'schema'='event-v1'
        AND octet_length(target_rule.name) BETWEEN 1 AND 320
        AND jsonb_typeof(al.detail)='object'
        AND octet_length(al.detail::text)<=4096
        AND (SELECT count(*) FROM jsonb_object_keys(
              CASE WHEN jsonb_typeof(al.detail)='object' THEN al.detail ELSE '{}'::jsonb END))=
              CASE al.action WHEN 'security_rule.created' THEN 5 ELSE 6 END
        AND jsonb_typeof(al.detail->'version')='number'
        AND al.detail->>'version'='1'
        AND jsonb_typeof(al.detail->'result_version')='number'
        AND al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
        AND CASE WHEN al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
                 THEN (al.detail->>'result_version')::bigint ELSE 0 END BETWEEN 1 AND 2147483647
        AND jsonb_typeof(al.detail->'enabled')='boolean'
        AND jsonb_typeof(al.detail->'severity')='string'
        AND al.detail->>'severity'=ANY(ARRAY['info','low','medium','high','critical']::text[])
        AND jsonb_typeof(al.detail->'score')='number'
        AND al.detail->>'score' ~ '^(0|[1-9][0-9]{0,2})$'
        AND CASE WHEN al.detail->>'score' ~ '^(0|[1-9][0-9]{0,2})$'
                 THEN (al.detail->>'score')::integer ELSE -1 END BETWEEN 0 AND 100
        AND CASE al.action
          WHEN 'security_rule.created' THEN
            CASE WHEN al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
                 THEN (al.detail->>'result_version')::bigint ELSE 0 END=1
          WHEN 'security_rule.updated' THEN
            jsonb_typeof(al.detail->'from_version')='number'
            AND al.detail->>'from_version' ~ '^[1-9][0-9]{0,9}$'
            AND CASE WHEN al.detail->>'from_version' ~ '^[1-9][0-9]{0,9}$'
                     THEN (al.detail->>'from_version')::bigint ELSE 0 END BETWEEN 1 AND 2147483646
            AND CASE WHEN al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
                     THEN (al.detail->>'result_version')::bigint ELSE 0 END=
                CASE WHEN al.detail->>'from_version' ~ '^[1-9][0-9]{0,9}$'
                     THEN (al.detail->>'from_version')::bigint ELSE 0 END+1
          ELSE false END
       ) AS fields_ok,
       ''::text AS command_action,''::text AS agent_id,
       CASE WHEN jsonb_typeof(al.detail->'enabled')='boolean'
            THEN (al.detail->>'enabled')::boolean ELSE NULL END AS rule_enabled,
       CASE WHEN jsonb_typeof(al.detail->'severity')='string'
            THEN al.detail->>'severity' ELSE '' END AS rule_severity,
       CASE WHEN jsonb_typeof(al.detail->'score')='number'
                  AND al.detail->>'score' ~ '^(0|[1-9][0-9]{0,2})$'
            THEN (al.detail->>'score')::integer ELSE NULL END AS rule_score,
       CASE WHEN al.action='security_rule.updated'
                  AND jsonb_typeof(al.detail->'from_version')='number'
                  AND al.detail->>'from_version' ~ '^[1-9][0-9]{0,9}$'
            THEN (al.detail->>'from_version')::bigint ELSE 0 END AS from_rule_version,
       CASE WHEN jsonb_typeof(al.detail->'result_version')='number'
                  AND al.detail->>'result_version' ~ '^[1-9][0-9]{0,9}$'
            THEN (al.detail->>'result_version')::bigint ELSE 0 END AS result_rule_version
  FROM audit_logs al
  LEFT JOIN users actor ON actor.id=al.user_id AND actor.org_id=al.org_id
  LEFT JOIN security_rules target_rule
    ON al.target_type='security_rule' AND target_rule.id::text=al.target_id
   AND target_rule.org_id=al.org_id
 WHERE al.action=ANY(ARRAY['security_rule.created','security_rule.updated']::text[]);

REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
