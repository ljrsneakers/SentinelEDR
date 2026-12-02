-- M4.320a: expose only the fixed, already-persisted management activity union.
-- Raw detail, request IP and unknown future actions remain outside this view.
CREATE VIEW api_audit_activity WITH (security_barrier=true) AS
WITH base AS (
  SELECT al.id,al.org_id,al.user_id,al.action,al.target_type,al.target_id,al.created_at,
         al.detail,actor.username AS actor_username,target_user.username AS target_username,
         target_agent.server_id AS agent_server_id,target_server.hostname AS target_hostname,
         target_finding.id AS finding_id
    FROM audit_logs al
    LEFT JOIN users actor ON actor.id=al.user_id AND actor.org_id=al.org_id
    LEFT JOIN users target_user
      ON al.target_type='user' AND target_user.id::text=al.target_id AND target_user.org_id=al.org_id
    LEFT JOIN agents target_agent
      ON al.target_type='agent' AND target_agent.id::text=al.target_id AND target_agent.org_id=al.org_id
    LEFT JOIN servers target_server
      ON target_server.id=target_agent.server_id AND target_server.org_id=target_agent.org_id
    LEFT JOIN findings target_finding
      ON al.target_type='finding' AND target_finding.id::text=al.target_id AND target_finding.org_id=al.org_id
   WHERE al.action=ANY(ARRAY[
     'finding.status_changed','finding.assignee_changed',
     'user.created','user.authorization_changed','user.password_reset',
     'user.deleted','user.restored','user.sessions_revoked','user.mfa_reset',
     'user.mfa_enabled','user.mfa_disabled','user.mfa_recovery_codes_regenerated',
     'agent.revoked']::text[])
), safe AS (
  SELECT base.*,
         CASE WHEN jsonb_typeof(base.detail)='object' THEN base.detail ELSE '{}'::jsonb END AS object_detail
    FROM base
), projected AS (
  SELECT safe.*,
         (SELECT count(*) FROM jsonb_object_keys(safe.object_detail)) AS detail_count,
         CASE WHEN jsonb_typeof(safe.object_detail->'auth_version')='number'
                    AND safe.object_detail->>'auth_version' ~ '^[1-9][0-9]{0,15}$'
              THEN (safe.object_detail->>'auth_version')::bigint ELSE 0 END AS auth_version_value,
         CASE WHEN jsonb_typeof(safe.object_detail->'lifecycle_version')='number'
                    AND safe.object_detail->>'lifecycle_version' ~ '^[1-9][0-9]{0,15}$'
              THEN (safe.object_detail->>'lifecycle_version')::bigint ELSE 0 END AS lifecycle_version_value,
         CASE WHEN jsonb_typeof(safe.object_detail->'from_version')='number'
                    AND safe.object_detail->>'from_version' ~ '^[1-9][0-9]{0,15}$'
              THEN (safe.object_detail->>'from_version')::bigint ELSE 0 END AS from_version_value,
         CASE WHEN jsonb_typeof(safe.object_detail->'to_version')='number'
                    AND safe.object_detail->>'to_version' ~ '^[1-9][0-9]{0,15}$'
              THEN (safe.object_detail->>'to_version')::bigint ELSE 0 END AS to_version_value,
         CASE WHEN jsonb_typeof(safe.object_detail->'from_assignment_version')='number'
                    AND safe.object_detail->>'from_assignment_version' ~ '^[1-9][0-9]{0,15}$'
              THEN (safe.object_detail->>'from_assignment_version')::bigint ELSE 0 END AS from_assignment_version_value,
         CASE WHEN jsonb_typeof(safe.object_detail->'to_assignment_version')='number'
                    AND safe.object_detail->>'to_assignment_version' ~ '^[1-9][0-9]{0,15}$'
              THEN (safe.object_detail->>'to_assignment_version')::bigint ELSE 0 END AS to_assignment_version_value
    FROM safe
)
SELECT projected.org_id,projected.id AS audit_id,
       CASE WHEN projected.user_id IS NULL THEN 'system' ELSE 'user' END AS actor_kind,
       COALESCE(projected.user_id::text,'') AS actor_user_id,
       CASE WHEN projected.actor_username IS NOT NULL
                  AND octet_length(projected.actor_username)<=4096
            THEN projected.actor_username ELSE '' END AS actor_username,
       projected.action,projected.target_type,
       CASE WHEN octet_length(projected.target_id)<=36 THEN projected.target_id ELSE '' END AS target_id,
       CASE projected.target_type
         WHEN 'user' THEN CASE WHEN projected.target_username IS NOT NULL
                                    AND octet_length(projected.target_username)<=4096
                               THEN projected.target_username ELSE '' END
         WHEN 'agent' THEN CASE WHEN projected.target_hostname IS NOT NULL
                                     AND octet_length(projected.target_hostname)<=255
                                THEN projected.target_hostname ELSE '' END
         ELSE '' END AS target_label,
       CASE WHEN projected.action='finding.status_changed'
                  AND jsonb_typeof(projected.object_detail->'from_status')='string'
            THEN projected.object_detail->>'from_status' ELSE '' END AS from_status,
       CASE WHEN projected.action='finding.status_changed'
                  AND jsonb_typeof(projected.object_detail->'to_status')='string'
            THEN projected.object_detail->>'to_status' ELSE '' END AS to_status,
       CASE WHEN projected.action='user.authorization_changed'
                  AND jsonb_typeof(projected.object_detail->'from_role')='string'
            THEN projected.object_detail->>'from_role' ELSE '' END AS from_role,
       CASE WHEN projected.action IN ('user.created','user.deleted','user.restored','user.authorization_changed')
                  AND jsonb_typeof(projected.object_detail->
                    CASE WHEN projected.action='user.authorization_changed' THEN 'to_role' ELSE 'role' END)='string'
            THEN projected.object_detail->>
                    CASE WHEN projected.action='user.authorization_changed' THEN 'to_role' ELSE 'role' END
            ELSE '' END AS to_role,
       CASE WHEN projected.action='user.authorization_changed'
                  AND jsonb_typeof(projected.object_detail->'from_active')='boolean'
            THEN (projected.object_detail->>'from_active')::boolean ELSE NULL END AS from_active,
       CASE WHEN projected.action='user.authorization_changed'
                  AND jsonb_typeof(projected.object_detail->'to_active')='boolean'
            THEN (projected.object_detail->>'to_active')::boolean ELSE NULL END AS to_active,
       CASE WHEN projected.action='finding.assignee_changed'
                  AND jsonb_typeof(projected.object_detail->'from_assignee_user_id')='string'
            THEN projected.object_detail->>'from_assignee_user_id' ELSE '' END AS from_assignee_user_id,
       CASE WHEN projected.action='finding.assignee_changed'
                  AND jsonb_typeof(projected.object_detail->'to_assignee_user_id')='string'
            THEN projected.object_detail->>'to_assignee_user_id' ELSE '' END AS to_assignee_user_id,
       CASE WHEN projected.action IN ('user.mfa_reset','user.mfa_enabled','user.mfa_disabled',
                                      'user.mfa_recovery_codes_regenerated')
                  AND jsonb_typeof(projected.object_detail->'method')='string'
            THEN projected.object_detail->>'method' ELSE '' END AS method,
       CASE WHEN projected.action='agent.revoked'
                  AND jsonb_typeof(projected.object_detail->'server_id')='string'
            THEN projected.object_detail->>'server_id' ELSE '' END AS server_id,
       projected.auth_version_value AS auth_version,
       projected.lifecycle_version_value AS lifecycle_version,
       projected.from_version_value AS from_version,
       projected.to_version_value AS to_version,
       projected.from_assignment_version_value AS from_assignment_version,
       projected.to_assignment_version_value AS to_assignment_version,
       projected.created_at,
       (jsonb_typeof(projected.detail)='object'
        AND octet_length(projected.detail::text)<=4096
        AND projected.id>0
        AND projected.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND projected.created_at IS NOT NULL
        AND CASE projected.target_type
          WHEN 'user' THEN projected.target_username IS NOT NULL
                             AND octet_length(projected.target_username) BETWEEN 1 AND 4096
          WHEN 'agent' THEN projected.agent_server_id IS NOT NULL
                              AND projected.target_hostname IS NOT NULL
                              AND octet_length(projected.target_hostname) BETWEEN 1 AND 255
          WHEN 'finding' THEN projected.finding_id IS NOT NULL
          ELSE false END
        AND ((projected.user_id IS NOT NULL AND projected.actor_username IS NOT NULL
              AND octet_length(projected.actor_username) BETWEEN 1 AND 4096)
             OR (projected.user_id IS NULL AND projected.action='user.mfa_reset'
                 AND projected.object_detail->>'method'='adminctl_disaster_recovery'))
        AND CASE projected.action
          WHEN 'finding.status_changed' THEN
            projected.target_type='finding' AND projected.detail_count=4
            AND jsonb_typeof(projected.object_detail->'from_status')='string'
            AND jsonb_typeof(projected.object_detail->'to_status')='string'
            AND projected.object_detail->>'from_status'=ANY(ARRAY['open','investigating','contained','resolved','false_positive']::text[])
            AND projected.object_detail->>'to_status'=ANY(ARRAY['open','investigating','contained','resolved','false_positive']::text[])
            AND projected.object_detail->>'from_status'<>projected.object_detail->>'to_status'
            AND projected.from_version_value BETWEEN 1 AND 9007199254740990
            AND projected.to_version_value=projected.from_version_value+1
          WHEN 'finding.assignee_changed' THEN
            projected.target_type='finding' AND projected.detail_count=6
            AND jsonb_typeof(projected.object_detail->'from_assignee_user_id')='string'
            AND jsonb_typeof(projected.object_detail->'to_assignee_user_id')='string'
            AND projected.object_detail->>'from_assignee_user_id' ~ '^$|^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            AND projected.object_detail->>'to_assignee_user_id' ~ '^$|^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            AND projected.object_detail->>'from_assignee_user_id'<>projected.object_detail->>'to_assignee_user_id'
            AND (projected.object_detail->>'from_assignee_user_id'=''
                 OR EXISTS (SELECT 1 FROM users u WHERE u.org_id=projected.org_id
                              AND u.id::text=projected.object_detail->>'from_assignee_user_id'))
            AND (projected.object_detail->>'to_assignee_user_id'=''
                 OR EXISTS (SELECT 1 FROM users u WHERE u.org_id=projected.org_id
                              AND u.id::text=projected.object_detail->>'to_assignee_user_id'))
            AND projected.from_assignment_version_value BETWEEN 1 AND 9007199254740990
            AND projected.to_assignment_version_value=projected.from_assignment_version_value+1
          WHEN 'user.created' THEN
            projected.target_type='user' AND projected.detail_count=1
            AND projected.object_detail->>'role'=ANY(ARRAY['owner','admin','analyst','viewer']::text[])
          WHEN 'user.authorization_changed' THEN
            projected.target_type='user' AND projected.detail_count=5
            AND projected.object_detail->>'from_role'=ANY(ARRAY['owner','admin','analyst','viewer']::text[])
            AND projected.object_detail->>'to_role'=ANY(ARRAY['owner','admin','analyst','viewer']::text[])
            AND jsonb_typeof(projected.object_detail->'from_active')='boolean'
            AND jsonb_typeof(projected.object_detail->'to_active')='boolean'
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
          WHEN 'user.password_reset' THEN
            projected.target_type='user' AND projected.detail_count=2
            AND projected.object_detail->'must_change_password'='true'::jsonb
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
          WHEN 'user.deleted' THEN
            projected.target_type='user' AND projected.detail_count=3
            AND projected.object_detail->>'role'=ANY(ARRAY['owner','admin','analyst','viewer']::text[])
            AND jsonb_typeof(projected.object_detail->'was_active')='boolean'
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
          WHEN 'user.restored' THEN
            projected.target_type='user' AND projected.detail_count=4
            AND projected.object_detail->>'role'=ANY(ARRAY['owner','admin','analyst','viewer']::text[])
            AND projected.object_detail->'is_active'='false'::jsonb
            AND projected.object_detail->'must_change_password'='true'::jsonb
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
          WHEN 'user.sessions_revoked' THEN
            projected.target_type='user' AND projected.detail_count=2
            AND projected.object_detail->>'scope'='all'
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
          WHEN 'user.mfa_reset' THEN
            projected.target_type='user' AND projected.detail_count=2
            AND projected.object_detail->>'method'=ANY(ARRAY['owner_recovery','adminctl_disaster_recovery']::text[])
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
            AND ((projected.user_id IS NULL AND projected.object_detail->>'method'='adminctl_disaster_recovery')
                 OR (projected.user_id IS NOT NULL AND projected.object_detail->>'method'='owner_recovery'))
          WHEN 'user.mfa_enabled' THEN
            projected.target_type='user' AND projected.detail_count=2
            AND projected.object_detail->>'method'='totp'
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
          WHEN 'user.mfa_disabled' THEN
            projected.target_type='user' AND projected.detail_count=2
            AND projected.object_detail->>'method'=ANY(ARRAY['totp','recovery']::text[])
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
          WHEN 'user.mfa_recovery_codes_regenerated' THEN
            projected.target_type='user' AND projected.detail_count=2
            AND projected.object_detail->>'method'='totp'
            AND projected.auth_version_value BETWEEN 1 AND 9007199254740991
          WHEN 'agent.revoked' THEN
            projected.target_type='agent' AND projected.detail_count=3
            AND projected.object_detail->>'method'='owner_api'
            AND projected.object_detail->>'server_id'=projected.agent_server_id::text
            AND projected.lifecycle_version_value BETWEEN 2 AND 9007199254740991
          ELSE false END
       ) AS fields_ok
  FROM projected;

CREATE INDEX ix_audit_activity_org_id_desc ON audit_logs(org_id,id DESC);

REVOKE SELECT (id,org_id,user_id,action,target_type,target_id,detail,created_at)
  ON audit_logs FROM "sentineledr-api";
REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
