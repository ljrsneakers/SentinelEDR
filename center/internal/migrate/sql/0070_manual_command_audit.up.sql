-- M4.321a: extend the sealed management activity directory with newly committed
-- manual firewall commands. Keep the M4.320a view as a private sealed source so
-- this migration does not duplicate or weaken its thirteen action validators.
ALTER VIEW api_audit_activity RENAME TO api_audit_activity_v1;
REVOKE ALL ON api_audit_activity_v1 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v1 FROM "sentineledr-api";

CREATE VIEW api_audit_activity WITH (security_barrier=true) AS
SELECT org_id,audit_id,actor_kind,actor_user_id,actor_username,action,target_type,
       target_id,target_label,from_status,to_status,from_role,to_role,from_active,to_active,
       from_assignee_user_id,to_assignee_user_id,method,server_id,auth_version,lifecycle_version,
       from_version,to_version,from_assignment_version,to_assignment_version,created_at,fields_ok,
       ''::text AS command_action,''::text AS agent_id
  FROM api_audit_activity_v1
UNION ALL
SELECT al.org_id,al.id AS audit_id,'user'::text AS actor_kind,al.user_id::text AS actor_user_id,
       CASE WHEN actor.username IS NOT NULL AND octet_length(actor.username)<=4096
            THEN actor.username ELSE '' END AS actor_username,
       al.action,al.target_type,al.target_id,
       CASE WHEN target_server.hostname IS NOT NULL AND octet_length(target_server.hostname)<=255
            THEN target_server.hostname ELSE '' END AS target_label,
       ''::text AS from_status,''::text AS to_status,''::text AS from_role,''::text AS to_role,
       NULL::boolean AS from_active,NULL::boolean AS to_active,
       ''::text AS from_assignee_user_id,''::text AS to_assignee_user_id,
       ''::text AS method,''::text AS server_id,
       0::bigint AS auth_version,0::bigint AS lifecycle_version,0::bigint AS from_version,
       0::bigint AS to_version,0::bigint AS from_assignment_version,0::bigint AS to_assignment_version,
       al.created_at,
       (al.id>0
        AND al.user_id IS NOT NULL
        AND al.action='command.enqueued'
        AND al.target_type='command'
        AND al.target_id=target_command.id::text
        AND al.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND al.created_at IS NOT NULL
        AND actor.id IS NOT NULL
        AND octet_length(actor.username) BETWEEN 1 AND 4096
        AND target_agent.id IS NOT NULL
        AND target_server.id IS NOT NULL
        AND octet_length(target_server.hostname) BETWEEN 1 AND 255
        AND jsonb_typeof(al.detail)='object'
        AND octet_length(al.detail::text)<=4096
        AND (SELECT count(*) FROM jsonb_object_keys(al.detail))=3
        AND jsonb_typeof(al.detail->'version')='number'
        AND al.detail->>'version'='1'
        AND jsonb_typeof(al.detail->'command_action')='string'
        AND al.detail->>'command_action'=target_command.action::text
        AND al.detail->>'command_action'=ANY(ARRAY['block_ip','unblock_ip']::text[])
        AND jsonb_typeof(al.detail->'agent_id')='string'
        AND al.detail->>'agent_id'=target_command.agent_id::text
       ) AS fields_ok,
       CASE WHEN jsonb_typeof(al.detail->'command_action')='string'
            THEN al.detail->>'command_action' ELSE '' END AS command_action,
       CASE WHEN jsonb_typeof(al.detail->'agent_id')='string'
            THEN al.detail->>'agent_id' ELSE '' END AS agent_id
  FROM audit_logs al
  LEFT JOIN users actor ON actor.id=al.user_id AND actor.org_id=al.org_id
  LEFT JOIN agent_commands target_command
    ON al.target_type='command' AND target_command.id::text=al.target_id
   AND target_command.org_id=al.org_id
  LEFT JOIN agents target_agent
    ON target_agent.id=target_command.agent_id AND target_agent.org_id=target_command.org_id
  LEFT JOIN servers target_server
    ON target_server.id=target_agent.server_id AND target_server.org_id=target_agent.org_id
 WHERE al.action='command.enqueued';

REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
