-- M4.325a: atomically persist a generated report and one fixed audit fact.
-- Runtime roles receive only EXECUTE on this narrow function; Worker never gains
-- generic audit_logs authority and neither runtime may spoof the other's source.
CREATE OR REPLACE FUNCTION public.sentineledr_save_report_with_audit(
  p_org_id UUID,
  p_actor_user_id UUID,
  p_generation_source TEXT,
  p_server_id UUID,
  p_period_from TIMESTAMPTZ,
  p_period_to TIMESTAMPTZ,
  p_kind TEXT,
  p_format TEXT,
  p_content TEXT
)
RETURNS TABLE(report_id UUID, created_at TIMESTAMPTZ)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_report_id UUID;
  v_created_at TIMESTAMPTZ;
BEGIN
  IF p_org_id IS NULL
     OR p_generation_source NOT IN ('manual','scheduled')
     OR p_kind <> 'security_summary'
     OR p_format NOT IN ('html','markdown')
     OR p_period_from IS NULL OR p_period_to IS NULL OR p_period_from >= p_period_to
     OR p_content IS NULL OR octet_length(p_content) > 1048576 THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid report metadata';
  END IF;

  -- A SECURITY DEFINER function must bind source authority to the login slot,
  -- not current_user (which is the function owner inside this body).
  IF p_generation_source='manual' THEN
    IF p_actor_user_id IS NULL OR NOT (
      session_user='sentineledr-api'
      OR pg_has_role(session_user,'sentineledr-api','MEMBER')
    ) THEN
      RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
    END IF;
  ELSE
    IF p_actor_user_id IS NOT NULL OR NOT (
      session_user='sentineledr-worker'
      OR pg_has_role(session_user,'sentineledr-worker','MEMBER')
    ) THEN
      RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
    END IF;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(p_org_id::text,263));
  IF NOT EXISTS (SELECT 1 FROM public.organizations o WHERE o.id=p_org_id) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid report metadata';
  END IF;
  IF p_server_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.servers s WHERE s.id=p_server_id AND s.org_id=p_org_id
  ) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid report metadata';
  END IF;
  IF p_generation_source='manual' AND NOT EXISTS (
    SELECT 1 FROM public.users u
     WHERE u.id=p_actor_user_id AND u.org_id=p_org_id
       AND u.is_active AND u.deleted_at IS NULL
       AND u.role IN ('owner'::public.user_role_t,'admin'::public.user_role_t,'analyst'::public.user_role_t)
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
  END IF;

  INSERT INTO public.reports(org_id,server_id,period_from,period_to,kind,format,content)
  VALUES(p_org_id,p_server_id,p_period_from,p_period_to,p_kind,p_format,p_content)
  RETURNING id,reports.created_at INTO v_report_id,v_created_at;

  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(p_org_id,p_actor_user_id,'report.generated','report',v_report_id::text,
    jsonb_build_object('version',1,'generation_source',p_generation_source,
      'kind',p_kind,'format',p_format,'server_id',COALESCE(p_server_id::text,'')));

  RETURN QUERY SELECT v_report_id,v_created_at;
END;
$$;

REVOKE ALL ON FUNCTION public.sentineledr_save_report_with_audit(
  UUID,UUID,TEXT,UUID,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_save_report_with_audit(
  UUID,UUID,TEXT,UUID,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT,TEXT)
  TO "sentineledr-api","sentineledr-worker";
REVOKE INSERT ON reports FROM "sentineledr-api","sentineledr-worker";

ALTER VIEW api_audit_activity RENAME TO api_audit_activity_v5;
REVOKE ALL ON api_audit_activity_v5 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v5 FROM "sentineledr-api";

CREATE VIEW api_audit_activity WITH (security_barrier=true) AS
SELECT org_id,audit_id,actor_kind,actor_user_id,actor_username,action,target_type,
       target_id,target_label,from_status,to_status,from_role,to_role,from_active,to_active,
       from_assignee_user_id,to_assignee_user_id,method,server_id,auth_version,lifecycle_version,
       from_version,to_version,from_assignment_version,to_assignment_version,created_at,fields_ok,
       command_action,agent_id,rule_enabled,rule_severity,rule_score,
       from_rule_version,result_rule_version,alert_channel_kind,from_alert_enabled,
       result_alert_enabled,from_alert_min_severity,result_alert_min_severity,
       from_alert_version,result_alert_version,from_ai_enabled,result_ai_enabled,
       from_ai_provider,result_ai_provider,from_ai_has_api_key,result_ai_has_api_key,
       from_ai_version,result_ai_version
  FROM api_audit_activity_v5
UNION ALL
SELECT al.org_id,al.id AS audit_id,
       CASE WHEN al.user_id IS NULL THEN 'system' ELSE 'user' END::text AS actor_kind,
       COALESCE(al.user_id::text,'') AS actor_user_id,
       CASE WHEN actor.username IS NOT NULL AND octet_length(actor.username)<=4096
            THEN actor.username ELSE '' END AS actor_username,
       al.action,al.target_type,al.target_id,'安全报告'::text AS target_label,
       ''::text AS from_status,''::text AS to_status,''::text AS from_role,''::text AS to_role,
       NULL::boolean AS from_active,NULL::boolean AS to_active,
       ''::text AS from_assignee_user_id,''::text AS to_assignee_user_id,
       CASE WHEN jsonb_typeof(al.detail->'generation_source')='string'
            THEN al.detail->>'generation_source' ELSE '' END AS method,
       COALESCE(target_report.server_id::text,'') AS server_id,
       0::bigint AS auth_version,0::bigint AS lifecycle_version,0::bigint AS from_version,
       0::bigint AS to_version,0::bigint AS from_assignment_version,0::bigint AS to_assignment_version,
       al.created_at,
       (al.id>0
        AND al.action='report.generated'
        AND al.target_type='report'
        AND al.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        AND target_report.id IS NOT NULL
        AND target_report.org_id=al.org_id
        AND al.target_id=target_report.id::text
        AND al.created_at IS NOT NULL
        AND target_report.kind='security_summary'
        AND target_report.format=ANY(ARRAY['html','markdown']::text[])
        AND target_report.period_from IS NOT NULL AND target_report.period_to IS NOT NULL
        AND target_report.period_from<target_report.period_to
        AND (target_report.server_id IS NULL OR target_server.id IS NOT NULL)
        AND jsonb_typeof(al.detail)='object'
        AND octet_length(al.detail::text)<=1024
        AND (SELECT count(*) FROM jsonb_object_keys(
              CASE WHEN jsonb_typeof(al.detail)='object' THEN al.detail ELSE '{}'::jsonb END))=5
        AND jsonb_typeof(al.detail->'version')='number' AND al.detail->>'version'='1'
        AND jsonb_typeof(al.detail->'generation_source')='string'
        AND al.detail->>'generation_source'=ANY(ARRAY['manual','scheduled']::text[])
        AND jsonb_typeof(al.detail->'kind')='string'
        AND al.detail->>'kind'=target_report.kind
        AND jsonb_typeof(al.detail->'format')='string'
        AND al.detail->>'format'=target_report.format
        AND jsonb_typeof(al.detail->'server_id')='string'
        AND al.detail->>'server_id'=COALESCE(target_report.server_id::text,'')
        AND ((al.detail->>'generation_source'='manual' AND al.user_id IS NOT NULL
              AND actor.id IS NOT NULL AND octet_length(actor.username) BETWEEN 1 AND 4096)
          OR (al.detail->>'generation_source'='scheduled' AND al.user_id IS NULL))
       ) AS fields_ok,
       ''::text AS command_action,''::text AS agent_id,
       NULL::boolean AS rule_enabled,''::text AS rule_severity,NULL::integer AS rule_score,
       0::bigint AS from_rule_version,0::bigint AS result_rule_version,
       ''::text AS alert_channel_kind,NULL::boolean AS from_alert_enabled,
       NULL::boolean AS result_alert_enabled,''::text AS from_alert_min_severity,
       ''::text AS result_alert_min_severity,0::bigint AS from_alert_version,
       0::bigint AS result_alert_version,NULL::boolean AS from_ai_enabled,
       NULL::boolean AS result_ai_enabled,''::text AS from_ai_provider,
       ''::text AS result_ai_provider,NULL::boolean AS from_ai_has_api_key,
       NULL::boolean AS result_ai_has_api_key,0::bigint AS from_ai_version,
       0::bigint AS result_ai_version
  FROM audit_logs al
  LEFT JOIN users actor ON actor.id=al.user_id AND actor.org_id=al.org_id
  LEFT JOIN reports target_report
    ON al.target_type='report' AND al.target_id=target_report.id::text
  LEFT JOIN servers target_server
    ON target_report.server_id=target_server.id AND target_server.org_id=al.org_id
 WHERE al.action='report.generated';

REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
