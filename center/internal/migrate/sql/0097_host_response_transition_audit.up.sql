-- M4.378a：补齐主机响应首次投递与过期收敛的固定审计。准备、批准及
-- 执行终态由窄函数写入；本触发器只覆盖此前缺失的 delivered/expired 转换。

CREATE FUNCTION public.sentineledr_audit_host_response_transition()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD.status IS DISTINCT FROM NEW.status
     AND NEW.status IN ('delivered','expired') THEN
    INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
    VALUES(NEW.org_id,NULL,'host_response.'||NEW.status::text,
      'host_response',NEW.id::text,
      jsonb_build_object('version',1,'host_action',NEW.action::text,
        'agent_id',NEW.agent_id::text));
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER tr_host_response_transition_audit
AFTER UPDATE OF status ON public.host_response_jobs
FOR EACH ROW
WHEN (OLD.status IS DISTINCT FROM NEW.status
      AND NEW.status IN ('delivered','expired'))
EXECUTE FUNCTION public.sentineledr_audit_host_response_transition();

REVOKE ALL ON FUNCTION public.sentineledr_audit_host_response_transition() FROM PUBLIC;
