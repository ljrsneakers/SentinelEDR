-- M4.494a：两处审计安全 View 分支与真实写侧形态对齐（D-32、D-33）。
--
-- D-32（私有 api_audit_activity_v5，0073 的 ai_setting.* 分支）：写侧
-- ai_settings_postgres.go 以同一参数写入 org_id 与 target_id，该分支也已要求
-- target_id = org_id::text；但随后又套用 RFC 4122 v1–v5 正则（版本位 1–5、变体位 89ab）。
-- 默认单租户组织 00000000-0000-0000-0000-000000000001 的版本位与变体位均为 0，保存 AI
-- 设置后该行 fields_ok=false，组织审计目录整页失败关闭。组织 id 由 seed 固定、并非随机
-- 生成，故此处只能约束“规范小写 36 字节任意版本 UUID”（与 Go ValidLoginUUID 同口径）；
-- 真正的绑定仍是保留不变的 target_id = org_id::text，二者合取后语义即“恰为本行组织 id”，
-- 没有接受任何此前无法证明属于本组织的 target_id。
--
-- D-33（私有 api_audit_activity_v7，0078 的 agent_upgrade 分支）：0103 的
-- sentineledr_finalize_agent_upgrade_reconciliation 以 Owner 为操作者写入
-- agent_upgrade.succeeded / agent_upgrade.rolled_back，detail 恰为 7 键（version、agent_id、
-- release_id、from_version、target_version、claim_epoch、observation_id）；0078 只认识
-- 5 键且 user_id IS NULL 的系统 ACK 终态，第 4 阶段一调用即整页失败关闭。协议函数不改。
-- 两种形态共用 action，按“操作者是否为空 + 键数”区分，新增独立校验路径而不放宽系统路径：
--   * 键数：仅 user_id 非空且 action 为 succeeded/rolled_back 时要求 7，其余（含 requested
--     与全部系统终态）仍要求 5；
--   * 系统终态析取项逐字保留（user_id IS NULL、作业状态一致）；
--   * 新析取项：操作者为同组织用户（actor 连接已按 org 约束）且用户名有界；作业状态与
--     action 一致；claim_epoch 为 JSON number 且等于作业当前 claim_epoch（终态后不再变化）；
--     observation_id 为 JSON string，且恰指向同作业、同组织、同 Agent、同 claim_epoch 的
--     不可变观察记录，其 outcome/state_schema/state_status 与当前 sha256 证据满足 finalize
--     对该终态的同一判定。7 键中其余 5 键沿用既有逐键类型与值校验，键数 7 即锁定精确键集。
--   * 不要求操作者当前仍为 Owner：角色事后降级不得让已发生的审计事实变成坏行。
-- 0103 另写的 reconcile_required、observation_recorded、cancelled_before_switch、
-- execution_unknown 四个 action 不在该分支的 WHERE 允许集内，只是不展示，不会令目录失败。
--
-- 两处均沿 0088/0105：只对 pg_get_viewdef 的确切片段替换；旧片段须各恰好出现一次，已是新
-- 片段视为已应用（不再改动对象），任何其它形态以 55000 失败关闭；替换后复读定义必须逐字
-- 等于预期且仍带 security_barrier。其它分支、外层包装 View、所有者与 ACL 均不变。
DO $migration$
DECLARE
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  ai_old CONSTANT TEXT := $ai_old$al.target_id = al.org_id::text AND al.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text AND al.created_at IS NOT NULL$ai_old$;
  ai_new CONSTANT TEXT := $ai_new$al.target_id = al.org_id::text AND al.target_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text AND al.created_at IS NOT NULL$ai_new$;
BEGIN
  SELECT pg_get_viewdef('public.api_audit_activity_v5'::regclass, true)
    INTO current_definition;

  IF position(ai_old IN current_definition) = 0
     AND length(current_definition) - length(replace(current_definition, ai_new, '')) = length(ai_new) THEN
    RETURN;
  END IF;

  IF length(current_definition) - length(replace(current_definition, ai_old, '')) <> length(ai_old)
     OR position(ai_new IN current_definition) <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='ai setting audit projection fragment was not found exactly once';
  END IF;

  next_definition := replace(current_definition, ai_old, ai_new);
  EXECUTE 'CREATE OR REPLACE VIEW public.api_audit_activity_v5 '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_audit_activity_v5'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_audit_activity_v5'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='ai setting audit projection replacement did not round-trip';
  END IF;
END;
$migration$;

DO $migration$
DECLARE
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  old_count CONSTANT TEXT := $old_count$END) jsonb_object_keys(jsonb_object_keys))) = 5 AND jsonb_typeof(al.detail -> 'version'::text) = 'number'::text$old_count$;
  new_count CONSTANT TEXT := $new_count$END) jsonb_object_keys(jsonb_object_keys))) =
        CASE
            WHEN al.user_id IS NOT NULL AND (al.action = ANY (ARRAY['agent_upgrade.succeeded'::text, 'agent_upgrade.rolled_back'::text])) THEN 7
            ELSE 5
        END AND jsonb_typeof(al.detail -> 'version'::text) = 'number'::text$new_count$;
  old_tail CONSTANT TEXT := $old_tail$OR al.action = 'agent_upgrade.rolled_back'::text AND al.user_id IS NULL AND target_job.status = 'rolled_back'::agent_upgrade_status) AS fields_ok,$old_tail$;
  new_tail CONSTANT TEXT := $new_tail$OR al.action = 'agent_upgrade.rolled_back'::text AND al.user_id IS NULL AND target_job.status = 'rolled_back'::agent_upgrade_status OR al.user_id IS NOT NULL AND actor.id IS NOT NULL AND octet_length(actor.username) >= 1 AND octet_length(actor.username) <= 4096 AND (al.action = 'agent_upgrade.succeeded'::text AND target_job.status = 'succeeded'::agent_upgrade_status OR al.action = 'agent_upgrade.rolled_back'::text AND target_job.status = 'rolled_back'::agent_upgrade_status) AND target_job.claim_epoch >= 1 AND target_job.claim_epoch <= '9007199254740991'::bigint AND jsonb_typeof(al.detail -> 'claim_epoch'::text) = 'number'::text AND (al.detail -> 'claim_epoch'::text) = to_jsonb(target_job.claim_epoch) AND jsonb_typeof(al.detail -> 'observation_id'::text) = 'string'::text AND (EXISTS ( SELECT 1
           FROM agent_upgrade_reconciliation_observations target_observation
          WHERE target_observation.id::text = (al.detail ->> 'observation_id'::text) AND target_observation.job_id = target_job.id AND target_observation.org_id = al.org_id AND target_observation.agent_id = target_job.agent_id AND target_observation.claim_epoch = target_job.claim_epoch AND target_observation.outcome = target_job.status::text AND target_observation.state_schema = 'sentineledr-agent-release-state-v2'::text AND target_observation.state_status = target_job.status::text AND (target_job.status = 'succeeded'::agent_upgrade_status AND (target_observation.current_fact ->> 'sha256'::text) = target_observation.release_sha256 OR target_job.status = 'rolled_back'::agent_upgrade_status AND (target_observation.current_fact ->> 'sha256'::text) = target_observation.known_good_sha256)))) AS fields_ok,$new_tail$;
BEGIN
  SELECT pg_get_viewdef('public.api_audit_activity_v7'::regclass, true)
    INTO current_definition;

  IF position(old_count IN current_definition) = 0
     AND position(old_tail IN current_definition) = 0
     AND length(current_definition) - length(replace(current_definition, new_count, '')) = length(new_count)
     AND length(current_definition) - length(replace(current_definition, new_tail, '')) = length(new_tail) THEN
    RETURN;
  END IF;

  IF length(current_definition) - length(replace(current_definition, old_count, '')) <> length(old_count)
     OR length(current_definition) - length(replace(current_definition, old_tail, '')) <> length(old_tail)
     OR position(new_count IN current_definition) <> 0
     OR position(new_tail IN current_definition) <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='agent upgrade audit projection fragment was not found exactly once';
  END IF;

  next_definition := replace(replace(current_definition, old_count, new_count), old_tail, new_tail);
  EXECUTE 'CREATE OR REPLACE VIEW public.api_audit_activity_v7 '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_audit_activity_v7'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_audit_activity_v7'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='agent upgrade audit projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- 私有冻结源继续不可直接读取；API 只能经最外层安全 View 读取（与 0074/0079/0105 原样一致）。
REVOKE ALL ON api_audit_activity_v5 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v5 FROM "sentineledr-api";
REVOKE ALL ON api_audit_activity_v7 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v7 FROM "sentineledr-api";
REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
