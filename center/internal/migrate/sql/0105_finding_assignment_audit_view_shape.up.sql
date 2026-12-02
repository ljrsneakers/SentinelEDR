-- M4.493a：负责人审计安全 View 与既有写侧事实对齐。
--
-- M4.248a 起 appendFindingAssignmentAudit 只写 from_assignee_user_id、to_assignee_user_id、
-- from_assignment_version、to_assignment_version 四个键，并以 JSON null 表示“未分配”；0069
-- 之前写入的历史行也是这一形态。0069 的 finding.assignee_changed 分支却要求 detail 恰有 6 个
-- 键且前后负责人均为 JSON string，使每条负责人审计都得到 fields_ok=false，负责人历史与组织
-- 审计目录因此整页失败关闭。
--
-- 本迁移只放宽该分支的 fields_ok 以接受实际写入形态，不改写入格式与任何历史行：
--   * detail 键数 6 → 4；
--   * 前后负责人只接受 JSON string 或 JSON null；null 以空串参与既有“空串或规范 UUID”正则、
--     前后必须不同、以及非空 UUID 必须是同组织用户的校验，故 UUID 正则实际只约束 string；
--   * 版本链、target/actor、detail 体积等其余条件逐字保留。
-- 投影列本就把非 string（含 JSON null）输出为空串，与 Go 侧“空串即未分配”一致，无需改动。
-- 其它 12 个 action 分支、0070–0079 的外层包装 View、对象所有者与 ACL 均不变。
--
-- 该分支自 0070 起冻结在私有 api_audit_activity_v1 中，外层包装 View 逐层继承。与 0088 同法，
-- 只对 pg_get_viewdef 的确切片段做替换：两个旧片段必须各恰好出现一次；若已是新片段则视为
-- 已应用（幂等，不再改动对象）；任何其它形态失败关闭。替换后复读定义，必须与预期逐字相同且
-- 仍带 security_barrier，否则整条迁移回滚。
DO $migration$
DECLARE
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  old_head CONSTANT TEXT := $old_head$detail_count = 6 AND jsonb_typeof(object_detail -> 'from_assignee_user_id'::text) = 'string'::text AND jsonb_typeof(object_detail -> 'to_assignee_user_id'::text) = 'string'::text AND (object_detail ->> 'from_assignee_user_id'::text) ~ '^$|^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text AND (object_detail ->> 'to_assignee_user_id'::text) ~ '^$|^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text AND (object_detail ->> 'from_assignee_user_id'::text) <> (object_detail ->> 'to_assignee_user_id'::text) AND ((object_detail ->> 'from_assignee_user_id'::text) = ''::text OR (EXISTS ( SELECT 1$old_head$;
  new_head CONSTANT TEXT := $new_head$detail_count = 4 AND (jsonb_typeof(object_detail -> 'from_assignee_user_id'::text) = ANY (ARRAY['string'::text, 'null'::text])) AND (jsonb_typeof(object_detail -> 'to_assignee_user_id'::text) = ANY (ARRAY['string'::text, 'null'::text])) AND COALESCE(object_detail ->> 'from_assignee_user_id'::text, ''::text) ~ '^$|^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text AND COALESCE(object_detail ->> 'to_assignee_user_id'::text, ''::text) ~ '^$|^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text AND COALESCE(object_detail ->> 'from_assignee_user_id'::text, ''::text) <> COALESCE(object_detail ->> 'to_assignee_user_id'::text, ''::text) AND (COALESCE(object_detail ->> 'from_assignee_user_id'::text, ''::text) = ''::text OR (EXISTS ( SELECT 1$new_head$;
  old_tail CONSTANT TEXT := $old_tail$AND ((object_detail ->> 'to_assignee_user_id'::text) = ''::text OR (EXISTS ( SELECT 1$old_tail$;
  new_tail CONSTANT TEXT := $new_tail$AND (COALESCE(object_detail ->> 'to_assignee_user_id'::text, ''::text) = ''::text OR (EXISTS ( SELECT 1$new_tail$;
BEGIN
  SELECT pg_get_viewdef('public.api_audit_activity_v1'::regclass, true)
    INTO current_definition;

  -- 片段出现次数 = 删去全部出现后减少的长度 / 片段长度；这里直接比较减少的长度。
  IF position(old_head IN current_definition) = 0
     AND position(old_tail IN current_definition) = 0
     AND length(current_definition) - length(replace(current_definition, new_head, '')) = length(new_head)
     AND length(current_definition) - length(replace(current_definition, new_tail, '')) = length(new_tail) THEN
    RETURN;
  END IF;

  IF length(current_definition) - length(replace(current_definition, old_head, '')) <> length(old_head)
     OR length(current_definition) - length(replace(current_definition, old_tail, '')) <> length(old_tail)
     OR position(new_head IN current_definition) <> 0
     OR position(new_tail IN current_definition) <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='assignee audit projection fragment was not found exactly once';
  END IF;

  next_definition := replace(replace(current_definition, old_head, new_head), old_tail, new_tail);
  EXECUTE 'CREATE OR REPLACE VIEW public.api_audit_activity_v1 '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_audit_activity_v1'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_audit_activity_v1'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='assignee audit projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- 私有冻结源继续不可直接读取；API 只能经最外层安全 View 读取。
REVOKE ALL ON api_audit_activity_v1 FROM PUBLIC;
REVOKE ALL ON api_audit_activity_v1 FROM "sentineledr-api";
REVOKE ALL ON api_audit_activity FROM PUBLIC;
GRANT SELECT ON api_audit_activity TO "sentineledr-api";
