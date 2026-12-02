-- M4.509a：专项证据安全 View 与 Agent 采集器当前合法产出逐分支对齐（M4.502a/M4.503a/M4.504a）。
--
-- 三组排查确认：以下 11 个专项证据 View 对 Agent 当前已持久化的合法事件判 fields_ok=false，
-- 证据详情因读侧整页失败关闭（#378）而固定 500。本迁移只放宽这些确定的 producer 形态，
-- 不改任何写入格式、不触碰其它分支，也不新增或扩大任何权限：
--   A1 0052 SSH  keyboard-interactive 成功登录      A2 0055 FIM  attributes 与 setuid/setgid 获得
--   A3 0056 蜜罐 发现预算耗尽运维事件                  A4 0057 WebShell AST 规则 ID
--   B5 0067 提权面 能力数组按字节序                    B6 0059 持久化 大写/数字开头账户名
--   B7 0060 SSH 驻留 PAM 服务名 ~                     B8 0065 安全基线 ssh_host_key 与路径段 ~@
--   C10 0063 WordPress 伪装扩展 token                 C11 0064 EyouCMS 末尾点/空格 PHP 文件名
--   C12 0068 清单 RPM EVR 首字符与 8 MiB detail
-- 0058 WebLog 与 0066 站点隔离的不一致只在 Go 读侧修正，View 不变。
--
-- 写法沿 0088/0105/0106：每个 View 独立一个 DO 块，只对 pg_get_viewdef(regclass, true) 的
-- 确切片段替换。同一 View 的每个旧片段必须恰好出现一次且新片段尚未出现；若全部旧片段已消失、
-- 新片段各恰一次，视为已应用（幂等，不再改动对象）；部分替换或任何其它形态以 55000 失败关闭。
-- 替换后复读定义，必须与预期逐字相同且仍带 security_barrier，否则整条迁移回滚。新片段均以
-- pg_get_viewdef 的规范输出书写，且与旧片段互不包含。CREATE OR REPLACE 保留列名、类型与顺序，
-- 只有蜜罐 View 在末尾追加两列；依赖 0055/0057 的主机响应候选 View 随之继承新判定。

-- A1（0052，api_event_ssh_evidence）：M4.420a 起 SSH 采集器把 keyboard-interactive 及其
-- PAM 子方式（如 keyboard-interactive/pam）解析为成功登录方法，原 View 只认 password/publickey
-- 且方法投影限 16 字节，Agent 合法事件 fields_ok=false。投影上限改 64 字节；方法集合增加
-- keyboard-interactive 与“keyboard-interactive/小写子方式（≤32 字节）”，其它成功登录与爆破
-- 分支逐字不变。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $ssh_old_1$octet_length((e.data -> 'detail'::text) ->> 'method'::text) <= 16 THEN (e.data -> 'detail'::text) ->> 'method'::text$ssh_old_1$;
  new_1 CONSTANT TEXT := $ssh_new_1$octet_length((e.data -> 'detail'::text) ->> 'method'::text) <= 64 THEN (e.data -> 'detail'::text) ->> 'method'::text$ssh_new_1$;
  old_2 CONSTANT TEXT := $ssh_old_2$AND (projected.auth_method = ANY (ARRAY['password'::text, 'publickey'::text])) AND$ssh_old_2$;
  new_2 CONSTANT TEXT := $ssh_new_2$AND ((projected.auth_method = ANY (ARRAY['password'::text, 'publickey'::text, 'keyboard-interactive'::text])) OR projected.auth_method ~ '^keyboard-interactive/[a-z][a-z0-9_-]{0,31}$'::text) AND$ssh_new_2$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_ssh_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='ssh event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='ssh event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='ssh event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_ssh_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_ssh_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_ssh_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='ssh event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- A2（0055，api_event_fim_evidence）：M4.418a 新增 op=attributes（内容不变的权限/属主变化），
-- M4.439a 新增“内容修改同时获得 setuid/setgid”。采集器 diffEvent 的固定映射为：
--   modified + gained_setid（不论敏感度）→ File modified and gained setuid/setgid bit / high / 75；
--   attributes + gained_setid（不论敏感度）→ File gained setuid/setgid bit / high / 75；
--   attributes 敏感 → Sensitive file permissions or ownership changed / high / 65；
--   attributes 非敏感 → File permissions or ownership changed / low / 15。
-- attributes 不带 old_hash，但恒带 old_mode/old_uid/old_gid；gained_setid 只以 JSON true 出现
-- 且必与 old_mode 同现。新增 projected.gained_setid 仅参与期望映射连接，不新增输出列；
-- 原六行映射以 gained_setid=false 逐字保留，baseline 与 added/modified/deleted 其余条件不变。
-- 0093 主机响应候选只取 operation IN (added,modified)；attributes 不会成为候选，
-- “modified+gained_setid”事件与其它 modified 事件取得同等候选资格，候选条件本身不变。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $fim_old_1$->> 'op'::text) = ANY (ARRAY['added'::text, 'modified'::text, 'deleted'::text]))$fim_old_1$;
  new_1 CONSTANT TEXT := $fim_new_1$->> 'op'::text) = ANY (ARRAY['added'::text, 'modified'::text, 'deleted'::text, 'attributes'::text]))$fim_new_1$;
  old_2 CONSTANT TEXT := $fim_old_2$OR (projected.operation = ANY (ARRAY['added'::text, 'deleted'::text])) AND NOT (e.data -> 'detail'::text) ? 'old_hash'::text) AND$fim_old_2$;
  new_2 CONSTANT TEXT := $fim_new_2$OR (projected.operation = ANY (ARRAY['added'::text, 'deleted'::text, 'attributes'::text])) AND NOT (e.data -> 'detail'::text) ? 'old_hash'::text) AND COALESCE(projected.operation <> 'attributes'::text OR jsonb_typeof((e.data -> 'detail'::text) -> 'old_mode'::text) = 'number'::text AND jsonb_typeof((e.data -> 'detail'::text) -> 'old_uid'::text) = 'number'::text AND jsonb_typeof((e.data -> 'detail'::text) -> 'old_gid'::text) = 'number'::text, false) AND$fim_new_2$;
  old_3 CONSTANT TEXT := $fim_old_3$->> 'sensitive'::text) = 'true'::text) AND jsonb_typeof((e.data -> 'detail'::text) -> 'size'::text) = 'number'::text AND$fim_old_3$;
  new_3 CONSTANT TEXT := $fim_new_3$->> 'sensitive'::text) = 'true'::text) AND COALESCE(NOT (e.data -> 'detail'::text) ? 'gained_setid'::text OR jsonb_typeof((e.data -> 'detail'::text) -> 'gained_setid'::text) = 'boolean'::text AND ((e.data -> 'detail'::text) ->> 'gained_setid'::text) = 'true'::text AND jsonb_typeof((e.data -> 'detail'::text) -> 'old_mode'::text) = 'number'::text, false) AND jsonb_typeof((e.data -> 'detail'::text) -> 'size'::text) = 'number'::text AND$fim_new_3$;
  old_4 CONSTANT TEXT := $fim_old_4$END AS mtime_unix) projected$fim_old_4$;
  new_4 CONSTANT TEXT := $fim_new_4$END AS mtime_unix,
                CASE
                    WHEN jsonb_typeof((e.data -> 'detail'::text) -> 'gained_setid'::text) = 'boolean'::text THEN ((e.data -> 'detail'::text) ->> 'gained_setid'::text)::boolean
                    ELSE false
                END AS gained_setid) projected$fim_new_4$;
  old_5 CONSTANT TEXT := $fim_old_5$( VALUES ('added'::text,false,'New file created'::text,'low'::text,20), ('added'::text,true,'New sensitive file created'::text,'high'::text,80), ('modified'::text,false,'File modified'::text,'low'::text,15), ('modified'::text,true,'Sensitive file modified'::text,'high'::text,70), ('deleted'::text,false,'File removed'::text,'low'::text,10), ('deleted'::text,true,'File removed'::text,'low'::text,10)) expected(operation, sensitive, title, severity, score) ON expected.operation = projected.operation AND expected.sensitive = projected.sensitive$fim_old_5$;
  new_5 CONSTANT TEXT := $fim_new_5$( VALUES ('added'::text,false,false,'New file created'::text,'low'::text,20), ('added'::text,true,false,'New sensitive file created'::text,'high'::text,80), ('modified'::text,false,false,'File modified'::text,'low'::text,15), ('modified'::text,true,false,'Sensitive file modified'::text,'high'::text,70), ('modified'::text,false,true,'File modified and gained setuid/setgid bit'::text,'high'::text,75), ('modified'::text,true,true,'File modified and gained setuid/setgid bit'::text,'high'::text,75), ('deleted'::text,false,false,'File removed'::text,'low'::text,10), ('deleted'::text,true,false,'File removed'::text,'low'::text,10), ('attributes'::text,false,false,'File permissions or ownership changed'::text,'low'::text,15), ('attributes'::text,true,false,'Sensitive file permissions or ownership changed'::text,'high'::text,65), ('attributes'::text,false,true,'File gained setuid/setgid bit'::text,'high'::text,75), ('attributes'::text,true,true,'File gained setuid/setgid bit'::text,'high'::text,75)) expected(operation, sensitive, gained_setid, title, severity, score) ON expected.operation = projected.operation AND expected.sensitive = projected.sensitive AND expected.gained_setid = projected.gained_setid$fim_new_5$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2, old_3, old_4, old_5];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2, new_3, new_4, new_5];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_fim_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='fim event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='fim event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='fim event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_fim_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_fim_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_fim_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='fim event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- A3（0056，api_event_honeypot_evidence）：M4.418a 新增暖扫描遍历预算耗尽的运维事件
-- “Honeypot discovery capacity exceeded”（medium/50；detail 恰 6 键：rule=hp_capacity_exceeded、
-- category=operational、attack_type=honeypot_tripwire、dirs、max_entries、max_decoys；无 entities，
-- trace_key 为 NULL）。新增 kind=capacity_exceeded 及其独立分支：dirs 复用基线目录校验，
-- max_entries 限 1..4096、max_decoys 限 1..256。两个上限只在该 kind 下投影，作为新列追加在末尾；
-- 既有六种 kind 的分支与列逐字不变，dirs 路径仍不出 View。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $honeypot_old_1$WHEN a.title = 'Honeypot directory unreadable'::text THEN 'visibility_degraded'::text
                    WHEN ((e.data -> 'detail'::text) ->> 'rule'::text) = 'hp_decoy_read'::text THEN 'read'::text$honeypot_old_1$;
  new_1 CONSTANT TEXT := $honeypot_new_1$WHEN a.title = 'Honeypot directory unreadable'::text THEN 'visibility_degraded'::text
                    WHEN a.title = 'Honeypot discovery capacity exceeded'::text THEN 'capacity_exceeded'::text
                    WHEN ((e.data -> 'detail'::text) ->> 'rule'::text) = 'hp_decoy_read'::text THEN 'read'::text$honeypot_new_1$;
  old_2 CONSTANT TEXT := $honeypot_old_2$e.trace_key IS NULL OR expected.rule IS NOT NULL AND a.title = expected.title$honeypot_old_2$;
  new_2 CONSTANT TEXT := $honeypot_new_2$e.trace_key IS NULL OR projected.kind = 'capacity_exceeded'::text AND a.title = 'Honeypot discovery capacity exceeded'::text AND a.severity = 'medium'::text AND a.score = 50 AND jsonb_typeof(e.data -> 'detail'::text) = 'object'::text AND (( SELECT count(*) AS count
           FROM jsonb_object_keys(e.data -> 'detail'::text) jsonb_object_keys(jsonb_object_keys))) = 6 AND projected.rule = 'hp_capacity_exceeded'::text AND projected.category = 'operational'::text AND projected.attack_type = 'honeypot_tripwire'::text AND dirs_check.baseline_dirs_ok AND NOT e.data ? 'entities'::text AND e.trace_key IS NULL AND jsonb_typeof((e.data -> 'detail'::text) -> 'max_entries'::text) = 'number'::text AND jsonb_typeof((e.data -> 'detail'::text) -> 'max_decoys'::text) = 'number'::text AND
        CASE
            WHEN projected.max_entries ~ '^[1-9][0-9]{0,3}$'::text THEN projected.max_entries::numeric >= 1::numeric AND projected.max_entries::numeric <= 4096::numeric
            ELSE false
        END AND
        CASE
            WHEN projected.max_decoys ~ '^[1-9][0-9]{0,2}$'::text THEN projected.max_decoys::numeric >= 1::numeric AND projected.max_decoys::numeric <= 256::numeric
            ELSE false
        END OR expected.rule IS NOT NULL AND a.title = expected.title$honeypot_new_2$;
  old_3 CONSTANT TEXT := $honeypot_old_3$END AS last_mtime) projected$honeypot_old_3$;
  new_3 CONSTANT TEXT := $honeypot_new_3$END AS last_mtime,
                CASE
                    WHEN jsonb_typeof((e.data -> 'detail'::text) -> 'max_entries'::text) = 'number'::text AND octet_length((e.data -> 'detail'::text) ->> 'max_entries'::text) >= 1 AND octet_length((e.data -> 'detail'::text) ->> 'max_entries'::text) <= 4 THEN (e.data -> 'detail'::text) ->> 'max_entries'::text
                    ELSE ''::text
                END AS max_entries,
                CASE
                    WHEN jsonb_typeof((e.data -> 'detail'::text) -> 'max_decoys'::text) = 'number'::text AND octet_length((e.data -> 'detail'::text) ->> 'max_decoys'::text) >= 1 AND octet_length((e.data -> 'detail'::text) ->> 'max_decoys'::text) <= 3 THEN (e.data -> 'detail'::text) ->> 'max_decoys'::text
                    ELSE ''::text
                END AS max_decoys) projected$honeypot_new_3$;
  old_4 CONSTANT TEXT := $honeypot_old_4$END) AS fields_ok
   FROM events e$honeypot_old_4$;
  new_4 CONSTANT TEXT := $honeypot_new_4$END) AS fields_ok,
        CASE
            WHEN projected.kind = 'capacity_exceeded'::text THEN projected.max_entries
            ELSE ''::text
        END AS max_entries,
        CASE
            WHEN projected.kind = 'capacity_exceeded'::text THEN projected.max_decoys
            ELSE ''::text
        END AS max_decoys
   FROM events e$honeypot_new_4$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2, old_3, old_4];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2, new_3, new_4];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_honeypot_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='honeypot event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='honeypot event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='honeypot event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_honeypot_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_honeypot_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_honeypot_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='honeypot event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- A4（0057/0094，api_event_webshell_evidence）：M3.39a 起 PHP AST 污点分析产出 4 个固定
-- 规则 ID（ast_tainted_eval、ast_tainted_command、ast_tainted_include、ast_user_callable），
-- 与 20 个签名规则同为按 ID 去重的 Verdict.Matches；M4.308a 的白名单漏收这 4 个 ID，任一
-- AST 命中即 fields_ok=false。白名单追加这 4 个 ID，规则数上限两处 20 → 24（目录总数）；
-- 其余条件逐字不变。依赖本 View fields_ok 的 0094 主机响应候选因此让 AST 类 WebShell 取得
-- 与签名类同等的人工隔离候选资格；候选 View 的单链接、摘要、大小、身份等条件均不改动。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $webshell_old_1$projected.rule_count >= 0 AND projected.rule_count <= 20 AND rules_check.rules_ok$webshell_old_1$;
  new_1 CONSTANT TEXT := $webshell_new_1$projected.rule_count >= 0 AND projected.rule_count <= 24 AND rules_check.rules_ok$webshell_new_1$;
  old_2 CONSTANT TEXT := $webshell_old_2$projected.rule_count >= 1 AND projected.rule_count <= 20 AND projected.detail_field_count =$webshell_old_2$;
  new_2 CONSTANT TEXT := $webshell_new_2$projected.rule_count >= 1 AND projected.rule_count <= 24 AND projected.detail_field_count =$webshell_new_2$;
  old_3 CONSTANT TEXT := $webshell_old_3$'permissive_chmod'::text, 'silenced_errors'::text]))))$webshell_old_3$;
  new_3 CONSTANT TEXT := $webshell_new_3$'permissive_chmod'::text, 'silenced_errors'::text, 'ast_tainted_eval'::text, 'ast_tainted_command'::text, 'ast_tainted_include'::text, 'ast_user_callable'::text]))))$webshell_new_3$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2, old_3];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2, new_3];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_webshell_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='webshell event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='webshell event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='webshell event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_webshell_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_webshell_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_webshell_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='webshell event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- B6（0059，api_event_persistence_evidence）：passwd/shadow 账户名对齐 0060 的取值域
-- （大小写字母、数字或下划线开头），使 Root、1backdoor 一类反取证命名的 UID0/空口令账户
-- 事件可读；长度与可选结尾 $ 的语义不变。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $persistence_old_1$projected.account ~ '^[a-z_][a-z0-9_.-]{0,126}\$?$'::text$persistence_old_1$;
  new_1 CONSTANT TEXT := $persistence_new_1$projected.account ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}\$?$'::text$persistence_new_1$;
  olds CONSTANT TEXT[] := ARRAY[old_1];
  news CONSTANT TEXT[] := ARRAY[new_1];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_persistence_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='persistence event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='persistence event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='persistence event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_persistence_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_persistence_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_persistence_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='persistence event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- B7（0060，api_event_ssh_residency_evidence）：/etc/pam.d 服务文件名允许 ~（如备份副本），
-- 两处服务名正则与 pam_module_untrusted_path 的 detail 正则同步加入 ~；其它字符集与分支不变。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $ssh_residency_old_1$WHEN expected.kind = 'pam'::text AND projected.service ~ '^[A-Za-z0-9_.@-]{1,128}$'::text$ssh_residency_old_1$;
  new_1 CONSTANT TEXT := $ssh_residency_new_1$WHEN expected.kind = 'pam'::text AND projected.service ~ '^[A-Za-z0-9_.@~-]{1,128}$'::text$ssh_residency_new_1$;
  old_2 CONSTANT TEXT := $ssh_residency_old_2$-> 'service'::text) = 'string'::text AND projected.service ~ '^[A-Za-z0-9_.@-]{1,128}$'::text$ssh_residency_old_2$;
  new_2 CONSTANT TEXT := $ssh_residency_new_2$-> 'service'::text) = 'string'::text AND projected.service ~ '^[A-Za-z0-9_.@~-]{1,128}$'::text$ssh_residency_new_2$;
  old_3 CONSTANT TEXT := $ssh_residency_old_3$projected.detail_text ~ '^PAM service [A-Za-z0-9_.@-]{1,128} loads a module from$ssh_residency_old_3$;
  new_3 CONSTANT TEXT := $ssh_residency_new_3$projected.detail_text ~ '^PAM service [A-Za-z0-9_.@~-]{1,128} loads a module from$ssh_residency_new_3$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2, old_3];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2, new_3];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_ssh_residency_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='ssh_residency event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='ssh_residency event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='ssh_residency event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_ssh_residency_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_ssh_residency_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_ssh_residency_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='ssh_residency event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- B8（0065，api_event_security_baseline_evidence）：SSHv1 主机密钥 /etc/ssh/ssh_host_key
-- 长度 21，前后缀共享下划线，原“长度 > 22”恒拒；改为 > 20（与前后缀重叠后的最短合法长度
-- 一致）。sudoers.d、cron.d、ssh_host_*_key 与 /home/<user> 四处路径段字符集同步加入 ~ 与 @，
-- 与 Go 读侧共用的路径段校验保持一致；其它规则路径与权限位判定不变。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $security_baseline_old_1$SUBSTRING(projected.target_path FROM 16) ~ '^[A-Za-z0-9._+-]{1,255}$'::text$security_baseline_old_1$;
  new_1 CONSTANT TEXT := $security_baseline_new_1$SUBSTRING(projected.target_path FROM 16) ~ '^[A-Za-z0-9._+~@-]{1,255}$'::text$security_baseline_new_1$;
  old_2 CONSTANT TEXT := $security_baseline_old_2$SUBSTRING(projected.target_path FROM 13) ~ '^[A-Za-z0-9._+-]{1,255}$'::text$security_baseline_old_2$;
  new_2 CONSTANT TEXT := $security_baseline_new_2$SUBSTRING(projected.target_path FROM 13) ~ '^[A-Za-z0-9._+~@-]{1,255}$'::text$security_baseline_new_2$;
  old_3 CONSTANT TEXT := $security_baseline_old_3$length(projected.target_path) > 22 AND SUBSTRING(projected.target_path FROM 10) ~ '^[A-Za-z0-9._+-]{1,255}$'::text$security_baseline_old_3$;
  new_3 CONSTANT TEXT := $security_baseline_new_3$length(projected.target_path) > 20 AND SUBSTRING(projected.target_path FROM 10) ~ '^[A-Za-z0-9._+~@-]{1,255}$'::text$security_baseline_new_3$;
  old_4 CONSTANT TEXT := $security_baseline_old_4$SUBSTRING(projected.target_path FROM 7 FOR length(projected.target_path) - 27) ~ '^[A-Za-z0-9._+-]{1,255}$'::text$security_baseline_old_4$;
  new_4 CONSTANT TEXT := $security_baseline_new_4$SUBSTRING(projected.target_path FROM 7 FOR length(projected.target_path) - 27) ~ '^[A-Za-z0-9._+~@-]{1,255}$'::text$security_baseline_new_4$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2, old_3, old_4];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2, new_3, new_4];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_security_baseline_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='security_baseline event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='security_baseline event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='security_baseline event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_security_baseline_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_security_baseline_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_security_baseline_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='security_baseline event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- B5（0067，api_event_privilege_surface_evidence）：采集器以 Go sort.Strings（字节序）输出
-- dangerous_caps/unexpected_caps，View 却以数据库默认排序规则重排期望数组；glibc 本地化
-- 排序忽略下划线，cap_syslog 与 cap_sys_module/cap_sys_rawio 同现时顺序相反，fields_ok=false。
-- 两处 ORDER BY 显式改为 COLLATE "C"，与采集器字节序一致；集合与其它条件不变。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $privilege_surface_old_1$ORDER BY cap.cap) AS dangerous_expected,$privilege_surface_old_1$;
  new_1 CONSTANT TEXT := $privilege_surface_new_1$ORDER BY (cap.cap COLLATE "C")) AS dangerous_expected,$privilege_surface_new_1$;
  old_2 CONSTANT TEXT := $privilege_surface_old_2$ORDER BY cap.cap) AS unexpected_expected,$privilege_surface_old_2$;
  new_2 CONSTANT TEXT := $privilege_surface_new_2$ORDER BY (cap.cap COLLATE "C")) AS unexpected_expected,$privilege_surface_new_2$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_privilege_surface_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='privilege_surface event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='privilege_surface event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='privilege_surface event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_privilege_surface_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_privilege_surface_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_privilege_surface_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='privilege_surface event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- C10（0063，api_event_wordpress_integrity_evidence）：uploads_disguised 的 php_token 与
-- M4.417a 采集器 uplPHPTokens 同步，补齐 .php3/.php4/.php5/.php7/.phps；其它分支不变。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $wordpress_integrity_old_1$(projected.php_token = ANY (ARRAY['.php'::text, '.phtml'::text, '.phar'::text, '.pht'::text]))$wordpress_integrity_old_1$;
  new_1 CONSTANT TEXT := $wordpress_integrity_new_1$(projected.php_token = ANY (ARRAY['.php'::text, '.php3'::text, '.php4'::text, '.php5'::text, '.php7'::text, '.phtml'::text, '.phar'::text, '.pht'::text, '.phps'::text]))$wordpress_integrity_new_1$;
  olds CONSTANT TEXT[] := ARRAY[old_1];
  news CONSTANT TEXT[] := ARRAY[new_1];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_wordpress_integrity_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='wordpress_integrity event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='wordpress_integrity event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='wordpress_integrity event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_wordpress_integrity_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_wordpress_integrity_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_wordpress_integrity_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='wordpress_integrity event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- C11（0064，api_event_eyoucms_integrity_evidence）：M4.421a 起采集器先 TrimRight(". ")
-- 再判定 PHP 扩展，trail.php.、c.php 、b.php... 均按可执行 PHP 上报。六处扩展正则
-- （五处 ~* 与 disguised 的一处 !~*）末尾允许任意个点或空格；x.php.jpg、photo.jpg.、
-- a.phpx 等判定不变。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $eyoucms_integrity_old_1$(projected.site_root || '/core/'::text) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'::text$eyoucms_integrity_old_1$;
  new_1 CONSTANT TEXT := $eyoucms_integrity_new_1$(projected.site_root || '/core/'::text) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)[. ]*$'::text$eyoucms_integrity_new_1$;
  old_2 CONSTANT TEXT := $eyoucms_integrity_old_2$'admin.php'::text])) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'::text$eyoucms_integrity_old_2$;
  new_2 CONSTANT TEXT := $eyoucms_integrity_new_2$'admin.php'::text])) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)[. ]*$'::text$eyoucms_integrity_new_2$;
  old_3 CONSTANT TEXT := $eyoucms_integrity_old_3$(projected.site_root || '/public/uploads/'::text)) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'::text$eyoucms_integrity_old_3$;
  new_3 CONSTANT TEXT := $eyoucms_integrity_new_3$(projected.site_root || '/public/uploads/'::text)) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)[. ]*$'::text$eyoucms_integrity_new_3$;
  old_4 CONSTANT TEXT := $eyoucms_integrity_old_4$AND projected.artifact_path !~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'::text$eyoucms_integrity_old_4$;
  new_4 CONSTANT TEXT := $eyoucms_integrity_new_4$AND projected.artifact_path !~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)[. ]*$'::text$eyoucms_integrity_new_4$;
  old_5 CONSTANT TEXT := $eyoucms_integrity_old_5$(projected.site_root || '/application/plugins/'::text)) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'::text$eyoucms_integrity_old_5$;
  new_5 CONSTANT TEXT := $eyoucms_integrity_new_5$(projected.site_root || '/application/plugins/'::text)) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)[. ]*$'::text$eyoucms_integrity_new_5$;
  old_6 CONSTANT TEXT := $eyoucms_integrity_old_6$(projected.site_root || '/data/runtime/'::text) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'::text$eyoucms_integrity_old_6$;
  new_6 CONSTANT TEXT := $eyoucms_integrity_new_6$(projected.site_root || '/data/runtime/'::text) AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)[. ]*$'::text$eyoucms_integrity_new_6$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2, old_3, old_4, old_5, old_6];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2, new_3, new_4, new_5, new_6];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_eyoucms_integrity_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='eyoucms_integrity event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='eyoucms_integrity event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='eyoucms_integrity event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_eyoucms_integrity_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_eyoucms_integrity_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_eyoucms_integrity_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='eyoucms_integrity event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- C12（0068，api_event_inventory_snapshot_evidence）：RPM EVR 的 version/release 可以 ~、^、
-- . 等开头（与 Agent/Center validRPMVersion 同口径），原“首字符必须字母数字”只适用于
-- Debian/Ubuntu。非 Debian/Ubuntu 生态改用 RPM EVR 正则（可选数字 epoch、各段至少一个字母
-- 数字、至多一个 release 连字符）；Debian/Ubuntu 逐字沿用原正则。detail 上限 1 MiB → 8 MiB，
-- 与 Center 单事件 8 MiB 对齐（10,000 个包的合法清册可超过 1 MiB）。
-- 同时给 projected 横向子查询加 OFFSET 0 以阻止其被上拉内联：否则逐包 EXISTS 内每次引用
-- projected.ecosystem 都会重新解 TOAST 整个事件 data，成本随包数平方增长（实测 2,500 包、
-- 0.97 MB 即 25.9 秒，逼近 API 30 秒语句期限；放宽到 8 MiB 后只会把 fields_ok=false 换成
-- 语句超时）。OFFSET 0 只改变求值策略，不改变任何列或判定。
DO $migration$
DECLARE
  old_1 CONSTANT TEXT := $inventory_snapshot_old_1$octet_length((e.data -> 'detail'::text)::text) <= 1048576 AND$inventory_snapshot_old_1$;
  new_1 CONSTANT TEXT := $inventory_snapshot_new_1$octet_length((e.data -> 'detail'::text)::text) <= 8388608 AND$inventory_snapshot_new_1$;
  old_2 CONSTANT TEXT := $inventory_snapshot_old_2$OR octet_length(item.value ->> 'version'::text) > 512 OR (item.value ->> 'version'::text) !~ '^[A-Za-z0-9][A-Za-z0-9._:+~^-]*$'::text OR$inventory_snapshot_old_2$;
  new_2 CONSTANT TEXT := $inventory_snapshot_new_2$OR octet_length(item.value ->> 'version'::text) > 512 OR
                        CASE
                            WHEN projected.ecosystem ~~ 'Debian:%'::text OR projected.ecosystem ~~ 'Ubuntu:%'::text THEN (item.value ->> 'version'::text) !~ '^[A-Za-z0-9][A-Za-z0-9._:+~^-]*$'::text
                            ELSE (item.value ->> 'version'::text) !~ '^([0-9]{1,20}:)?[A-Za-z0-9._+~^]*[A-Za-z0-9][A-Za-z0-9._+~^]*(-[A-Za-z0-9._+~^]*[A-Za-z0-9][A-Za-z0-9._+~^]*)?$'::text
                        END OR$inventory_snapshot_new_2$;
  old_3 CONSTANT TEXT := $inventory_snapshot_old_3$END AS component_values) projected$inventory_snapshot_old_3$;
  new_3 CONSTANT TEXT := $inventory_snapshot_new_3$END AS component_values
         OFFSET 0) projected$inventory_snapshot_new_3$;
  olds CONSTANT TEXT[] := ARRAY[old_1, old_2, old_3];
  news CONSTANT TEXT[] := ARRAY[new_1, new_2, new_3];
  current_definition TEXT;
  next_definition TEXT;
  barrier_kept BOOLEAN;
  applied INTEGER := 0;
  i INTEGER;
BEGIN
  SELECT pg_get_viewdef('public.api_event_inventory_snapshot_evidence'::regclass, true)
    INTO current_definition;

  -- 每个片段只允许两种状态：旧片段恰一次且新片段未出现（待替换），或旧片段已消失且新片段
  -- 恰一次（已应用）。出现次数 = 删去全部出现后减少的长度 / 片段长度。
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN current_definition) = 0
       AND length(current_definition) - length(replace(current_definition, news[i], '')) = length(news[i]) THEN
      applied := applied + 1;
    ELSIF length(current_definition) - length(replace(current_definition, olds[i], '')) <> length(olds[i])
       OR position(news[i] IN current_definition) <> 0 THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='inventory_snapshot event evidence projection fragment was not found exactly once';
    END IF;
  END LOOP;
  IF applied = cardinality(olds) THEN
    RETURN;
  END IF;
  IF applied <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='inventory_snapshot event evidence projection is partially replaced';
  END IF;

  next_definition := current_definition;
  FOR i IN 1..cardinality(olds) LOOP
    next_definition := replace(next_definition, olds[i], news[i]);
  END LOOP;
  FOR i IN 1..cardinality(olds) LOOP
    IF position(olds[i] IN next_definition) <> 0
       OR length(next_definition) - length(replace(next_definition, news[i], '')) <> length(news[i]) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='inventory_snapshot event evidence projection replacement is ambiguous';
    END IF;
  END LOOP;
  EXECUTE 'CREATE OR REPLACE VIEW public.api_event_inventory_snapshot_evidence '
       || 'WITH (security_barrier=true) AS ' || next_definition;

  SELECT pg_get_viewdef('public.api_event_inventory_snapshot_evidence'::regclass, true)
    INTO current_definition;
  SELECT COALESCE('security_barrier=true'=ANY(c.reloptions), false)
    INTO barrier_kept
    FROM pg_class c
   WHERE c.oid='public.api_event_inventory_snapshot_evidence'::regclass;
  IF current_definition IS DISTINCT FROM next_definition OR barrier_kept IS NOT TRUE THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='inventory_snapshot event evidence projection replacement did not round-trip';
  END IF;
END;
$migration$;

-- 所有者与 ACL 不变：CREATE OR REPLACE 保留既有授权，这里只按 0052–0068/0094 原样重申
-- PUBLIC 撤销与 API 的 SELECT；主机响应候选 View 及其私有核心 View 的授权保持 0094/0098 状态。
REVOKE ALL ON api_event_ssh_evidence FROM PUBLIC;
GRANT SELECT ON api_event_ssh_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_fim_evidence FROM PUBLIC;
GRANT SELECT ON api_event_fim_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_honeypot_evidence FROM PUBLIC;
GRANT SELECT ON api_event_honeypot_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_webshell_evidence FROM PUBLIC;
GRANT SELECT ON api_event_webshell_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_persistence_evidence FROM PUBLIC;
GRANT SELECT ON api_event_persistence_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_ssh_residency_evidence FROM PUBLIC;
GRANT SELECT ON api_event_ssh_residency_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_security_baseline_evidence FROM PUBLIC;
GRANT SELECT ON api_event_security_baseline_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_privilege_surface_evidence FROM PUBLIC;
GRANT SELECT ON api_event_privilege_surface_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_wordpress_integrity_evidence FROM PUBLIC;
GRANT SELECT ON api_event_wordpress_integrity_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_eyoucms_integrity_evidence FROM PUBLIC;
GRANT SELECT ON api_event_eyoucms_integrity_evidence TO "sentineledr-api";
REVOKE ALL ON api_event_inventory_snapshot_evidence FROM PUBLIC;
GRANT SELECT ON api_event_inventory_snapshot_evidence TO "sentineledr-api";
