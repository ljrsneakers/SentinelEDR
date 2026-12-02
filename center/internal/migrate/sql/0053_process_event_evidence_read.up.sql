-- M4.304a: 进程专项证据只开放当前 collector 的结构化快照白名单。
-- 不投影 cmdline/argv、环境、message、通用 entities/detail、trace_key、
-- agent_seq、recording_v1 或原始 Detection.Evidence。
CREATE VIEW api_event_process_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.rule_id,
       projected.attack_type,
       projected.process_name,
       projected.pid,
       projected.ppid,
       projected.parent_process_name,
       projected.uid,
       projected.executable_path,
       projected.process_state,
       projected.has_cmdline,
       projected.executable_deleted,
       projected.rss_kb,
       (COALESCE(a.fields_ok,false)
        AND expected.rule_id IS NOT NULL
        AND projected.attack_type=expected.attack_type
        AND a.title=expected.title
        AND a.severity=expected.severity
        AND a.score=expected.score
        AND jsonb_typeof(e.data->'entities')='object'
        AND jsonb_typeof(e.data->'detail')='object'
        AND jsonb_typeof(e.data->'entities'->'process')='string'
        AND octet_length(e.data->'entities'->>'process') <= 256
        AND jsonb_typeof(e.data->'entities'->'pid')='string'
        AND e.data->'entities'->>'pid'=projected.pid
        AND jsonb_typeof(e.data->'entities'->'ppid')='string'
        AND e.data->'entities'->>'ppid'=projected.ppid
        AND jsonb_typeof(e.data->'entities'->'user')='string'
        AND e.data->'entities'->>'user'=projected.uid
        AND jsonb_typeof(e.data->'detail'->'rule')='string'
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'pid')='number'
        AND octet_length(e.data->'detail'->>'pid') BETWEEN 1 AND 10
        AND jsonb_typeof(e.data->'detail'->'ppid')='number'
        AND octet_length(e.data->'detail'->>'ppid') BETWEEN 1 AND 10
        AND jsonb_typeof(e.data->'detail'->'ppid_comm')='string'
        AND octet_length(e.data->'detail'->>'ppid_comm') <= 256
        AND jsonb_typeof(e.data->'detail'->'uid')='number'
        AND octet_length(e.data->'detail'->>'uid') BETWEEN 1 AND 10
        AND jsonb_typeof(e.data->'detail'->'exe')='string'
        AND octet_length(e.data->'detail'->>'exe') <= 4096
        AND jsonb_typeof(e.data->'detail'->'state')='string'
        AND octet_length(e.data->'detail'->>'state')=1
        AND jsonb_typeof(e.data->'detail'->'has_cmdline')='boolean'
        AND jsonb_typeof(e.data->'detail'->'evidence')='string'
        AND e.data->'detail'->>'evidence'=expected.evidence
        AND (NOT (e.data->'detail' ? 'exe_deleted')
             OR (jsonb_typeof(e.data->'detail'->'exe_deleted')='boolean'
                 AND e.data->'detail'->>'exe_deleted'='true'))
        AND (NOT (e.data->'detail' ? 'rss_kb')
             OR (jsonb_typeof(e.data->'detail'->'rss_kb')='number'
                 AND octet_length(e.data->'detail'->>'rss_kb') BETWEEN 1 AND 19))
        AND ((projected.executable_path=''
              AND NOT (e.data->'entities' ? 'file'))
             OR
             (projected.executable_path<>''
              AND jsonb_typeof(e.data->'entities'->'file')='string'
              AND e.data->'entities'->>'file'=projected.executable_path))
        AND COALESCE(e.trace_key=CASE
              WHEN projected.executable_path<>'' AND projected.executable_deleted='false'
                THEN projected.executable_path
              ELSE 'proc:' || projected.pid
            END,false)) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'rule')='string'
                         AND octet_length(e.data->'detail'->>'rule') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'rule' ELSE '' END AS rule_id,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                         AND jsonb_typeof(e.data->'entities'->'process')='string'
                         AND octet_length(e.data->'entities'->>'process') <= 256
                    THEN e.data->'entities'->>'process' ELSE '' END AS process_name,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'pid')='number'
                         AND octet_length(e.data->'detail'->>'pid') BETWEEN 1 AND 10
                    THEN e.data->'detail'->>'pid' ELSE '' END AS pid,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'ppid')='number'
                         AND octet_length(e.data->'detail'->>'ppid') BETWEEN 1 AND 10
                    THEN e.data->'detail'->>'ppid' ELSE '' END AS ppid,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'ppid_comm')='string'
                         AND octet_length(e.data->'detail'->>'ppid_comm') <= 256
                    THEN e.data->'detail'->>'ppid_comm' ELSE '' END AS parent_process_name,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'uid')='number'
                         AND octet_length(e.data->'detail'->>'uid') BETWEEN 1 AND 10
                    THEN e.data->'detail'->>'uid' ELSE '' END AS uid,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'exe')='string'
                         AND octet_length(e.data->'detail'->>'exe') <= 4096
                    THEN e.data->'detail'->>'exe' ELSE '' END AS executable_path,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'state')='string'
                         AND octet_length(e.data->'detail'->>'state')=1
                    THEN e.data->'detail'->>'state' ELSE '' END AS process_state,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'has_cmdline')='boolean'
                    THEN e.data->'detail'->>'has_cmdline' ELSE '' END AS has_cmdline,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND NOT (e.data->'detail' ? 'exe_deleted')
                    THEN 'false'
                   WHEN jsonb_typeof(e.data->'detail'->'exe_deleted')='boolean'
                    THEN e.data->'detail'->>'exe_deleted'
                   ELSE '' END AS executable_deleted,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND NOT (e.data->'detail' ? 'rss_kb')
                    THEN ''
                   WHEN jsonb_typeof(e.data->'detail'->'rss_kb')='number'
                         AND octet_length(e.data->'detail'->>'rss_kb') BETWEEN 1 AND 19
                    THEN e.data->'detail'->>'rss_kb'
                   ELSE '' END AS rss_kb
       ) projected
  LEFT JOIN LATERAL (
       VALUES
         ('reverse_shell','reverse_shell','Reverse shell detected','critical',95,'reverse-shell command pattern matched'),
         ('miner','cryptominer','Cryptominer process detected','critical',92,'cryptominer signature matched'),
         ('webserver_spawns_shell','web_rce','Web server spawned a shell','high',85,'web-server parent and shell-like child matched'),
         ('masquerade','masquerade','Process masquerading as a kernel thread','high',80,'kernel-thread masquerade pattern matched'),
         ('suspicious_download','suspicious_download','Suspicious download-and-execute','high',72,'download-and-execute command pattern matched'),
         ('tmp_exec','tmp_exec','Process running from a temporary directory','high',70,'executable path is under a temporary directory'),
         ('deleted_binary','fileless','Process running from a deleted binary','medium',68,'executable image is deleted')
       ) expected(rule_id,attack_type,title,severity,score,evidence)
    ON expected.rule_id=projected.rule_id
 WHERE e.type='process';

REVOKE ALL ON api_event_process_evidence FROM PUBLIC;
GRANT SELECT ON api_event_process_evidence TO "sentineledr-api";
