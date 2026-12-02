-- M4.305a: 网络专项证据只开放当前 collector 五条规则的结构化轮询快照。
-- 不投影 packet/PCAP、message、通用 entities/detail、trace_key、agent_seq、
-- recording_v1、socket inode 或原始 Detection.Evidence。监听占位远端也不返回。
CREATE VIEW api_event_network_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       expected.kind,
       projected.rule_id,
       projected.attack_type,
       projected.protocol,
       projected.local_ip,
       projected.local_port,
       CASE WHEN expected.kind='outbound_connection' THEN projected.remote_ip ELSE '' END AS remote_ip,
       CASE WHEN expected.kind='outbound_connection' THEN projected.remote_port ELSE '' END AS remote_port,
       projected.connection_state,
       projected.uid,
       projected.pid,
       projected.process_name,
       projected.executable_path,
       (COALESCE(a.fields_ok,false)
        AND expected.rule_id IS NOT NULL
        AND projected.attack_type=expected.attack_type
        AND a.title=expected.title
        AND a.severity=expected.severity
        AND a.score=expected.score
        AND projected.protocol IN ('tcp','tcp6')
        AND jsonb_typeof(e.data->'entities')='object'
        AND jsonb_typeof(e.data->'detail')='object'
        AND jsonb_typeof(e.data->'entities'->'user')='string'
        AND e.data->'entities'->>'user'=projected.uid
        AND jsonb_typeof(e.data->'detail'->'rule')='string'
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'proto')='string'
        AND jsonb_typeof(e.data->'detail'->'local_ip')='string'
        AND octet_length(e.data->'detail'->>'local_ip') BETWEEN 2 AND 45
        AND jsonb_typeof(e.data->'detail'->'local_port')='number'
        AND octet_length(e.data->'detail'->>'local_port') BETWEEN 1 AND 5
        AND jsonb_typeof(e.data->'detail'->'remote_ip')='string'
        AND octet_length(e.data->'detail'->>'remote_ip') BETWEEN 2 AND 45
        AND jsonb_typeof(e.data->'detail'->'remote_port')='number'
        AND octet_length(e.data->'detail'->>'remote_port') BETWEEN 1 AND 5
        AND jsonb_typeof(e.data->'detail'->'uid')='number'
        AND octet_length(e.data->'detail'->>'uid') BETWEEN 1 AND 10
        AND jsonb_typeof(e.data->'detail'->'state')='string'
        AND octet_length(e.data->'detail'->>'state') BETWEEN 4 AND 11
        AND jsonb_typeof(e.data->'detail'->'evidence')='string'
        AND e.data->'detail'->>'evidence'=expected.evidence
        AND (NOT (e.data->'detail' ? 'pid')
             OR (jsonb_typeof(e.data->'detail'->'pid')='number'
                 AND octet_length(e.data->'detail'->>'pid') BETWEEN 1 AND 10))
        AND (NOT (e.data->'detail' ? 'comm')
             OR (jsonb_typeof(e.data->'detail'->'comm')='string'
                 AND octet_length(e.data->'detail'->>'comm') BETWEEN 1 AND 256))
        AND (NOT (e.data->'detail' ? 'exe')
             OR (jsonb_typeof(e.data->'detail'->'exe')='string'
                 AND octet_length(e.data->'detail'->>'exe') BETWEEN 1 AND 4096))
        AND ((projected.pid=''
              AND projected.process_name=''
              AND projected.executable_path=''
              AND NOT (e.data->'entities' ? 'pid')
              AND NOT (e.data->'entities' ? 'process')
              AND NOT (e.data->'entities' ? 'file'))
             OR
             (projected.pid<>''
              AND jsonb_typeof(e.data->'entities'->'pid')='string'
              AND e.data->'entities'->>'pid'=projected.pid
              AND ((projected.process_name=''
                    AND NOT (e.data->'entities' ? 'process'))
                   OR
                   (projected.process_name<>''
                    AND jsonb_typeof(e.data->'entities'->'process')='string'
                    AND e.data->'entities'->>'process'=projected.process_name))
              AND ((projected.executable_path=''
                    AND NOT (e.data->'entities' ? 'file'))
                   OR
                   (projected.executable_path<>''
                    AND jsonb_typeof(e.data->'entities'->'file')='string'
                    AND e.data->'entities'->>'file'=projected.executable_path))))
        AND (expected.rule_id NOT IN ('reverse_shell_conn','webserver_outbound','backdoor_listener')
             OR (projected.pid<>'' AND projected.process_name<>''))
        AND ((expected.kind='outbound_connection'
              AND jsonb_typeof(e.data->'entities'->'ip')='string'
              AND e.data->'entities'->>'ip'=projected.remote_ip
              AND ((expected.rule_id IN ('c2_port','miner_pool')
                    AND projected.connection_state IN ('ESTABLISHED','SYN_SENT'))
                   OR
                   (expected.rule_id IN ('reverse_shell_conn','webserver_outbound')
                    AND projected.connection_state='ESTABLISHED')))
             OR
             (expected.kind='listening_socket'
              AND projected.connection_state='LISTEN'
              AND projected.remote_ip IN ('0.0.0.0','::')
              AND projected.remote_port='0'
              AND NOT (e.data->'entities' ? 'ip')))
        AND COALESCE(e.trace_key=CASE
              WHEN projected.executable_path<>'' THEN projected.executable_path
              ELSE 'conn:' || projected.remote_ip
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
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'proto')='string'
                         AND octet_length(e.data->'detail'->>'proto') BETWEEN 3 AND 4
                    THEN e.data->'detail'->>'proto' ELSE '' END AS protocol,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'local_ip')='string'
                         AND octet_length(e.data->'detail'->>'local_ip') BETWEEN 2 AND 45
                    THEN e.data->'detail'->>'local_ip' ELSE '' END AS local_ip,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'local_port')='number'
                         AND octet_length(e.data->'detail'->>'local_port') BETWEEN 1 AND 5
                    THEN e.data->'detail'->>'local_port' ELSE '' END AS local_port,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'remote_ip')='string'
                         AND octet_length(e.data->'detail'->>'remote_ip') BETWEEN 2 AND 45
                    THEN e.data->'detail'->>'remote_ip' ELSE '' END AS remote_ip,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'remote_port')='number'
                         AND octet_length(e.data->'detail'->>'remote_port') BETWEEN 1 AND 5
                    THEN e.data->'detail'->>'remote_port' ELSE '' END AS remote_port,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'state')='string'
                         AND octet_length(e.data->'detail'->>'state') BETWEEN 4 AND 11
                    THEN e.data->'detail'->>'state' ELSE '' END AS connection_state,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND jsonb_typeof(e.data->'detail'->'uid')='number'
                         AND octet_length(e.data->'detail'->>'uid') BETWEEN 1 AND 10
                    THEN e.data->'detail'->>'uid' ELSE '' END AS uid,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND NOT (e.data->'detail' ? 'pid') THEN ''
                   WHEN jsonb_typeof(e.data->'detail'->'pid')='number'
                         AND octet_length(e.data->'detail'->>'pid') BETWEEN 1 AND 10
                    THEN e.data->'detail'->>'pid' ELSE '' END AS pid,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND NOT (e.data->'detail' ? 'comm') THEN ''
                   WHEN jsonb_typeof(e.data->'detail'->'comm')='string'
                         AND octet_length(e.data->'detail'->>'comm') BETWEEN 1 AND 256
                    THEN e.data->'detail'->>'comm' ELSE '' END AS process_name,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                         AND NOT (e.data->'detail' ? 'exe') THEN ''
                   WHEN jsonb_typeof(e.data->'detail'->'exe')='string'
                         AND octet_length(e.data->'detail'->>'exe') BETWEEN 1 AND 4096
                    THEN e.data->'detail'->>'exe' ELSE '' END AS executable_path
       ) projected
  LEFT JOIN LATERAL (
       VALUES
         ('c2_port','outbound_connection','c2','Suspicious outbound C2 connection','high',88,'outbound connection to known C2 port'),
         ('miner_pool','outbound_connection','cryptominer','Cryptomining pool connection','critical',90,'outbound connection to known mining-pool port'),
         ('reverse_shell_conn','outbound_connection','reverse_shell','Reverse shell network connection','high',85,'shell/interpreter has an established outbound socket'),
         ('webserver_outbound','outbound_connection','web_rce','Web server made a suspicious outbound connection','high',80,'web server outbound socket uses an unusual port'),
         ('backdoor_listener','listening_socket','backdoor','Suspicious listening port (possible backdoor)','high',78,'shell-like process owns a listening socket')
       ) expected(rule_id,kind,attack_type,title,severity,score,evidence)
    ON expected.rule_id=projected.rule_id
 WHERE e.type='network';

REVOKE ALL ON api_event_network_evidence FROM PUBLIC;
GRANT SELECT ON api_event_network_evidence TO "sentineledr-api";
