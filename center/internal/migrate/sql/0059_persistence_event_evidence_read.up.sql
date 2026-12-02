-- M4.310a: persist producer 专项读面只投影固定机制身份、纯文本文件位置与合成信号。
-- 命令/配置正文、message/detail/evidence/target、通用 JSON、trace 与 Agent 序号均不出 View。
CREATE VIEW api_event_persistence_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.category,
       projected.rule,
       projected.attack_type,
       projected.file_path,
       CASE WHEN expected.kind='account' THEN projected.account ELSE '' END AS account,
       CASE WHEN expected.kind IN ('cron','cron_script','systemd','boot','profile')
            THEN projected.line_number ELSE '' END AS line_number,
       CASE WHEN expected.kind IN ('cron','cron_script','systemd','boot','profile')
            THEN projected.detail_text ELSE '' END AS signal,
       CASE WHEN expected.kind='preload_count' THEN projected.library_count ELSE '' END AS library_count,
       (COALESCE(a.fields_ok,false)
        AND expected.rule IS NOT NULL
        AND a.title=expected.title AND a.severity=expected.severity AND a.score=expected.score
        AND projected.category=expected.category AND projected.attack_type=expected.attack_type
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=CASE WHEN expected.kind='account' THEN 2 ELSE 1 END
        AND jsonb_typeof(e.data->'entities'->'file')='string'
        AND projected.file_path LIKE '/%'
        AND projected.file_path !~ '[[:cntrl:]]'
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 8192
        AND projected.detail_field_count=CASE WHEN expected.kind='preload_count' THEN 7 ELSE 6 END
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'category')='string'
        AND jsonb_typeof(e.data->'detail'->'rule')='string'
        AND jsonb_typeof(e.data->'detail'->'target')='string'
        AND jsonb_typeof(e.data->'detail'->'detail')='string'
        AND octet_length(projected.detail_text) BETWEEN 1 AND 1024
        AND jsonb_typeof(e.data->'detail'->'evidence')='string'
        AND octet_length(projected.evidence_text) BETWEEN 1 AND 1024
        AND COALESCE(e.trace_key='persist:'||projected.target,false)
        AND CASE expected.kind
          WHEN 'account' THEN
            jsonb_typeof(e.data->'entities'->'user')='string'
            AND projected.account ~ '^[a-z_][a-z0-9_.-]{0,126}\$?$'
            AND projected.target='account:'||projected.account
            AND projected.line_number=''
            AND NOT (e.data->'detail' ? 'library_count')
            AND CASE expected.rule
              WHEN 'rogue_uid0' THEN projected.file_path='/etc/passwd'
                AND projected.detail_text='Account '||projected.account||' has UID 0 but is not root — a hidden root-privilege backdoor.'
                AND projected.evidence_text LIKE projected.account||': UID 0 (non-root), shell %'
              WHEN 'empty_password' THEN projected.file_path='/etc/shadow'
                AND projected.detail_text='Account '||projected.account||' has an empty password field — anyone can log in as it without credentials.'
                AND projected.evidence_text=projected.account||': <empty password field>'
              ELSE false END
          WHEN 'preload_count' THEN
            projected.file_path='/etc/ld.so.preload' AND projected.target=projected.file_path
            AND projected.detail_text='Libraries listed here are injected into every process — a common userland-rootkit persistence and hiding technique. Verify each entry is expected.'
            AND projected.evidence_text='loader preload entries present'
            AND jsonb_typeof(e.data->'detail'->'library_count')='number'
            AND CASE WHEN projected.library_count ~ '^[1-9][0-9]{0,15}$'
                 THEN projected.library_count::numeric BETWEEN 1 AND 9007199254740991
                      AND scale(projected.library_count::numeric)=0 ELSE false END
          WHEN 'preload_env' THEN
            projected.file_path='/etc/environment' AND projected.target=projected.file_path
            AND projected.detail_text='A system-wide LD_PRELOAD injects a library into every login session''s processes — a persistence/hooking technique.'
            AND projected.evidence_text='global LD_PRELOAD assignment present'
            AND NOT (e.data->'detail' ? 'library_count')
          ELSE
            projected.target=projected.file_path||'#L'||projected.line_number
            AND projected.line_number ~ '^[1-9][0-9]{0,6}$'
            AND projected.line_number::numeric BETWEEN 1 AND 1048577
            AND projected.detail_text IN (
              'reverse shell via /dev/tcp','netcat reverse shell (-e)',
              'mkfifo/netcat reverse shell','interactive shell redirected to a socket',
              'download piped into a shell','download executed via command substitution/eval',
              'base64-decoded body piped into a shell','inline scripting-language reverse shell')
            AND projected.evidence_text='matched command pattern: '||projected.detail_text
            AND NOT (e.data->'detail' ? 'library_count')
            AND CASE expected.kind
              WHEN 'cron' THEN projected.file_path='/etc/crontab'
                OR projected.file_path ~ '^/etc/cron\.d/[^/]+$'
                OR projected.file_path ~ '^/var/spool/cron/(crontabs/)?[^/]+$'
              WHEN 'cron_script' THEN projected.file_path ~ '^/etc/cron\.(hourly|daily|weekly|monthly)/[^/]+$'
              WHEN 'systemd' THEN projected.file_path ~ '^/etc/systemd/system/[^/]+\.(service|socket|timer)$'
                OR projected.file_path ~ '^/etc/systemd/system/[^/]+\.d/[^/]+\.conf$'
              WHEN 'boot' THEN projected.file_path IN ('/etc/rc.local','/etc/rc.d/rc.local')
              WHEN 'profile' THEN projected.file_path IN ('/etc/profile','/etc/bash.bashrc')
                OR projected.file_path ~ '^/etc/profile\.d/[^/]+\.sh$'
              ELSE false END
          END) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'detail'->'category')='string'
                         AND octet_length(e.data->'detail'->>'category') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'category' ELSE '' END AS category,
              CASE WHEN jsonb_typeof(e.data->'detail'->'rule')='string'
                         AND octet_length(e.data->'detail'->>'rule') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'rule' ELSE '' END AS rule,
              CASE WHEN jsonb_typeof(e.data->'detail'->'target')='string'
                         AND octet_length(e.data->'detail'->>'target') BETWEEN 1 AND 4224
                    THEN e.data->'detail'->>'target' ELSE '' END AS target,
              CASE WHEN jsonb_typeof(e.data->'detail'->'detail')='string'
                    THEN e.data->'detail'->>'detail' ELSE '' END AS detail_text,
              CASE WHEN jsonb_typeof(e.data->'detail'->'evidence')='string'
                    THEN e.data->'detail'->>'evidence' ELSE '' END AS evidence_text,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS file_path,
              CASE WHEN jsonb_typeof(e.data->'entities'->'user')='string'
                         AND octet_length(e.data->'entities'->>'user') BETWEEN 1 AND 128
                    THEN e.data->'entities'->>'user' ELSE '' END AS account,
              CASE WHEN jsonb_typeof(e.data->'detail'->'target')='string'
                    THEN COALESCE(substring(e.data->'detail'->>'target' FROM '#L([1-9][0-9]{0,6})$'),'')
                    ELSE '' END AS line_number,
              CASE WHEN jsonb_typeof(e.data->'detail'->'library_count')='number'
                    THEN e.data->'detail'->>'library_count' ELSE '' END AS library_count,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('rogue_uid0','account','rogue_account','critical',92,'Root-equivalent account (UID 0)','account'),
       ('empty_password','account','empty_password_account','critical',92,'Account with empty password','account'),
       ('ld_so_preload','preload','ld_preload','high',75,'Global loader preload hook set (/etc/ld.so.preload)','preload_count'),
       ('ld_preload_env','preload','ld_preload','high',75,'LD_PRELOAD forced globally via /etc/environment','preload_env'),
       ('cron_command','schedule','cron_persistence','critical',92,'Scheduled cron job runs a malicious command','cron'),
       ('cron_script_command','schedule','cron_persistence','critical',92,'Scheduled cron.* script runs a malicious command','cron_script'),
       ('systemd_exec','schedule','systemd_persistence','critical',92,'systemd unit Exec directive runs a malicious command','systemd'),
       ('rc_local_command','startup','boot_persistence','high',75,'Boot script (rc.local) runs a suspicious command','boot'),
       ('shell_init_command','startup','profile_persistence','high',75,'Login shell init runs a suspicious command','profile')
       ) expected(rule,category,attack_type,severity,score,title,kind)
       ON expected.rule=projected.rule
 WHERE e.type='integrity' AND expected.rule IS NOT NULL;

REVOKE ALL ON api_event_persistence_evidence FROM PUBLIC;
GRANT SELECT ON api_event_persistence_evidence TO "sentineledr-api";
