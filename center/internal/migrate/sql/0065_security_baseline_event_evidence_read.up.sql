-- M4.316a: vulnscan findings expose fixed baseline identity and safe path/mode metadata only.
-- Configuration bytes, directive values, credentials, password hashes and generic event JSON remain sealed.
CREATE VIEW api_event_security_baseline_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       expected.category,
       expected.rule,
       'misconfig'::text AS attack_type,
       expected.service,
       projected.target_path,
       CASE WHEN expected.category='perms' THEN projected.mode ELSE '' END AS mode,
       (COALESCE(a.fields_ok,false)
        AND expected.title IS NOT NULL
        AND a.severity=expected.severity AND a.score=expected.score
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=1
        AND jsonb_typeof(e.data->'entities'->'file')='string'
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 16384
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'category')='string'
        AND jsonb_typeof(e.data->'detail'->'rule')='string'
        AND jsonb_typeof(e.data->'detail'->'target')='string'
        AND jsonb_typeof(e.data->'detail'->'detail')='string'
        AND jsonb_typeof(e.data->'detail'->'evidence')='string'
        AND projected.attack_type='misconfig'
        AND projected.category=expected.category
        AND projected.rule=expected.rule
        AND projected.target=projected.target_path
        AND octet_length(e.data->'detail'->>'detail') BETWEEN 1 AND 4096
        AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
        AND projected.detail_field_count=6 + CASE WHEN expected.category='perms' THEN 1 ELSE 0 END
        AND projected.target_path LIKE '/%'
        AND projected.target_path !~ '[[:cntrl:]]'
        AND projected.target_path !~ '(^|/)\.{1,2}(/|$)'
        AND projected.target_path NOT LIKE '%//%'
        AND COALESCE(e.trace_key='vuln:'||projected.target_path,false)
        AND CASE expected.service
          WHEN 'sshd' THEN projected.target_path='/etc/ssh/sshd_config'
          WHEN 'redis' THEN projected.target_path IN ('/etc/redis/redis.conf','/etc/redis.conf')
          WHEN 'mysql' THEN projected.target_path IN ('/etc/mysql/my.cnf','/etc/my.cnf','/etc/mysql/mysql.conf.d/mysqld.cnf')
          WHEN 'filesystem' THEN
            jsonb_typeof(e.data->'detail'->'mode')='string'
            AND projected.mode ~ '^0[0-7]{3}$'
            AND CASE expected.rule
              WHEN 'shadow_world_accessible' THEN
                projected.target_path IN ('/etc/shadow','/etc/gshadow','/etc/shadow-','/etc/gshadow-')
                AND right(projected.mode,1) IN ('2','3','4','5','6','7')
              WHEN 'passwd_world_writable' THEN
                projected.target_path IN ('/etc/passwd','/etc/group')
                AND right(projected.mode,1) IN ('2','3','6','7')
              WHEN 'sudoers_world_accessible' THEN
                (projected.target_path='/etc/sudoers'
                 OR (left(projected.target_path,15)='/etc/sudoers.d/'
                     AND length(projected.target_path)>15
                     AND position('/' in substring(projected.target_path from 16))=0
                     AND substring(projected.target_path from 16) ~ '^[A-Za-z0-9._+-]{1,255}$'))
                AND right(projected.mode,1) IN ('2','3','4','5','6','7')
              WHEN 'crontab_world_writable' THEN
                (projected.target_path='/etc/crontab'
                 OR (left(projected.target_path,12)='/etc/cron.d/'
                     AND length(projected.target_path)>12
                     AND position('/' in substring(projected.target_path from 13))=0
                     AND substring(projected.target_path from 13) ~ '^[A-Za-z0-9._+-]{1,255}$'))
                AND right(projected.mode,1) IN ('2','3','6','7')
              WHEN 'ssh_host_key_exposed' THEN
                left(projected.target_path,18)='/etc/ssh/ssh_host_'
                AND right(projected.target_path,4)='_key'
                AND length(projected.target_path)>22
                AND substring(projected.target_path from 10) ~ '^[A-Za-z0-9._+-]{1,255}$'
                AND (right(projected.mode,1) IN ('2','3','4','5','6','7')
                     OR substring(projected.mode from 3 for 1) IN ('2','3','6','7'))
              WHEN 'authorized_keys_world_writable' THEN
                (projected.target_path='/root/.ssh/authorized_keys'
                 OR (left(projected.target_path,6)='/home/'
                     AND right(projected.target_path,21)='/.ssh/authorized_keys'
                     AND length(projected.target_path)>27
                     AND substring(projected.target_path from 7 for length(projected.target_path)-27) ~ '^[A-Za-z0-9._+-]{1,255}$'))
                AND right(projected.mode,1) IN ('2','3','6','7')
              ELSE false END
          ELSE false END
        AND (expected.category='perms' OR NOT (e.data->'detail' ? 'mode'))
       ) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'detail'->'category')='string'
                         AND octet_length(e.data->'detail'->>'category') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'category' ELSE '' END AS category,
              CASE WHEN jsonb_typeof(e.data->'detail'->'rule')='string'
                         AND octet_length(e.data->'detail'->>'rule') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'rule' ELSE '' END AS rule,
              CASE WHEN jsonb_typeof(e.data->'detail'->'target')='string'
                         AND octet_length(e.data->'detail'->>'target') BETWEEN 1 AND 4096
                    THEN e.data->'detail'->>'target' ELSE '' END AS target,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS target_path,
              CASE WHEN jsonb_typeof(e.data->'detail'->'mode')='string'
                         AND octet_length(e.data->'detail'->>'mode') BETWEEN 1 AND 4
                    THEN e.data->'detail'->>'mode' ELSE '' END AS mode,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('SSH permits direct root login','ssh','sshd_permit_root_login','sshd','high',75),
       ('SSH permits empty passwords','ssh','sshd_permit_empty_passwords','sshd','critical',92),
       ('SSH password authentication enabled','ssh','sshd_password_auth','sshd','medium',50),
       ('Legacy SSH protocol v1 enabled','ssh','sshd_protocol_1','sshd','high',75),
       ('SSH GatewayPorts enabled','ssh','sshd_gateway_ports','sshd','medium',50),
       ('SSH X11 forwarding enabled','ssh','sshd_x11_forwarding','sshd','low',20),
       ('SSH PermitUserEnvironment enabled','ssh','sshd_permit_user_environment','sshd','low',20),
       ('SSH MaxAuthTries is high','ssh','sshd_max_auth_tries','sshd','low',20),
       ('Redis has no authentication and is network-exposed','datastore','redis_no_auth_exposed','redis','critical',92),
       ('Redis has no authentication (loopback only)','datastore','redis_no_auth_local','redis','medium',50),
       ('Redis protected-mode is disabled','datastore','redis_protected_mode_off','redis','high',75),
       ('Redis password is a well-known weak value','datastore','redis_weak_password','redis','high',75),
       ('MySQL authentication is disabled (skip-grant-tables)','datastore','mysql_skip_grant_tables','mysql','critical',92),
       ('MySQL is bound to all interfaces','datastore','mysql_bind_all','mysql','medium',50),
       ('MySQL local-infile is enabled','datastore','mysql_local_infile','mysql','medium',50),
       ('World-accessible /etc/shadow','perms','shadow_world_accessible','filesystem','critical',92),
       ('World-accessible /etc/gshadow','perms','shadow_world_accessible','filesystem','critical',92),
       ('World-accessible /etc/shadow-','perms','shadow_world_accessible','filesystem','critical',92),
       ('World-accessible /etc/gshadow-','perms','shadow_world_accessible','filesystem','critical',92),
       ('World-writable /etc/passwd','perms','passwd_world_writable','filesystem','critical',92),
       ('World-writable /etc/group','perms','passwd_world_writable','filesystem','critical',92),
       ('World-accessible /etc/sudoers','perms','sudoers_world_accessible','filesystem','high',75),
       ('World-accessible sudoers drop-in','perms','sudoers_world_accessible','filesystem','high',75),
       ('World-writable /etc/crontab','perms','crontab_world_writable','filesystem','high',75),
       ('World-writable cron drop-in','perms','crontab_world_writable','filesystem','high',75),
       ('Over-permissive SSH host key','perms','ssh_host_key_exposed','filesystem','high',75),
       ('World-writable authorized_keys','perms','authorized_keys_world_writable','filesystem','high',75)
       ) expected(title,category,rule,service,severity,score)
       ON expected.title=a.title
 WHERE e.type='vuln' AND expected.title IS NOT NULL;

REVOKE ALL ON api_event_security_baseline_evidence FROM PUBLIC;
GRANT SELECT ON api_event_security_baseline_evidence TO "sentineledr-api";
