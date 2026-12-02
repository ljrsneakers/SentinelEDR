-- M4.311a: sshkeys producer 专项读面只投影固定 SSH key/PAM 驻留元数据。
-- authorized_keys/PAM 正文、key blob、注释、forced-command、模块参数与通用 JSON 均不出 View。
CREATE VIEW api_event_ssh_residency_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.category,
       projected.rule,
       projected.attack_type,
       projected.technique,
       projected.file_path,
       CASE WHEN expected.category='sshkey' AND projected.account ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}\$?$'
            THEN projected.account ELSE '' END AS account,
       CASE WHEN expected.kind='system_account' THEN projected.uid ELSE '' END AS uid,
       CASE WHEN expected.kind='system_account' THEN projected.key_count ELSE '' END AS key_count,
       CASE WHEN expected.kind='auth_mode' AND projected.mode ~ '^[0-7]{4}$' THEN projected.mode ELSE '' END AS mode,
       CASE WHEN expected.kind='auth_key' AND projected.key_type IN ('ssh-rsa','ssh-dss','ssh-ed25519',
              'ssh-rsa-cert-v01@openssh.com','ssh-ed25519-cert-v01@openssh.com','ecdsa-sha2-nistp256',
              'ecdsa-sha2-nistp384','ecdsa-sha2-nistp521','sk-ssh-ed25519@openssh.com',
              'sk-ecdsa-sha2-nistp256@openssh.com','ecdsa-sha2-unknown','sk-ssh-unknown',
              'sk-ecdsa-unknown','unknown') THEN projected.key_type ELSE '' END AS key_type,
       CASE WHEN expected.kind='auth_key' AND projected.fingerprint ~ '^SHA256:[A-Za-z0-9+/]{43}$'
            THEN projected.fingerprint ELSE '' END AS fingerprint,
       CASE WHEN expected.kind='pam' AND projected.service ~ '^[A-Za-z0-9_.@-]{1,128}$'
            AND projected.service NOT IN ('.','..') THEN projected.service ELSE '' END AS service,
       CASE WHEN expected.kind='pam' AND projected.directive_fingerprint ~ '^[0-9a-f]{64}$'
            THEN projected.directive_fingerprint ELSE '' END AS directive_fingerprint,
       (COALESCE(a.fields_ok,false)
        AND expected.rule IS NOT NULL
        AND a.title=expected.title AND a.severity=expected.severity AND a.score=expected.score
        AND projected.category=expected.category AND projected.attack_type=expected.attack_type
        AND projected.technique=expected.technique
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=2
        AND jsonb_typeof(e.data->'entities'->'file')='string'
        AND projected.file_path LIKE '/%'
        AND projected.file_path !~ '[[:cntrl:]]'
        AND projected.file_path !~ '(^|/)\.{1,2}(/|$)'
        AND projected.file_path NOT LIKE '%//%'
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 8192
        AND projected.detail_field_count=CASE expected.kind WHEN 'auth_mode' THEN 8 ELSE 9 END
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'category')='string'
        AND jsonb_typeof(e.data->'detail'->'rule')='string'
        AND jsonb_typeof(e.data->'detail'->'target')='string'
        AND jsonb_typeof(e.data->'detail'->'detail')='string'
        AND octet_length(projected.detail_text) BETWEEN 1 AND 1024
        AND jsonb_typeof(e.data->'detail'->'evidence')='string'
        AND octet_length(projected.evidence_text) BETWEEN 1 AND 1024
        AND jsonb_typeof(e.data->'detail'->'technique')='string'
        AND COALESCE(e.trace_key='sshkeys:'||projected.target,false)
        AND CASE expected.kind
          WHEN 'system_account' THEN
            jsonb_typeof(e.data->'entities'->'user')='string'
            AND projected.account ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}\$?$'
            AND projected.target=projected.file_path
            AND jsonb_typeof(e.data->'detail'->'uid')='number'
            AND projected.uid ~ '^(0|[1-9][0-9]{0,2})$'
            AND projected.uid::numeric BETWEEN 0 AND 999 AND scale(projected.uid::numeric)=0
            AND jsonb_typeof(e.data->'detail'->'key_count')='number'
            AND projected.key_count ~ '^[1-9][0-9]{0,5}$'
            AND projected.key_count::numeric BETWEEN 1 AND 200000 AND scale(projected.key_count::numeric)=0
            AND projected.detail_text='System account '||projected.account||' (uid '||projected.uid||') carries '||projected.key_count||' SSH key(s) despite having no interactive login'
            AND projected.evidence_text ~ '^([A-Za-z0-9._@-]{1,64} SHA256:[A-Za-z0-9+/]{43})(; [A-Za-z0-9._@-]{1,64} SHA256:[A-Za-z0-9+/]{43}){0,2}(; …)?$'
          WHEN 'auth_mode' THEN
            jsonb_typeof(e.data->'entities'->'user')='string'
            AND projected.account ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}\$?$'
            AND projected.target=projected.file_path
            AND jsonb_typeof(e.data->'detail'->'mode')='string'
            AND projected.mode ~ '^[0-7]{4}$'
            AND (substring(projected.mode,3,1) IN ('2','3','6','7') OR substring(projected.mode,4,1) IN ('2','3','6','7'))
            AND projected.evidence_text='mode '||projected.mode
            AND CASE expected.rule
              WHEN 'ssh_authkeys_writable' THEN
                projected.detail_text='authorized_keys for '||projected.account||' is writable by group/other; an attacker can append a key for persistence'
              WHEN 'ssh_sshdir_writable' THEN
                projected.detail_text='The .ssh directory for '||projected.account||' is writable by group/other; an attacker can plant or replace authorized_keys'
              ELSE false END
          WHEN 'auth_key' THEN
            jsonb_typeof(e.data->'entities'->'user')='string'
            AND projected.account ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}\$?$'
            AND jsonb_typeof(e.data->'detail'->'key_type')='string'
            AND projected.key_type IN ('ssh-rsa','ssh-dss','ssh-ed25519','ssh-rsa-cert-v01@openssh.com',
              'ssh-ed25519-cert-v01@openssh.com','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521',
              'sk-ssh-ed25519@openssh.com','sk-ecdsa-sha2-nistp256@openssh.com','ecdsa-sha2-unknown',
              'sk-ssh-unknown','sk-ecdsa-unknown','unknown')
            AND jsonb_typeof(e.data->'detail'->'fingerprint')='string'
            AND projected.fingerprint ~ '^SHA256:[A-Za-z0-9+/]{43}$'
            AND projected.target=projected.file_path||'#'||projected.fingerprint
            AND CASE expected.rule
              WHEN 'ssh_forced_command_shell' THEN
                projected.detail_text='A forced command for '||projected.account||' launches a shell/interpreter; inspect the local authorized_keys entry'
                AND projected.evidence_text=projected.key_type||' '||projected.fingerprint||' forced command classified as shell/interpreter'
              WHEN 'ssh_root_key_unrestricted' THEN
                projected.detail_text='root carries an SSH key with no from=/command=/restrict option — an unconstrained remote root login'
                AND projected.evidence_text=projected.key_type||' '||projected.fingerprint
              ELSE false END
          WHEN 'pam' THEN
            jsonb_typeof(e.data->'entities'->'module')='string'
            AND projected.module_class=expected.module_class
            AND jsonb_typeof(e.data->'detail'->'service')='string'
            AND projected.service ~ '^[A-Za-z0-9_.@-]{1,128}$'
            AND projected.service NOT IN ('.','..')
            AND projected.file_path='/etc/pam.d/'||projected.service
            AND jsonb_typeof(e.data->'detail'->'directive_fingerprint')='string'
            AND projected.directive_fingerprint ~ '^[0-9a-f]{64}$'
            AND projected.target=projected.file_path||'#'||expected.target_tag||':'||projected.directive_fingerprint
            AND CASE expected.rule
              WHEN 'pam_exec_module' THEN
                projected.detail_text='PAM service '||projected.service||' invokes an external program via pam_exec; inspect the local PAM configuration'
                AND projected.evidence_text IN ('pam_exec module configured','pam_exec module with arguments configured')
              WHEN 'pam_module_untrusted_path' THEN
                projected.detail_text ~ '^PAM service [A-Za-z0-9_.@-]{1,128} loads a module from (an untrusted location \(/(tmp|var/tmp|dev/shm|run/shm|home|root)/\)|a group/world-writable (path|directory) \([0-7]{4}\))$'
                AND projected.detail_text LIKE 'PAM service '||projected.service||' loads a module from %'
                AND projected.evidence_text='untrusted PAM module reference'
              WHEN 'pam_unknown_module' THEN
                projected.detail_text='PAM service '||projected.service||' references a non-standard module; inspect the local PAM configuration'
                AND projected.evidence_text='non-standard PAM module reference'
              ELSE false END
          ELSE false END) AS fields_ok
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
              CASE WHEN jsonb_typeof(e.data->'detail'->'technique')='string'
                         AND octet_length(e.data->'detail'->>'technique') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'technique' ELSE '' END AS technique,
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
              CASE WHEN jsonb_typeof(e.data->'entities'->'module')='string'
                         AND octet_length(e.data->'entities'->>'module') BETWEEN 1 AND 32
                    THEN e.data->'entities'->>'module' ELSE '' END AS module_class,
              CASE WHEN jsonb_typeof(e.data->'detail'->'uid')='number' THEN e.data->'detail'->>'uid' ELSE '' END AS uid,
              CASE WHEN jsonb_typeof(e.data->'detail'->'key_count')='number' THEN e.data->'detail'->>'key_count' ELSE '' END AS key_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'mode')='string' THEN e.data->'detail'->>'mode' ELSE '' END AS mode,
              CASE WHEN jsonb_typeof(e.data->'detail'->'key_type')='string' THEN e.data->'detail'->>'key_type' ELSE '' END AS key_type,
              CASE WHEN jsonb_typeof(e.data->'detail'->'fingerprint')='string' THEN e.data->'detail'->>'fingerprint' ELSE '' END AS fingerprint,
              CASE WHEN jsonb_typeof(e.data->'detail'->'service')='string' THEN e.data->'detail'->>'service' ELSE '' END AS service,
              CASE WHEN jsonb_typeof(e.data->'detail'->'directive_fingerprint')='string'
                    THEN e.data->'detail'->>'directive_fingerprint' ELSE '' END AS directive_fingerprint,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('ssh_authkeys_system_account','sshkey','ssh_authorized_keys','T1098.004','high',75,'authorized_keys on no-login system account','system_account','',''),
       ('ssh_authkeys_writable','sshkey','ssh_authorized_keys_tamper','T1098.004','high',75,'Writable authorized_keys file','auth_mode','',''),
       ('ssh_sshdir_writable','sshkey','ssh_authorized_keys_tamper','T1098.004','high',75,'Writable .ssh directory','auth_mode','',''),
       ('ssh_forced_command_shell','sshkey','ssh_forced_command','T1098.004','high',75,'authorized_keys forced command runs a shell','auth_key','',''),
       ('ssh_root_key_unrestricted','sshkey','ssh_authorized_keys','T1098.004','medium',50,'Unrestricted SSH key for root','auth_key','',''),
       ('pam_exec_module','pam','pam_module_backdoor','T1556.003','high',75,'pam_exec.so runs an external program','pam','pam_exec','pam_exec'),
       ('pam_module_untrusted_path','pam','pam_module_backdoor','T1556.003','high',75,'PAM module loaded from untrusted path','pam','untrusted_path','untrusted'),
       ('pam_unknown_module','pam','pam_module_backdoor','T1556.003','medium',50,'Unknown PAM module in auth stack','pam','non_standard','unknown')
       ) expected(rule,category,attack_type,technique,severity,score,title,kind,module_class,target_tag)
       ON expected.rule=projected.rule
 WHERE e.type='integrity' AND expected.rule IS NOT NULL;

REVOKE ALL ON api_event_ssh_residency_evidence FROM PUBLIC;
GRANT SELECT ON api_event_ssh_residency_evidence TO "sentineledr-api";
