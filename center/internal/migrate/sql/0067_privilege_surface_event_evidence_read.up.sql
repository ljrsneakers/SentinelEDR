-- M4.318a: privesc posture findings expose fixed privilege-surface metadata.
-- Sudo policy/subjects/commands, raw xattrs, evidence/message text and generic
-- event JSON remain sealed.
CREATE VIEW api_event_privilege_surface_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       expected.category,
       expected.output_rule AS rule,
       expected.attack_type,
       projected.entity_file AS target_path,
       CASE WHEN expected.category IN ('suid','capability') THEN projected.mode ELSE '' END AS mode,
       CASE WHEN projected.path_reason<>'' THEN derived.path_class ELSE '' END AS path_class,
       CASE WHEN expected.category='capability' THEN projected.caps ELSE ARRAY[]::text[] END AS capabilities,
       CASE WHEN expected.category='sudo' THEN projected.subject_class ELSE '' END AS subject_class,
       CASE WHEN expected.category='sudo' THEN projected.command_class ELSE '' END AS command_class,
       CASE WHEN expected.category='sudo' THEN projected.source_line ELSE 0 END AS source_line,
       (COALESCE(a.fields_ok,false)
        AND expected.title IS NOT NULL
        AND CASE expected.family
              WHEN 'cap_dangerous' THEN
                (derived.expected_path_reason<>'' AND a.severity='critical' AND a.score=94)
                OR (derived.expected_path_reason='' AND a.severity='high' AND a.score=80)
              ELSE a.severity=expected.severity AND a.score=expected.score
            END
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=1
        AND jsonb_typeof(e.data->'entities'->'file')='string'
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 32768
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'category')='string'
        AND jsonb_typeof(e.data->'detail'->'rule')='string'
        AND jsonb_typeof(e.data->'detail'->'target')='string'
        AND jsonb_typeof(e.data->'detail'->'detail')='string'
        AND jsonb_typeof(e.data->'detail'->'evidence')='string'
        AND octet_length(e.data->'detail'->>'detail') BETWEEN 1 AND 4096
        AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
        AND projected.attack_type=expected.attack_type
        AND projected.category=expected.category
        AND (expected.raw_rule='' OR projected.rule=expected.raw_rule)
        AND projected.target=projected.entity_file
        AND derived.valid_path
        AND COALESCE(e.trace_key='vuln:'||projected.entity_file,false)
        AND CASE expected.family
          WHEN 'suid_suspicious' THEN
            projected.detail_field_count=10 + CASE WHEN e.data->'detail' ? 'caps' THEN 1 ELSE 0 END
            AND derived.mode_ok AND derived.mode_setuid
            AND jsonb_typeof(e.data->'detail'->'setuid')='boolean' AND projected.setuid_value
            AND jsonb_typeof(e.data->'detail'->'setgid')='boolean' AND projected.setgid_value=derived.mode_setgid
            AND jsonb_typeof(e.data->'detail'->'path_reason')='string'
            AND projected.path_reason=derived.expected_path_reason AND derived.path_class<>''
            AND derived.optional_caps_ok
          WHEN 'suid_plain' THEN
            projected.detail_field_count=9 + CASE WHEN e.data->'detail' ? 'caps' THEN 1 ELSE 0 END
            AND derived.mode_ok AND derived.mode_setuid
            AND jsonb_typeof(e.data->'detail'->'setuid')='boolean' AND projected.setuid_value
            AND jsonb_typeof(e.data->'detail'->'setgid')='boolean' AND projected.setgid_value=derived.mode_setgid
            AND NOT (e.data->'detail' ? 'path_reason') AND derived.expected_path_reason=''
            AND derived.optional_caps_ok
          WHEN 'sgid_suspicious' THEN
            projected.detail_field_count=10 + CASE WHEN e.data->'detail' ? 'caps' THEN 1 ELSE 0 END
            AND derived.mode_ok AND NOT derived.mode_setuid AND derived.mode_setgid
            AND jsonb_typeof(e.data->'detail'->'setuid')='boolean' AND NOT projected.setuid_value
            AND jsonb_typeof(e.data->'detail'->'setgid')='boolean' AND projected.setgid_value
            AND jsonb_typeof(e.data->'detail'->'path_reason')='string'
            AND projected.path_reason=derived.expected_path_reason AND derived.path_class<>''
            AND derived.optional_caps_ok
          WHEN 'sgid_plain' THEN
            projected.detail_field_count=9 + CASE WHEN e.data->'detail' ? 'caps' THEN 1 ELSE 0 END
            AND derived.mode_ok AND NOT derived.mode_setuid AND derived.mode_setgid
            AND jsonb_typeof(e.data->'detail'->'setuid')='boolean' AND NOT projected.setuid_value
            AND jsonb_typeof(e.data->'detail'->'setgid')='boolean' AND projected.setgid_value
            AND NOT (e.data->'detail' ? 'path_reason') AND derived.expected_path_reason=''
            AND derived.optional_caps_ok
          WHEN 'cap_dangerous' THEN
            projected.detail_field_count=9
              + CASE WHEN cardinality(derived.unexpected_expected)>0 THEN 1 ELSE 0 END
              + CASE WHEN derived.expected_path_reason<>'' THEN 1 ELSE 0 END
            AND derived.mode_ok AND derived.required_caps_ok
            AND cardinality(derived.dangerous_expected)>0
            AND jsonb_typeof(e.data->'detail'->'dangerous_caps')='array'
            AND derived.dangerous_elements_ok
            AND projected.dangerous_caps=derived.dangerous_expected
            AND ((cardinality(derived.unexpected_expected)=0 AND NOT (e.data->'detail' ? 'unexpected_caps'))
                 OR (cardinality(derived.unexpected_expected)>0
                     AND jsonb_typeof(e.data->'detail'->'unexpected_caps')='array'
                     AND derived.unexpected_elements_ok
                     AND projected.unexpected_caps=derived.unexpected_expected))
            AND ((derived.expected_path_reason='' AND NOT (e.data->'detail' ? 'path_reason'))
                 OR (derived.expected_path_reason<>'' AND jsonb_typeof(e.data->'detail'->'path_reason')='string'
                     AND projected.path_reason=derived.expected_path_reason AND derived.path_class<>''))
          WHEN 'cap_unexpected' THEN
            projected.detail_field_count=9 + CASE WHEN derived.expected_path_reason<>'' THEN 1 ELSE 0 END
            AND derived.mode_ok AND derived.required_caps_ok
            AND cardinality(derived.dangerous_expected)=0
            AND cardinality(derived.unexpected_expected)>0
            AND NOT (e.data->'detail' ? 'dangerous_caps')
            AND jsonb_typeof(e.data->'detail'->'unexpected_caps')='array'
            AND derived.unexpected_elements_ok
            AND projected.unexpected_caps=derived.unexpected_expected
            AND ((derived.expected_path_reason='' AND NOT (e.data->'detail' ? 'path_reason'))
                 OR (derived.expected_path_reason<>'' AND jsonb_typeof(e.data->'detail'->'path_reason')='string'
                     AND projected.path_reason=derived.expected_path_reason AND derived.path_class<>''))
          WHEN 'cap_suspicious' THEN
            projected.detail_field_count=9
            AND derived.mode_ok AND derived.required_caps_ok
            AND cardinality(derived.dangerous_expected)=0
            AND cardinality(derived.unexpected_expected)=0
            AND NOT (e.data->'detail' ? 'dangerous_caps')
            AND NOT (e.data->'detail' ? 'unexpected_caps')
            AND jsonb_typeof(e.data->'detail'->'path_reason')='string'
            AND projected.path_reason=derived.expected_path_reason AND derived.path_class<>''
          WHEN 'sudo_all' THEN
            projected.detail_field_count=9
            AND projected.source_line BETWEEN 1 AND 262144
            AND projected.subject_class IN ('user','group','netgroup','all','alias','list')
            AND projected.command_class='all'
            AND projected.rule='sudo_nopasswd_all_l'||projected.source_line::text
          WHEN 'sudo_primitive' THEN
            projected.detail_field_count=9
            AND projected.source_line BETWEEN 1 AND 262144
            AND projected.subject_class IN ('user','group','netgroup','all','alias','list')
            AND projected.command_class IN ('directory','command_glob','shell','interpreter','command','editor','service','container','package','archive','mount','file_write')
            AND projected.rule='sudo_nopasswd_'||projected.command_class||'_l'||projected.source_line::text
          ELSE false END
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
                         AND octet_length(e.data->'detail'->>'rule') BETWEEN 1 AND 128
                    THEN e.data->'detail'->>'rule' ELSE '' END AS rule,
              CASE WHEN jsonb_typeof(e.data->'detail'->'target')='string'
                         AND octet_length(e.data->'detail'->>'target') BETWEEN 1 AND 4096
                    THEN e.data->'detail'->>'target' ELSE '' END AS target,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS entity_file,
              CASE WHEN jsonb_typeof(e.data->'detail'->'mode')='string'
                         AND octet_length(e.data->'detail'->>'mode')=4
                    THEN e.data->'detail'->>'mode' ELSE '' END AS mode,
              CASE WHEN jsonb_typeof(e.data->'detail'->'path_reason')='string'
                         AND octet_length(e.data->'detail'->>'path_reason') BETWEEN 1 AND 128
                    THEN e.data->'detail'->>'path_reason' ELSE '' END AS path_reason,
              CASE WHEN jsonb_typeof(e.data->'detail'->'setuid')='boolean'
                    THEN (e.data->'detail'->>'setuid')::boolean ELSE false END AS setuid_value,
              CASE WHEN jsonb_typeof(e.data->'detail'->'setgid')='boolean'
                    THEN (e.data->'detail'->>'setgid')::boolean ELSE false END AS setgid_value,
              CASE WHEN jsonb_typeof(e.data->'detail'->'source_line')='number'
                         AND (e.data->'detail'->>'source_line') ~ '^[0-9]{1,6}$'
                    THEN (e.data->'detail'->>'source_line')::integer ELSE -1 END AS source_line,
              CASE WHEN jsonb_typeof(e.data->'detail'->'subject_class')='string'
                         AND octet_length(e.data->'detail'->>'subject_class') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'subject_class' ELSE '' END AS subject_class,
              CASE WHEN jsonb_typeof(e.data->'detail'->'command_class')='string'
                         AND octet_length(e.data->'detail'->>'command_class') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'command_class' ELSE '' END AS command_class,
              CASE WHEN jsonb_typeof(e.data->'detail'->'caps')='array'
                    THEN ARRAY(SELECT value FROM jsonb_array_elements_text(e.data->'detail'->'caps') item(value))
                    ELSE ARRAY[]::text[] END AS caps,
              CASE WHEN jsonb_typeof(e.data->'detail'->'dangerous_caps')='array'
                    THEN ARRAY(SELECT value FROM jsonb_array_elements_text(e.data->'detail'->'dangerous_caps') item(value))
                    ELSE ARRAY[]::text[] END AS dangerous_caps,
              CASE WHEN jsonb_typeof(e.data->'detail'->'unexpected_caps')='array'
                    THEN ARRAY(SELECT value FROM jsonb_array_elements_text(e.data->'detail'->'unexpected_caps') item(value))
                    ELSE ARRAY[]::text[] END AS unexpected_caps,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count
       ) projected
 CROSS JOIN LATERAL (
       SELECT (projected.entity_file LIKE '/%'
               AND projected.entity_file !~ '[[:cntrl:]]'
               AND projected.entity_file !~ '(^|/)\.{1,2}(/|$)'
               AND projected.entity_file NOT LIKE '%//%'
               AND (length(projected.entity_file)=1 OR right(projected.entity_file,1)<>'/')) AS valid_path,
              projected.mode ~ '^[0-7]{4}$' AS mode_ok,
              left(projected.mode,1) IN ('4','5','6','7') AS mode_setuid,
              left(projected.mode,1) IN ('2','3','6','7') AS mode_setgid,
              CASE
                WHEN projected.entity_file='/tmp' OR left(projected.entity_file,5)='/tmp/'
                  OR projected.entity_file='/var/tmp' OR left(projected.entity_file,9)='/var/tmp/'
                  THEN 'a world-writable temporary directory'
                WHEN projected.entity_file='/dev/shm' OR left(projected.entity_file,9)='/dev/shm/'
                  THEN 'shared memory (tmpfs)'
                WHEN projected.entity_file='/home' OR left(projected.entity_file,6)='/home/'
                  THEN 'a user home directory'
                WHEN projected.entity_file='/root' OR left(projected.entity_file,6)='/root/'
                  THEN 'root''s home directory'
                WHEN projected.entity_file='/www' OR left(projected.entity_file,5)='/www/'
                  OR projected.entity_file='/var/www' OR left(projected.entity_file,9)='/var/www/'
                  OR projected.entity_file='/srv/www' OR left(projected.entity_file,9)='/srv/www/'
                  THEN 'a web root'
                WHEN projected.entity_file='/mnt' OR left(projected.entity_file,5)='/mnt/'
                  THEN 'a mounted filesystem'
                WHEN projected.entity_file='/media' OR left(projected.entity_file,7)='/media/'
                  THEN 'removable media'
                WHEN projected.entity_file ~ '(^|/)\.[^/]+' THEN 'a hidden directory'
                ELSE '' END AS expected_path_reason,
              CASE projected.path_reason
                WHEN 'a world-writable temporary directory' THEN 'temporary'
                WHEN 'shared memory (tmpfs)' THEN 'shared_memory'
                WHEN 'a user home directory' THEN 'user_home'
                WHEN 'root''s home directory' THEN 'root_home'
                WHEN 'a web root' THEN 'web_root'
                WHEN 'a mounted filesystem' THEN 'mounted_filesystem'
                WHEN 'removable media' THEN 'removable_media'
                WHEN 'a hidden directory' THEN 'hidden_path'
                ELSE '' END AS path_class,
              ARRAY(SELECT cap FROM unnest(projected.caps) cap
                     WHERE cap=ANY(ARRAY['cap_setuid','cap_setgid','cap_setfcap','cap_setpcap','cap_dac_override','cap_dac_read_search','cap_fowner','cap_chown','cap_mknod','cap_sys_admin','cap_sys_module','cap_sys_ptrace','cap_sys_rawio','cap_sys_boot','cap_bpf','cap_perfmon','cap_syslog','cap_net_admin','cap_mac_admin','cap_mac_override','cap_audit_control','cap_linux_immutable','cap_checkpoint_restore']::text[])
                     ORDER BY cap) AS dangerous_expected,
              ARRAY(SELECT cap FROM unnest(projected.caps) cap
                     WHERE NOT cap=ANY(ARRAY['cap_setuid','cap_setgid','cap_setfcap','cap_setpcap','cap_dac_override','cap_dac_read_search','cap_fowner','cap_chown','cap_mknod','cap_sys_admin','cap_sys_module','cap_sys_ptrace','cap_sys_rawio','cap_sys_boot','cap_bpf','cap_perfmon','cap_syslog','cap_net_admin','cap_mac_admin','cap_mac_override','cap_audit_control','cap_linux_immutable','cap_checkpoint_restore','cap_net_raw','cap_net_bind_service','cap_net_broadcast','cap_ipc_lock','cap_wake_alarm','cap_audit_write','cap_sys_nice']::text[])
                     ORDER BY cap) AS unexpected_expected,
              ((NOT (e.data->'detail' ? 'caps')) OR
                (jsonb_typeof(e.data->'detail'->'caps')='array'
                 AND cardinality(projected.caps) BETWEEN 1 AND 64
                 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(e.data->'detail'->'caps') item(value)
                                  WHERE jsonb_typeof(item.value)<>'string' OR octet_length(item.value#>>'{}') NOT BETWEEN 5 AND 32
                                     OR item.value#>>'{}' !~ '^cap_[a-z0-9_]+$')
                 AND cardinality(projected.caps)=(SELECT COUNT(DISTINCT cap) FROM unnest(projected.caps) cap))) AS optional_caps_ok,
              (jsonb_typeof(e.data->'detail'->'caps')='array'
                 AND cardinality(projected.caps) BETWEEN 1 AND 64
                 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(e.data->'detail'->'caps') item(value)
                                  WHERE jsonb_typeof(item.value)<>'string' OR octet_length(item.value#>>'{}') NOT BETWEEN 5 AND 32
                                     OR item.value#>>'{}' !~ '^cap_[a-z0-9_]+$')
                 AND cardinality(projected.caps)=(SELECT COUNT(DISTINCT cap) FROM unnest(projected.caps) cap)) AS required_caps_ok,
              (NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.data->'detail'->'dangerous_caps')='array' THEN e.data->'detail'->'dangerous_caps' ELSE '[]'::jsonb END) item(value)
                           WHERE jsonb_typeof(item.value)<>'string' OR octet_length(item.value#>>'{}') NOT BETWEEN 5 AND 32
                              OR item.value#>>'{}' !~ '^cap_[a-z0-9_]+$')
               AND cardinality(projected.dangerous_caps)=(SELECT COUNT(DISTINCT cap) FROM unnest(projected.dangerous_caps) cap)) AS dangerous_elements_ok,
              (NOT EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.data->'detail'->'unexpected_caps')='array' THEN e.data->'detail'->'unexpected_caps' ELSE '[]'::jsonb END) item(value)
                           WHERE jsonb_typeof(item.value)<>'string' OR octet_length(item.value#>>'{}') NOT BETWEEN 5 AND 32
                              OR item.value#>>'{}' !~ '^cap_[a-z0-9_]+$')
               AND cardinality(projected.unexpected_caps)=(SELECT COUNT(DISTINCT cap) FROM unnest(projected.unexpected_caps) cap)) AS unexpected_elements_ok
       ) derived
 LEFT JOIN LATERAL (VALUES
       ('Setuid binary in a suspicious path','suid_suspicious_path','suid_suspicious_path','suid','suid_suspicious_path','suid_suspicious','critical',94),
       ('Setuid interpreter/shell','suid_shell','suid_shell','suid','suid_suspicious_path','suid_plain','critical',94),
       ('Unexpected setuid binary','suid_unexpected','suid_unexpected','suid','suid_unexpected','suid_plain','high',80),
       ('Setgid binary in a suspicious path','sgid_suspicious_path','sgid_suspicious_path','suid','sgid_unexpected','sgid_suspicious','high',80),
       ('Unexpected setgid binary','sgid_unexpected','sgid_unexpected','suid','sgid_unexpected','sgid_plain','medium',55),
       ('File carries privileged capabilities','cap_dangerous','cap_dangerous','capability','capability_escalation','cap_dangerous','high',80),
       ('File carries privileged capabilities','cap_unexpected','cap_unexpected','capability','capability_escalation','cap_unexpected','medium',55),
       ('File carries privileged capabilities','cap_suspicious_path','cap_suspicious_path','capability','capability_escalation','cap_suspicious','medium',55),
       ('Passwordless unrestricted root sudo','','sudo_nopasswd_all','sudo','sudo_privilege_escalation','sudo_all','critical',96),
       ('Passwordless sudo command-execution primitive','','sudo_nopasswd_primitive','sudo','sudo_privilege_escalation','sudo_primitive','high',86)
       ) expected(title,raw_rule,output_rule,category,attack_type,family,severity,score)
       ON expected.title=a.title AND (expected.raw_rule='' OR expected.raw_rule=projected.rule)
 WHERE e.type='vuln' AND expected.title IS NOT NULL;

REVOKE ALL ON api_event_privilege_surface_evidence FROM PUBLIC;
GRANT SELECT ON api_event_privilege_surface_evidence TO "sentineledr-api";
