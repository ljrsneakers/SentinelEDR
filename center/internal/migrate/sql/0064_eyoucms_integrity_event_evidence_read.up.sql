-- M4.315a: EyouCMS/ThinkPHP structural findings expose typed rule/path metadata only.
-- PHP/template/config/dump bytes, evidence and generic event JSON remain sealed.
CREATE VIEW api_event_eyoucms_integrity_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       expected.category,
       expected.rule,
       expected.attack_type,
       projected.site_root,
       projected.eyoucms_version,
       projected.artifact_path,
       CASE WHEN expected.rule='ey_debug_enabled' THEN projected.app_trace_enabled_text ELSE '' END AS app_trace_enabled_text,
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
        AND jsonb_typeof(e.data->'detail'->'site')='string'
        AND projected.attack_type=expected.attack_type
        AND projected.category=expected.category
        AND projected.rule=expected.rule
        AND projected.target=projected.artifact_path
        AND octet_length(e.data->'detail'->>'detail') BETWEEN 1 AND 4096
        AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
        AND projected.detail_field_count=7
            + CASE WHEN e.data->'detail' ? 'eyou_version' THEN 1 ELSE 0 END
            + CASE WHEN expected.rule='ey_debug_enabled' THEN 1 ELSE 0 END
        AND projected.site_root LIKE '/%'
        AND projected.site_root<>'/'
        AND projected.site_root !~ '[[:cntrl:]]'
        AND projected.site_root !~ '(^|/)\.{1,2}(/|$)'
        AND projected.site_root NOT LIKE '%//%'
        AND projected.artifact_path LIKE '/%'
        AND projected.artifact_path !~ '[[:cntrl:]]'
        AND projected.artifact_path !~ '(^|/)\.{1,2}(/|$)'
        AND projected.artifact_path NOT LIKE '%//%'
        AND left(projected.artifact_path,length(projected.site_root)+1)=projected.site_root||'/'
        AND COALESCE(e.trace_key='eyoucms:'||projected.artifact_path,false)
        AND (NOT (e.data->'detail' ? 'eyou_version') OR
             (jsonb_typeof(e.data->'detail'->'eyou_version')='string'
              AND projected.eyoucms_version ~ '^[A-Za-z0-9._+-]{1,64}$'))
        AND CASE expected.rule
          WHEN 'ey_core_injection' THEN
            left(projected.artifact_path,length(projected.site_root)+6)=projected.site_root||'/core/'
            AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'
          WHEN 'ey_root_php' THEN
            position('/' in substring(projected.artifact_path from length(projected.site_root)+2))=0
            AND lower(substring(projected.artifact_path from '[^/]+$')) NOT IN ('index.php','login.php','admin.php')
            AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'
          WHEN 'ey_installer_present' THEN
            projected.artifact_path IN (projected.site_root||'/install',projected.site_root||'/install/index.php')
          WHEN 'ey_uploads_php' THEN
            (left(projected.artifact_path,length(projected.site_root)+9)=projected.site_root||'/uploads/'
             OR left(projected.artifact_path,length(projected.site_root)+15)=projected.site_root||'/public/static/'
             OR left(projected.artifact_path,length(projected.site_root)+15)=projected.site_root||'/public/upload/'
             OR left(projected.artifact_path,length(projected.site_root)+16)=projected.site_root||'/public/uploads/')
            AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'
          WHEN 'ey_uploads_disguised' THEN
            (left(projected.artifact_path,length(projected.site_root)+9)=projected.site_root||'/uploads/'
             OR left(projected.artifact_path,length(projected.site_root)+15)=projected.site_root||'/public/static/'
             OR left(projected.artifact_path,length(projected.site_root)+15)=projected.site_root||'/public/upload/'
             OR left(projected.artifact_path,length(projected.site_root)+16)=projected.site_root||'/public/uploads/')
            AND substring(projected.artifact_path from '[^/]+$') ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)\.[^./]+$'
            AND projected.artifact_path !~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'
          WHEN 'ey_uploads_htaccess_exec' THEN
            (left(projected.artifact_path,length(projected.site_root)+9)=projected.site_root||'/uploads/'
             OR left(projected.artifact_path,length(projected.site_root)+15)=projected.site_root||'/public/static/'
             OR left(projected.artifact_path,length(projected.site_root)+15)=projected.site_root||'/public/upload/'
             OR left(projected.artifact_path,length(projected.site_root)+16)=projected.site_root||'/public/uploads/')
            AND lower(substring(projected.artifact_path from '[^/]+$'))='.htaccess'
          WHEN 'ey_weapp_backdoor' THEN
            (left(projected.artifact_path,length(projected.site_root)+7)=projected.site_root||'/weapp/'
             OR left(projected.artifact_path,length(projected.site_root)+12)=projected.site_root||'/data/weapp/'
             OR left(projected.artifact_path,length(projected.site_root)+21)=projected.site_root||'/application/plugins/')
            AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'
          WHEN 'ey_runtime_backdoor' THEN
            left(projected.artifact_path,length(projected.site_root)+14)=projected.site_root||'/data/runtime/'
            AND projected.artifact_path ~* '\.(php|php3|php4|php5|php7|phtml|phar|pht|phps)$'
          WHEN 'ey_app_hook_injection' THEN
            projected.artifact_path IN (projected.site_root||'/application/common.php',projected.site_root||'/application/tags.php',
              projected.site_root||'/application/function.php',projected.site_root||'/extend/function.php')
          WHEN 'ey_template_php' THEN
            left(projected.artifact_path,length(projected.site_root)+10)=projected.site_root||'/template/'
            AND projected.artifact_path ~* '\.(htm|html)$'
          WHEN 'ey_config_backup_exposed' THEN
            projected.artifact_path IN (projected.site_root||'/application/config.php.bak',projected.site_root||'/application/config.php.bak.php',
              projected.site_root||'/application/config.php.old',projected.site_root||'/application/database.bak',
              projected.site_root||'/application/database.php.bak',projected.site_root||'/application/database.php.old',
              projected.site_root||'/application/database.php.orig',projected.site_root||'/application/database.php.save',
              projected.site_root||'/application/database.php.swp',projected.site_root||'/application/database.php.txt',
              projected.site_root||'/application/database.php~')
          WHEN 'ey_config_injection' THEN
            projected.artifact_path IN (projected.site_root||'/application/database.php',projected.site_root||'/application/config.php')
          WHEN 'ey_sql_backup_exposed' THEN
            (left(projected.artifact_path,length(projected.site_root)+14)=projected.site_root||'/data/sqldata/'
             OR left(projected.artifact_path,length(projected.site_root)+13)=projected.site_root||'/data/backup/')
            AND projected.artifact_path ~* '\.(sql|gz|zip|tar|bak)$'
          WHEN 'ey_debug_enabled' THEN
            projected.artifact_path=projected.site_root||'/application/config.php'
            AND jsonb_typeof(e.data->'detail'->'app_trace')='boolean'
            AND projected.app_trace_enabled_text IN ('true','false')
          ELSE false END
        AND (expected.rule='ey_debug_enabled' OR NOT (e.data->'detail' ? 'app_trace'))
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
              CASE WHEN jsonb_typeof(e.data->'detail'->'site')='string'
                         AND octet_length(e.data->'detail'->>'site') BETWEEN 1 AND 4096
                    THEN e.data->'detail'->>'site' ELSE '' END AS site_root,
              CASE WHEN jsonb_typeof(e.data->'detail'->'eyou_version')='string'
                         AND octet_length(e.data->'detail'->>'eyou_version') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'eyou_version' ELSE '' END AS eyoucms_version,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS artifact_path,
              CASE WHEN jsonb_typeof(e.data->'detail'->'app_trace')='boolean'
                    THEN e.data->'detail'->>'app_trace' ELSE '' END AS app_trace_enabled_text,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('Injected PHP in EyouCMS core framework','core','ey_core_injection','backdoor','critical',92),
       ('Suspicious PHP file in EyouCMS install root','core','ey_root_php','webshell','high',75),
       ('Leftover EyouCMS installer directory','core','ey_installer_present','config_exposure','high',75),
       ('Executable PHP in static upload directory','content','ey_uploads_php','webshell','critical',92),
       ('Disguised double-extension PHP in static upload directory','content','ey_uploads_disguised','webshell','high',75),
       ('.htaccess re-enables PHP in static upload directory','content','ey_uploads_htaccess_exec','webshell','high',75),
       ('EyouCMS plugin/app directory backdoor','extension','ey_weapp_backdoor','backdoor','critical',92),
       ('EyouCMS runtime cache backdoor','extension','ey_runtime_backdoor','backdoor','critical',92),
       ('EyouCMS auto-loaded application hook injection','extension','ey_app_hook_injection','webshell','high',75),
       ('EyouCMS template PHP injection','extension','ey_template_php','webshell','high',75),
       ('Readable EyouCMS DB-config backup exposed','config','ey_config_backup_exposed','config_exposure','high',75),
       ('Injected code in EyouCMS config loader','config','ey_config_injection','backdoor','critical',92),
       ('Database dump/backup exposed under EyouCMS web root','config','ey_sql_backup_exposed','config_exposure','high',75),
       ('ThinkPHP app_debug enabled on EyouCMS site','config','ey_debug_enabled','config_exposure','medium',50)
       ) expected(title,category,rule,attack_type,severity,score)
       ON expected.title=a.title
 WHERE e.type='integrity' AND expected.title IS NOT NULL;

REVOKE ALL ON api_event_eyoucms_integrity_evidence FROM PUBLIC;
GRANT SELECT ON api_event_eyoucms_integrity_evidence TO "sentineledr-api";
