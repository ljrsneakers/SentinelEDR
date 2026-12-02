-- M4.314a: WordPress structural security findings expose typed rule/path metadata only.
-- PHP/config bytes, credential markers, evidence snippets and generic event JSON remain sealed.
CREATE VIEW api_event_wordpress_integrity_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       expected.category,
       expected.rule,
       expected.attack_type,
       projected.site_root,
       projected.wordpress_version,
       projected.artifact_path,
       CASE WHEN expected.rule='uploads_php' THEN projected.basis ELSE '' END AS basis,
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
        AND projected.attack_type=expected.attack_type
        AND projected.category=expected.category
        AND projected.rule=expected.rule
        AND projected.target=projected.artifact_path
        AND octet_length(e.data->'detail'->>'detail') BETWEEN 1 AND 4096
        AND e.data->'detail' ? 'site'
        AND jsonb_typeof(e.data->'detail'->'site')='string'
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
        AND COALESCE(e.trace_key='wordpress:'||projected.artifact_path,false)
        AND (NOT (e.data->'detail' ? 'wp_version') OR
             (jsonb_typeof(e.data->'detail'->'wp_version')='string'
              AND projected.wordpress_version ~ '^[A-Za-z0-9._+-]{1,64}$'))
        AND CASE expected.shape
          WHEN 'core_injection' THEN
            jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND jsonb_typeof(e.data->'detail'->'reason')='string'
            AND projected.reason IN ('obfuscated eval(decoder(...)) payload','preg_replace /e code execution',
              'create_function backdoor','request input passed to a code/command sink','hex-obfuscated code','remote/stream include')
            AND jsonb_typeof(e.data->'detail'->'core_dir')='string'
            AND projected.core_dir IN ('wp-admin','wp-includes')
            AND projected.detail_field_count=9+CASE WHEN e.data->'detail' ? 'wp_version' THEN 1 ELSE 0 END
          WHEN 'core_ioc' THEN
            jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND jsonb_typeof(e.data->'detail'->'ioc_name')='string'
            AND projected.ioc_name IN ('class.wp.php','wp-cache.php','wp-conf.php','wp-feed.php','wp-tmp.php','wp-vcd.php')
            AND projected.detail_field_count=8+CASE WHEN e.data->'detail' ? 'wp_version' THEN 1 ELSE 0 END
          WHEN 'core_root' THEN
            jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND jsonb_typeof(e.data->'detail'->'reason')='string'
            AND projected.reason IN ('obfuscated eval(decoder(...)) payload','preg_replace /e code execution',
              'create_function backdoor','request input passed to a code/command sink','hex-obfuscated code','remote/stream include')
            AND jsonb_typeof(e.data->'detail'->'filename')='string'
            AND projected.filename=substring(projected.artifact_path FROM '[^/]+$')
            AND projected.detail_field_count=9+CASE WHEN e.data->'detail' ? 'wp_version' THEN 1 ELSE 0 END
          WHEN 'uploads_php' THEN
            jsonb_typeof(e.data->'detail'->'basis')='string'
            AND projected.basis IN ('location','location+content')
            AND CASE projected.basis WHEN 'location'
                 THEN NOT (e.data->'detail' ? 'reason') AND NOT (e.data->'detail' ? 'evidence')
                      AND projected.detail_field_count=7+CASE WHEN e.data->'detail' ? 'wp_version' THEN 1 ELSE 0 END
                 ELSE jsonb_typeof(e.data->'detail'->'reason')='string'
                      AND jsonb_typeof(e.data->'detail'->'evidence')='string'
                      AND projected.reason IN ('obfuscated eval(decoder(...)) payload','preg_replace /e code execution',
                        'create_function backdoor','request input passed to a code/command sink','hex-obfuscated code','remote/stream include')
                      AND projected.detail_field_count=9+CASE WHEN e.data->'detail' ? 'wp_version' THEN 1 ELSE 0 END END
          WHEN 'disguised' THEN
            jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND jsonb_typeof(e.data->'detail'->'php_token')='string'
            AND projected.php_token IN ('.php','.phtml','.phar','.pht')
            AND projected.detail_field_count=8+CASE WHEN e.data->'detail' ? 'wp_version' THEN 1 ELSE 0 END
          WHEN 'config_backup' THEN
            jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND jsonb_typeof(e.data->'detail'->'markers')='array'
            AND jsonb_array_length(CASE WHEN jsonb_typeof(e.data->'detail'->'markers')='array'
                                        THEN e.data->'detail'->'markers' ELSE '[]'::jsonb END) BETWEEN 1 AND 5
            AND (SELECT COUNT(*)=jsonb_array_length(CASE WHEN jsonb_typeof(e.data->'detail'->'markers')='array'
                                                         THEN e.data->'detail'->'markers' ELSE '[]'::jsonb END)
                   FROM (SELECT DISTINCT value
                           FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(e.data->'detail'->'markers')='array'
                                                              THEN e.data->'detail'->'markers' ELSE '[]'::jsonb END)) marker_values)
            AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(e.data->'detail'->'markers')='array'
                                                                         THEN e.data->'detail'->'markers' ELSE '[]'::jsonb END) marker(value)
                             WHERE marker.value NOT IN ('DB_PASSWORD','DB_USER','DB_NAME','AUTH_KEY','SECRET_KEY'))
            AND projected.detail_field_count=8+CASE WHEN e.data->'detail' ? 'wp_version' THEN 1 ELSE 0 END
          WHEN 'standard' THEN
            jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND projected.detail_field_count=7+CASE WHEN e.data->'detail' ? 'wp_version' THEN 1 ELSE 0 END
          ELSE false END
        AND (NOT (e.data->'detail' ? 'evidence') OR octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024)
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
              CASE WHEN jsonb_typeof(e.data->'detail'->'wp_version')='string'
                         AND octet_length(e.data->'detail'->>'wp_version') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'wp_version' ELSE '' END AS wordpress_version,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS artifact_path,
              CASE WHEN jsonb_typeof(e.data->'detail'->'basis')='string'
                         AND octet_length(e.data->'detail'->>'basis') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'basis' ELSE '' END AS basis,
              CASE WHEN jsonb_typeof(e.data->'detail'->'reason')='string'
                         AND octet_length(e.data->'detail'->>'reason') BETWEEN 1 AND 256
                    THEN e.data->'detail'->>'reason' ELSE '' END AS reason,
              CASE WHEN jsonb_typeof(e.data->'detail'->'core_dir')='string'
                         AND octet_length(e.data->'detail'->>'core_dir') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'core_dir' ELSE '' END AS core_dir,
              CASE WHEN jsonb_typeof(e.data->'detail'->'ioc_name')='string'
                         AND octet_length(e.data->'detail'->>'ioc_name') BETWEEN 1 AND 128
                    THEN e.data->'detail'->>'ioc_name' ELSE '' END AS ioc_name,
              CASE WHEN jsonb_typeof(e.data->'detail'->'filename')='string'
                         AND octet_length(e.data->'detail'->>'filename') BETWEEN 1 AND 256
                    THEN e.data->'detail'->>'filename' ELSE '' END AS filename,
              CASE WHEN jsonb_typeof(e.data->'detail'->'php_token')='string'
                         AND octet_length(e.data->'detail'->>'php_token') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'php_token' ELSE '' END AS php_token,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('Injected code in WordPress core directory','core','core_injection','backdoor','critical',92,'core_injection'),
       ('Known WordPress core-malware filename in wp-includes','core','core_known_ioc','backdoor','critical',92,'core_ioc'),
       ('Suspicious non-standard PHP in WordPress root','core','core_root_php','webshell','high',75,'core_root'),
       ('PHP script in a WordPress media directory','content','uploads_php','webshell','critical',92,'uploads_php'),
       ('Disguised PHP payload in a WordPress media directory','content','uploads_disguised','webshell','high',75,'disguised'),
       ('''.htaccess'' re-enables PHP execution in a WordPress media directory','content','uploads_htaccess_exec','webshell','high',75,'standard'),
       ('Stealth mu-plugin backdoor','extension','muplugin_backdoor','backdoor','critical',92,'standard'),
       ('Malicious wp-content drop-in','extension','dropin_backdoor','backdoor','critical',92,'standard'),
       ('Theme functions.php injection','extension','theme_functions_injection','webshell','high',75,'standard'),
       ('Hidden-admin creation code','extension','hidden_admin_code','rogue_account','critical',92,'standard'),
       ('Exposed wp-config.php backup with credentials','config','config_backup_exposed','config_exposure','high',75,'config_backup'),
       ('Injected code in wp-config.php','config','config_injection','backdoor','critical',92,'standard'),
       ('Debug logging enabled in wp-config.php','config','config_debug_enabled','config_exposure','medium',50,'standard'),
       ('Built-in file editor not disabled (DISALLOW_FILE_EDIT)','config','config_file_edit_allowed','config_exposure','low',20,'standard'),
       ('Web-readable WordPress debug.log present','config','debug_log_present','config_exposure','medium',50,'standard')
       ) expected(title,category,rule,attack_type,severity,score,shape)
       ON expected.title=a.title
 WHERE e.type='integrity' AND expected.title IS NOT NULL;

REVOKE ALL ON api_event_wordpress_integrity_evidence FROM PUBLIC;
GRANT SELECT ON api_event_wordpress_integrity_evidence TO "sentineledr-api";
