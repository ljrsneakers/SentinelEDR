-- M4.312a: WordPress/EyouCMS corecheck 只投影逐版本本地清单校验元数据。
-- 预期/实际摘要、manifest 文件列表、目标文件正文与通用事件 JSON 均不出 View。
CREATE VIEW api_event_cms_core_integrity_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.product,
       projected.version,
       projected.issue,
       projected.rule,
       projected.category,
       projected.attack_type,
       projected.checksum_schema,
       projected.file_path,
       projected.truncated,
       (COALESCE(a.fields_ok,false)
        AND expected.rule IS NOT NULL
        AND a.title=expected.title AND a.severity='high' AND a.score=82
        AND projected.product=expected.product AND projected.issue=expected.issue
        AND projected.rule=expected.rule AND projected.category='core'
        AND projected.attack_type='core_integrity'
        AND projected.checksum_schema='sentineledr-core-checksum-v1'
        AND projected.version ~ '^[A-Za-z0-9._+-]{1,64}$'
        AND projected.version NOT IN ('.','..')
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=1
        AND jsonb_typeof(e.data->'entities'->'file')='string'
        AND projected.file_path LIKE '/%'
        AND projected.file_path !~ '[[:cntrl:]]'
        AND projected.file_path !~ '(^|/)\.{1,2}(/|$)'
        AND projected.file_path NOT LIKE '%//%'
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 12288
        AND projected.detail_field_count=13
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'category')='string'
        AND jsonb_typeof(e.data->'detail'->'rule')='string'
        AND jsonb_typeof(e.data->'detail'->'target')='string'
        AND jsonb_typeof(e.data->'detail'->'detail')='string'
        AND jsonb_typeof(e.data->'detail'->'evidence')='string'
        AND jsonb_typeof(e.data->'detail'->'checksum_schema')='string'
        AND jsonb_typeof(e.data->'detail'->'checksum_product')='string'
        AND jsonb_typeof(e.data->'detail'->'checksum_version')='string'
        AND jsonb_typeof(e.data->'detail'->'checksum_issue')='string'
        AND jsonb_typeof(e.data->'detail'->'checksum_truncated')='boolean'
        AND jsonb_typeof(e.data->'detail'->'site')='string'
        AND jsonb_typeof((e.data->'detail')->expected.version_key)='string'
        AND projected.site LIKE '/%'
        AND projected.site <> '/'
        AND projected.site !~ '[[:cntrl:]]'
        AND projected.site !~ '(^|/)\.{1,2}(/|$)'
        AND projected.site NOT LIKE '%//%'
        AND projected.stamped_version=projected.version
        AND left(projected.file_path,length(projected.site)+1)=projected.site||'/'
        AND CASE expected.product
          WHEN 'wordpress' THEN
            CASE WHEN expected.issue='unexpected'
              THEN projected.relative_path LIKE 'wp-admin/%' OR projected.relative_path LIKE 'wp-includes/%'
              ELSE projected.relative_path IN ('wp-admin','wp-includes','index.php','license.txt','readme.html',
                     'wp-activate.php','wp-blog-header.php','wp-comments-post.php','wp-config-sample.php','wp-cron.php',
                     'wp-links-opml.php','wp-load.php','wp-login.php','wp-mail.php','wp-settings.php','wp-signup.php',
                     'wp-trackback.php','xmlrpc.php')
                   OR projected.relative_path LIKE 'wp-admin/%' OR projected.relative_path LIKE 'wp-includes/%'
              END
          WHEN 'eyoucms' THEN
            CASE WHEN expected.issue='unexpected' THEN projected.relative_path LIKE 'core/%'
                 ELSE projected.relative_path='core' OR projected.relative_path LIKE 'core/%' END
          ELSE false END
        AND projected.target=projected.file_path
        AND projected.detail_text=expected.detail_text
        AND projected.evidence_text=expected.evidence_text
        AND COALESCE(e.trace_key=expected.product||':'||projected.file_path,false)) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'checksum_product')='string'
                         AND octet_length(e.data->'detail'->>'checksum_product') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'checksum_product' ELSE '' END AS product,
              CASE WHEN jsonb_typeof(e.data->'detail'->'checksum_version')='string'
                         AND octet_length(e.data->'detail'->>'checksum_version') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'checksum_version' ELSE '' END AS version,
              CASE WHEN jsonb_typeof(e.data->'detail'->'checksum_issue')='string'
                         AND octet_length(e.data->'detail'->>'checksum_issue') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'checksum_issue' ELSE '' END AS issue,
              CASE WHEN jsonb_typeof(e.data->'detail'->'rule')='string'
                         AND octet_length(e.data->'detail'->>'rule') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'rule' ELSE '' END AS rule,
              CASE WHEN jsonb_typeof(e.data->'detail'->'category')='string'
                         AND octet_length(e.data->'detail'->>'category') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'category' ELSE '' END AS category,
              CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'detail'->'checksum_schema')='string'
                         AND octet_length(e.data->'detail'->>'checksum_schema') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'checksum_schema' ELSE '' END AS checksum_schema,
              CASE WHEN jsonb_typeof(e.data->'detail'->'target')='string'
                         AND octet_length(e.data->'detail'->>'target') BETWEEN 1 AND 4096
                    THEN e.data->'detail'->>'target' ELSE '' END AS target,
              CASE WHEN jsonb_typeof(e.data->'detail'->'detail')='string'
                         AND octet_length(e.data->'detail'->>'detail') BETWEEN 1 AND 1024
                    THEN e.data->'detail'->>'detail' ELSE '' END AS detail_text,
              CASE WHEN jsonb_typeof(e.data->'detail'->'evidence')='string'
                         AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 256
                    THEN e.data->'detail'->>'evidence' ELSE '' END AS evidence_text,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS file_path,
              CASE WHEN jsonb_typeof(e.data->'detail'->'checksum_truncated')='boolean'
                    THEN (e.data->'detail'->>'checksum_truncated')::boolean ELSE false END AS truncated,
              CASE WHEN jsonb_typeof(e.data->'detail'->'site')='string'
                         AND octet_length(e.data->'detail'->>'site') BETWEEN 1 AND 4096
                    THEN e.data->'detail'->>'site' ELSE '' END AS site,
              CASE WHEN jsonb_typeof(e.data->'detail'->'wp_version')='string'
                         AND octet_length(e.data->'detail'->>'wp_version') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'wp_version'
                   WHEN jsonb_typeof(e.data->'detail'->'eyou_version')='string'
                         AND octet_length(e.data->'detail'->>'eyou_version') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'eyou_version' ELSE '' END AS stamped_version,
              CASE WHEN jsonb_typeof(e.data->'detail'->'target')='string'
                         AND jsonb_typeof(e.data->'detail'->'site')='string'
                         AND octet_length(e.data->'detail'->>'target') BETWEEN 1 AND 4096
                         AND octet_length(e.data->'detail'->>'site') BETWEEN 1 AND 4096
                         AND left(e.data->'detail'->>'target',length(e.data->'detail'->>'site')+1)=(e.data->'detail'->>'site')||'/'
                    THEN substring(e.data->'detail'->>'target' FROM length(e.data->'detail'->>'site')+2) ELSE '' END AS relative_path,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('core_checksum_missing','wordpress','missing','WordPress core file missing',
        'A release-owned WordPress core file differs from the trusted local version manifest. Restore the matching official release and audit the installation.',
        'sha256 verification failed against trusted local WordPress manifest','wp_version'),
       ('core_checksum_modified','wordpress','modified','WordPress core checksum mismatch',
        'A release-owned WordPress core file differs from the trusted local version manifest. Restore the matching official release and audit the installation.',
        'sha256 verification failed against trusted local WordPress manifest','wp_version'),
       ('core_checksum_unexpected','wordpress','unexpected','Unexpected file in WordPress core',
        'A release-owned WordPress core file differs from the trusted local version manifest. Restore the matching official release and audit the installation.',
        'sha256 verification failed against trusted local WordPress manifest','wp_version'),
       ('core_checksum_non_regular','wordpress','non_regular','Unsafe non-regular WordPress core path',
        'A release-owned WordPress core file differs from the trusted local version manifest. Restore the matching official release and audit the installation.',
        'sha256 verification failed against trusted local WordPress manifest','wp_version'),
       ('ey_core_checksum_missing','eyoucms','missing','EyouCMS core file missing',
        'A release-owned EyouCMS core framework file differs from the trusted local version manifest. Restore the matching official release and audit the installation.',
        'sha256 verification failed against trusted local EyouCMS manifest','eyou_version'),
       ('ey_core_checksum_modified','eyoucms','modified','EyouCMS core checksum mismatch',
        'A release-owned EyouCMS core framework file differs from the trusted local version manifest. Restore the matching official release and audit the installation.',
        'sha256 verification failed against trusted local EyouCMS manifest','eyou_version'),
       ('ey_core_checksum_unexpected','eyoucms','unexpected','Unexpected file in EyouCMS core',
        'A release-owned EyouCMS core framework file differs from the trusted local version manifest. Restore the matching official release and audit the installation.',
        'sha256 verification failed against trusted local EyouCMS manifest','eyou_version'),
       ('ey_core_checksum_non_regular','eyoucms','non_regular','Unsafe non-regular EyouCMS core path',
        'A release-owned EyouCMS core framework file differs from the trusted local version manifest. Restore the matching official release and audit the installation.',
        'sha256 verification failed against trusted local EyouCMS manifest','eyou_version')
       ) expected(rule,product,issue,title,detail_text,evidence_text,version_key)
       ON expected.rule=projected.rule
 WHERE e.type='integrity' AND expected.rule IS NOT NULL;

REVOKE ALL ON api_event_cms_core_integrity_evidence FROM PUBLIC;
GRANT SELECT ON api_event_cms_core_integrity_evidence TO "sentineledr-api";
