-- M4.313a: cmsdbaudit producer only exposes fixed metadata-only account/plugin observations.
-- Credentials, SQL, password columns, raw meta/option values, expected sets and generic event JSON stay sealed.
CREATE VIEW api_event_cms_db_audit_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       expected.kind,
       projected.cms,
       expected.classification,
       projected.attack_type,
       projected.site_root,
       projected.matches_expected_set,
       CASE WHEN expected.kind='account' THEN projected.account ELSE '' END AS account,
       CASE WHEN expected.kind='account' THEN projected.role ELSE '' END AS role,
       CASE WHEN expected.kind='account' THEN projected.enabled_text ELSE '' END AS enabled_text,
       CASE WHEN expected.kind='active_plugin' THEN projected.plugin ELSE '' END AS plugin,
       (COALESCE(a.fields_ok,false)
        AND expected.title IS NOT NULL
        AND a.severity=expected.severity AND a.score=expected.score
        AND projected.attack_type=expected.attack_type
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=CASE expected.kind WHEN 'account' THEN 2 ELSE 1 END
        AND jsonb_typeof(e.data->'entities'->'file')='string'
        AND projected.site_root LIKE '/%'
        AND projected.site_root !~ '[[:cntrl:]]'
        AND projected.site_root !~ '(^|/)\.{1,2}(/|$)'
        AND projected.site_root NOT LIKE '%//%'
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 8192
        AND projected.detail_field_count=CASE expected.kind WHEN 'account' THEN 5 ELSE 4 END
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'cms')='string'
        AND jsonb_typeof(e.data->'detail'->'expected')='boolean'
        AND projected.cms IN ('wordpress','eyoucms')
        AND CASE expected.kind
          WHEN 'account' THEN
            jsonb_typeof(e.data->'entities'->'user')='string'
            AND octet_length(projected.account) BETWEEN 1 AND 256
            AND projected.account !~ '[[:cntrl:]]'
            AND btrim(projected.account)=projected.account
            AND jsonb_typeof(e.data->'detail'->'role')='string'
            AND jsonb_typeof(e.data->'detail'->'enabled')='boolean'
            AND (projected.role IN ('administrator','super_admin')
                 OR CASE WHEN projected.role ~ '^role:(0|[1-9][0-9]{0,9})$'
                         THEN substring(projected.role FROM 6)::numeric BETWEEN 0 AND 2147483647
                         ELSE false END)
            AND CASE projected.cms WHEN 'wordpress' THEN projected.role='administrator' AND projected.enabled_text='true'
                                   WHEN 'eyoucms' THEN projected.role<>'administrator'
                                   ELSE false END
            AND CASE expected.classification WHEN 'unexpected'
                 THEN projected.enabled_text='true' AND NOT projected.matches_expected_set
                 ELSE true END
            AND left(COALESCE(e.trace_key,''),length('cmsdb:'||projected.cms||':'||projected.site_root||':account:'))=
                'cmsdb:'||projected.cms||':'||projected.site_root||':account:'
            AND substring(COALESCE(e.trace_key,'') FROM length('cmsdb:'||projected.cms||':'||projected.site_root||':account:')+1)
                ~ '^[1-9][0-9]{0,18}$'
          WHEN 'active_plugin' THEN
            projected.cms='wordpress'
            AND jsonb_typeof(e.data->'detail'->'plugin')='string'
            AND octet_length(projected.plugin) BETWEEN 1 AND 512
            AND projected.plugin !~ '[[:cntrl:]\\]'
            AND projected.plugin !~ '(^|/)\.{1,2}(/|$)'
            AND projected.plugin NOT LIKE '/%'
            AND projected.plugin NOT LIKE '%//%'
            AND btrim(projected.plugin)=projected.plugin
            AND CASE expected.classification WHEN 'unexpected' THEN NOT projected.matches_expected_set ELSE true END
            AND COALESCE(e.trace_key='cmsdb:wordpress:'||projected.site_root||':plugin:'||projected.plugin,false)
          ELSE false END) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'detail'->'cms')='string'
                         AND octet_length(e.data->'detail'->>'cms') BETWEEN 1 AND 16
                    THEN e.data->'detail'->>'cms' ELSE '' END AS cms,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS site_root,
              CASE WHEN jsonb_typeof(e.data->'entities'->'user')='string'
                         AND octet_length(e.data->'entities'->>'user') BETWEEN 1 AND 256
                    THEN e.data->'entities'->>'user' ELSE '' END AS account,
              CASE WHEN jsonb_typeof(e.data->'detail'->'role')='string'
                         AND octet_length(e.data->'detail'->>'role') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'role' ELSE '' END AS role,
              CASE WHEN jsonb_typeof(e.data->'detail'->'enabled')='boolean'
                    THEN e.data->'detail'->>'enabled' ELSE '' END AS enabled_text,
              CASE WHEN jsonb_typeof(e.data->'detail'->'plugin')='string'
                         AND octet_length(e.data->'detail'->>'plugin') BETWEEN 1 AND 512
                    THEN e.data->'detail'->>'plugin' ELSE '' END AS plugin,
              CASE WHEN jsonb_typeof(e.data->'detail'->'expected')='boolean'
                    THEN (e.data->'detail'->>'expected')::boolean ELSE false END AS matches_expected_set,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('CMS privileged database account observed','account','observed','cms_db_account_inventory','info',10),
       ('Unexpected CMS privileged database account','account','unexpected','rogue_account','high',80),
       ('WordPress active plugin observed','active_plugin','observed','cms_active_plugin_inventory','info',5),
       ('Unexpected active WordPress plugin','active_plugin','unexpected','cms_active_plugin_inventory','medium',55)
       ) expected(title,kind,classification,attack_type,severity,score)
       ON expected.title=a.title
 WHERE e.type='integrity' AND expected.title IS NOT NULL;

REVOKE ALL ON api_event_cms_db_audit_evidence FROM PUBLIC;
GRANT SELECT ON api_event_cms_db_audit_evidence TO "sentineledr-api";
