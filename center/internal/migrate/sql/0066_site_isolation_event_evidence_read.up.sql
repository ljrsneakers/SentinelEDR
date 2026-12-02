-- M4.317a: siteguard weaknesses expose a fixed six-rule topology projection.
-- Vhost configuration, evidence/message text, resolved symlink destinations,
-- complete site lists and generic event JSON remain sealed.
CREATE VIEW api_event_site_isolation_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       expected.category,
       expected.rule,
       expected.attack_type,
       CASE WHEN expected.rule='no_user_separation' THEN '' ELSE projected.entity_file END AS target_path,
       CASE WHEN expected.rule IN ('nested_docroot','world_writable_docroot','docroot_owner_root','cross_site_symlink') THEN projected.domain ELSE '' END AS site_domain,
       CASE WHEN expected.rule IN ('nested_docroot','cross_site_symlink') THEN projected.peer ELSE '' END AS peer_site,
       CASE WHEN expected.rule IN ('world_writable_docroot','docroot_owner_root','no_user_separation') THEN projected.entity_user ELSE '' END AS system_user,
       CASE WHEN expected.rule='world_writable_docroot' THEN projected.mode ELSE '' END AS mode,
       CASE WHEN expected.rule='shared_docroot' THEN projected.site_count
            WHEN expected.rule='no_user_separation' THEN projected.declared_site_count ELSE 0 END AS affected_site_count,
       (COALESCE(a.fields_ok,false)
        AND expected.title IS NOT NULL
        AND a.severity=expected.severity AND a.score=expected.score
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 16384
        AND projected.attack_type=expected.attack_type
        AND projected.category=expected.category
        AND projected.rule=expected.rule
        AND octet_length(projected.detail_text) BETWEEN 1 AND 4096
        AND CASE expected.rule
          WHEN 'shared_docroot' THEN
            projected.detail_field_count=8 AND projected.entity_field_count=1
            AND projected.target=projected.entity_file AND projected.valid_path
            AND projected.peer<>''
            AND jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
            AND jsonb_typeof(e.data->'detail'->'sites')='array'
            AND projected.site_count BETWEEN 2 AND 128
            AND projected.sites_ok AND projected.peer_in_sites
            AND COALESCE(e.trace_key='site:'||projected.entity_file,false)
          WHEN 'nested_docroot' THEN
            projected.detail_field_count=8 AND projected.entity_field_count=1
            AND projected.target=projected.entity_file AND projected.valid_path
            AND projected.domain<>'' AND projected.peer<>'' AND projected.domain<>projected.peer
            AND jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
            AND COALESCE(e.trace_key='site:'||projected.entity_file,false)
          WHEN 'world_writable_docroot' THEN
            projected.detail_field_count=9 AND projected.entity_field_count=2
            AND projected.target=projected.entity_file AND projected.valid_path
            AND projected.domain<>'' AND projected.system_user=projected.entity_user
            AND projected.entity_user<>'' AND projected.mode ~ '^0[0-7]{3}$'
            AND right(projected.mode,1) IN ('2','3','6','7')
            AND jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
            AND COALESCE(e.trace_key='site:'||projected.entity_file,false)
          WHEN 'docroot_owner_root' THEN
            projected.detail_field_count=7 AND projected.entity_field_count=2
            AND projected.target=projected.entity_file AND projected.valid_path
            AND projected.domain<>'' AND projected.system_user='root' AND projected.entity_user='root'
            AND NOT (e.data->'detail' ? 'evidence')
            AND COALESCE(e.trace_key='site:'||projected.entity_file,false)
          WHEN 'no_user_separation' THEN
            projected.detail_field_count=9 AND projected.entity_field_count=1
            AND projected.target='' AND projected.entity_file=''
            AND projected.system_user=projected.entity_user
            AND projected.system_user=projected.shared_user
            AND projected.entity_user<>'' AND projected.entity_user<>'root'
            AND projected.declared_site_count BETWEEN 2 AND 128
            AND jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
            AND COALESCE(e.trace_key='site:ownership:no_user_separation',false)
          WHEN 'cross_site_symlink' THEN
            projected.detail_field_count=8 AND projected.entity_field_count=1
            AND projected.target=projected.entity_file AND projected.valid_path
            AND projected.domain<>'' AND projected.peer<>'' AND projected.domain<>projected.peer
            AND jsonb_typeof(e.data->'detail'->'evidence')='string'
            AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
            AND COALESCE(e.trace_key='site:'||projected.entity_file,false)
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
                         AND octet_length(e.data->'detail'->>'rule') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'rule' ELSE '' END AS rule,
              CASE WHEN jsonb_typeof(e.data->'detail'->'target')='string'
                         AND octet_length(e.data->'detail'->>'target') <= 4096
                    THEN e.data->'detail'->>'target' ELSE '' END AS target,
              CASE WHEN jsonb_typeof(e.data->'detail'->'domain')='string'
                         AND octet_length(e.data->'detail'->>'domain') BETWEEN 1 AND 4096
                         AND btrim(e.data->'detail'->>'domain')=e.data->'detail'->>'domain'
                         AND e.data->'detail'->>'domain' !~ '[[:cntrl:]]'
                    THEN e.data->'detail'->>'domain' ELSE '' END AS domain,
              CASE WHEN jsonb_typeof(e.data->'detail'->'peer')='string'
                         AND octet_length(e.data->'detail'->>'peer') BETWEEN 1 AND 4096
                         AND btrim(e.data->'detail'->>'peer')=e.data->'detail'->>'peer'
                         AND e.data->'detail'->>'peer' !~ '[[:cntrl:]]'
                    THEN e.data->'detail'->>'peer' ELSE '' END AS peer,
              CASE WHEN jsonb_typeof(e.data->'detail'->'system_user')='string'
                         AND octet_length(e.data->'detail'->>'system_user') BETWEEN 1 AND 256
                         AND btrim(e.data->'detail'->>'system_user')=e.data->'detail'->>'system_user'
                         AND e.data->'detail'->>'system_user' !~ '[[:cntrl:]]'
                    THEN e.data->'detail'->>'system_user' ELSE '' END AS system_user,
              CASE WHEN jsonb_typeof(e.data->'detail'->'shared_user')='string'
                         AND octet_length(e.data->'detail'->>'shared_user') BETWEEN 1 AND 256
                         AND btrim(e.data->'detail'->>'shared_user')=e.data->'detail'->>'shared_user'
                         AND e.data->'detail'->>'shared_user' !~ '[[:cntrl:]]'
                    THEN e.data->'detail'->>'shared_user' ELSE '' END AS shared_user,
              CASE WHEN jsonb_typeof(e.data->'detail'->'mode')='string'
                         AND octet_length(e.data->'detail'->>'mode')=4
                    THEN e.data->'detail'->>'mode' ELSE '' END AS mode,
              CASE WHEN jsonb_typeof(e.data->'detail'->'detail')='string'
                    THEN e.data->'detail'->>'detail' ELSE '' END AS detail_text,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS entity_file,
              CASE WHEN jsonb_typeof(e.data->'entities'->'user')='string'
                         AND octet_length(e.data->'entities'->>'user') BETWEEN 1 AND 256
                         AND btrim(e.data->'entities'->>'user')=e.data->'entities'->>'user'
                         AND e.data->'entities'->>'user' !~ '[[:cntrl:]]'
                    THEN e.data->'entities'->>'user' ELSE '' END AS entity_user,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'sites')='array'
                    THEN jsonb_array_length(e.data->'detail'->'sites') ELSE -1 END AS site_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'site_count')='number'
                         AND (e.data->'detail'->>'site_count') ~ '^[0-9]{1,3}$'
                    THEN (e.data->'detail'->>'site_count')::integer ELSE -1 END AS declared_site_count,
              (CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                    THEN e.data->'entities'->>'file' ELSE '' END LIKE '/%'
               AND CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                        THEN e.data->'entities'->>'file' ELSE '' END !~ '[[:cntrl:]]'
               AND CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                        THEN e.data->'entities'->>'file' ELSE '' END !~ '(^|/)\.{1,2}(/|$)'
               AND CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                        THEN e.data->'entities'->>'file' ELSE '' END NOT LIKE '%//%'
               AND (length(CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                                THEN e.data->'entities'->>'file' ELSE '' END)=1
                    OR right(CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                                  THEN e.data->'entities'->>'file' ELSE '' END,1)<>'/')) AS valid_path,
              NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements(
                  CASE WHEN jsonb_typeof(e.data->'detail'->'sites')='array'
                       THEN e.data->'detail'->'sites' ELSE '[]'::jsonb END) site(value)
                 WHERE jsonb_typeof(site.value)<>'string'
                    OR octet_length(site.value#>>'{}') NOT BETWEEN 1 AND 4096
                    OR btrim(site.value#>>'{}')<>site.value#>>'{}'
                    OR site.value#>>'{}' ~ '[[:cntrl:]]'
              ) AS sites_ok,
              EXISTS (
                SELECT 1 FROM jsonb_array_elements_text(
                  CASE WHEN jsonb_typeof(e.data->'detail'->'sites')='array'
                       THEN e.data->'detail'->'sites' ELSE '[]'::jsonb END) site(value)
                 WHERE site.value=CASE WHEN jsonb_typeof(e.data->'detail'->'peer')='string'
                                      THEN e.data->'detail'->>'peer' ELSE '' END
              ) AS peer_in_sites
       ) projected
 LEFT JOIN LATERAL (VALUES
       ('Document root shared by multiple sites','isolation','shared_docroot','shared_docroot','high',80),
       ('Nested document root','isolation','nested_docroot','nested_docroot','high',80),
       ('World-writable document root','permission','world_writable_docroot','world_writable_docroot','high',80),
       ('Document root owned by root','ownership','docroot_owner_root','docroot_owner_drift','medium',55),
       ('No per-site user separation','ownership','no_user_separation','docroot_owner_drift','medium',55),
       ('Cross-site symlink','isolation','cross_site_symlink','cross_site_symlink','high',80)
       ) expected(title,category,rule,attack_type,severity,score)
       ON expected.title=a.title
 WHERE e.type='vuln' AND expected.title IS NOT NULL;

REVOKE ALL ON api_event_site_isolation_evidence FROM PUBLIC;
GRANT SELECT ON api_event_site_isolation_evidence TO "sentineledr-api";
