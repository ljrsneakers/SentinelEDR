-- M4.319a: package/CMS inventories expose only their bounded census envelope.
-- Package/component arrays, identities, versions, site roots, OS metadata and
-- digests remain inside the worker-owned event payload.
CREATE VIEW api_event_inventory_snapshot_evidence WITH (security_barrier=true) AS
SELECT a.org_id,
       a.id AS event_id,
       a.created_at,
       CASE projected.attack_type
         WHEN 'package_inventory' THEN 'package'
         WHEN 'cms_inventory' THEN 'cms'
         ELSE '' END AS kind,
       projected.ecosystem,
       CASE projected.attack_type
         WHEN 'package_inventory' THEN projected.package_count
         WHEN 'cms_inventory' THEN projected.component_count
         ELSE -1 END AS item_count,
       projected.complete_value AS complete,
       (COALESCE(a.fields_ok,false)
        AND a.severity='info' AND a.score=0
        AND derived.top_field_count=5
        AND NOT (e.data ? 'entities')
        AND NOT (e.data ? 'site_id')
        AND jsonb_typeof(e.data->'message')='string'
        AND octet_length(e.data->>'message') BETWEEN 1 AND 256
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 1048576
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'schema_version')='number'
        AND projected.schema_version=1
        AND jsonb_typeof(e.data->'detail'->'ecosystem')='string'
        AND octet_length(projected.ecosystem) BETWEEN 1 AND 128
        AND projected.ecosystem=btrim(projected.ecosystem)
        AND jsonb_typeof(e.data->'detail'->'complete')='boolean'
        AND jsonb_typeof(e.data->'detail'->'digest')='string'
        AND projected.digest ~ '^[0-9a-f]{64}$'
        AND COALESCE(e.trace_key='inventory:'||projected.ecosystem,false)
        AND CASE projected.attack_type
          WHEN 'package_inventory' THEN
            a.title='Software package inventory updated'
            AND derived.detail_field_count=9
            AND derived.package_ecosystem_ok
            AND jsonb_typeof(e.data->'detail'->'os_id')='string'
            AND jsonb_typeof(e.data->'detail'->'os_version')='string'
            AND projected.os_id ~ '^[a-z0-9_]{1,32}$'
            AND projected.os_version ~ '^[A-Za-z0-9._:+-]{1,64}$'
            AND derived.package_os_identity_ok
            AND jsonb_typeof(e.data->'detail'->'packages')='array'
            AND projected.package_count BETWEEN 0 AND 10000
            AND projected.package_count=derived.package_array_count
            AND derived.package_elements_ok
            AND e.data->>'message'='Collected '||projected.package_count::text||' installed source packages for local vulnerability matching'
          WHEN 'cms_inventory' THEN
            a.title='CMS version inventory updated'
            AND derived.detail_field_count=7
            AND projected.ecosystem=ANY(ARRAY[
              'SentinelEDR CMS:wordpress-core','SentinelEDR CMS:wordpress-plugin',
              'SentinelEDR CMS:wordpress-theme','SentinelEDR CMS:eyoucms-core',
              'SentinelEDR CMS:eyoucms-weapp']::text[])
            AND NOT (e.data->'detail' ? 'os_id')
            AND NOT (e.data->'detail' ? 'os_version')
            AND jsonb_typeof(e.data->'detail'->'components')='array'
            AND projected.component_count BETWEEN 0 AND derived.cms_component_limit
            AND projected.component_count=derived.component_array_count
            AND derived.component_elements_ok
            AND e.data->>'message'='Collected '||projected.component_count::text||' CMS component versions for local vulnerability matching'
          ELSE false END
       ) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'detail'->'schema_version')='number'
                         AND (e.data->'detail'->>'schema_version') ~ '^[0-9]{1,3}$'
                    THEN (e.data->'detail'->>'schema_version')::integer ELSE -1 END AS schema_version,
              CASE WHEN jsonb_typeof(e.data->'detail'->'ecosystem')='string'
                         AND octet_length(e.data->'detail'->>'ecosystem') BETWEEN 1 AND 128
                    THEN e.data->'detail'->>'ecosystem' ELSE '' END AS ecosystem,
              CASE WHEN jsonb_typeof(e.data->'detail'->'os_id')='string'
                         AND octet_length(e.data->'detail'->>'os_id') BETWEEN 1 AND 32
                    THEN e.data->'detail'->>'os_id' ELSE '' END AS os_id,
              CASE WHEN jsonb_typeof(e.data->'detail'->'os_version')='string'
                         AND octet_length(e.data->'detail'->>'os_version') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'os_version' ELSE '' END AS os_version,
              CASE WHEN jsonb_typeof(e.data->'detail'->'package_count')='number'
                         AND (e.data->'detail'->>'package_count') ~ '^[0-9]{1,5}$'
                    THEN (e.data->'detail'->>'package_count')::integer ELSE -1 END AS package_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'component_count')='number'
                         AND (e.data->'detail'->>'component_count') ~ '^[0-9]{1,4}$'
                    THEN (e.data->'detail'->>'component_count')::integer ELSE -1 END AS component_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'complete')='boolean'
                    THEN (e.data->'detail'->>'complete')::boolean ELSE false END AS complete_value,
              CASE WHEN jsonb_typeof(e.data->'detail'->'digest')='string'
                         AND octet_length(e.data->'detail'->>'digest')=64
                    THEN e.data->'detail'->>'digest' ELSE '' END AS digest,
              CASE WHEN jsonb_typeof(e.data->'detail'->'packages')='array'
                    THEN e.data->'detail'->'packages' ELSE '[]'::jsonb END AS package_values,
              CASE WHEN jsonb_typeof(e.data->'detail'->'components')='array'
                    THEN e.data->'detail'->'components' ELSE '[]'::jsonb END AS component_values
       ) projected
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data)='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data)) ELSE -1 END AS top_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count,
              jsonb_array_length(projected.package_values) AS package_array_count,
              jsonb_array_length(projected.component_values) AS component_array_count,
              (projected.ecosystem ~ '^Debian:[0-9][0-9._-]{0,31}$'
               OR projected.ecosystem ~ '^Ubuntu:[0-9][0-9._-]{0,31}(:LTS)?$'
               OR projected.ecosystem ~ '^AlmaLinux:[0-9]{1,20}$'
               OR projected.ecosystem ~ '^Rocky Linux:[0-9]{1,20}$'
               OR projected.ecosystem ~ '^Red Hat:[A-Za-z0-9._:+-]{1,96}$'
               OR projected.ecosystem ~ '^SentinelEDR RPM:(centos|centos_stream):[0-9]{1,20}$') AS package_ecosystem_ok,
              CASE projected.os_id
                WHEN 'debian' THEN projected.ecosystem='Debian:'||projected.os_version
                WHEN 'ubuntu' THEN projected.ecosystem='Ubuntu:'||projected.os_version||
                  CASE WHEN projected.os_version=ANY(ARRAY['14.04','16.04','18.04','20.04','22.04','24.04','26.04']::text[])
                       THEN ':LTS' ELSE '' END
                WHEN 'almalinux' THEN projected.ecosystem='AlmaLinux:'||split_part(projected.os_version,'.',1)
                WHEN 'rocky' THEN projected.ecosystem='Rocky Linux:'||split_part(projected.os_version,'.',1)
                WHEN 'rhel' THEN projected.ecosystem ~ '^Red Hat:[A-Za-z0-9._:+-]{1,96}$'
                WHEN 'centos' THEN projected.ecosystem='SentinelEDR RPM:centos:'||split_part(projected.os_version,'.',1)
                WHEN 'centos_stream' THEN projected.ecosystem='SentinelEDR RPM:centos_stream:'||split_part(projected.os_version,'.',1)
                ELSE false END AS package_os_identity_ok,
              CASE WHEN projected.ecosystem IN ('SentinelEDR CMS:wordpress-core','SentinelEDR CMS:eyoucms-core')
                   THEN 256 ELSE 4096 END AS cms_component_limit,
              NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements(projected.package_values) item(value)
                 WHERE jsonb_typeof(item.value)<>'object'
                    OR (SELECT COUNT(*) FROM jsonb_object_keys(
                         CASE WHEN jsonb_typeof(item.value)='object' THEN item.value ELSE '{}'::jsonb END))<>2
                    OR jsonb_typeof(item.value->'name')<>'string'
                    OR jsonb_typeof(item.value->'version')<>'string'
                    OR octet_length(item.value->>'name') NOT BETWEEN 1 AND 256
                    OR octet_length(item.value->>'version') NOT BETWEEN 1 AND 512
                    OR item.value->>'version' !~ '^[A-Za-z0-9][A-Za-z0-9._:+~^-]*$'
                    OR CASE WHEN projected.ecosystem LIKE 'Debian:%' OR projected.ecosystem LIKE 'Ubuntu:%'
                            THEN item.value->>'name' !~ '^[a-z0-9][a-z0-9+.-]{1,255}$'
                            ELSE item.value->>'name' !~ '^[A-Za-z0-9_%][A-Za-z0-9._+%{}-]{0,255}$'
                                 OR item.value->>'name' LIKE '%..%' END
              ) AS package_elements_ok,
              NOT EXISTS (
                SELECT 1 FROM jsonb_array_elements(projected.component_values) item(value)
                 WHERE jsonb_typeof(item.value)<>'object'
                    OR (SELECT COUNT(*) FROM jsonb_object_keys(
                         CASE WHEN jsonb_typeof(item.value)='object' THEN item.value ELSE '{}'::jsonb END))<>5
                    OR jsonb_typeof(item.value->'name')<>'string'
                    OR jsonb_typeof(item.value->'version')<>'string'
                    OR jsonb_typeof(item.value->'kind')<>'string'
                    OR jsonb_typeof(item.value->'instance_key')<>'string'
                    OR jsonb_typeof(item.value->'site_root')<>'string'
                    OR octet_length(item.value->>'name') NOT BETWEEN 1 AND 191
                    OR octet_length(item.value->>'version') NOT BETWEEN 1 AND 512
                    OR item.value->>'version'<>btrim(item.value->>'version')
                    OR item.value->>'version' ~ '[[:cntrl:]]'
                    OR octet_length(item.value->>'instance_key') NOT BETWEEN 2 AND 1024
                    OR item.value->>'instance_key'<>item.value->>'site_root'
                    OR item.value->>'instance_key' NOT LIKE '/%'
                    OR item.value->>'instance_key' ~ '[[:cntrl:]\\]'
                    OR item.value->>'instance_key' ~ '(^|/)\.{1,2}(/|$)'
                    OR item.value->>'instance_key' LIKE '%//%'
                    OR right(item.value->>'instance_key',1)='/'
                    OR CASE projected.ecosystem
                      WHEN 'SentinelEDR CMS:wordpress-core' THEN
                        item.value->>'name'<>'wordpress' OR item.value->>'kind'<>'core'
                      WHEN 'SentinelEDR CMS:wordpress-plugin' THEN
                        item.value->>'kind'<>'plugin' OR item.value->>'name' !~ '^[a-z0-9][a-z0-9._-]{0,190}$'
                      WHEN 'SentinelEDR CMS:wordpress-theme' THEN
                        item.value->>'kind'<>'theme' OR item.value->>'name' !~ '^[a-z0-9][a-z0-9._-]{0,190}$'
                      WHEN 'SentinelEDR CMS:eyoucms-core' THEN
                        item.value->>'name'<>'eyoucms' OR item.value->>'kind'<>'core'
                      WHEN 'SentinelEDR CMS:eyoucms-weapp' THEN
                        item.value->>'kind'<>'plugin' OR item.value->>'name' !~ '^[a-z0-9][a-z0-9._-]{0,190}$'
                      ELSE true END
              ) AS component_elements_ok
       ) derived
 WHERE e.type='vuln'
   AND a.title IN ('Software package inventory updated','CMS version inventory updated')
   AND projected.attack_type IN ('package_inventory','cms_inventory');

REVOKE ALL ON api_event_inventory_snapshot_evidence FROM PUBLIC;
GRANT SELECT ON api_event_inventory_snapshot_evidence TO "sentineledr-api";
