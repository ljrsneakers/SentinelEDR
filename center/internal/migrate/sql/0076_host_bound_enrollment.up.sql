-- M4.327a: bind every generated first-install package to one tenant, one
-- pre-created Server and one canonical hostname. Legacy ENROLL_TOKENS rows keep
-- all target columns NULL and retain the default-tenant compatibility path.

ALTER TABLE public.servers
  ADD CONSTRAINT ux_servers_id_org UNIQUE (id,org_id);

ALTER TABLE public.api_tokens
  ADD COLUMN expected_hostname TEXT,
  ADD COLUMN target_server_id UUID,
  ADD COLUMN target_architecture TEXT,
  ADD COLUMN redeemed_agent_id UUID,
  ADD COLUMN redeemed_server_id UUID,
  ADD COLUMN redeemed_key_fingerprint TEXT;

ALTER TABLE public.api_tokens
  ADD CONSTRAINT api_tokens_install_target_ck CHECK (
    (expected_hostname IS NULL AND target_server_id IS NULL AND target_architecture IS NULL)
    OR
    (expected_hostname IS NOT NULL AND target_server_id IS NOT NULL
      AND target_architecture IN ('amd64','arm64')
      AND octet_length(expected_hostname) BETWEEN 1 AND 253
      AND expected_hostname = lower(expected_hostname)
      AND expected_hostname ~ '^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$'
      AND position('..' in expected_hostname)=0)
  ),
  ADD CONSTRAINT api_tokens_redeemed_identity_ck CHECK (
    (redeemed_agent_id IS NULL AND redeemed_server_id IS NULL AND redeemed_key_fingerprint IS NULL)
    OR
    (redeemed_agent_id IS NOT NULL AND redeemed_server_id IS NOT NULL
      AND redeemed_key_fingerprint ~ '^[0-9a-f]{64}$')
  ),
  ADD CONSTRAINT fk_api_tokens_target_server_org
    FOREIGN KEY (target_server_id,org_id) REFERENCES public.servers(id,org_id),
  ADD CONSTRAINT fk_api_tokens_redeemed_server_org
    FOREIGN KEY (redeemed_server_id,org_id) REFERENCES public.servers(id,org_id);

CREATE UNIQUE INDEX api_tokens_target_server_uidx
  ON public.api_tokens(target_server_id) WHERE target_server_id IS NOT NULL;
CREATE UNIQUE INDEX api_tokens_redeemed_agent_uidx
  ON public.api_tokens(redeemed_agent_id) WHERE redeemed_agent_id IS NOT NULL;

-- Ingest must read exactly the identity columns needed to atomically claim a
-- token and attach the resulting certificate to its pre-created Server. Token
-- names, creator metadata and unrelated token rows remain outside the grant.
GRANT SELECT (org_id,expected_hostname,target_server_id,target_architecture,
  redeemed_agent_id,redeemed_server_id,redeemed_key_fingerprint)
ON public.api_tokens TO "sentineledr-ingest";
REVOKE UPDATE ON public.api_tokens FROM "sentineledr-ingest";
GRANT UPDATE (redeemed_agent_id,redeemed_server_id,redeemed_key_fingerprint)
ON public.api_tokens TO "sentineledr-ingest";
GRANT UPDATE (revoked_at) ON public.api_tokens TO "sentineledr-ingest";
