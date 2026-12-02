-- =====================================================================
-- SentinelEDR  —  PostgreSQL 16 schema
-- 约定：所有业务表含 org_id 实现多租户；时间戳统一 TIMESTAMPTZ。
-- 生产服务角色与精确对象 ACL 由 roles.sh + 0011_service_role_privileges.up.sql 管理；
-- 本参考快照不携带 LOGIN/口令，也不是当前数据库的可执行升级入口。
-- 当前权威 DDL 是 center/internal/migrate/sql/ 下按序执行的迁移（现至 0078）；
-- 不得以本文件替代 migrate 服务或据此推断运行库已达到最新 schema。
-- =====================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";   -- gen_random_uuid()
CREATE EXTENSION IF NOT EXISTS "pg_trgm";    -- 模糊检索
CREATE EXTENSION IF NOT EXISTS "citext";     -- 大小写不敏感 email

-- ------------------------- 枚举类型 ---------------------------------
DO $$ BEGIN
  CREATE TYPE severity_t     AS ENUM ('info','low','medium','high','critical');
  CREATE TYPE finding_status AS ENUM ('open','investigating','contained','resolved','false_positive');
  CREATE TYPE event_type_t   AS ENUM ('fim','webshell','ssh','process','network','weblog','honeypot','integrity','vuln','other');
  CREATE TYPE response_type_t AS ENUM ('block_ip','unblock_ip','quarantine_file','restore_file','kill_process','freeze_process','disable_user','enable_user','fix_perm','stop_service','custom');
  CREATE TYPE response_result AS ENUM ('success','failed','partial','skipped','rolled_back');
  CREATE TYPE agent_status_t  AS ENUM ('online','offline','degraded','enrolling','revoked');
  CREATE TYPE user_role_t     AS ENUM ('owner','admin','analyst','viewer');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- =====================================================================
-- 租户 / 账户域
-- =====================================================================
CREATE TABLE organizations (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name        TEXT NOT NULL,
  plan        TEXT NOT NULL DEFAULT 'standard',
  settings    JSONB NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at  TIMESTAMPTZ
);

CREATE TABLE users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        UUID NOT NULL REFERENCES organizations(id),
  email         CITEXT,
  username      TEXT NOT NULL,
  password_hash TEXT NOT NULL,                    -- argon2id
  role          user_role_t NOT NULL DEFAULT 'viewer',
  mfa_secret_ciphertext BYTEA,
  mfa_secret_nonce BYTEA,
  mfa_secret_key_identity BYTEA,
  mfa_pending_expires_at TIMESTAMPTZ,
  mfa_enabled   BOOLEAN NOT NULL DEFAULT FALSE,
  mfa_enabled_at TIMESTAMPTZ,
  mfa_last_totp_counter BIGINT NOT NULL DEFAULT -1,
  mfa_recovery_hashes BYTEA[] NOT NULL DEFAULT '{}',
  mfa_recovery_key_identity BYTEA,
  last_login_at TIMESTAMPTZ,
  is_active     BOOLEAN NOT NULL DEFAULT TRUE,
  auth_version  BIGINT NOT NULL DEFAULT 1 CHECK (auth_version BETWEEN 1 AND 9007199254740991),
  session_generation BIGINT NOT NULL DEFAULT 0 CHECK (session_generation BETWEEN 0 AND 9007199254740990),
  login_history_generation BIGINT NOT NULL DEFAULT 0 CHECK (login_history_generation BETWEEN 0 AND 9007199254740991),
  access_session_generation BIGINT NOT NULL DEFAULT 0 CHECK (access_session_generation BETWEEN 0 AND 9007199254740991),
  must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at    TIMESTAMPTZ,
  CONSTRAINT ck_users_mfa_state CHECK (
    (mfa_secret_ciphertext IS NULL) = (mfa_secret_nonce IS NULL)
    AND (mfa_secret_ciphertext IS NOT NULL OR mfa_secret_key_identity IS NULL)
    AND (mfa_secret_ciphertext IS NULL OR octet_length(mfa_secret_ciphertext) = 36)
    AND (mfa_secret_nonce IS NULL OR octet_length(mfa_secret_nonce) = 12)
    AND (mfa_secret_key_identity IS NULL OR octet_length(mfa_secret_key_identity) = 32)
    AND (mfa_recovery_key_identity IS NULL OR octet_length(mfa_recovery_key_identity) = 32)
    AND (cardinality(mfa_recovery_hashes) > 0 OR mfa_recovery_key_identity IS NULL)
    AND cardinality(mfa_recovery_hashes) BETWEEN 0 AND 8
    AND mfa_last_totp_counter >= -1
    AND ((mfa_enabled AND mfa_secret_ciphertext IS NOT NULL AND mfa_enabled_at IS NOT NULL
      AND mfa_pending_expires_at IS NULL)
      OR (NOT mfa_enabled AND mfa_enabled_at IS NULL AND cardinality(mfa_recovery_hashes) = 0
        AND mfa_last_totp_counter = -1
        AND ((mfa_secret_ciphertext IS NULL AND mfa_pending_expires_at IS NULL)
          OR (mfa_secret_ciphertext IS NOT NULL AND mfa_pending_expires_at IS NOT NULL
            AND isfinite(mfa_pending_expires_at)))))
  )
);
CREATE UNIQUE INDEX ux_users_org_username ON users(org_id, lower(username)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX ux_users_id_org ON users(id,org_id);
CREATE INDEX ix_users_mfa_pending_expiry
  ON users(mfa_pending_expires_at,id)
  WHERE NOT mfa_enabled AND mfa_pending_expires_at IS NOT NULL;

-- M4.292a：只保存MFA主密钥的域分离非秘密身份。previous/next是稳定
-- 身份而非配置槽位名；API通过受限函数prepare/activate/finalize。
CREATE TABLE mfa_key_identity (
  singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  key_identity BYTEA NOT NULL CHECK (octet_length(key_identity)=32),
  previous_key_identity BYTEA,
  next_key_identity BYTEA,
  bound_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
	CONSTRAINT ck_mfa_key_identity_keyring CHECK (
	  (previous_key_identity IS NULL OR octet_length(previous_key_identity)=32)
	  AND (next_key_identity IS NULL OR octet_length(next_key_identity)=32)
	  AND NOT (previous_key_identity IS NOT NULL AND next_key_identity IS NOT NULL)
	  AND (previous_key_identity IS NULL OR previous_key_identity<>key_identity)
	  AND (next_key_identity IS NULL OR next_key_identity<>key_identity)
	)
);

-- M4.296a：Refresh family同样只保存主密钥的域分离非秘密身份；旧family
-- 在token MAC与数据库摘要均验证成功前保持NULL，不能由批处理猜测归属。
CREATE TABLE refresh_key_identity (
  singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  key_identity BYTEA NOT NULL CHECK (octet_length(key_identity)=32),
  previous_key_identity BYTEA,
  next_key_identity BYTEA,
  CONSTRAINT ck_refresh_key_identity_keyring CHECK (
    (previous_key_identity IS NULL OR octet_length(previous_key_identity)=32)
    AND (next_key_identity IS NULL OR octet_length(next_key_identity)=32)
    AND NOT (previous_key_identity IS NOT NULL AND next_key_identity IS NOT NULL)
    AND (previous_key_identity IS NULL OR previous_key_identity<>key_identity)
    AND (next_key_identity IS NULL OR next_key_identity<>key_identity)
  )
);

CREATE OR REPLACE FUNCTION public.sentineledr_check_or_bind_mfa_key_identity(
  p_key_identity BYTEA,
  p_proof_org_id UUID,
  p_proof_user_id UUID,
  p_proof_ciphertext BYTEA,
  p_proof_nonce BYTEA
)
RETURNS SMALLINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_identity BYTEA;
  has_mfa_material BOOLEAN;
  proof_complete BOOLEAN;
BEGIN
  IF p_key_identity IS NULL OR octet_length(p_key_identity) <> 32 THEN RETURN 0; END IF;
  proof_complete := p_proof_org_id IS NOT NULL AND p_proof_user_id IS NOT NULL
    AND p_proof_ciphertext IS NOT NULL AND p_proof_nonce IS NOT NULL;
  IF proof_complete IS DISTINCT FROM (p_proof_org_id IS NOT NULL OR p_proof_user_id IS NOT NULL
    OR p_proof_ciphertext IS NOT NULL OR p_proof_nonce IS NOT NULL) THEN RETURN 0; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT k.key_identity INTO stored_identity FROM public.mfa_key_identity AS k
   WHERE k.singleton FOR UPDATE;
  IF FOUND THEN
    IF stored_identity=p_key_identity THEN RETURN 1; END IF;
    RETURN 0;
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.users AS u
    WHERE u.mfa_enabled OR u.mfa_enabled_at IS NOT NULL OR u.mfa_secret_ciphertext IS NOT NULL
       OR u.mfa_secret_nonce IS NOT NULL OR u.mfa_pending_expires_at IS NOT NULL
       OR u.mfa_last_totp_counter <> -1 OR cardinality(u.mfa_recovery_hashes)>0)
    INTO has_mfa_material;
  IF NOT has_mfa_material THEN
    INSERT INTO public.mfa_key_identity(singleton,key_identity) VALUES(TRUE,p_key_identity);
    RETURN 1;
  END IF;
  IF proof_complete AND octet_length(p_proof_ciphertext)=36 AND octet_length(p_proof_nonce)=12
     AND EXISTS (SELECT 1 FROM public.users AS u WHERE u.org_id=p_proof_org_id
       AND u.id=p_proof_user_id AND u.mfa_secret_ciphertext=p_proof_ciphertext
       AND u.mfa_secret_nonce=p_proof_nonce) THEN
    INSERT INTO public.mfa_key_identity(singleton,key_identity) VALUES(TRUE,p_key_identity);
    RETURN 1;
  END IF;
  RETURN 2;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_check_or_bind_mfa_keyring(
  p_active_identity BYTEA,
  p_other_identity BYTEA,
  p_proof_org_id UUID,
  p_proof_user_id UUID,
  p_proof_ciphertext BYTEA,
  p_proof_nonce BYTEA
)
RETURNS SMALLINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
  has_mfa_material BOOLEAN;
  proof_complete BOOLEAN;
  old_dependencies BOOLEAN;
BEGIN
  IF p_active_identity IS NULL OR octet_length(p_active_identity)<>32
     OR (p_other_identity IS NOT NULL AND
       (octet_length(p_other_identity)<>32 OR p_other_identity=p_active_identity)) THEN
    RETURN 0;
  END IF;
  proof_complete := p_proof_org_id IS NOT NULL AND p_proof_user_id IS NOT NULL
    AND p_proof_ciphertext IS NOT NULL AND p_proof_nonce IS NOT NULL;
  IF proof_complete IS DISTINCT FROM (p_proof_org_id IS NOT NULL OR p_proof_user_id IS NOT NULL
    OR p_proof_ciphertext IS NOT NULL OR p_proof_nonce IS NOT NULL) THEN
    RETURN 0;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.mfa_key_identity AS k WHERE k.singleton FOR UPDATE;
  IF NOT FOUND THEN
    SELECT EXISTS (SELECT 1 FROM public.users AS u
      WHERE u.mfa_enabled OR u.mfa_enabled_at IS NOT NULL
         OR u.mfa_secret_ciphertext IS NOT NULL OR u.mfa_secret_nonce IS NOT NULL
         OR u.mfa_pending_expires_at IS NOT NULL OR u.mfa_last_totp_counter<>-1
         OR cardinality(u.mfa_recovery_hashes)>0) INTO has_mfa_material;
    IF has_mfa_material AND NOT (proof_complete
      AND octet_length(p_proof_ciphertext)=36 AND octet_length(p_proof_nonce)=12
      AND EXISTS (SELECT 1 FROM public.users AS u
        WHERE u.org_id=p_proof_org_id AND u.id=p_proof_user_id
          AND u.mfa_secret_ciphertext=p_proof_ciphertext
          AND u.mfa_secret_nonce=p_proof_nonce)) THEN
      RETURN 2;
    END IF;
    INSERT INTO public.mfa_key_identity(singleton,key_identity,next_key_identity)
      VALUES(TRUE,p_active_identity,p_other_identity);
    UPDATE public.users SET mfa_secret_key_identity=p_active_identity
      WHERE mfa_secret_ciphertext IS NOT NULL AND mfa_secret_key_identity IS NULL;
    UPDATE public.users SET mfa_recovery_key_identity=p_active_identity
      WHERE cardinality(mfa_recovery_hashes)>0 AND mfa_recovery_key_identity IS NULL;
    RETURN 1;
  END IF;

  IF EXISTS (SELECT 1 FROM public.users AS u
    WHERE (u.mfa_secret_ciphertext IS NOT NULL AND u.mfa_secret_key_identity IS NULL)
       OR (cardinality(u.mfa_recovery_hashes)>0 AND u.mfa_recovery_key_identity IS NULL)) THEN
    RETURN 0;
  END IF;

  IF p_other_identity IS NOT NULL THEN
    IF stored_active=p_active_identity AND stored_previous IS NULL AND stored_next IS NULL THEN
      UPDATE public.mfa_key_identity SET next_key_identity=p_other_identity WHERE singleton;
      RETURN 1;
    END IF;
    IF stored_active=p_active_identity AND stored_previous IS NULL AND stored_next=p_other_identity THEN
      RETURN 1;
    END IF;
    IF stored_active=p_other_identity AND stored_previous IS NULL AND stored_next=p_active_identity THEN
      UPDATE public.mfa_key_identity
         SET key_identity=p_active_identity,previous_key_identity=p_other_identity,next_key_identity=NULL
       WHERE singleton;
      RETURN 1;
    END IF;
    IF stored_active=p_active_identity AND stored_previous=p_other_identity AND stored_next IS NULL THEN
      RETURN 1;
    END IF;
    RETURN 0;
  END IF;

  IF stored_active<>p_active_identity THEN RETURN 0; END IF;
  IF stored_next IS NOT NULL THEN RETURN 1; END IF;
  IF stored_previous IS NULL THEN RETURN 1; END IF;
  SELECT EXISTS (SELECT 1 FROM public.users AS u
    WHERE u.mfa_secret_key_identity=stored_previous
       OR (u.mfa_recovery_key_identity=stored_previous AND cardinality(u.mfa_recovery_hashes)>0))
    INTO old_dependencies;
  IF old_dependencies THEN RETURN 0; END IF;
  UPDATE public.mfa_key_identity SET previous_key_identity=NULL WHERE singleton;
  RETURN 1;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_mfa_active_key_identity_matches(
  p_key_identity BYTEA
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE matched BOOLEAN;
BEGIN
  IF p_key_identity IS NULL OR octet_length(p_key_identity)<>32 THEN RETURN FALSE; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT EXISTS (SELECT 1 FROM public.mfa_key_identity AS k
    WHERE k.singleton AND k.key_identity=p_key_identity) INTO matched;
  RETURN matched;
END;
$$;

-- M4.293a：只在数据库精确处于new active + old previous阶段时，允许API
-- 有界读取旧TOTP候选并用旧密文/nonce/身份三元组CAS换封。恢复码HMAC只计数。
CREATE INDEX ix_users_mfa_secret_key_identity
  ON users(mfa_secret_key_identity,id)
  WHERE mfa_secret_key_identity IS NOT NULL;
CREATE INDEX ix_users_mfa_recovery_key_identity
  ON users(mfa_recovery_key_identity,org_id)
  WHERE mfa_recovery_key_identity IS NOT NULL AND cardinality(mfa_recovery_hashes)>0;

CREATE OR REPLACE FUNCTION public.sentineledr_mfa_rewrap_progress(
  p_org_id UUID,p_target_identity BYTEA,p_source_identity BYTEA
)
RETURNS TABLE(phase SMALLINT,previous_totp BIGINT,previous_recovery_sets BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
BEGIN
  IF p_target_identity IS NULL OR octet_length(p_target_identity)<>32
     OR p_source_identity IS NULL OR octet_length(p_source_identity)<>32
     OR p_target_identity=p_source_identity THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.mfa_key_identity AS k WHERE k.singleton;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  IF stored_active=p_target_identity AND stored_previous IS NULL
     AND stored_next=p_source_identity THEN
    RETURN QUERY SELECT 1::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  IF stored_active IS DISTINCT FROM p_target_identity
     OR stored_previous IS DISTINCT FROM p_source_identity
     OR stored_next IS NOT NULL THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  RETURN QUERY SELECT 2::SMALLINT,
    (SELECT count(*) FROM public.users AS u
      WHERE u.mfa_secret_key_identity=p_source_identity
        AND (p_org_id IS NULL OR u.org_id=p_org_id)),
    (SELECT count(*) FROM public.users AS u
      WHERE u.mfa_recovery_key_identity=p_source_identity
        AND cardinality(u.mfa_recovery_hashes)>0
        AND (p_org_id IS NULL OR u.org_id=p_org_id));
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_rewrap_mfa_totp(
  p_org_id UUID,p_user_id UUID,p_old_ciphertext BYTEA,p_old_nonce BYTEA,
  p_source_identity BYTEA,p_new_ciphertext BYTEA,p_new_nonce BYTEA,p_target_identity BYTEA
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE changed BIGINT;
BEGIN
  IF p_org_id IS NULL OR p_user_id IS NULL
     OR p_old_ciphertext IS NULL OR octet_length(p_old_ciphertext)<>36
     OR p_old_nonce IS NULL OR octet_length(p_old_nonce)<>12
     OR p_source_identity IS NULL OR octet_length(p_source_identity)<>32
     OR p_new_ciphertext IS NULL OR octet_length(p_new_ciphertext)<>36
     OR p_new_nonce IS NULL OR octet_length(p_new_nonce)<>12
     OR p_target_identity IS NULL OR octet_length(p_target_identity)<>32
     OR p_source_identity=p_target_identity THEN
    RETURN FALSE;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  IF NOT EXISTS (SELECT 1 FROM public.mfa_key_identity AS k
    WHERE k.singleton AND k.key_identity=p_target_identity
      AND k.previous_key_identity=p_source_identity AND k.next_key_identity IS NULL) THEN
    RETURN FALSE;
  END IF;
  UPDATE public.users AS u
     SET mfa_secret_ciphertext=p_new_ciphertext,mfa_secret_nonce=p_new_nonce,
         mfa_secret_key_identity=p_target_identity
   WHERE u.org_id=p_org_id AND u.id=p_user_id
     AND u.mfa_secret_ciphertext=p_old_ciphertext
     AND u.mfa_secret_nonce=p_old_nonce
     AND u.mfa_secret_key_identity=p_source_identity;
  GET DIAGNOSTICS changed = ROW_COUNT;
  RETURN changed=1;
END;
$$;

-- M4.294a：带外admin只读取全局轮换阶段与旧依赖聚合计数；绝不返回
-- key identity、用户、密文或恢复摘要。异常/未绑定事实以phase=0失败关闭。
CREATE OR REPLACE FUNCTION public.sentineledr_admin_mfa_key_retirement_status()
RETURNS TABLE(phase SMALLINT,previous_totp BIGINT,previous_recovery_sets BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
  invalid_dependencies BOOLEAN;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:mfa-key-identity',285));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.mfa_key_identity AS k WHERE k.singleton;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  IF stored_previous IS NULL THEN
    SELECT EXISTS (SELECT 1 FROM public.users AS u
      WHERE (u.mfa_secret_ciphertext IS NOT NULL
             AND u.mfa_secret_key_identity IS DISTINCT FROM stored_active)
         OR (cardinality(u.mfa_recovery_hashes)>0
             AND u.mfa_recovery_key_identity IS DISTINCT FROM stored_active))
      INTO invalid_dependencies;
    IF invalid_dependencies THEN
      RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
      RETURN;
    END IF;
    IF stored_next IS NULL THEN
      RETURN QUERY SELECT 1::SMALLINT,0::BIGINT,0::BIGINT;
    ELSE
      RETURN QUERY SELECT 2::SMALLINT,0::BIGINT,0::BIGINT;
    END IF;
    RETURN;
  END IF;
  IF stored_next IS NOT NULL THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.users AS u
    WHERE (u.mfa_secret_ciphertext IS NOT NULL
           AND u.mfa_secret_key_identity<>stored_active
           AND u.mfa_secret_key_identity<>stored_previous)
       OR (cardinality(u.mfa_recovery_hashes)>0
           AND u.mfa_recovery_key_identity<>stored_active
           AND u.mfa_recovery_key_identity<>stored_previous)
       OR (u.mfa_secret_ciphertext IS NOT NULL AND u.mfa_secret_key_identity IS NULL)
       OR (cardinality(u.mfa_recovery_hashes)>0 AND u.mfa_recovery_key_identity IS NULL))
    INTO invalid_dependencies;
  IF invalid_dependencies THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  RETURN QUERY SELECT 3::SMALLINT,
    (SELECT count(*) FROM public.users AS u
      WHERE u.mfa_secret_ciphertext IS NOT NULL
        AND u.mfa_secret_key_identity=stored_previous),
    (SELECT count(*) FROM public.users AS u
      WHERE cardinality(u.mfa_recovery_hashes)>0
        AND u.mfa_recovery_key_identity=stored_previous);
END;
$$;

CREATE TABLE user_login_history (
  user_id       UUID NOT NULL,
  org_id        UUID NOT NULL,
  slot          SMALLINT NOT NULL CHECK (slot BETWEEN 0 AND 99),
  generation    BIGINT NOT NULL CHECK (generation BETWEEN 1 AND 9007199254740991),
  method        TEXT NOT NULL CHECK (method IN ('password','password_totp','password_recovery')),
  session_kind  TEXT NOT NULL CHECK (session_kind IN ('full','password_change')),
  occurred_at   TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (user_id,slot),
  UNIQUE (user_id,generation),
  FOREIGN KEY (user_id,org_id) REFERENCES users(id,org_id),
  CHECK (slot=(generation % 100)::smallint)
);
CREATE INDEX ix_user_login_history_read
  ON user_login_history(org_id,user_id,generation DESC);

CREATE TABLE user_sessions (
  user_id UUID NOT NULL,
  org_id UUID NOT NULL,
  slot SMALLINT NOT NULL CHECK (slot BETWEEN 0 AND 15),
  id UUID NOT NULL,
  generation BIGINT NOT NULL CHECK (generation BETWEEN 1 AND 9007199254740991),
  auth_version BIGINT NOT NULL CHECK (auth_version BETWEEN 1 AND 9007199254740991),
  session_kind TEXT NOT NULL CHECK (session_kind IN ('full','password_change')),
  auth_method TEXT NOT NULL DEFAULT 'unknown'
    CHECK (auth_method IN ('unknown','password','password_totp','password_recovery')),
  display_name TEXT NOT NULL DEFAULT '' CHECK (octet_length(display_name) BETWEEN 0 AND 64),
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at >= created_at),
  revoked_at TIMESTAMPTZ,
  refresh_generation BIGINT,
  refresh_current_hash BYTEA,
  refresh_previous_hash BYTEA,
  refresh_previous_valid_until TIMESTAMPTZ,
  refresh_expires_at TIMESTAMPTZ,
  refresh_csrf_hash BYTEA,
  refresh_key_identity BYTEA,
  PRIMARY KEY (user_id,slot),
  UNIQUE (id),
  UNIQUE (user_id,generation),
  FOREIGN KEY (user_id,org_id) REFERENCES users(id,org_id),
  CHECK (slot=(generation % 16)::smallint),
  CHECK (revoked_at IS NULL OR revoked_at >= created_at),
  CONSTRAINT ck_user_sessions_refresh_state CHECK (
    (refresh_generation IS NULL AND refresh_current_hash IS NULL
      AND refresh_previous_hash IS NULL AND refresh_previous_valid_until IS NULL
      AND refresh_expires_at IS NULL AND refresh_csrf_hash IS NULL
      AND refresh_key_identity IS NULL)
    OR
    (session_kind='full'
      AND refresh_generation BETWEEN 1 AND 9007199254740991
      AND octet_length(refresh_current_hash)=32
      AND octet_length(refresh_csrf_hash)=32
      AND (refresh_key_identity IS NULL OR octet_length(refresh_key_identity)=32)
      AND refresh_expires_at >= expires_at
      AND (refresh_previous_hash IS NULL) = (refresh_previous_valid_until IS NULL)
      AND (refresh_previous_hash IS NULL OR octet_length(refresh_previous_hash)=32)
      AND (refresh_previous_valid_until IS NULL
        OR (refresh_previous_valid_until >= created_at AND refresh_previous_valid_until <= refresh_expires_at)))
  )
);
CREATE INDEX ix_user_sessions_read ON user_sessions(org_id,user_id,generation DESC);

CREATE OR REPLACE FUNCTION public.sentineledr_check_or_bind_refresh_keyring(
  p_active_identity BYTEA,p_other_identity BYTEA
)
RETURNS SMALLINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
  authority TIMESTAMPTZ;
  blocking_dependencies BOOLEAN;
  invalid_dependencies BOOLEAN;
BEGIN
  IF p_active_identity IS NULL OR octet_length(p_active_identity)<>32
     OR (p_other_identity IS NOT NULL AND
       (octet_length(p_other_identity)<>32 OR p_other_identity=p_active_identity)) THEN
    RETURN 0;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.refresh_key_identity AS k WHERE k.singleton FOR UPDATE;
  IF NOT FOUND THEN
    INSERT INTO public.refresh_key_identity(singleton,key_identity,next_key_identity)
      VALUES(TRUE,p_active_identity,p_other_identity);
    RETURN 1;
  END IF;
  IF p_other_identity IS NOT NULL THEN
    IF stored_active=p_active_identity AND stored_previous IS NULL AND stored_next IS NULL THEN
      UPDATE public.refresh_key_identity SET next_key_identity=p_other_identity WHERE singleton;
      RETURN 1;
    END IF;
    IF stored_active=p_active_identity AND stored_previous IS NULL AND stored_next=p_other_identity THEN
      RETURN 1;
    END IF;
    IF stored_active=p_other_identity AND stored_previous IS NULL AND stored_next=p_active_identity THEN
      UPDATE public.refresh_key_identity
         SET key_identity=p_active_identity,previous_key_identity=p_other_identity,next_key_identity=NULL
       WHERE singleton;
      RETURN 1;
    END IF;
    IF stored_active=p_active_identity AND stored_previous=p_other_identity AND stored_next IS NULL THEN
      RETURN 1;
    END IF;
    RETURN 0;
  END IF;
  IF stored_active<>p_active_identity THEN RETURN 0; END IF;
  IF stored_next IS NOT NULL THEN RETURN 1; END IF;
  IF stored_previous IS NULL THEN RETURN 1; END IF;
  authority := statement_timestamp();
  SELECT EXISTS (SELECT 1 FROM public.user_sessions AS us
    WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
      AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NOT NULL
      AND us.refresh_key_identity<>stored_active
      AND us.refresh_key_identity<>stored_previous) INTO invalid_dependencies;
  IF invalid_dependencies THEN RETURN 0; END IF;
  SELECT EXISTS (SELECT 1 FROM public.user_sessions AS us
    WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
      AND us.refresh_expires_at>authority
      AND (us.refresh_key_identity=stored_previous OR us.refresh_key_identity IS NULL))
    INTO blocking_dependencies;
  IF blocking_dependencies THEN RETURN 0; END IF;
  UPDATE public.refresh_key_identity SET previous_key_identity=NULL WHERE singleton;
  RETURN 1;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_refresh_active_key_identity_matches(p_key_identity BYTEA)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE matched BOOLEAN;
BEGIN
  IF p_key_identity IS NULL OR octet_length(p_key_identity)<>32 THEN RETURN FALSE; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296));
  SELECT EXISTS (SELECT 1 FROM public.refresh_key_identity AS k
    WHERE k.singleton AND k.key_identity=p_key_identity) INTO matched;
  RETURN matched;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_refresh_key_identity_is_configured(p_key_identity BYTEA)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE matched BOOLEAN;
BEGIN
  IF p_key_identity IS NULL OR octet_length(p_key_identity)<>32 THEN RETURN FALSE; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296));
  SELECT EXISTS (SELECT 1 FROM public.refresh_key_identity AS k
    WHERE k.singleton AND (k.key_identity=p_key_identity OR k.previous_key_identity=p_key_identity))
    INTO matched;
  RETURN matched;
END;
$$;

CREATE OR REPLACE FUNCTION public.sentineledr_admin_refresh_key_retirement_status()
RETURNS TABLE(phase SMALLINT,previous_live_families BIGINT,unknown_live_families BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  stored_active BYTEA;
  stored_previous BYTEA;
  stored_next BYTEA;
  authority TIMESTAMPTZ;
  invalid_dependencies BOOLEAN;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('sentineledr:refresh-key-identity',296));
  SELECT k.key_identity,k.previous_key_identity,k.next_key_identity
    INTO stored_active,stored_previous,stored_next
    FROM public.refresh_key_identity AS k WHERE k.singleton;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  authority := statement_timestamp();
  IF stored_previous IS NULL THEN
    SELECT EXISTS (SELECT 1 FROM public.user_sessions AS us
      WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
        AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NOT NULL
        AND us.refresh_key_identity<>stored_active) INTO invalid_dependencies;
    IF invalid_dependencies THEN
      RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
      RETURN;
    END IF;
    RETURN QUERY SELECT CASE WHEN stored_next IS NULL THEN 1 ELSE 2 END::SMALLINT,
      0::BIGINT,
      (SELECT count(*) FROM public.user_sessions AS us
        WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
          AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NULL);
    RETURN;
  END IF;
  IF stored_next IS NOT NULL THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  SELECT EXISTS (SELECT 1 FROM public.user_sessions AS us
    WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
      AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NOT NULL
      AND us.refresh_key_identity<>stored_active AND us.refresh_key_identity<>stored_previous)
    INTO invalid_dependencies;
  IF invalid_dependencies THEN
    RETURN QUERY SELECT 0::SMALLINT,0::BIGINT,0::BIGINT;
    RETURN;
  END IF;
  RETURN QUERY SELECT 3::SMALLINT,
    (SELECT count(*) FROM public.user_sessions AS us
      WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
        AND us.refresh_expires_at>authority AND us.refresh_key_identity=stored_previous),
    (SELECT count(*) FROM public.user_sessions AS us
      WHERE us.revoked_at IS NULL AND us.refresh_generation IS NOT NULL
        AND us.refresh_expires_at>authority AND us.refresh_key_identity IS NULL);
END;
$$;

CREATE OR REPLACE FUNCTION bump_user_auth_version()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF OLD.auth_version >= 9007199254740991 THEN
    RAISE EXCEPTION 'account authorization version exhausted' USING ERRCODE = '22003';
  END IF;
  NEW.auth_version := OLD.auth_version + 1;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_users_auth_version
BEFORE UPDATE OF password_hash, role, is_active, deleted_at, must_change_password, session_generation, mfa_enabled ON users
FOR EACH ROW
WHEN (
  OLD.password_hash IS DISTINCT FROM NEW.password_hash OR
  OLD.role IS DISTINCT FROM NEW.role OR
  OLD.is_active IS DISTINCT FROM NEW.is_active OR
  OLD.deleted_at IS DISTINCT FROM NEW.deleted_at OR
  OLD.must_change_password IS DISTINCT FROM NEW.must_change_password OR
  OLD.session_generation IS DISTINCT FROM NEW.session_generation OR
  OLD.mfa_enabled IS DISTINCT FROM NEW.mfa_enabled
)
EXECUTE FUNCTION bump_user_auth_version();
CREATE INDEX ix_users_org_created ON users(org_id,created_at DESC,id DESC) WHERE deleted_at IS NULL;
CREATE INDEX ix_users_org_deleted ON users(org_id,deleted_at DESC,id DESC) WHERE deleted_at IS NOT NULL;

-- M4.284a：Worker只通过固定批量的受限函数物理清理已过期pending TOTP材料；
-- 它不获得users或MFA秘密列的通用读写权限。
CREATE OR REPLACE FUNCTION public.sentineledr_sweep_expired_mfa_pending()
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  cleared_count BIGINT;
BEGIN
  WITH candidates AS MATERIALIZED (
    SELECT u.id,u.mfa_pending_expires_at
      FROM public.users AS u
     WHERE NOT u.mfa_enabled
       AND u.mfa_pending_expires_at IS NOT NULL
       AND u.mfa_pending_expires_at <= statement_timestamp()
     ORDER BY u.mfa_pending_expires_at,u.id
     LIMIT 256
     FOR UPDATE SKIP LOCKED
  ), cleared AS (
    UPDATE public.users AS u
       SET mfa_secret_ciphertext=NULL,
           mfa_secret_nonce=NULL,
           mfa_secret_key_identity=NULL,
           mfa_pending_expires_at=NULL
      FROM candidates AS c
     WHERE u.id=c.id
       AND NOT u.mfa_enabled
       AND u.mfa_pending_expires_at=c.mfa_pending_expires_at
       AND u.mfa_pending_expires_at <= statement_timestamp()
    RETURNING u.id
  )
  SELECT count(*) INTO cleared_count FROM cleared;
  RETURN cleared_count;
END;
$$;

-- 每组织一份 AI Provider 配置。密钥只保存应用层 AES-GCM 密文，明文不落库。
CREATE TABLE ai_settings (
  org_id              UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  enabled             BOOLEAN NOT NULL DEFAULT FALSE,
  provider            TEXT NOT NULL DEFAULT 'none',
  model               TEXT NOT NULL DEFAULT '',
  endpoint            TEXT NOT NULL DEFAULT '',
  api_key_ciphertext  BYTEA NOT NULL DEFAULT ''::bytea,
  api_key_nonce       BYTEA NOT NULL DEFAULT ''::bytea,
  version             BIGINT NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 2147483647),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (provider IN ('none','deepseek','anthropic','local')),
  CHECK ((enabled AND provider <> 'none') OR NOT enabled),
  CHECK ((octet_length(api_key_ciphertext)=0) = (octet_length(api_key_nonce)=0))
);

CREATE TABLE api_tokens (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL REFERENCES organizations(id),
  name        TEXT NOT NULL,
  token_hash  TEXT NOT NULL,                      -- 仅存哈希
  scopes      TEXT[] NOT NULL DEFAULT '{}',
  expires_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at  TIMESTAMPTZ,
  expected_hostname TEXT,
  target_server_id UUID,
  target_architecture TEXT,
  redeemed_agent_id UUID,
  redeemed_server_id UUID,
  redeemed_key_fingerprint TEXT,
  CHECK (
    (expected_hostname IS NULL AND target_server_id IS NULL AND target_architecture IS NULL)
    OR (expected_hostname IS NOT NULL AND target_server_id IS NOT NULL
      AND target_architecture IN ('amd64','arm64')
      AND octet_length(expected_hostname) BETWEEN 1 AND 253
      AND expected_hostname=lower(expected_hostname)
      AND expected_hostname ~ '^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$'
      AND position('..' in expected_hostname)=0)
  ),
  CHECK (
    (redeemed_agent_id IS NULL AND redeemed_server_id IS NULL AND redeemed_key_fingerprint IS NULL)
    OR (redeemed_agent_id IS NOT NULL AND redeemed_server_id IS NOT NULL
      AND redeemed_key_fingerprint ~ '^[0-9a-f]{64}$')
  )
);

CREATE TABLE audit_logs (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id      UUID NOT NULL,
  user_id     UUID,
  action      TEXT NOT NULL,
  target_type TEXT,
  target_id   TEXT,
  detail      JSONB NOT NULL DEFAULT '{}',
  ip          INET,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_audit_finding_status_history
  ON audit_logs(org_id,target_id,id DESC)
  WHERE target_type='finding' AND action='finding.status_changed';
CREATE INDEX ix_audit_finding_assignment_history
  ON audit_logs(org_id,target_id,id DESC)
  WHERE target_type='finding' AND action='finding.assignee_changed';

-- M4.289a：admin引导需要partial-index冲突判断，但admin capability不得获得用户名
-- 枚举读权；完整upsert因此收口在固定SECURITY DEFINER函数内。迁移0043负责撤销
-- 历史users直写/读取并只授函数EXECUTE。
CREATE OR REPLACE FUNCTION public.sentineledr_admin_upsert_user(
  p_org_id UUID,
  p_username TEXT,
  p_password_hash TEXT,
  p_role public.user_role_t,
  p_reactivate BOOLEAN
)
RETURNS TABLE(user_id UUID)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
  INSERT INTO public.users (org_id,username,password_hash,role,is_active,must_change_password)
  VALUES (p_org_id,p_username,p_password_hash,p_role,TRUE,FALSE)
  ON CONFLICT (org_id,pg_catalog.lower(username)) WHERE deleted_at IS NULL
  DO UPDATE SET
    password_hash=EXCLUDED.password_hash,
    role=EXCLUDED.role,
    is_active=TRUE,
    must_change_password=FALSE
  WHERE public.users.is_active OR p_reactivate
  RETURNING public.users.id
$function$;

-- M4.274a：adminctl只通过受限SECURITY DEFINER函数执行active owner的MFA灾备；
-- 运行身份本身不获得username、MFA秘密或audit_logs读取权限。迁移0037负责精确EXECUTE授权。
CREATE OR REPLACE FUNCTION public.sentineledr_admin_reset_user_mfa(
  p_org_id UUID,
  p_username TEXT,
  p_approved BOOLEAN
)
RETURNS TABLE(user_id UUID, auth_version BIGINT, changed BOOLEAN)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_target_id UUID;
  v_target_version BIGINT;
  v_target_mfa_enabled BOOLEAN;
  v_replay_ok BOOLEAN;
BEGIN
  IF p_org_id IS NULL OR p_username IS NULL OR p_approved IS DISTINCT FROM TRUE
     OR octet_length(p_username) NOT BETWEEN 1 AND 4096 THEN
    RAISE EXCEPTION 'invalid MFA disaster recovery request' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_org_id::text, 263));
  SELECT u.id, u.auth_version, u.mfa_enabled
    INTO v_target_id, v_target_version, v_target_mfa_enabled
    FROM public.users AS u
   WHERE u.org_id=p_org_id AND lower(u.username)=lower(p_username)
     AND u.role='owner'::public.user_role_t AND u.is_active AND u.deleted_at IS NULL
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'MFA disaster recovery target unavailable' USING ERRCODE='P0002';
  END IF;
  IF NOT v_target_mfa_enabled THEN
    SELECT EXISTS (
      SELECT 1 FROM public.audit_logs AS a
       WHERE a.org_id=p_org_id AND a.user_id IS NULL AND a.action='user.mfa_reset'
         AND a.target_type='user' AND a.target_id=v_target_id::text
         AND a.detail->>'auth_version'=v_target_version::text
         AND a.detail->>'method'='adminctl_disaster_recovery'
    ) INTO v_replay_ok;
    IF NOT v_replay_ok THEN
      RAISE EXCEPTION 'MFA is not enabled for disaster recovery' USING ERRCODE='P0001';
    END IF;
    RETURN QUERY SELECT v_target_id,v_target_version,FALSE;
    RETURN;
  END IF;
  UPDATE public.users AS u SET
    mfa_enabled=FALSE,mfa_enabled_at=NULL,mfa_secret_ciphertext=NULL,mfa_secret_nonce=NULL,
    mfa_secret_key_identity=NULL,mfa_pending_expires_at=NULL,mfa_last_totp_counter=-1,
    mfa_recovery_hashes='{}'::bytea[],mfa_recovery_key_identity=NULL
   WHERE u.id=v_target_id AND u.org_id=p_org_id AND u.auth_version=v_target_version
     AND u.mfa_enabled AND u.role='owner'::public.user_role_t AND u.is_active
     AND u.deleted_at IS NULL
  RETURNING u.auth_version INTO v_target_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'MFA disaster recovery target changed' USING ERRCODE='40001';
  END IF;
  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES (p_org_id,NULL,'user.mfa_reset','user',v_target_id::text,
    jsonb_build_object('auth_version',v_target_version,'method','adminctl_disaster_recovery'));
  RETURN QUERY SELECT v_target_id,v_target_version,TRUE;
END;
$$;

-- =====================================================================
-- 资产域
-- =====================================================================
CREATE TABLE servers (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       UUID NOT NULL REFERENCES organizations(id),
  hostname     TEXT NOT NULL,
  primary_ip   INET,
  os           TEXT,                  -- ubuntu/debian/centos
  os_version   TEXT,
  panel        TEXT,                  -- baota/none
  labels       JSONB NOT NULL DEFAULT '{}',
  risk_score   INT NOT NULL DEFAULT 0,
  status       agent_status_t NOT NULL DEFAULT 'enrolling',
  last_seen_at TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at   TIMESTAMPTZ
);
CREATE INDEX ix_servers_org ON servers(org_id) WHERE deleted_at IS NULL;
ALTER TABLE servers ADD CONSTRAINT ux_servers_id_org UNIQUE(id,org_id);
ALTER TABLE api_tokens
  ADD CONSTRAINT fk_api_tokens_target_server_org
    FOREIGN KEY(target_server_id,org_id) REFERENCES servers(id,org_id),
  ADD CONSTRAINT fk_api_tokens_redeemed_server_org
    FOREIGN KEY(redeemed_server_id,org_id) REFERENCES servers(id,org_id);
CREATE UNIQUE INDEX api_tokens_target_server_uidx
  ON api_tokens(target_server_id) WHERE target_server_id IS NOT NULL;
CREATE UNIQUE INDEX api_tokens_redeemed_agent_uidx
  ON api_tokens(redeemed_agent_id) WHERE redeemed_agent_id IS NOT NULL;

CREATE TABLE agents (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id     UUID NOT NULL UNIQUE REFERENCES servers(id),
  org_id        UUID NOT NULL REFERENCES organizations(id),
  version       TEXT,
  cert_fpr      TEXT,                  -- 客户端证书指纹
  capabilities  JSONB NOT NULL DEFAULT '{}',  -- {fanotify:true,ebpf:false}
  config_version INT NOT NULL DEFAULT 0,
  last_heartbeat TIMESTAMPTZ,
  status        agent_status_t NOT NULL DEFAULT 'enrolling',
  lifecycle_version BIGINT NOT NULL DEFAULT 1
    CHECK (lifecycle_version BETWEEN 1 AND 9007199254740991),
  revoked_at    TIMESTAMPTZ,
  enrolled_at   TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (revoked_at IS NULL OR status='revoked'),
  CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE TABLE agent_configs (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL REFERENCES organizations(id),
  name        TEXT NOT NULL,
  version     INT NOT NULL,
  config      JSONB NOT NULL,          -- 采集器/阈值/白名单/响应策略
  signature   TEXT,                    -- Ed25519 签名
  is_default  BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sites (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  server_id    UUID NOT NULL REFERENCES servers(id),
  org_id       UUID NOT NULL REFERENCES organizations(id),
  domain       TEXT NOT NULL,
  doc_root     TEXT NOT NULL,          -- /www/wwwroot/xxx
  "system_user" TEXT,                  -- 站点运行用户（隔离维度）；PG16 起 system_user 为保留字,须加引号
  cms          TEXT,                   -- wordpress/eyoucms/woocommerce/custom
  php_version  TEXT,
  labels       JSONB NOT NULL DEFAULT '{}',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at   TIMESTAMPTZ
);
CREATE INDEX ix_sites_server ON sites(server_id) WHERE deleted_at IS NULL;

-- =====================================================================
-- 遥测域
-- =====================================================================
-- events 按月 RANGE 分区（原始遥测留证）
CREATE TABLE events (
  id          BIGINT GENERATED ALWAYS AS IDENTITY,
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  site_id     UUID,
  agent_seq   BIGINT,                  -- Agent 单调序号（幂等，协议范围 1..9223372036854775807）
  type        event_type_t NOT NULL,
  data        JSONB NOT NULL,
  trace_key   TEXT,                    -- 溯源缝合键（ip/session/inode/pid谱系）
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);
-- 初始分区（实际由定时任务/pg_partman 滚动创建）
CREATE TABLE events_default PARTITION OF events DEFAULT;
CREATE INDEX ix_events_lookup ON events(org_id, server_id, type, created_at DESC);
CREATE INDEX ix_events_trace  ON events(trace_key, created_at) WHERE trace_key IS NOT NULL;
CREATE INDEX ix_events_data   ON events USING GIN(data);

CREATE TABLE ssh_logs (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  src_ip      INET NOT NULL,
  username    TEXT,
  result      TEXT NOT NULL,          -- failed/accepted/invalid_user
  method      TEXT,                   -- password/publickey
  country     TEXT,
  is_anomaly  BOOLEAN NOT NULL DEFAULT FALSE,  -- 异地/非常时段/root远程
  raw         TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_ssh_bruteforce ON ssh_logs(server_id, src_ip, created_at DESC);
CREATE INDEX ix_ssh_result     ON ssh_logs(result, created_at DESC);

CREATE TABLE process_events (
  id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id       UUID NOT NULL,
  server_id    UUID NOT NULL,
  pid          INT,
  ppid         INT,
  uid          INT,
  username     TEXT,
  exe          TEXT,
  cmdline      TEXT,
  cwd          TEXT,
  sha256       TEXT,
  cpu_pct      REAL,
  flags        JSONB NOT NULL DEFAULT '{}',  -- {miner:true,hidden:true,high_cpu:true}
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_proc_server ON process_events(server_id, created_at DESC);
CREATE INDEX ix_proc_sha    ON process_events(sha256) WHERE sha256 IS NOT NULL;

CREATE TABLE network_connections (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  pid         INT,
  process     TEXT,
  laddr       INET,
  lport       INT,
  raddr       INET,
  rport       INT,
  state       TEXT,
  direction   TEXT,                   -- inbound/outbound
  is_suspicious BOOLEAN NOT NULL DEFAULT FALSE,  -- C2端口/未知外连
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_net_server ON network_connections(server_id, created_at DESC);
CREATE INDEX ix_net_raddr  ON network_connections(raddr, rport);

CREATE TABLE web_access_logs (
  id          BIGINT GENERATED ALWAYS AS IDENTITY,
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  site_id     UUID,
  src_ip      INET NOT NULL,
  method      TEXT,
  path        TEXT,
  status      INT,
  ua          TEXT,
  referer     TEXT,
  attack_type TEXT,                   -- sqli/xss/scan/upload/lfi/rce/null
  score       INT NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);
CREATE TABLE web_access_logs_default PARTITION OF web_access_logs DEFAULT;
CREATE INDEX ix_web_site  ON web_access_logs(site_id, created_at DESC);
CREATE INDEX ix_web_srcip ON web_access_logs(src_ip, created_at DESC);
CREATE INDEX ix_web_attack ON web_access_logs(attack_type, created_at DESC) WHERE attack_type IS NOT NULL;

-- =====================================================================
-- 检测域
-- =====================================================================
CREATE TABLE security_rules (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID REFERENCES organizations(id),   -- NULL = 内置全局规则
  name        TEXT NOT NULL,
  category    TEXT NOT NULL,          -- webshell/ssh/process/weblog/fim...
  conditions  JSONB NOT NULL,         -- YARA-like DSL
  score       INT NOT NULL DEFAULT 50,
  severity    severity_t NOT NULL DEFAULT 'medium',
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  version     INT NOT NULL DEFAULT 1,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_rules_cat ON security_rules(category) WHERE enabled;
CREATE UNIQUE INDEX ux_security_rules_tenant_event_name
    ON security_rules (org_id, lower(name))
 WHERE org_id IS NOT NULL AND conditions->>'schema' = 'event-v1';
CREATE INDEX ix_security_rules_tenant_event_enabled
    ON security_rules (org_id, category)
 WHERE enabled AND org_id IS NOT NULL AND conditions->>'schema' = 'event-v1';

CREATE TABLE findings (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       UUID NOT NULL REFERENCES organizations(id),
  server_id    UUID NOT NULL,
  site_id      UUID,
  rule_id      UUID REFERENCES security_rules(id),
  event_id     BIGINT,                 -- 关联原始事件
  type         event_type_t NOT NULL,
  title        TEXT NOT NULL,
  description  TEXT,
  score        INT NOT NULL DEFAULT 0, -- 0-100
  confidence   REAL NOT NULL DEFAULT 0.5,
  severity     severity_t NOT NULL DEFAULT 'medium',
  status       finding_status NOT NULL DEFAULT 'open',
  entities     JSONB NOT NULL DEFAULT '{}',  -- {ip,file,pid,user,url,session}
  chain_id     UUID,                   -- 归属攻击链
  ai_summary   TEXT,
  version      BIGINT NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
  assignee_user_id UUID REFERENCES users(id),
  assignee_version BIGINT NOT NULL DEFAULT 1 CHECK (assignee_version BETWEEN 1 AND 9007199254740991),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (id,org_id)
);
CREATE INDEX ix_findings_triage ON findings(org_id, severity, status, created_at DESC);
CREATE INDEX ix_findings_server ON findings(server_id, created_at DESC);
CREATE INDEX ix_findings_entities ON findings USING GIN(entities);
CREATE INDEX ix_findings_assignee ON findings(org_id,assignee_user_id,created_at DESC)
 WHERE assignee_user_id IS NOT NULL;

CREATE TABLE finding_comments (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  request_id  UUID NOT NULL,
  org_id      UUID NOT NULL REFERENCES organizations(id),
  finding_id  UUID NOT NULL REFERENCES findings(id),
  user_id     UUID NOT NULL REFERENCES users(id),
  body        TEXT NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 4096),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, request_id)
);
CREATE INDEX ix_finding_comments_timeline
  ON finding_comments(org_id,finding_id,id DESC);

CREATE TABLE user_notifications (
  id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id            UUID NOT NULL REFERENCES organizations(id),
  recipient_user_id UUID NOT NULL REFERENCES users(id),
  finding_id        UUID NOT NULL REFERENCES findings(id),
  source_audit_id   BIGINT UNIQUE REFERENCES audit_logs(id),
  source_comment_id BIGINT UNIQUE REFERENCES finding_comments(id),
  kind              TEXT NOT NULL CHECK (kind IN ('assigned','status_changed','comment_added')),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  read_at           TIMESTAMPTZ,
  CHECK (
    (kind IN ('assigned','status_changed')
      AND source_audit_id IS NOT NULL AND source_comment_id IS NULL)
    OR
    (kind='comment_added'
      AND source_audit_id IS NULL AND source_comment_id IS NOT NULL)
  ),
  CHECK (read_at IS NULL OR read_at >= created_at)
);
CREATE INDEX ix_user_notifications_inbox
  ON user_notifications(org_id,recipient_user_id,id DESC);
CREATE INDEX ix_user_notifications_unread
  ON user_notifications(org_id,recipient_user_id)
  WHERE read_at IS NULL;

CREATE TABLE user_notification_preferences (
  org_id                  UUID NOT NULL,
  user_id                 UUID NOT NULL,
  status_changed_enabled  BOOLEAN NOT NULL DEFAULT TRUE,
  comment_added_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
  version                 BIGINT NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id,user_id),
  FOREIGN KEY (user_id,org_id) REFERENCES users(id,org_id)
);

CREATE TABLE file_baselines (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  site_id     UUID,
  path        TEXT NOT NULL,
  sha256      TEXT NOT NULL,
  mode        INT,
  uid         INT,
  gid         INT,
  size        BIGINT,
  inode       BIGINT,
  mtime       TIMESTAMPTZ,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ux_baseline_path ON file_baselines(server_id, path);

CREATE TABLE file_changes (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  site_id     UUID,
  path        TEXT NOT NULL,
  change      TEXT NOT NULL,          -- created/modified/deleted/perm_changed/moved
  old_sha256  TEXT,
  new_sha256  TEXT,
  old_mode    INT,
  new_mode    INT,
  actor_pid   INT,                    -- fanotify 拿到的写入进程
  actor_user  TEXT,
  is_php      BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_filechg_server ON file_changes(server_id, created_at DESC);
CREATE INDEX ix_filechg_php ON file_changes(server_id, created_at DESC) WHERE is_php;

CREATE TABLE malware_samples (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       UUID NOT NULL,
  server_id    UUID NOT NULL,
  finding_id   UUID REFERENCES findings(id),
  original_path TEXT NOT NULL,
  sha256       TEXT NOT NULL,
  size         BIGINT,
  storage_ref  TEXT,                  -- 加密封存对象引用
  verdict      TEXT,                  -- webshell/miner/backdoor/suspicious
  quarantined  BOOLEAN NOT NULL DEFAULT TRUE,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =====================================================================
-- 情报 / 响应域
-- =====================================================================
CREATE TABLE threat_intel (
  ip          INET PRIMARY KEY,
  score       INT NOT NULL DEFAULT 0, -- 0-100
  categories  TEXT[] NOT NULL DEFAULT '{}',
  sources     JSONB NOT NULL DEFAULT '{}',  -- {abuseipdb:..,otx:..,spamhaus:..}
  country     TEXT,
  last_seen   TIMESTAMPTZ,
  expires_at  TIMESTAMPTZ,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE blocked_ips (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL,
  server_id   UUID,                   -- NULL=全局封禁
  ip          INET NOT NULL,
  reason      TEXT,
  source_finding UUID REFERENCES findings(id),
  method      TEXT NOT NULL DEFAULT 'iptables',  -- iptables/nftables
  is_whitelist BOOLEAN NOT NULL DEFAULT FALSE,
  active      BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ux_blocked_active ON blocked_ips(server_id, ip) WHERE active;
CREATE INDEX ix_blocked_expire ON blocked_ips(expires_at) WHERE active;

CREATE TABLE responses (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       UUID NOT NULL,
  server_id    UUID NOT NULL,
  finding_id   UUID REFERENCES findings(id),
  type         response_type_t NOT NULL,
  automated    BOOLEAN NOT NULL DEFAULT TRUE,
  operator     TEXT,                  -- system/用户名
  before_state JSONB,
  after_state  JSONB,
  result       response_result NOT NULL DEFAULT 'success',
  rollback_ref JSONB,                 -- 回滚所需信息
  message      TEXT,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_resp_finding ON responses(finding_id);

CREATE TABLE vulnerabilities (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  site_id     UUID,
  source      TEXT NOT NULL,           -- osv/legacy/其它本地情报源
  advisory_id TEXT NOT NULL,           -- 情报源内稳定公告 ID
  category    TEXT NOT NULL,          -- system/web/service
  component   TEXT,                   -- wordpress/plugin/openssl/mysql...
  instance_key TEXT NOT NULL DEFAULT '', -- CMS 站点根；系统包为空
  version     TEXT,
  cve         TEXT,
  fixed_version TEXT,
  severity    severity_t NOT NULL DEFAULT 'medium',
  detail      JSONB NOT NULL DEFAULT '{}',
  fixed       BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  fixed_at    TIMESTAMPTZ
);
CREATE INDEX ix_vuln_server ON vulnerabilities(server_id) WHERE NOT fixed;
CREATE UNIQUE INDEX ux_vuln_fact_identity
  ON vulnerabilities (org_id, server_id, source, advisory_id, component, instance_key);
CREATE INDEX ix_vuln_org_active
  ON vulnerabilities (org_id, severity, last_seen_at DESC) WHERE NOT fixed;

-- =====================================================================
-- 溯源域
-- =====================================================================
CREATE TABLE attack_chains (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       UUID NOT NULL,
  server_id    UUID NOT NULL,
  site_id      UUID,
  src_ip       INET,
  title        TEXT,
  stage        TEXT,                  -- 最新 ATT&CK 阶段
  total_score  INT NOT NULL DEFAULT 0,
  severity     severity_t NOT NULL DEFAULT 'high',
  status       finding_status NOT NULL DEFAULT 'open',
  started_at   TIMESTAMPTZ,
  last_at      TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_chain_server ON attack_chains(server_id, created_at DESC);

CREATE TABLE attack_chain_events (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  chain_id    UUID NOT NULL REFERENCES attack_chains(id) ON DELETE CASCADE,
  finding_id  UUID REFERENCES findings(id),
  seq         INT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL,
  tactic      TEXT,                   -- initial_access/execution/persistence...
  action      TEXT NOT NULL,
  entity_before JSONB,
  entity_after  JSONB,
  description TEXT
);
CREATE INDEX ix_chainev_chain ON attack_chain_events(chain_id, seq);

-- =====================================================================
-- 告警 / 报告域
-- =====================================================================
CREATE TABLE alert_channels (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL REFERENCES organizations(id),
	name        TEXT NOT NULL DEFAULT '默认告警路由',
  kind        TEXT NOT NULL,          -- telegram/email/webhook/feishu
  config      JSONB NOT NULL,         -- token/chat_id/url... (加密存储)
  min_severity severity_t NOT NULL DEFAULT 'high',
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
	managed_by_console BOOLEAN NOT NULL DEFAULT FALSE,
	credentials_managed BOOLEAN NOT NULL DEFAULT FALSE,
	credential_ciphertext BYTEA NOT NULL DEFAULT ''::bytea,
	credential_nonce BYTEA NOT NULL DEFAULT ''::bytea,
	version     BIGINT NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 2147483647),
	created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
	CHECK (
	  (NOT credentials_managed AND octet_length(credential_ciphertext)=0
	    AND octet_length(credential_nonce)=0)
	  OR (credentials_managed AND (
	    (octet_length(credential_ciphertext)=0 AND octet_length(credential_nonce)=0)
	    OR (octet_length(credential_ciphertext) BETWEEN 17 AND 16384
	      AND octet_length(credential_nonce)=12)
	  ))
	)
);
CREATE UNIQUE INDEX ux_alert_channels_console_policy
  ON alert_channels (org_id, kind) WHERE managed_by_console;

CREATE TABLE alert_channel_tests (
  request_id      UUID PRIMARY KEY,
  org_id          UUID NOT NULL REFERENCES organizations(id),
  actor_user_id   UUID NOT NULL REFERENCES users(id),
  kind            TEXT NOT NULL CHECK (kind IN ('telegram','webhook','email')),
  tested_version  BIGINT NOT NULL CHECK (tested_version BETWEEN 1 AND 2147483647),
  status          TEXT NOT NULL CHECK (status IN
                    ('queued','running','succeeded','unknown','unavailable','stale')),
  requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  claimed_at      TIMESTAMPTZ,
  completed_at    TIMESTAMPTZ,
  FOREIGN KEY (actor_user_id,org_id) REFERENCES users(id,org_id),
  CHECK (
    (status='queued' AND claimed_at IS NULL AND completed_at IS NULL)
    OR (status='running' AND claimed_at IS NOT NULL AND completed_at IS NULL)
    OR (status='stale' AND claimed_at IS NULL AND completed_at IS NOT NULL)
    OR (status IN ('succeeded','unknown','unavailable')
        AND claimed_at IS NOT NULL AND completed_at IS NOT NULL)
  ),
  CHECK (claimed_at IS NULL OR claimed_at >= requested_at),
  CHECK (completed_at IS NULL OR completed_at >= COALESCE(claimed_at,requested_at))
);
CREATE INDEX ix_alert_channel_tests_queue
  ON alert_channel_tests(requested_at,request_id) WHERE status='queued';
CREATE INDEX ix_alert_channel_tests_running
  ON alert_channel_tests(claimed_at) WHERE status='running';
CREATE UNIQUE INDEX ux_alert_channel_tests_one_active
  ON alert_channel_tests(org_id,kind) WHERE status IN ('queued','running');

CREATE TABLE alert_delivery_attempts (
  id            UUID PRIMARY KEY,
  org_id        UUID NOT NULL REFERENCES organizations(id),
  finding_id    UUID NOT NULL REFERENCES findings(id),
  kind          TEXT NOT NULL CHECK (kind IN ('telegram','webhook','email')),
  status        TEXT NOT NULL CHECK (status IN ('running','accepted','unknown')),
  attempted_at  TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
  completed_at  TIMESTAMPTZ,
  FOREIGN KEY (finding_id,org_id) REFERENCES findings(id,org_id),
  CHECK ((status='running' AND completed_at IS NULL)
      OR (status IN ('accepted','unknown') AND completed_at IS NOT NULL)),
  CHECK (completed_at IS NULL OR completed_at >= attempted_at)
);
COMMENT ON COLUMN alert_delivery_attempts.status IS
  'accepted means upstream interface acceptance only; unknown is never automatically retried';
CREATE INDEX ix_alert_delivery_attempts_org_time
  ON alert_delivery_attempts(org_id,attempted_at DESC,id DESC);

GRANT SELECT (id,org_id,finding_id,kind,status,attempted_at,completed_at)
  ON alert_delivery_attempts TO "sentineledr-api";

GRANT SELECT (id,org_id,finding_id,kind,status,attempted_at,completed_at)
  ON alert_delivery_attempts TO "sentineledr-worker";
GRANT INSERT (id,org_id,finding_id,kind,status,completed_at)
  ON alert_delivery_attempts TO "sentineledr-worker";
GRANT UPDATE (status,completed_at)
  ON alert_delivery_attempts TO "sentineledr-worker";

CREATE INDEX ix_alert_delivery_attempts_retention
  ON alert_delivery_attempts(attempted_at,id);

-- M4.368a：90天或每组织10万行之外的最旧投递证据由固定函数有界清理；
-- Worker没有表级DELETE，多副本用SKIP LOCKED协作且每拍最多1000行。
CREATE OR REPLACE FUNCTION public.sentineledr_sweep_alert_delivery_history()
RETURNS BIGINT
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  WITH over_cap_org AS (
    SELECT org_id
    FROM public.alert_delivery_attempts
    GROUP BY org_id
    HAVING count(*) > 100000
    ORDER BY org_id
    LIMIT 1
  ), expired AS (
    SELECT ctid
    FROM public.alert_delivery_attempts
    WHERE attempted_at < statement_timestamp() - interval '90 days'
    ORDER BY attempted_at,id
    LIMIT 1000
    FOR UPDATE SKIP LOCKED
  ), over_capacity AS (
    SELECT ctid
    FROM public.alert_delivery_attempts
    WHERE org_id=(SELECT org_id FROM over_cap_org)
    ORDER BY attempted_at DESC,id DESC
    LIMIT 1000 OFFSET 100000
    FOR UPDATE SKIP LOCKED
  ), victims AS (
    SELECT ctid FROM expired
    UNION
    SELECT ctid FROM over_capacity
    LIMIT 1000
  ), deleted AS (
    DELETE FROM public.alert_delivery_attempts AS attempts
    USING victims
    WHERE attempts.ctid=victims.ctid
    RETURNING 1
  )
  SELECT count(*)::BIGINT FROM deleted;
$function$;

REVOKE ALL ON FUNCTION public.sentineledr_sweep_alert_delivery_history() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sentineledr_sweep_alert_delivery_history()
  TO "sentineledr-worker";

CREATE TABLE alerts (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL,
  finding_id  UUID REFERENCES findings(id),
  channel_id  UUID REFERENCES alert_channels(id),
  severity    severity_t NOT NULL,
  title       TEXT NOT NULL,
  body        TEXT,
  dedup_key   TEXT,                   -- 抑制重复
  delivered   BOOLEAN NOT NULL DEFAULT FALSE,
  delivered_at TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_alerts_dedup ON alerts(dedup_key, created_at DESC) WHERE dedup_key IS NOT NULL;

CREATE TABLE reports (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL,
  request_id  UUID,
  request_fingerprint TEXT,
  server_id   UUID,
  period_from TIMESTAMPTZ,
  period_to   TIMESTAMPTZ,
  kind        TEXT NOT NULL DEFAULT 'security_summary',
  format      TEXT NOT NULL DEFAULT 'html',
  content     TEXT,                   -- AI 生成正文
  storage_ref TEXT,                   -- PDF/HTML 对象引用
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT reports_request_identity_ck CHECK (
    (request_id IS NULL AND request_fingerprint IS NULL)
    OR (request_id IS NOT NULL AND request_fingerprint IS NOT NULL
      AND octet_length(request_fingerprint)=64
      AND request_fingerprint ~ '^[0-9a-f]{64}$'))
);
CREATE UNIQUE INDEX reports_org_request_uidx ON reports(org_id,request_id)
  WHERE request_id IS NOT NULL;

-- M4.326a：报告与固定审计事实由同一窄函数原子提交；manual request_id 精确重放
-- 返回原报告且不新增审计，冲突固定失败。scheduled 不进入客户端幂等键空间。
CREATE OR REPLACE FUNCTION public.sentineledr_save_report_with_audit(
  p_org_id UUID,p_actor_user_id UUID,p_generation_source TEXT,p_request_id UUID,
  p_request_fingerprint TEXT,p_server_id UUID,p_period_from TIMESTAMPTZ,
  p_period_to TIMESTAMPTZ,p_kind TEXT,p_format TEXT,p_content TEXT
)
RETURNS TABLE(report_id UUID,server_id UUID,period_from TIMESTAMPTZ,period_to TIMESTAMPTZ,
  kind TEXT,format TEXT,content TEXT,created_at TIMESTAMPTZ,inserted BOOLEAN)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_report_id UUID;
  v_server_id UUID;
  v_period_from TIMESTAMPTZ;
  v_period_to TIMESTAMPTZ;
  v_kind TEXT;
  v_format TEXT;
  v_content TEXT;
  v_created_at TIMESTAMPTZ;
  v_existing_fingerprint TEXT;
BEGIN
  IF p_org_id IS NULL OR p_generation_source NOT IN ('manual','scheduled')
     OR p_kind <> 'security_summary' OR p_format NOT IN ('html','markdown')
     OR p_period_from IS NULL OR p_period_to IS NULL OR p_period_from >= p_period_to
     OR p_content IS NULL OR octet_length(p_content)>1048576
     OR (p_generation_source='manual' AND
       (p_request_id IS NULL OR p_request_fingerprint IS NULL
        OR octet_length(p_request_fingerprint)<>64
        OR p_request_fingerprint !~ '^[0-9a-f]{64}$'))
     OR (p_generation_source='scheduled' AND
       (p_request_id IS NOT NULL OR p_request_fingerprint IS NOT NULL)) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid report metadata';
  END IF;
  IF p_generation_source='manual' THEN
    IF p_actor_user_id IS NULL OR NOT (session_user='sentineledr-api'
       OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
      RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
    END IF;
  ELSE
    IF p_actor_user_id IS NOT NULL OR NOT (session_user='sentineledr-worker'
       OR pg_has_role(session_user,'sentineledr-worker','MEMBER')) THEN
      RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
    END IF;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_org_id::text,263));
  IF NOT EXISTS (SELECT 1 FROM public.organizations o WHERE o.id=p_org_id)
     OR (p_server_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM public.servers s WHERE s.id=p_server_id AND s.org_id=p_org_id)) THEN
    RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid report metadata';
  END IF;
  IF p_generation_source='manual' AND NOT EXISTS (
    SELECT 1 FROM public.users u WHERE u.id=p_actor_user_id AND u.org_id=p_org_id
      AND u.is_active AND u.deleted_at IS NULL
      AND u.role IN ('owner'::public.user_role_t,'admin'::public.user_role_t,'analyst'::public.user_role_t)
  ) THEN
    RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='report actor unauthorized';
  END IF;
  IF p_generation_source='manual' THEN
    SELECT r.id,r.server_id,r.period_from,r.period_to,r.kind,r.format,r.content,
           r.created_at,r.request_fingerprint
      INTO v_report_id,v_server_id,v_period_from,v_period_to,v_kind,v_format,
           v_content,v_created_at,v_existing_fingerprint
      FROM public.reports r
     WHERE r.org_id=p_org_id AND r.request_id=p_request_id;
    IF FOUND THEN
      IF v_existing_fingerprint IS DISTINCT FROM p_request_fingerprint THEN
        RAISE EXCEPTION USING ERRCODE='P4201', MESSAGE='report request conflict';
      END IF;
      RETURN QUERY SELECT v_report_id,v_server_id,v_period_from,v_period_to,v_kind,
                          v_format,v_content,v_created_at,FALSE;
      RETURN;
    END IF;
  END IF;
  INSERT INTO public.reports(org_id,request_id,request_fingerprint,server_id,
    period_from,period_to,kind,format,content)
  VALUES(p_org_id,p_request_id,p_request_fingerprint,p_server_id,p_period_from,
    p_period_to,p_kind,p_format,p_content)
  RETURNING reports.id,reports.server_id,reports.period_from,reports.period_to,
    reports.kind,reports.format,reports.content,reports.created_at
    INTO v_report_id,v_server_id,v_period_from,v_period_to,v_kind,v_format,v_content,v_created_at;
  INSERT INTO public.audit_logs(org_id,user_id,action,target_type,target_id,detail)
  VALUES(p_org_id,p_actor_user_id,'report.generated','report',v_report_id::text,
    jsonb_build_object('version',1,'generation_source',p_generation_source,
      'kind',p_kind,'format',p_format,'server_id',COALESCE(p_server_id::text,'')));
  RETURN QUERY SELECT v_report_id,v_server_id,v_period_from,v_period_to,v_kind,
                      v_format,v_content,v_created_at,TRUE;
END;
$$;
REVOKE ALL ON FUNCTION public.sentineledr_save_report_with_audit(
  UUID,UUID,TEXT,UUID,TEXT,UUID,TIMESTAMPTZ,TIMESTAMPTZ,TEXT,TEXT,TEXT) FROM PUBLIC;

-- =====================================================================
-- 高级能力域
-- =====================================================================
CREATE TABLE honeypot_files (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  site_id     UUID,
  path        TEXT NOT NULL,          -- 诱饵路径
  kind        TEXT NOT NULL,          -- credentials/backup/config/db_dump
  deployed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  active      BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE honeypot_hits (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  honeypot_id UUID NOT NULL REFERENCES honeypot_files(id),
  org_id      UUID NOT NULL,
  server_id   UUID NOT NULL,
  access_kind TEXT NOT NULL,         -- read/write/delete
  actor_pid   INT,
  actor_user  TEXT,
  src_ip      INET,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE session_recordings (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       UUID NOT NULL,
  server_id    UUID NOT NULL,
  session_kind TEXT NOT NULL,         -- ssh_pty/webshell/reverse_shell
  actor_user   TEXT,
  src_ip       INET,
  trace_key    TEXT,                  -- 与 findings/chain 关联
  timeline     JSONB NOT NULL DEFAULT '[]',  -- [{ts,kind:exec/file/net,detail}]
  storage_ref  TEXT,                  -- 大录像转对象存储
  started_at   TIMESTAMPTZ,
  ended_at     TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_rec_trace ON session_recordings(trace_key);

-- =====================================================================
-- Web Agent 首次安装签发与进度（凭据包不落盘、不落库）
-- =====================================================================
CREATE TABLE agent_installers (
  id UUID PRIMARY KEY,
  org_id UUID NOT NULL REFERENCES organizations(id),
  requested_by UUID NOT NULL REFERENCES users(id),
  target_server_id UUID NOT NULL,
  token_id UUID NOT NULL REFERENCES api_tokens(id),
  expected_hostname TEXT NOT NULL,
  architecture TEXT NOT NULL,
  issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  CONSTRAINT fk_agent_installers_server_org FOREIGN KEY(target_server_id,org_id)
    REFERENCES servers(id,org_id),
  CHECK (architecture IN ('amd64','arm64')),
  CHECK (octet_length(expected_hostname) BETWEEN 1 AND 253
    AND expected_hostname=lower(expected_hostname)
    AND expected_hostname ~ '^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$'
    AND position('..' in expected_hostname)=0),
  CHECK (expires_at>issued_at),
  UNIQUE(target_server_id),
  UNIQUE(token_id),
  UNIQUE(org_id,expected_hostname)
);
CREATE INDEX ix_agent_installers_org_issued
  ON agent_installers(org_id,issued_at DESC,id DESC);

CREATE VIEW agent_installer_progress_v WITH (security_barrier=true) AS
SELECT i.id,i.org_id,i.target_server_id,t.redeemed_agent_id AS agent_id,
       i.expected_hostname,i.architecture,i.issued_at,i.expires_at,
       CASE
         WHEN t.redeemed_agent_id IS NULL AND i.expires_at<=now() THEN 'expired'
         WHEN t.redeemed_agent_id IS NULL THEN 'waiting_for_install'
         WHEN a.status='revoked' OR s.status='revoked' OR s.deleted_at IS NOT NULL THEN 'revoked'
         WHEN a.status='online' THEN 'online'
         ELSE 'enrolled'
       END AS status,a.last_heartbeat,a.enrolled_at
  FROM agent_installers i
  JOIN api_tokens t ON t.id=i.token_id AND t.org_id=i.org_id
  JOIN servers s ON s.id=i.target_server_id AND s.org_id=i.org_id
  LEFT JOIN agents a ON a.id=t.redeemed_agent_id AND a.org_id=i.org_id
    AND a.server_id=i.target_server_id;

CREATE FUNCTION sentineledr_issue_agent_installer(
  p_id UUID,p_org_id UUID,p_actor_id UUID,p_hostname TEXT,p_architecture TEXT,
  p_token_hash TEXT,p_expires_at TIMESTAMPTZ
)
RETURNS TABLE(installer_id UUID,server_id UUID,hostname TEXT,architecture TEXT,
              issued_at TIMESTAMPTZ,expires_at TIMESTAMPTZ,status TEXT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_server_id UUID;
  v_token_id UUID;
BEGIN
  IF NOT (session_user='sentineledr-api'
          OR pg_has_role(session_user,'sentineledr-api','MEMBER')) THEN
    RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='installer issuance unauthorized';
  END IF;
  IF p_id IS NULL OR p_org_id IS NULL OR p_actor_id IS NULL OR p_hostname IS NULL
     OR p_hostname<>lower(p_hostname) OR octet_length(p_hostname) NOT BETWEEN 1 AND 253
     OR p_hostname !~ '^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$'
     OR position('..' in p_hostname)>0 OR p_architecture NOT IN ('amd64','arm64')
     OR p_token_hash !~ '^[0-9a-f]{64}$' OR p_expires_at<=now()
     OR p_expires_at>now()+interval '7 days' THEN
    RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid installer issuance';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_org_id::text||':'||p_hostname,374));
  IF NOT EXISTS (SELECT 1 FROM users u WHERE u.id=p_actor_id AND u.org_id=p_org_id
      AND u.role='owner' AND u.is_active AND u.deleted_at IS NULL) THEN
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM agent_installers i
      WHERE i.org_id=p_org_id AND i.expected_hostname=p_hostname) THEN
    RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='installer target conflict';
  END IF;
  INSERT INTO servers(org_id,hostname,status) VALUES(p_org_id,p_hostname,'enrolling')
    RETURNING id INTO v_server_id;
  INSERT INTO api_tokens(org_id,name,token_hash,scopes,expires_at,
      expected_hostname,target_server_id,target_architecture)
    VALUES(p_org_id,'web-install-'||substr(p_token_hash,1,12),p_token_hash,
      ARRAY['enroll']::text[],p_expires_at,p_hostname,v_server_id,p_architecture)
    RETURNING id INTO v_token_id;
  INSERT INTO agent_installers(id,org_id,requested_by,target_server_id,token_id,
      expected_hostname,architecture,expires_at)
    VALUES(p_id,p_org_id,p_actor_id,v_server_id,v_token_id,p_hostname,p_architecture,p_expires_at);
  INSERT INTO audit_logs(org_id,user_id,action,target_type,target_id,detail)
    VALUES(p_org_id,p_actor_id,'agent_installer.issued','agent_installer',p_id::text,
      jsonb_build_object('version',1,'server_id',v_server_id::text,
        'hostname',p_hostname,'architecture',p_architecture,
        'expires_at',to_char(p_expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')));
  RETURN QUERY SELECT i.id,i.target_server_id,i.expected_hostname,i.architecture,
      i.issued_at,i.expires_at,'waiting_for_install'::text
    FROM agent_installers i WHERE i.id=p_id;
END;
$$;
REVOKE ALL ON FUNCTION sentineledr_issue_agent_installer(
  UUID,UUID,UUID,TEXT,TEXT,TEXT,TIMESTAMPTZ) FROM PUBLIC;
-- M4.376a: read-only eligibility projection for future host response jobs.
-- It exposes no absolute file path, argv, shell, signal, free text or secret.
-- Historical/partial events without a complete response_identity_v1 produce no row.
CREATE VIEW api_host_response_candidates WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.server_id,
       ag.id AS agent_id,
       e.created_at,
       'process'::text AS target_kind,
       ''::text AS root_id,
       ''::text AS relative_path,
       ''::text AS file_device,
       ''::text AS file_inode,
       ''::text AS file_nlink,
       ''::text AS file_size,
       ''::text AS file_sha256,
       identity.boot_id,
       process.pid,
       identity.start_ticks,
       identity.exe_device,
       identity.exe_inode,
       identity.uid
  FROM events e
  JOIN api_event_process_evidence process
    ON process.event_id=e.id AND process.created_at=e.created_at AND process.org_id=e.org_id
  JOIN servers srv
    ON srv.id=e.server_id AND srv.org_id=e.org_id AND srv.deleted_at IS NULL
  JOIN agents ag
    ON ag.server_id=e.server_id AND ag.org_id=e.org_id
   AND ag.revoked_at IS NULL AND ag.status IN ('online','offline','degraded')
 CROSS JOIN LATERAL (
       SELECT e.data->'detail'->'response_identity_v1'->>'boot_id' AS boot_id,
              e.data->'detail'->'response_identity_v1'->>'start_ticks' AS start_ticks,
              e.data->'detail'->'response_identity_v1'->>'exe_device' AS exe_device,
              e.data->'detail'->'response_identity_v1'->>'exe_inode' AS exe_inode,
              e.data->'detail'->'response_identity_v1'->>'uid' AS uid,
              e.data->'detail'->'response_identity_v1' AS raw
       ) identity
 WHERE e.type='process'
   AND process.fields_ok
   AND jsonb_typeof(identity.raw)='object'
   AND (SELECT COUNT(*) FROM jsonb_object_keys(identity.raw))=5
   AND jsonb_typeof(identity.raw->'boot_id')='string'
   AND identity.boot_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   AND jsonb_typeof(identity.raw->'start_ticks')='string'
   AND CASE WHEN identity.start_ticks ~ '^[1-9][0-9]{0,19}$'
            THEN identity.start_ticks::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'exe_device')='string'
   AND CASE WHEN identity.exe_device ~ '^[1-9][0-9]{0,19}$'
            THEN identity.exe_device::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'exe_inode')='string'
   AND CASE WHEN identity.exe_inode ~ '^[1-9][0-9]{0,19}$'
            THEN identity.exe_inode::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'uid')='string'
   AND CASE WHEN identity.uid ~ '^(0|[1-9][0-9]{0,9})$'
            THEN identity.uid::numeric BETWEEN 0 AND 4294967295 ELSE false END
   AND identity.uid=process.uid
   AND CASE WHEN process.pid ~ '^[1-9][0-9]{0,9}$'
            THEN process.pid::numeric BETWEEN 2 AND 2147483647 ELSE false END

UNION ALL

SELECT e.id AS event_id,
       e.org_id,
       e.server_id,
       ag.id AS agent_id,
       e.created_at,
       'file'::text AS target_kind,
       identity.root_id,
       identity.relative_path,
       identity.device AS file_device,
       identity.inode AS file_inode,
       identity.nlink AS file_nlink,
       identity.size AS file_size,
       identity.sha256 AS file_sha256,
       ''::text AS boot_id,
       ''::text AS pid,
       ''::text AS start_ticks,
       ''::text AS exe_device,
       ''::text AS exe_inode,
       ''::text AS uid
  FROM events e
  JOIN api_event_fim_evidence fim
    ON fim.event_id=e.id AND fim.created_at=e.created_at AND fim.org_id=e.org_id
  JOIN servers srv
    ON srv.id=e.server_id AND srv.org_id=e.org_id AND srv.deleted_at IS NULL
  JOIN agents ag
    ON ag.server_id=e.server_id AND ag.org_id=e.org_id
   AND ag.revoked_at IS NULL AND ag.status IN ('online','offline','degraded')
 CROSS JOIN LATERAL (
       SELECT e.data->'detail'->'response_identity_v1'->>'root_id' AS root_id,
              e.data->'detail'->'response_identity_v1'->>'relative_path' AS relative_path,
              e.data->'detail'->'response_identity_v1'->>'device' AS device,
              e.data->'detail'->'response_identity_v1'->>'inode' AS inode,
              e.data->'detail'->'response_identity_v1'->>'nlink' AS nlink,
              e.data->'detail'->'response_identity_v1'->>'size' AS size,
              e.data->'detail'->'response_identity_v1'->>'sha256' AS sha256,
              e.data->'detail'->'response_identity_v1' AS raw
       ) identity
 WHERE e.type='fim'
   AND fim.fields_ok AND fim.kind='change' AND fim.operation IN ('added','modified')
   AND NOT fim.hash_skipped AND fim.file_hash<>''
   AND jsonb_typeof(identity.raw)='object'
   AND (SELECT COUNT(*) FROM jsonb_object_keys(identity.raw))=7
   AND jsonb_typeof(identity.raw->'root_id')='string'
   AND identity.root_id ~ '^fim-[0-9a-f]{32}$'
   AND jsonb_typeof(identity.raw->'relative_path')='string'
   AND octet_length(identity.relative_path) BETWEEN 1 AND 4096
   AND left(identity.relative_path,1)<>'/' AND right(identity.relative_path,1)<>'/'
   AND strpos(identity.relative_path,'//')=0
   AND strpos(identity.relative_path,chr(92))=0
   AND identity.relative_path !~ '[[:cntrl:]]'
   AND identity.relative_path !~ '(^|/)\.\.?(/|$)'
   AND jsonb_typeof(identity.raw->'device')='string'
   AND CASE WHEN identity.device ~ '^[1-9][0-9]{0,19}$'
            THEN identity.device::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'inode')='string'
   AND CASE WHEN identity.inode ~ '^[1-9][0-9]{0,19}$'
            THEN identity.inode::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'nlink')='string' AND identity.nlink='1'
   AND jsonb_typeof(identity.raw->'size')='string'
   AND CASE WHEN identity.size ~ '^(0|[1-9][0-9]{0,8})$'
            THEN identity.size::numeric BETWEEN 0 AND 134217728 ELSE false END
   AND jsonb_typeof(identity.raw->'sha256')='string'
   AND identity.sha256 ~ '^[0-9a-f]{64}$'
   AND identity.sha256=fim.file_hash
   AND identity.inode=fim.inode
   AND identity.size=fim.size_bytes;

REVOKE ALL ON api_host_response_candidates FROM PUBLIC;
GRANT SELECT ON api_host_response_candidates TO "sentineledr-api";
-- M4.308a: WebShell 专项证据只开放固定分类器元数据，不开放 PHP 正文、
-- message/evidence、通用 entities/detail、trace_key、agent_seq 或文件操作。
CREATE OR REPLACE VIEW api_event_webshell_evidence WITH (security_barrier=true) AS
SELECT e.id AS event_id,
       e.org_id,
       e.created_at,
       projected.kind,
       projected.attack_type,
       projected.file_path,
       projected.rule_ids_json,
       projected.obfuscated,
       projected.layers AS decoded_layers,
       projected.scanned_bytes,
       projected.match_count,
       (COALESCE(a.fields_ok,false)
        AND projected.kind IN ('signature','obfuscation_only')
        AND projected.attack_type='php_webshell'
        AND ((a.score BETWEEN 40 AND 69 AND a.title='Suspicious PHP content' AND a.severity='medium')
          OR (a.score BETWEEN 70 AND 89 AND a.title='PHP webshell detected' AND a.severity='high')
          OR (a.score BETWEEN 90 AND 100 AND a.title='PHP webshell detected' AND a.severity='critical'))
        AND jsonb_typeof(e.data->'detail')='object'
        AND octet_length((e.data->'detail')::text) BETWEEN 2 AND 16384
        AND projected.file_path<>''
        AND jsonb_typeof(e.data->'entities')='object'
        AND projected.entity_field_count=1
        AND jsonb_typeof(e.data->'entities'->'file')='string'
        AND COALESCE(e.trace_key=projected.file_path,false)
        AND jsonb_typeof(e.data->'detail'->'attack_type')='string'
        AND jsonb_typeof(e.data->'detail'->'rules')='array'
        AND projected.rule_count BETWEEN 0 AND 20
        AND rules_check.rules_ok
        AND jsonb_typeof(e.data->'detail'->'obfuscated')='boolean'
        AND jsonb_typeof(e.data->'detail'->'layers')='number'
        AND jsonb_typeof(e.data->'detail'->'scanned_bytes')='number'
        AND jsonb_typeof(e.data->'detail'->'match_count')='number'
        AND CASE WHEN projected.layers ~ '^[0-9]$' THEN
              projected.layers::numeric BETWEEN 0 AND 3
              AND scale(projected.layers::numeric)=0 ELSE false END
        AND CASE WHEN projected.scanned_bytes ~ '^[0-9]{1,16}$' THEN
              projected.scanned_bytes::numeric BETWEEN 1 AND 9007199254740991
              AND scale(projected.scanned_bytes::numeric)=0 ELSE false END
        AND CASE WHEN projected.match_count ~ '^(0|[1-9][0-9]?)$' THEN
              projected.match_count::numeric=projected.rule_count
              AND scale(projected.match_count::numeric)=0 ELSE false END
        AND CASE projected.kind
              WHEN 'signature' THEN
                projected.rule_count BETWEEN 1 AND 20
                AND projected.detail_field_count=CASE WHEN projected.has_response_identity THEN 8 ELSE 7 END
                AND jsonb_typeof(e.data->'detail'->'evidence')='string'
                AND octet_length(e.data->'detail'->>'evidence') BETWEEN 1 AND 1024
              WHEN 'obfuscation_only' THEN
                projected.match_count='0' AND projected.obfuscated AND a.score=40
                AND projected.detail_field_count=CASE WHEN projected.has_response_identity THEN 7 ELSE 6 END
                AND NOT (e.data->'detail' ? 'evidence')
              ELSE false
            END) AS fields_ok
  FROM events e
  JOIN api_event_assets a
    ON a.id=e.id AND a.created_at=e.created_at AND a.org_id=e.org_id
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'rules')='array' THEN
                       CASE WHEN jsonb_array_length(e.data->'detail'->'rules')>0
                            THEN 'signature' ELSE 'obfuscation_only' END
                    ELSE '' END AS kind,
              CASE WHEN jsonb_typeof(e.data->'detail'->'attack_type')='string'
                         AND octet_length(e.data->'detail'->>'attack_type') BETWEEN 1 AND 64
                    THEN e.data->'detail'->>'attack_type' ELSE '' END AS attack_type,
              CASE WHEN jsonb_typeof(e.data->'entities'->'file')='string'
                         AND octet_length(e.data->'entities'->>'file') BETWEEN 1 AND 4096
                    THEN e.data->'entities'->>'file' ELSE '' END AS file_path,
              CASE WHEN jsonb_typeof(e.data->'detail'->'rules')='array'
                    THEN (e.data->'detail'->'rules')::text ELSE '[]' END AS rule_ids_json,
              CASE WHEN jsonb_typeof(e.data->'detail'->'rules')='array'
                    THEN jsonb_array_length(e.data->'detail'->'rules') ELSE -1 END AS rule_count,
              CASE WHEN jsonb_typeof(e.data->'detail')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'detail')) ELSE -1 END AS detail_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'response_identity_v1')='object'
                    THEN true ELSE false END AS has_response_identity,
              CASE WHEN jsonb_typeof(e.data->'entities')='object'
                    THEN (SELECT COUNT(*) FROM jsonb_object_keys(e.data->'entities')) ELSE -1 END AS entity_field_count,
              CASE WHEN jsonb_typeof(e.data->'detail'->'obfuscated')='boolean'
                    THEN (e.data->'detail'->>'obfuscated')::boolean ELSE false END AS obfuscated,
              CASE WHEN jsonb_typeof(e.data->'detail'->'layers')='number'
                    THEN e.data->'detail'->>'layers' ELSE '' END AS layers,
              CASE WHEN jsonb_typeof(e.data->'detail'->'scanned_bytes')='number'
                    THEN e.data->'detail'->>'scanned_bytes' ELSE '' END AS scanned_bytes,
              CASE WHEN jsonb_typeof(e.data->'detail'->'match_count')='number'
                    THEN e.data->'detail'->>'match_count' ELSE '' END AS match_count
       ) projected
 CROSS JOIN LATERAL (
       SELECT CASE WHEN jsonb_typeof(e.data->'detail'->'rules')='array' THEN
                NOT EXISTS (
                  SELECT 1 FROM jsonb_array_elements(e.data->'detail'->'rules') value
                   WHERE jsonb_typeof(value)<>'string'
                      OR value#>>'{}' NOT IN (
                        'eval_user_input','cmd_exec_user_input','china_chopper',
                        'dynamic_call_user_input','include_user_input','encoded_payload_exec',
                        'preg_replace_eval','known_shell_marker','packed_payload','eval_call',
                        'cmd_exec_call','backtick_exec','create_function','drop_php_file',
                        'char_obfuscated_call','varvar_call','variable_injection','raw_input_read',
                        'permissive_chmod','silenced_errors'))
                AND (SELECT COUNT(DISTINCT value#>>'{}')
                       FROM jsonb_array_elements(e.data->'detail'->'rules') value)
                    = jsonb_array_length(e.data->'detail'->'rules')
              ELSE false END AS rules_ok
       ) rules_check
 WHERE e.type='webshell';

REVOKE ALL ON api_event_webshell_evidence FROM PUBLIC;
GRANT SELECT ON api_event_webshell_evidence TO "sentineledr-api";


-- Keep the M4.376 core projection immutable, then layer exact WebShell candidates
-- without granting the API either the raw event body or the intermediate view.
ALTER VIEW api_host_response_candidates RENAME TO api_host_response_candidates_core;
REVOKE ALL ON api_host_response_candidates_core FROM PUBLIC;
REVOKE ALL ON api_host_response_candidates_core FROM "sentineledr-api";

CREATE VIEW api_host_response_candidates WITH (security_barrier=true) AS
SELECT event_id,org_id,server_id,agent_id,created_at,target_kind,
       root_id,relative_path,file_device,file_inode,file_nlink,file_size,file_sha256,
       boot_id,pid,start_ticks,exe_device,exe_inode,uid
  FROM api_host_response_candidates_core

UNION ALL

SELECT e.id AS event_id,
       e.org_id,
       e.server_id,
       ag.id AS agent_id,
       e.created_at,
       'file'::text AS target_kind,
       identity.root_id,
       identity.relative_path,
       identity.device AS file_device,
       identity.inode AS file_inode,
       identity.nlink AS file_nlink,
       identity.size AS file_size,
       identity.sha256 AS file_sha256,
       ''::text AS boot_id,
       ''::text AS pid,
       ''::text AS start_ticks,
       ''::text AS exe_device,
       ''::text AS exe_inode,
       ''::text AS uid
  FROM events e
  JOIN api_event_webshell_evidence webshell
    ON webshell.event_id=e.id AND webshell.created_at=e.created_at AND webshell.org_id=e.org_id
  JOIN servers srv
    ON srv.id=e.server_id AND srv.org_id=e.org_id AND srv.deleted_at IS NULL
  JOIN agents ag
    ON ag.server_id=e.server_id AND ag.org_id=e.org_id
   AND ag.revoked_at IS NULL AND ag.status IN ('online','offline','degraded')
 CROSS JOIN LATERAL (
       SELECT e.data->'detail'->'response_identity_v1'->>'root_id' AS root_id,
              e.data->'detail'->'response_identity_v1'->>'relative_path' AS relative_path,
              e.data->'detail'->'response_identity_v1'->>'device' AS device,
              e.data->'detail'->'response_identity_v1'->>'inode' AS inode,
              e.data->'detail'->'response_identity_v1'->>'nlink' AS nlink,
              e.data->'detail'->'response_identity_v1'->>'size' AS size,
              e.data->'detail'->'response_identity_v1'->>'sha256' AS sha256,
              e.data->'detail'->'response_identity_v1' AS raw
       ) identity
 WHERE e.type='webshell'
   AND webshell.fields_ok
   AND jsonb_typeof(identity.raw)='object'
   AND (SELECT COUNT(*) FROM jsonb_object_keys(identity.raw))=7
   AND jsonb_typeof(identity.raw->'root_id')='string'
   AND identity.root_id ~ '^fim-[0-9a-f]{32}$'
   AND jsonb_typeof(identity.raw->'relative_path')='string'
   AND octet_length(identity.relative_path) BETWEEN 1 AND 4096
   AND left(identity.relative_path,1)<>'/' AND right(identity.relative_path,1)<>'/'
   AND strpos(identity.relative_path,'//')=0
   AND strpos(identity.relative_path,chr(92))=0
   AND identity.relative_path !~ '[[:cntrl:]]'
   AND identity.relative_path !~ '(^|/)\.\.?(/|$)'
   AND left(webshell.file_path,1)='/'
   AND octet_length(webshell.file_path)>octet_length(identity.relative_path)+1
   AND right(webshell.file_path,octet_length(identity.relative_path)+1)='/'||identity.relative_path
   AND jsonb_typeof(identity.raw->'device')='string'
   AND CASE WHEN identity.device ~ '^[1-9][0-9]{0,19}$'
            THEN identity.device::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'inode')='string'
   AND CASE WHEN identity.inode ~ '^[1-9][0-9]{0,19}$'
            THEN identity.inode::numeric BETWEEN 1 AND 18446744073709551615 ELSE false END
   AND jsonb_typeof(identity.raw->'nlink')='string' AND identity.nlink='1'
   AND jsonb_typeof(identity.raw->'size')='string'
   AND CASE WHEN identity.size ~ '^(0|[1-9][0-9]{0,8})$'
            THEN identity.size::numeric BETWEEN 0 AND 134217728 ELSE false END
   AND jsonb_typeof(identity.raw->'sha256')='string'
   AND identity.sha256 ~ '^[0-9a-f]{64}$';

REVOKE ALL ON api_host_response_candidates FROM PUBLIC;
GRANT SELECT ON api_host_response_candidates TO "sentineledr-api";
