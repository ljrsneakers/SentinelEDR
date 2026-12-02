-- 0001 baseline: 等价于 deploy/postgres/schema.sql 的初始快照
-- =====================================================================
-- SentinelEDR  —  PostgreSQL 16 schema
-- 约定：所有业务表含 org_id 实现多租户；时间戳统一 TIMESTAMPTZ。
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
  mfa_secret    TEXT,
  last_login_at TIMESTAMPTZ,
  is_active     BOOLEAN NOT NULL DEFAULT TRUE,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at    TIMESTAMPTZ
);
CREATE UNIQUE INDEX ux_users_org_username ON users(org_id, lower(username)) WHERE deleted_at IS NULL;

CREATE TABLE api_tokens (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      UUID NOT NULL REFERENCES organizations(id),
  name        TEXT NOT NULL,
  token_hash  TEXT NOT NULL,                      -- 仅存哈希
  scopes      TEXT[] NOT NULL DEFAULT '{}',
  expires_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at  TIMESTAMPTZ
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
  enrolled_at   TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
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
  agent_seq   BIGINT,                  -- Agent 单调序号（幂等）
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
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_findings_triage ON findings(org_id, severity, status, created_at DESC);
CREATE INDEX ix_findings_server ON findings(server_id, created_at DESC);
CREATE INDEX ix_findings_entities ON findings USING GIN(entities);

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
  category    TEXT NOT NULL,          -- system/web/service
  component   TEXT,                   -- wordpress/plugin/openssl/mysql...
  version     TEXT,
  cve         TEXT,
  severity    severity_t NOT NULL DEFAULT 'medium',
  detail      JSONB NOT NULL DEFAULT '{}',
  fixed       BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_vuln_server ON vulnerabilities(server_id) WHERE NOT fixed;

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
  kind        TEXT NOT NULL,          -- telegram/email/webhook/feishu
  config      JSONB NOT NULL,         -- token/chat_id/url... (加密存储)
  min_severity severity_t NOT NULL DEFAULT 'high',
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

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
  server_id   UUID,
  period_from TIMESTAMPTZ,
  period_to   TIMESTAMPTZ,
  kind        TEXT NOT NULL DEFAULT 'security_summary',
  format      TEXT NOT NULL DEFAULT 'html',
  content     TEXT,                   -- AI 生成正文
  storage_ref TEXT,                   -- PDF/HTML 对象引用
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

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
