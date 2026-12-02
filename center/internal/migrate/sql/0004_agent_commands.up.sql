-- 0004 M2.6 自动封禁闭环:center→agent 命令下发队列(经心跳回程投递)。
-- 迁移器逐条迁移各自 Begin/Commit(见 migrate.applyOne),故此处不写显式事务;
-- CREATE TYPE 属事务型 DDL,在单条迁移的事务内安全(区别于 ALTER TYPE ADD VALUE)。
CREATE TYPE agent_command_status AS ENUM ('pending','delivered','acked','failed');

CREATE TABLE agent_commands (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         UUID NOT NULL REFERENCES organizations(id),
  agent_id       UUID NOT NULL REFERENCES agents(id),   -- 目标 agent = 证书 CN = agents.id
  action         response_type_t NOT NULL,              -- 复用既有枚举:block_ip/unblock_ip/...
  target_ip      INET,                                  -- block/unblock 的目标(其余动作可空)
  reason         TEXT,                                  -- 人读原因(自动响应仅写固定合成值)
  ttl_sec        INT NOT NULL DEFAULT 0,                -- 封禁租约提示;0 => agent 默认/永久
  status         agent_command_status NOT NULL DEFAULT 'pending',
  source_finding UUID REFERENCES findings(id),          -- 触发命令的 finding(可空)
  detail         TEXT,                                  -- ack 的失败/跳过说明
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivered_at   TIMESTAMPTZ,
  acked_at       TIMESTAMPTZ
);

-- 快速出队:某 agent 的未终结命令按最旧优先取出。
CREATE INDEX ix_agent_cmd_pending ON agent_commands (agent_id, created_at)
  WHERE status IN ('pending','delivered');

-- 入队去重:同一 agent 对同一 (action, ip) 仅允许一条未终结命令,反复触发不堆叠。
CREATE UNIQUE INDEX ux_agent_cmd_dedup ON agent_commands (agent_id, action, target_ip)
  WHERE status IN ('pending','delivered');
