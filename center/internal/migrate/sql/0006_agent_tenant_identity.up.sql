-- Agent 数据面身份围栏:mTLS 证书 CN = agents.id(全局主键)。命令 org_id 必须与目标
-- agent 的真实 org_id 一致,防止 API 入队时构造跨租户命令。

-- 复合唯一约束为复合外键提供被引用键。id 本身已是主键,因此该约束对现有数据必然成立。
ALTER TABLE agents
  ADD CONSTRAINT ux_agents_id_org UNIQUE (id, org_id);

-- 升级前若存在租户不一致的未终结命令,保留行作为审计证据但隔离为 failed;否则旧的
-- 部分唯一索引会让异常行持续阻塞同 agent/action/ip 的合法新命令。
UPDATE agent_commands c
SET status='failed',
    acked_at=COALESCE(c.acked_at, now()),
    detail=COALESCE(c.detail, 'quarantined: agent tenant mismatch during migration 0006')
FROM agents a
WHERE a.id=c.agent_id
  AND a.org_id<>c.org_id
  AND c.status IN ('pending','delivered');

-- NOT VALID 保留升级前已终结的租户不一致历史行(不删除审计证据),但从迁移提交后起
-- 对所有新 INSERT/UPDATE 强制执行。投递/ACK SQL 仍 JOIN agents 复核,形成纵深防御。
ALTER TABLE agent_commands
  ADD CONSTRAINT fk_agent_commands_agent_org
  FOREIGN KEY (agent_id, org_id) REFERENCES agents(id, org_id)
  NOT VALID;
