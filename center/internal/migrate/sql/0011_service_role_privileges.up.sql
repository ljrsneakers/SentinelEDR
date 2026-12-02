-- M4.113a: PostgreSQL 服务身份按当前生产 SQL 收敛到精确表动作。
-- 新表默认不可访问；未来迁移必须在同一条 migration 中显式扩展本矩阵。

-- 迁移可能重跑在已有 ACL 的库上，先从受管身份撤回全部对象权限再精确授予。
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM
  "sentineledr-ingest", "sentineledr-api", "sentineledr-worker",
  "sentineledr-admin", "sentineledr-replay", "sentineledr-retire";
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM
  "sentineledr-ingest", "sentineledr-api", "sentineledr-worker",
  "sentineledr-admin", "sentineledr-replay", "sentineledr-retire";

-- ingest: enroll/heartbeat、注册令牌和 Agent 命令投递确认。
GRANT SELECT ON agents, servers, agent_commands TO "sentineledr-ingest";
GRANT INSERT ON organizations, api_tokens, servers, agents TO "sentineledr-ingest";
GRANT UPDATE ON api_tokens, servers, agents, agent_commands TO "sentineledr-ingest";

-- api: 管理面查询，以及当前已开放的报告、规则、通道策略和命令写入口。
GRANT SELECT ON
  users, servers, agents, findings, attack_chains, attack_chain_events,
  reports, session_recordings, threat_intel, security_rules, alert_channels,
  vulnerabilities, agent_commands
TO "sentineledr-api";
GRANT INSERT ON reports, security_rules, alert_channels, agent_commands TO "sentineledr-api";
GRANT UPDATE ON security_rules, alert_channels TO "sentineledr-api";

-- worker: 原始事实/幂等键、分析派生事实和受管后台维护；不接触用户或 token。
GRANT SELECT ON
  agents, servers, event_ingest_keys, finding_ingest_keys, security_rules,
  attack_chains, attack_chain_events, threat_intel, sites, vulnerabilities,
  alert_channels, findings, reports
TO "sentineledr-worker";
GRANT INSERT ON
  event_ingest_keys, events, finding_ingest_keys, findings, attack_chains,
  attack_chain_events, agent_commands, threat_intel, sites, vulnerabilities,
  reports
TO "sentineledr-worker";
-- INSERT ... RETURNING events.id 只需要该列的读取权，不放宽到事件正文查询。
GRANT SELECT (id) ON events TO "sentineledr-worker";
-- 自动响应 EnqueueCommand 的 RETURNING id 同理；Worker 不能枚举命令正文/状态。
GRANT SELECT (id) ON agent_commands TO "sentineledr-worker";
GRANT UPDATE ON
  event_ingest_keys, finding_ingest_keys, attack_chains, attack_chain_events,
  threat_intel, sites, vulnerabilities, agents, servers
TO "sentineledr-worker";
GRANT DELETE ON attack_chains, threat_intel TO "sentineledr-worker";
GRANT USAGE, SELECT ON SEQUENCE events_id_seq, attack_chain_events_id_seq TO "sentineledr-worker";

-- 一次性工具：管理员引导只写组织/用户；回放只做当前授权查询；永久退役
-- 只验证 Agent tombstone。三者均不能读取事件、finding 或迁移元数据。
GRANT INSERT ON organizations, users TO "sentineledr-admin";
GRANT UPDATE ON users TO "sentineledr-admin";
-- UpsertUser 的 RETURNING id 所需；管理员工具仍不能枚举用户名/哈希/角色。
GRANT SELECT (id) ON users TO "sentineledr-admin";
GRANT SELECT ON agents, servers TO "sentineledr-replay";
GRANT SELECT ON agents TO "sentineledr-retire";
