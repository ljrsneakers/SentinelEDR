-- M4.190a: Worker 在 Finding 补偿阶段只需证明源 Event 的身份谱系。
--
-- M4.189a 的幂等 Event 重放同样需要读取 org_id/server_id；旧 ACL 只允许 id，
-- 首次 Event 已提交但 Finding 失败后会在正常 PEL reclaim 路径触发 permission denied。
-- 精确补齐四个谱系列，继续禁止读取 data、trace_key、type、agent_seq 与 created_at。
GRANT SELECT (org_id, server_id, site_id) ON events TO "sentineledr-worker";
