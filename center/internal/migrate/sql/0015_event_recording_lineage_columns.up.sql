-- M4.238a：Worker 在 Event 派生录像首写与幂等重放时只需证明来源 Event 及
-- 既有录像的组织/Server 谱系。0013 已精确开放 events.org_id/server_id；本迁移
-- 只补 session_recordings 的同类列读取，继续禁止读取 timeline 与其它录像正文。
GRANT SELECT (org_id, server_id) ON session_recordings TO "sentineledr-worker";
