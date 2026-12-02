-- 持久化接入安全围栏:
-- 1) enrollment token 哈希全局唯一,已消费 token 重启后不能被重新播种激活;
-- 2) (agent_id,agent_seq) 成为 PostgreSQL 事实层幂等键,Redis/worker 任意重投均不重复分析。

CREATE UNIQUE INDEX ux_api_tokens_hash ON api_tokens(token_hash);

CREATE TABLE event_ingest_keys (
  agent_id   UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  agent_seq  BIGINT NOT NULL CHECK (agent_seq > 0),
  event_id   BIGINT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (agent_id, agent_seq)
);

-- 独立键表兼容旧库里已经存在的重复 finding:迁移不删除历史证据,只为此后的重投选定
-- 一个稳定既有 id。新写入先认领 event_id,再在同一事务回填 finding_id。
CREATE TABLE finding_ingest_keys (
  event_id    BIGINT PRIMARY KEY,
  finding_id  UUID,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 现有 schema 的 servers:agents 为 1:1,可据 server_id 把历史 agent_seq 回填为已消费键。
-- 若旧库已经存在重复事件,ON CONFLICT 只保留一个键;升级后不会继续放大重复。
INSERT INTO event_ingest_keys (agent_id, agent_seq, event_id)
SELECT DISTINCT ON (a.id, e.agent_seq) a.id, e.agent_seq, e.id
FROM events e
JOIN agents a ON a.server_id = e.server_id AND a.org_id = e.org_id
WHERE e.agent_seq IS NOT NULL AND e.agent_seq > 0
ORDER BY a.id, e.agent_seq, e.created_at, e.id
ON CONFLICT (agent_id, agent_seq) DO NOTHING;

INSERT INTO finding_ingest_keys (event_id, finding_id)
SELECT DISTINCT ON (event_id) event_id, id
FROM findings
WHERE event_id IS NOT NULL
ORDER BY event_id, created_at, id
ON CONFLICT (event_id) DO NOTHING;
