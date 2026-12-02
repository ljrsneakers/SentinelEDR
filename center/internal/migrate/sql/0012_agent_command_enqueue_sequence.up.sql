-- M4.171a:为命令队列补充数据库分配的单调入队序号。
--
-- 历史行没有显式业务序号，只能按 M4.170a 已冻结的 (created_at,id) 稳定顺序
-- 在每个 Agent 内回填；新行统一从数据库 sequence 取值。全局序号在单个 Agent 上
-- 自然保持单调且允许空洞，避免依赖时钟精度或随机 UUID 猜测相反动作的先后。
CREATE SEQUENCE agent_command_enqueue_seq_seq AS BIGINT MINVALUE 1 NO CYCLE;

ALTER TABLE agent_commands ADD COLUMN enqueue_seq BIGINT;

WITH ranked AS (
  SELECT id,
         row_number() OVER (PARTITION BY agent_id ORDER BY created_at ASC, id ASC) AS enqueue_seq
    FROM agent_commands
)
UPDATE agent_commands c
   SET enqueue_seq = ranked.enqueue_seq
  FROM ranked
 WHERE c.id = ranked.id;

SELECT setval(
  'agent_command_enqueue_seq_seq',
  COALESCE((SELECT max(enqueue_seq) FROM agent_commands), 1),
  EXISTS (SELECT 1 FROM agent_commands)
);

ALTER SEQUENCE agent_command_enqueue_seq_seq OWNED BY agent_commands.enqueue_seq;
ALTER TABLE agent_commands
  ALTER COLUMN enqueue_seq SET DEFAULT nextval('agent_command_enqueue_seq_seq'),
  ALTER COLUMN enqueue_seq SET NOT NULL,
  ADD CONSTRAINT ck_agent_commands_enqueue_seq_positive CHECK (enqueue_seq > 0);

CREATE UNIQUE INDEX ux_agent_cmd_enqueue_seq
  ON agent_commands (agent_id, enqueue_seq);

DROP INDEX ix_agent_cmd_pending;
CREATE INDEX ix_agent_cmd_pending ON agent_commands (agent_id, enqueue_seq)
  WHERE status IN ('pending','delivered');

-- API 人工命令与 Worker 自动响应都需要使用列默认值；其它服务不获得 sequence 能力。
GRANT USAGE, SELECT ON SEQUENCE agent_command_enqueue_seq_seq
  TO "sentineledr-api", "sentineledr-worker";
