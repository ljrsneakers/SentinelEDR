-- M4.237a：Agent metadata-only 录像复用已持久 Event 身份。events 按时间分区且
-- 主键为(id,created_at)，PostgreSQL不能只外键引用events(id)；因此保留全局分配的
-- Event ID作为谱系值，并用部分唯一索引保护，绝不伪造单列外键。
ALTER TABLE session_recordings
  ADD COLUMN source_event_id BIGINT;

CREATE UNIQUE INDEX ux_session_recordings_source_event
  ON session_recordings(source_event_id)
  WHERE source_event_id IS NOT NULL;

GRANT INSERT ON session_recordings TO "sentineledr-worker";
GRANT SELECT (id, source_event_id) ON session_recordings TO "sentineledr-worker";
