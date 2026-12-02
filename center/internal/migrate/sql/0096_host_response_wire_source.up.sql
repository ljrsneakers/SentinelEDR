-- M4.378a 第二子阶段：为 Agent 本地执行器提供稳定、不可推导的 UUID
-- 事件引用。Center 的事件主键是 BIGINT；不得伪造为 UUID，也不得在重投时重建。

ALTER TABLE public.host_response_jobs
  ADD COLUMN wire_source_id UUID NOT NULL DEFAULT gen_random_uuid(),
  ADD CONSTRAINT ux_host_response_wire_source UNIQUE (wire_source_id);

REVOKE ALL ON TABLE public.host_response_jobs FROM PUBLIC;
REVOKE ALL ON TABLE public.host_response_jobs
  FROM "sentineledr-api","sentineledr-ingest","sentineledr-worker";
