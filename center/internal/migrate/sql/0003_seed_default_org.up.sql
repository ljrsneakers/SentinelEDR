-- 0003 seed: 默认单租户组织(幂等)
--
-- 迁移器接管 schema 后,原 deploy/postgres/02-seed.sql 的初始化种子上移为迁移,
-- 保证「跑完迁移即存在默认组织」这一不变量,而不再依赖 postgres 的 initdb 钩子
-- (移除 schema initdb 挂载后,initdb 里的 seed 会先于建表运行而失败)。
--
-- id 固定,且必须与 Go 侧 storage.DefaultOrgID
-- (center/internal/storage/storage.go)一致,使全新库与应用收敛到同一租户。
-- ProvisionAgent / UpsertUser 也会 ON CONFLICT DO NOTHING 兜底 upsert 本行,
-- 故此迁移与运行期 upsert 互不冲突、可重复安全。
INSERT INTO organizations (id, name, plan)
VALUES ('00000000-0000-0000-0000-000000000001', 'default', 'standard')
ON CONFLICT (id) DO NOTHING;
