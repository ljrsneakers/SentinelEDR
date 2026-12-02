-- 控制台只管理“路由策略”,不接触 alert_channels.config 中可能存在的历史密钥。
-- managed_by_console 将这条无密钥策略与未来真正的多通道凭据行明确隔离；部分唯一
-- 索引保证同一租户、同一通道只有一个控制台策略,同时不破坏既有多通道数据。
ALTER TABLE alert_channels
  ADD COLUMN name TEXT NOT NULL DEFAULT '默认告警路由',
  ADD COLUMN managed_by_console BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

CREATE UNIQUE INDEX ux_alert_channels_console_policy
  ON alert_channels (org_id, kind)
  WHERE managed_by_console;

