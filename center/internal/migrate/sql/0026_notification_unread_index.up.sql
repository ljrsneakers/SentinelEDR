-- M4.261a: 本人全局未读徽标使用精确 COUNT；部分索引只保留仍未读的收件箱
-- 身份，避免已读历史持续放大每次导航加载的统计成本。
CREATE INDEX IF NOT EXISTS ix_user_notifications_unread
ON user_notifications(org_id,recipient_user_id)
WHERE read_at IS NULL;
