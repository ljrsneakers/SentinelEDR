-- 当前登录用户自助改密只需要 users.password_hash 的列级 UPDATE；API 继续没有
-- 角色、启停、用户名、组织或删除字段的写权限。
GRANT UPDATE (password_hash) ON users TO "sentineledr-api";
