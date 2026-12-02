# CMS 数据库用户审计（M4.235a）

本功能是 Agent 上的**显式 opt-in、只读、本机数据库**采集器。它用于补齐：

- WordPress：管理员账号（`users/usermeta`）与单站点 `active_plugins`；
- EyouCMS：`admin` 表中的管理员、角色与启用状态。

它绝不查询、发送或记录 `user_pass`、`password`、连接口令、会话、手机号、邮箱等秘密/个人字段。

## 1. 安全边界

- `collectors.cms_db_audit.enabled` 默认 `false`；没有显式凭据文件就无法开启。
- 生产只接受本机 MySQL/MariaDB Unix socket，不接受 TCP、远端数据库或 DSN 字符串。
- 凭据不进入 `agent.yaml`、命令行或环境变量。每个目标使用一个 root-owned `0600` JSON 文件；Linux 从 `/` 开始逐段 `openat(O_NOFOLLOW)`，拒绝可替换父目录、符号链接、非普通文件及错误属主/权限。
- 每目标 10 秒总期限、1 个数据库连接；每拍最多 64 个目标、每目标最多 256 个账号和 512 个 active plugin，成功值总动态成本最多 1 MiB。
- SQL 表名前缀只接受 1–64 字节 ASCII 字母、数字和下划线；动态值在 SQL 中以 `octet_length + CASE + fields_ok` 阻止超长 TEXT 先进入 Go。
- 任意凭据、连接、查询、解析、扩展 panic 或坏成功值只产生固定诊断；不得调用底层 `Error()`，不得记录文件路径、SQL、用户名、密码、哈希、原始行或 recovered value。

## 2. 最小权限账号

下面的账号名和数据库名仅为示例。每个站点应有独立账号和随机口令。

WordPress（默认前缀 `wp_`）：

```sql
CREATE USER 'sentineledr_audit'@'localhost' IDENTIFIED BY 'REPLACE_ME';
GRANT SELECT (ID,user_login) ON site_db.wp_users TO 'sentineledr_audit'@'localhost';
GRANT SELECT (user_id,meta_key,meta_value) ON site_db.wp_usermeta TO 'sentineledr_audit'@'localhost';
GRANT SELECT (option_name,option_value) ON site_db.wp_options TO 'sentineledr_audit'@'localhost';
```

EyouCMS（默认前缀 `ey_`）：

```sql
CREATE USER 'sentineledr_audit'@'localhost' IDENTIFIED BY 'REPLACE_ME';
GRANT SELECT (admin_id,user_name,role_id,status) ON site_db.ey_admin TO 'sentineledr_audit'@'localhost';
```

不要授予 `SELECT *`、写权限、`FILE`、`PROCESS`、`SUPER` 或数据库管理权限。特别不要授权 WordPress `user_pass` 或 EyouCMS `password` 列。

## 3. 凭据描述文件

示例 `/etc/security-agent/cms-db/example-wordpress.json`：

```json
{
  "cms": "wordpress",
  "site_root": "/www/wwwroot/example.com",
  "socket": "/run/mysqld/mysqld.sock",
  "database": "site_db",
  "username": "sentineledr_audit",
  "password": "REPLACE_ME",
  "table_prefix": "wp_",
  "expected_admins": ["site-owner"],
  "expected_active_plugins": ["akismet/akismet.php"]
}
```

EyouCMS 使用 `"cms":"eyoucms"`、实际表前缀（通常 `ey_`）和 `expected_admins`；不得配置 `expected_active_plugins`。文件是唯一 JSON object，未知键、重复键、尾随文档、坏 UTF-8、超 16 KiB 或越界字段均失败关闭。

```bash
install -d -o root -g root -m 0750 /etc/security-agent/cms-db
chown root:root /etc/security-agent/cms-db/example-wordpress.json
chmod 0600 /etc/security-agent/cms-db/example-wordpress.json
```

Agent 配置：

```yaml
collectors:
  cms_db_audit:
    enabled: true
    scan_interval_seconds: 900
    max_targets: 64
    credential_files:
      - /etc/security-agent/cms-db/example-wordpress.json
```

凭据轮换应写入同目录的新 `0600` 文件并原子替换；采集器每拍重新打开和解析，不长驻缓存口令。

## 4. 事件语义与限制

- 每个新观察到的特权账号产生一条 metadata-only `integrity` 事件；若配置了 `expected_admins`，启用但未列入的账号升级为 `high/rogue_account`。
- 每个 WordPress active plugin 产生一条 metadata-only 事件；若配置了 `expected_active_plugins`，额外项为 medium drift。
- 事件只包含 CMS 类型、站点根、账号名/有界角色/启用状态或插件相对路径；不会包含数据库名、数据库账号、口令、密码哈希或原始 option/meta_value。
- v1 只审计单站点 `active_plugins`，不解释 WordPress multisite 的 network-wide plugin；不会自动删除/禁用账号或插件，也不持久化允许清单基线。
- 失败时保留进程内 last-known dedup 状态；本功能不阻断 WordPress/EyouCMS 文件采集器、FIM、事件投递或 Center 处理。

