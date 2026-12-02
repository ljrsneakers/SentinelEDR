# 数据库 ER 设计 (PostgreSQL 16)

> 当前可执行 DDL 以 `center/internal/migrate/sql/` 的顺序迁移为准；`deploy/postgres/schema.sql` 只是无凭据参考快照，不能替代迁移器。本文档说明实体关系、分区与索引策略。

## 1. 领域实体分组

```
租户/账户域 : organizations, users, user_login_history, api_tokens, audit_logs
资产域       : servers, agents, sites, agent_configs
遥测域       : events, ssh_logs, process_events, network_connections, web_access_logs
检测域       : findings, finding_comments, file_baselines, file_changes, malware_samples, security_rules
情报/响应域  : threat_intel, blocked_ips, responses, vulnerabilities
溯源域       : attack_chains, attack_chain_events
告警/报告域  : alerts, alert_channels, alert_channel_tests, reports
高级能力域   : honeypot_files, honeypot_hits, session_recordings
```

## 2. ER 关系图

```mermaid
erDiagram
    organizations ||--o{ users            : owns
    users         ||--o{ user_login_history : records
    organizations ||--o{ servers          : owns
    organizations ||--o{ security_rules   : owns
    organizations ||--o{ alert_channels   : configures
    organizations ||--o{ alert_channel_tests : requests
    users ||--o{ alert_channel_tests : initiates

    servers      ||--|| agents            : runs
    agents       ||--o{ agent_upgrade_jobs : receives
    agent_releases ||--o{ agent_upgrade_jobs : targets
    users        ||--o{ agent_upgrade_jobs : requests
    servers      ||--o{ sites             : hosts
    servers      ||--o{ events            : emits
    agents       ||--o| agent_configs     : uses

    sites        ||--o{ web_access_logs   : receives
    sites        ||--o{ file_changes      : contains
    sites        ||--o{ findings          : scoped_to

    events       ||--o{ findings          : triggers
    findings     ||--o{ responses         : leads_to
    findings     ||--o{ finding_comments  : discussed_in
    users        ||--o{ finding_comments  : authors
    findings     }o--o{ attack_chains     : part_of
    attack_chains||--o{ attack_chain_events : timeline

    file_baselines ||--o{ file_changes    : compared_against
    findings     ||--o| malware_samples   : quarantines
    security_rules ||--o{ findings        : matched_by

    threat_intel ||--o{ blocked_ips       : informs
    servers      ||--o{ ssh_logs          : logs
    ssh_logs     ||--o{ blocked_ips       : causes
    servers      ||--o{ process_events    : logs
    servers      ||--o{ network_connections : logs
    servers      ||--o{ vulnerabilities   : has

    findings     ||--o{ alerts            : raises
    findings     ||--o{ alert_delivery_attempts : delivery_attempts
    users        ||--o{ findings          : assigned_to
    alert_channels ||--o{ alerts          : delivers
    organizations ||--o{ reports          : generated_for

    servers      ||--o{ honeypot_files    : deploys
    honeypot_files ||--o{ honeypot_hits   : triggered
    servers      ||--o{ session_recordings : records

    users        ||--o{ audit_logs        : performs
    responses    ||--o{ audit_logs        : audited
```

## 3. 关键实体说明

### servers / agents
- `servers`：被保护主机的资产台账（主机名、IP、OS、宝塔/面板信息、标签、状态）。
- `agents`：Agent 运行实例（版本、证书指纹、最后心跳、能力位 fanotify/ebpf、健康度）。一台 server 一个 agent（1:1）。

### agent_releases / agent_upgrade_jobs（签名升级控制面）
- `agent_releases`只保存已由API从固定只读发行目录重新验证的公开元数据：发行ID、目标版本、`amd64|arm64`、SHA-256、大小和Ed25519签名。二进制内容不进入PostgreSQL，路径、URL和私钥不进入请求或响应。
- `agent_upgrade_jobs`把一次Owner请求冻结到单个组织、单个Agent和单个发行；每个Agent同时最多一个`pending|delivered|staged`活动任务。任务随既有mTLS心跳最多下发一个，下载端点还会重新证明当前证书身份与活动任务对摘要的授权。
- 终态ACK只能经ingest专用`SECURITY DEFINER`函数提交；状态变化与`agent_upgrade.succeeded|failed|rolled_back`系统审计原子成立。完全相同终态重放幂等且不重复审计，ingest没有通用审计写入或任务直接UPDATE权限。

### sites（多站点隔离的核心）
- 一台服务器承载多个站点（vhost/域名 + 系统用户 + 网站根目录 + CMS 类型）。
- 所有 Web 相关遥测（`web_access_logs`）、文件事件（`file_changes`）、检测（`findings`）尽量绑定 `site_id`。
- 跨站访问/写入（如 site A 的 PHP 进程写 site B 目录）作为**隔离违规**高危信号。

### events（统一遥测流，按时间分区）
- 所有采集器产出的原始/半结构化事件统一入 `events`（`type` 区分 fim/ssh/process/network/weblog/webshell…）。
- `agent_seq` 与 `event_ingest_keys.agent_seq` 使用 PostgreSQL `BIGINT` 保存 Agent 幂等序号；传输协议仅允许 `1..9223372036854775807`。零值只用于 Center 合成事件的“无 Agent 序号”语义，任何 Agent/Redis 越界值必须在数据库 I/O 前失败关闭。
- 按月 **RANGE 分区**（`created_at`），冷数据可分离/归档。
- 专项高价值遥测另建强类型表（ssh_logs / process_events / network_connections / web_access_logs）便于查询与索引，`events` 保留原始留证。

### findings（检测结果，带风险评分）
- 由规则引擎/关联分析产出，`score 0–100`、`severity`、`confidence`、`rule_id`、`entities`（JSONB 实体集）。
- 是告警、响应、溯源链的枢纽实体。
- 人工处置状态与负责人是两个独立并发域：`version`保护状态流转，`assignee_version`保护可空`assignee_user_id`分派；负责人引用当前用户身份，但用户名不作为不可变历史快照。
- `finding_comments`保存只追加的协作正文；BIGINT `id`用于字符串游标，组织内唯一`request_id`用于响应丢失幂等。API只有SELECT/INSERT，评论不可编辑或删除。

### alert_delivery_attempts（生产告警投递最小历史）
- 每个已通过生产策略与去重准入的Finding/通道尝试使用确定性UUID，状态只允许`running|succeeded|unknown`；明确sender成功才是`succeeded`，错误、panic、超时或完成不明都归为`unknown`。
- 表只保存组织、Finding、固定通道、状态和尝试/完成时间，不保存标题、正文、dedup键、地址、凭据、Provider响应或错误。API只有固定列SELECT；Worker只有固定列SELECT/INSERT与状态/完成时间UPDATE，双方都无DELETE。
- 超过两分钟仍为`running`的行仅在读取投影中显示`unknown`，不伪造完成时间也不触发重发。历史写入是best-effort，失败不得阻断生产告警或触发已提交Finding重投；容量保留策略另行设计。

### file_baselines / file_changes
- `file_baselines`：FIM 基线（path、hash、mode、uid/gid、inode、mtime、size）。
- `file_changes`：相对基线的 created/modified/deleted/perm_changed 事件。

### api_host_response_candidates（M4.376a，只读资格投影）
- 0093/0094从原始`events`和既有安全证据View只投影严格合格的process/FIM/WebShell对象身份与当前Agent/Server血缘；不保存新业务事实，也不开放events正文、绝对受管根、argv、shell、signal或自由文本。
- 进程必须完整满足boot ID、PID、start ticks、exe device/inode与UID；文件必须满足本地root ID、规范相对路径、device/inode、`nlink=1`、128 MiB上限与lowercase SHA-256。旧、部分、换位、硬链接或畸形事件不产行。
- API capability只有最终security-barrier View的SELECT；Worker不可读，内部core View也不授权API。该投影只是未来prepare阶段的输入，不是动作任务、批准、投递或执行成功证明。

### security_rules（YARA-like）
- 规则以 JSONB 存 `conditions` + `score`，Agent 与 Center 共享；支持启用/禁用、版本、租户私有规则。

### threat_intel / blocked_ips
- `threat_intel`：IP 情报缓存（来源、score、类别、过期时间）。
- `blocked_ips`：封禁台账（原因、来源 finding、方式 iptables/nftables、到期、白名单豁免）。

### attack_chains / attack_chain_events
- `attack_chains`：一次入侵的聚合（起始 IP、跨主机、阶段、总风险、状态）。
- `attack_chain_events`：链上有序步骤（时间、阶段/ATT&CK、动作、关联 finding、实体前后态）。

### responses（响应审计，append-only）
- 每个自动/手动处置：类型（block_ip/quarantine/kill/disable_user/fix_perm/stop_service）、`before`/`after` 快照（JSONB）、operator、result、可回滚信息。

### honeypot_files / honeypot_hits / session_recordings（高级能力）
- 蜜罐诱饵与命中记录（几乎零误报的高危信号）。
- 会话录像：可疑 SSH pty / webshell 派生进程的命令+文件+网络动作时间序，支持前端回放。🟡 M3.8a 已在此基线表上落地**中心侧** `RecordingStore`（写/读拆分）+ 列表/详情/replay 只读回放 API（**零迁移**，见开发计划 M3.8a / 架构 §6.3）；脱敏纪律（只存 who/from/when + 一句脱敏动作摘要）前置于存储层，中心绝不解析/回显凭据字节。**⚠️ agent 侧 pty/ptrace/eBPF 特权采集与录像摄取下发通道待用户确认后再动。**

## 4. 分区与索引策略

| 表 | 策略 |
|----|------|
| events | 按 `created_at` 月分区；索引 `(org_id, server_id, type, created_at)`、GIN(`data`) |
| web_access_logs | 按 `created_at` 月分区；索引 `(site_id, created_at)`、`(src_ip, created_at)` |
| ssh_logs | 索引 `(server_id, src_ip, created_at)`、`(result, created_at)` |
| findings | 索引 `(org_id, severity, status, created_at)`、GIN(`entities`)及负责人partial索引`(org_id, assignee_user_id, created_at DESC)`；`version`/`assignee_version`分别为状态/负责人乐观并发令牌 |
| alert_delivery_attempts | 稳定keyset索引`(org_id, attempted_at DESC, id DESC)`；复合外键`(finding_id,org_id)`证明租户谱系 |
| finding_comments | 索引 `(org_id, finding_id, id DESC)`；唯一`(org_id, request_id)`收敛并发/响应丢失重试 |
| agent_upgrade_jobs | 唯一活动任务partial索引`(agent_id) WHERE status IN ('pending','delivered','staged')`；组织账本索引`(org_id, created_at DESC, id DESC)` |
| blocked_ips | 唯一 `(server_id, ip)`（active）；索引 `expires_at` 供解封扫描 |
| process_events | 索引 `(server_id, created_at)`、`(sha256)` |

## 5. 多租户与软删除

- 所有业务表带 `org_id`，API 层强制注入租户上下文（行级隔离）；DB 可选启用 RLS。
- 台账类表（servers/sites/users/rules/channels）带 `deleted_at` 软删除；遥测类表只做分区滚动清理。M4.265a 起远程用户删除只置 inactive + `deleted_at`并递增授权版本，绝不物理删除用户行；Finding负责人、评论、通知与审计继续保留旧用户UUID，同名新账号也是不同身份。M4.266a 的恢复只清除原行`deleted_at`并重置临时口令，仍保持inactive；partial username唯一索引若已被新UUID占用则拒绝恢复，禁止身份合并。M4.267a 新增仅供会话撤销的`session_generation`，应用只写该列并由数据库触发器单调推进`auth_version`；它不是设备会话记录，也不保存JWT、口令或登录元数据。M4.269a 又把旧占位明文`mfa_secret`替换为身份绑定的AES-GCM密文/nonce、启用时间、最后消费TOTP counter与最多8个恢复码HMAC；启用/停用参与同一授权版本触发器，API仅获这些MFA列的UPDATE能力。M4.283a 新增`mfa_pending_expires_at`，以数据库时钟把disabled-pending状态限制为十分钟；旧未知年龄pending在迁移时清除，API只增加该deadline列UPDATE权限。M4.284a 再以部分索引和每拍256行的受限函数物理清除过期三列；Worker只有函数EXECUTE，无用户表或MFA列通用权限，清理不改变授权版本或账户状态。

## 6. 数据保留

- 原始 `events`：默认 90 天分区滚动（可配）。
- `findings`/`attack_chains`/`responses`/`audit_logs`：长期保留（合规留证）。
- Finding 状态变更或负责人真实变化都与对应 `audit_logs` 追加处于同一事务；两者分别使用独立版本。应用角色只可更新状态三列或负责人两列以及共享`updated_at`，审计记录只追加、不可由 API 修改。M4.247a 只额外授予固定审计列的SELECT用于同组织单Finding状态历史；M4.248a 的候选目录只读同组织active用户的最小身份投影。请求IP、密码哈希、通用action/detail响应与`SELECT *`仍拒绝，应用查询边界不等于RLS。
- Finding评论本身就是不可变协作记录，不另复制自由文本到`audit_logs`；API角色仅可读/追加专用表。评论与findings同属长期保留证据，实际保留周期、归档和表容量告警仍需运维策略。
- `user_login_history`是每用户100槽环形成功凭据签发事实，以`login_history_generation % 100`原子覆盖；只保留method/session_kind/occurred_at，不保存失败尝试、用户名、IP、转发头、UA、Host、token或MFA code。其generation/last_login更新不触发`auth_version`，不能冒充设备会话、客户端送达证明或长期合规审计。
- `malware_samples`：加密对象存储，元数据入库，保留可配。
