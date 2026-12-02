# 第2阶段（M4.413c）Center部署与活动围栏执行清单

> 2026-10-13 第三版：目标 schema 107。

状态：**只读调研完成，第2阶段未执行任何步骤**。本文件只为`docs/15`第四节第2步“Center部署与活动围栏”冻结执行范围、
命令、停止条件和回滚边界；它本身不授权启动容器、构建镜像、迁移数据库、写入job或启动Ubuntu。
- 第一版调研时刻：2026-10-12（Docker Desktop刚启动）。
- 第二版吸收了M4.413c-P0、M4.487a、M4.493a、M4.494a、M4.495a。
- 第三版（2026-10-13）吸收了M4.496a、M4.500a、M4.506a–M4.510a（含0107），以及随web镜像部署的M4.508a与进行中的M4.511a。
  当日再次只读核对：10个项目容器的ID、状态与第〇节表一致；Ubuntu为Stopped；没有`pre-m4413c`/`m4413c-candidate`标签，
  也没有`sedr-restore-*`残留。

前置P0已于2026-10-12完成；`roles_test.sh`之后被M4.493a、M4.494a修改，第三版期间未再变化，以C1的当前哈希为准。

固定对象（全文引用）：

| 项目 | 值 |
|---|---|
| Compose项目 / 文件 | `sentineledr-m4306` / `C:\Users\77986\Desktop\杀毒\deploy\docker-compose.yml` |
| daemon job | `11220ff8-f7da-4a30-912e-e18b767324bd`（当前应为`delivered`） |
| Agent / Server / Org | `55a0f403-6b03-481d-a7d1-67d0c3f828be` / `5829c6b8-a83e-4e93-aed6-90cfee0bff77` / `00000000-0000-0000-0000-000000000001` |
| release | `agent-m4412a-maintenance-capability1-linux-amd64`，SHA-256 `c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342`，8,773,784字节 |
| from → target | `wsl-success-20260827a` → `m4.412a-maintenance-capability1` |
| delivered_at（UTC，微秒） | `2026-08-31 07:11:45.833072` |
| 目标schema | `107\|107`（运行库101→107，新增0102、0103、0104、0105、0106、0107） |
| 围栏后期望 | `status=reconcile_required`，`claim_epoch=2`，围栏审计恰好1条 |

---

## 〇、阻塞与风险（执行前必须先读）

### B1【已解除：M4.413c-P0，经M4.493a/M4.494a续改】角色矩阵脚本与0102–0107一致性

第一版发现`deploy/postgres/roles_test.sh`早于0102/0103：表级矩阵缺观察表，ACK断言仍用0103已删除的旧签名，恢复演练必然在
`role-matrix`阶段失败。P0已只改该脚本并在隔离PG16 104/104中通过（当时SHA-256为`11b340d7…`）。此后：

- M4.493a增加了审计ID预分配正例和`RETURNING id`精确42501反例（`06a1ad60…`）。
- M4.494a增加了`quiesce_fixture`与EXIT trap，保证结束时把固定Agent/Server夹具置为offline（`d7ba4af4…`）。

**当前文件SHA-256为`d7ba4af433445a38c9ca95b744a9d5f293f3498c7ca6e8956dd01c31a3f33165`**。M4.494a已在106/106库上通过；
M4.509a又在musl与glibc两种PG16.14镜像上，用107库跑通roles.sh加roles_test.sh。0107只按原样重申11条既有授权，所以表级矩阵
不需要新增条目。M4.496a与M4.501a的roles_test新片段刻意未合入，以保持本清单的冻结哈希。`roles.sh`仍为`8f3a1947…`，未改。
C1以当前哈希为准；执行前若哈希不同，就停止。

该脚本在S6里运行于**生产数据的隔离副本**，不是空库。这一点和此前的隔离验证不同：

- 运行库此前已被跑过该脚本（库内存在`m4113`夹具组织、Server、Agent和owner），所以副本相当于“同库重跑”。M4.494a验证过同库连跑，
  夹具插入均为`ON CONFLICT`；主机响应夹具用`ON CONFLICT … DO UPDATE`，只改副本。
- 新增正例都位于回滚事务中，或只针对固定夹具：P0的mark→重放→record→finalize在回滚事务内建临时release和job；M4.493a的预分配写入
  也在回滚事务中。它们不会碰真实job `11220ff8…`，真实Agent的活动槽也不影响夹具Agent。
- `quiesce_fixture`只按固定夹具ID收敛，不统计全库在线数，因此副本中真实Agent的在线状态不影响断言。
- 演练容器结束即删除，副本中的夹具改动不会回到运行库。**若role-matrix只在生产副本上失败**（例如副本中存在空库没有的历史行），
  按停止处理，**不得**用`-KeepOnFailure`保留含生产数据的容器，也不得为了让它通过而修改运行库。

### B2【阻塞级前提】运行栈当前全部停止，且存在未记录的运行态漂移

只读`docker ps -a`/`docker inspect`事实（2026-10-13复核未变）：

| 服务 | 容器ID | 状态 | 停止时间（UTC） | 镜像 |
|---|---|---|---|---|
| postgres | `aeb77b2de647` | Exited(0) | 2026-08-31 20:26:02 | `57c72fd2a128`（postgres:16.14-alpine） |
| redis | `df4d65f61362` | Exited(255) | 2026-08-31 18:13:25 | `8b81dd37ff02` |
| api | `95ccd81d794d` | Exited(0) | 2026-08-31 11:43:20 | `9fdf97f6e633` |
| ingest | `1570635ed97a` | Exited(0) | 2026-08-31 11:43:25 | `d2587bba003d` |
| worker | `4f01ca5c09f1` | Exited(255) | 2026-08-31 18:13:25 | `dfc8df7fe10b` |
| web | `c9c395bff8e8` | Exited(137) | 2026-08-31 11:42:23 | `9b7e81e65b3f` |
| pdf-renderer | `8b864f1c166c` | Exited(137) | 2026-08-31 11:42:22 | `512dbaff0b3f` |
| installer-renderer | `a9c66acd89cb` | Exited(0) | 2026-08-31 11:42:49 | `8f61c47661fd` |

- **PostgreSQL容器ID已变**：M4.406a/M4.413a记录的是`c3ae6860b71c`，当前为`aeb77b2de647`，创建于
  2026-08-31T18:18:19Z，挂载同一`sentineledr-m4306_pgdata`卷。docs/03中没有这次重建的记录。
- 同一窗口还有两件未记录的事：18:22:52Z生成了备份`deploy/backups/sentineledr-pg-20260831T182233Z-7b357bf1.dump`
  （manifest为101|101，**没有restore attestation**），18:27:19Z用Compose项目标签构建了
  `sentineledr-m4306-migrate:latest`（`ce819fa0c68c`）。这与“有人尝试过第2阶段，但恢复演练因B1失败并已清理”的情形
  一致，但无法证明。**执行时必须先只读证明运行库仍为101|101、job仍为`delivered`**；若已存在102–107中的任何版本或job已改变，
  立即停止，另行调查。`ce819fa0c68c`**不得使用**，只打取证标签保留。
- **2026-10-12 只读取证补充**（用户确认该项目全部在本机重建；依据为容器元数据、`docker logs`、备份 manifest、`docker save`
  离线导出的镜像内容，未启动任何容器、未连接运行库；当时的会话记录已因保留期被清理，无法回溯具体命令）：
  - **重建起因**：18:13:25Z worker与redis同时`Exited(255)`，即Docker Desktop/VM异常停止；18:18:42Z新postgres日志为
    “database system was interrupted … automatic recovery”，旧容器同样是非正常终止。新容器带Compose标签
    `com.docker.compose.replace=postgres-1`、项目工作目录为本仓库`deploy`，说明是此后一次包含postgres的`docker compose up`
    按当时配置重建了它（`docker-compose.yml`最后修改于2026-08-28T10:22Z，晚于旧容器所在的08-23批次，最可能是配置哈希变化所致；
    无法证明具体命令）。崩溃恢复均在0.1秒内redo完成，无数据损坏迹象。
  - **期间活动**：18:21:02Z有一条`BEGIN READ ONLY`取证查询读取本job与三轨计数，因误用表名`agent_maintenance_jobs`
    （0101实际为`agent_maintenance_upgrade_jobs`）报错，符合M4.413a/M4.413b只读取证；18:22:52Z运行`Backup-Postgres.ps1`，
    manifest证明此刻运行库为**101|101**；18:27:19Z构建的`ce819fa0c68c`内嵌迁移只到`0101`–`0103`、**没有0104**，即M4.413b
    那一版源码，并非来源不明；该备份没有restore attestation，而`Test-PostgresRestore.ps1`只在含`roles_test.sh`在内全部步骤
    通过后才写attestation，与B1阻塞（旧ACK签名断言必然失败）一致。随后postgres在18:37、18:45、18:55三次启停，其中两次为
    非正常终止（Docker再次异常重启），最终于20:26:02Z正常停止。
  - **结论与未消除风险**：证据指向“M4.413a/b期间的只读取证+备份+以0103源码尝试恢复演练失败”，而不是对运行库的第2阶段部署；
    但PostgreSQL日志不记录成功语句，18:22之后是否有人对运行库执行过`compose run migrate`无法从日志排除，故S4只读核对
    `101|101`仍是硬前提。另注意：`sentineledr-m4306-migrate:latest`现指向含0102–0103的`ce819fa0c68c`，任何人直接
    `docker compose run migrate`都会把运行库迁到103（缺0104），这正是本清单要求先打取证标签、以候选镜像执行迁移的原因。
- `postgres:16-alpine`标签现在指向`cf78e76683b9`，即**PostgreSQL 16.15**（镜像`PG_VERSION=16.15`），不等于运行容器使用的
  `57c72fd2a128`（**16.14**）。对postgres（以及共用该镜像的dbroles）执行`up`或带依赖的`run`，都可能用新镜像重建PostgreSQL。
  **全程只能对postgres、redis、installer-renderer使用`start`/`stop`**，迁移使用`run --no-deps`。
- Redis最后是`Exited(255)`（Docker Desktop异常退出），而生产配置固定`aof-load-truncated no`（铁律#88）。如果AOF尾部
  不完整，Redis会拒绝启动；这属于停止条件，**不得自动修复AOF**。
- 第2阶段必须启动容器，这改变了“SentinelEDR容器保持停止”的现状；批准文本把结束态定为“全部stop、保留容器”。

### R1 围栏只能用数据库会话执行，操作者身份只能由运维声明

- 源码中没有API路由调用`sentineledr_mark_agent_upgrade_reconcile_required`、record或finalize（`center/internal`
  只有迁移、storage列表与状态枚举引用它们）。唯一可用路径是：在postgres容器内经本地socket，以
  **API LOGIN槽**（`sentineledr-api-a`或`-b`）运行psql。该槽NOINHERIT，但登录时自动`SET ROLE "sentineledr-api"`
  （roles.sh第294–296行），因此持有EXECUTE。前提是本地socket认证为`trust`；官方镜像默认如此，现有readiness与
  backup脚本也一直这样以`sentinel`无口令连接。执行时会只读核对`pg_hba_file_rules`；不是`trust`就停止，**不得读取`.env`口令**。
- 函数用`pg_has_role(session_user,'sentineledr-api','MEMBER')`做守卫；超级用户`sentinel`同样能通过。**禁止用owner调用**
  （铁律#92），必须用API槽。
- `p_actor_id`只被验证为“同组织active、未删除的owner”，无法证明这位owner本人发起了操作（没有JWT会话）。本清单因此把
  actor固定为该job的`requested_by`；如果它已不是active owner，就停止，不改选他人。

### R2 迁移顺序与回退旧镜像的限制

- **必须先迁移、再滚动API**：新API的蜜罐证据读取依赖0107在View末尾追加的两列（M4.509a）；新API与Ingest还依赖0102/0103的
  新列和新函数。S7未完整成功（schema不是107\|107）之前，**任何新应用容器都不得启动**。旧API配新库没有问题（M4.509a）。
- 0103删除了旧ACK函数签名并改变了claim的返回列。迁移到103以后，M4.406a旧Ingest的daemon/config claim会一直失败；ACK也会失败，
  但仍返回200，也就是重新引入M4.413a的完成语义缺口。旧API在列表中遇到`reconcile_required`也可能返回500。
- 0105–0107只放宽或对齐安全View，不增加新的不兼容。但旧API仍带M4.493a修复前的`RETURNING id`写法，Finding处置与分派仍会42501，
  也缺少M4.500a、M4.506a、M4.507a、M4.510a等全部修复。
- 所以**迁移后的默认回滚是把栈停回执行前的“全部停止”状态，并保留schema 107和围栏**。回退到`pre-m4413c`镜像需要另行批准
  （见第五节）。这是铁律#364“默认只回退应用镜像”在本场景下更保守的执行方式。

### R3 新Ingest对旧Agent失败关闭

新Ingest要求升级/配置ACK带`claim_epoch>0`（`request_boundary.go`第54–64行），否则整次心跳400；ACK函数对旧代际返回FALSE时，
storage返回错误，心跳503（`dependency_boundary.go`第193–201行）。部署后，如果Ubuntu Agent启动并持有未送达的`staged` ACK，
它会持续400/503，永远拿不到200，也就不会重启换位。这对围栏有保护作用，但会影响第3/4阶段；**Ubuntu必须全程保持Stopped**。

### R4 docs/15设计与M4.413b实现的差异（不阻塞第2阶段，影响第3/4阶段）

1. 设计要求旧job的epoch“由一次窄CAS初始化”，实现是0102对全部非pending行批量`UPDATE claim_epoch=1`。结果确定，
   不是管理端输入，但与原文不同。
2. finalize到`succeeded`或`rolled_back`要求观察到的state为`sentineledr-agent-release-state-v2`。旧Agent
   `wsl-success-20260827a`和M4.412d候选daemon都早于M4.413b，只会写v1 state。因此对本job，**可达的非未知终态只有
   `no_durable_state → cancelled_before_switch`**；其余情形只能进入`execution_unknown`，并持续阻断三条控制轨道。
   docs/15表中“pending由新helper执行cancel-before-switch”对v1 state不可行（实现明确规定旧v1只观察、不继承执行权）。
3. mark只接受`delivered`或已`reconcile_required`的job；卡在`staged`的job无法围栏。本job不受影响。
4. 审计展示：0106（D-33）已让Owner执行的7键finalize终态`succeeded/rolled_back`可以展示，第4阶段不再导致审计目录500。
   但`reconcile_required`、`observation_recorded`、`cancelled_before_switch`、`execution_unknown`四种action仍不在
   `api_audit_activity`允许集内：**不展示，也不会导致500**。因此围栏审计不会出现在审计活动UI，验收必须直接查`audit_logs`。
   对本job来说，唯一可达的确定终态`cancelled_before_switch`同样不会在审计目录展示。

### R5 部署全部修复会带来的行为变化（方案B）

**运行库当前已坏、部署后才恢复的功能：**

- **Finding单条/批量处置与负责人分派**（M4.493a P1）：0069撤销了API对`audit_logs.id`的SELECT，而旧代码用`INSERT … RETURNING id`，
  在API角色下固定42501、整事务回滚，所以运行库（≥0069）里这四条写路径**目前必定500**。新Go代码改为预分配序列值，不扩大读权限，
  部署后恢复。本阶段不做写入验证，恢复的依据是M4.493a在隔离PG16.14中经API LOGIN槽的回归结果。
- **负责人历史与组织审计目录**（M4.493a P2，0105）：私有View要求6键，而写侧和0069之前的历史行都是4键加null，
  只要存在任一负责人审计，相关页面就整页500。0105后恢复。
- **组织审计目录在默认组织保存过AI设置后整页500**（M4.494a D-32，0106）：默认组织UUID的版本位为0，不满足v1–v5正则。
  M4.298a曾在运行栈保存过AI设置，因此推断运行栈已受影响（未实测）。0106后恢复。S4与S7会用只读查询记录前后的坏行数作证据。
- **第4阶段finalize审计**（M4.494a D-33，0106）：修复后，未来第4阶段一调用finalize就导致审计目录500的问题不再发生。
- **专项证据详情对Agent合法事件500**（M4.509a，0107加Go读侧）：涉及SSH keyboard-interactive（含/pam）成功登录；FIM attributes与
  “改内容+获得setuid/setgid”；蜜罐发现预算耗尽；WebShell的4个AST数据流规则（中国菜刀类）；提权面能力数组排序（只在glibc下触发，
  运行库为alpine/musl）；持久化大写或数字开头的账户名；PAM服务名`~`；ssh_host_key长度与路径段`~@`；WordPress 5个伪装token；
  EyouCMS末尾点或空格的PHP文件名；RPM EVR首字符与8 MiB detail。0107后这些View会把相应事件判为有效。S4与S7会用只读查询记录
  11个View的坏行数作对照。

**新增的约束或语义变化（Center，随api/ingest/worker镜像部署）：**

- M4.487a D-06：告警策略写入在存储事务内复检`role IN ('owner','admin')`。会话期间被降级的admin会固定得到401。
- M4.487a D-13：攻击链时间线SQL加入组织谓词。同组织结果不变，跨组织恒为空。
- M4.487a：本人会话清单隐藏`auth_version`已失效的槽位。改密、撤销全部、MFA或角色变更后，旧会话不再显示（只隐藏，不删除）。
- M4.495a（已于2026-10-12完成并记入docs/03，纯Go、不加迁移）：`StartAlertDelivery`/`CompleteAlertDelivery`并发同ID首写不再报
  23505/40P01/23514；主线程已对合并center源码复跑gofmt、vet（含集成标签）、全量test、storage/api `-race`与两种标签lint，全部通过。
- M4.496a（2026-10-13完成，纯Go、零迁移零GRANT）：Worker自动封禁入队（responder，actor为空）拆为不引用users/audit_logs、无目标
  `ON CONFLICT DO NOTHING`、只RETURNING id的独立常量SQL。修复前在真实Worker槽下必然42501（D-36），`AUTOBLOCK_ENABLED=1`时
  自动封禁命令永不生成；该开关默认关闭且Compose未接线，部署后行为对默认安装无变化。人工入队SQL逐字不变。M4.496a同时以真实API槽
  确认API可达128个方法在默认与通用计划下零权限缺陷。合并center源码门禁已复跑通过。
- M4.500a（2026-10-13完成，纯Go、零迁移零GRANT）：负责人分派（单条与批量）并发时，等锁失败方此前得500而非409、同目标重放得500
  而非幂等成功（D-40）；加锁路径改为先在MATERIALIZED CTE中只锁findings、外层再关联users。部署后并发分派恢复正确的409/幂等语义。
  M4.501a只改测试（58个集成用例改走真实服务槽），不影响部署内容。合并center源码门禁已复跑通过。
- M4.506a（纯Go、零迁移零GRANT）：
  - Finding单条/批量状态与负责人在目标已成立时，`expected`版本大于当前版本固定409、零写入（此前任意analyst可触发500）；
    `expected`不大于当前版本仍为幂等200。
  - daemon升级、签名配置、维护CLI三个控制面handler的15个依赖调用点经`callAPIDependency*`隔离，校验器panic固定500
    （此前会中断连接）；普通校验失败仍为422。
  - 事件路由的亚微秒`at`在Store前返回400，不做规范化。
  - PDF渲染器不可达（拨号失败、断连、30秒超时）返回503，其余渲染失败仍为500。
  - 主机响应与吊销的坏成功值由400改为固定500；主机响应成功体在写头前完整编码，不再出现空正文200。
  - 规则`version`边界为1..2147483647，超出返回400（此前2^31会穿透到int4编码而500）。
  - 签名制品登记的201响应省略零值`created_at`。
  - 告警连接测试轮询按通道回读，未知、他组织、其它通道统一404。
- M4.507a（纯Go、零迁移零GRANT）：
  - 告警测试回读带`org_id+kind+request_id`谓词。
  - 规则写入在组织锁内补角色复检，被降级的admin固定401，零写入零审计。
  - **同一来源投递尝试至多一个非`unavailable`的人工新尝试**（#330）：再次排队重试返回409、零写入零审计；精确重放不变；
    `unavailable`释放名额；`retry_available`共用同一谓词。部署前已排队的重复重试不会被清理，仍按原状态由Worker处理。
- M4.510a（纯Go、零迁移零GRANT）：daemon升级与签名配置入队遇到活动任务冲突，由404改为409；吊销、跨组织等过滤仍优先返回404。
  **部署后，对卡住job `11220ff8…`所属Agent入队config会得到409**（daemon本已是409），这正是围栏期望的阻断表现。本阶段不以写入验证。
- M4.509a读侧随0107同口径：WebLog非规范IP来源置空；站点隔离软链路径改用`validFIMPath`。只对Agent不会产生的伪造形态收紧
  （EyouCMS `x.php.php `、RPM多余的`-`/`:`）。
- **主机响应候选集扩大**（M4.509a，0107经0093/0094继承）：AST类WebShell（纯AST或混合）与“修改并获得setid”的FIM事件进入候选，
  单链接、摘要、大小、身份等资格条件不变；**历史事件迁移后立即可读并成为候选**。`HOST_RESPONSE_CHANNEL_ENABLED`保持默认0，
  候选只对admin/owner可见，且仍需两步人工确认，不会自动产生任何主机动作。S4与S7只读记录候选数前后对照。
- M4.465a：组织首次启用云AI Provider时，如果不提供密钥，现在返回`ErrInvalid`，不再继承环境变量里的密钥。
- M4.467a/M4.474a：Webhook、SMTP、AI端点拨号时拒绝unspecified、link-local（含IMDS）、multicast、broadcast和reserved地址
  （TEST-NET、CGNAT `100.64.0.0/10`等），private和loopback仍放行。如果现有告警或AI端点落在这些网段（例如Tailscale的CGNAT地址），
  会开始失败；密文无法只读核对，只能在上线后观察。
- M4.462a：`score`不在0–100的事件批次返回400。

**Web镜像随附（web/源码，C4源码树哈希覆盖）：**

- M4.508a（D-44 ②–⑥、⑧–⑫）：
  - refresh遇到status 0/408/429/5xx只提示本地化错误，保留CSRF与会话元信息，不再因暂时故障登出；只有Center明确拒绝（401/403）
    才登出；硬刷新恢复失败时，登录页提供“重试恢复会话”。
  - 设置页：新API Key与`clear_api_key`互斥；环境回落的provider别名只作纯文本展示；MFA确认遇到0/5xx时重读权威资料。
  - otpauth上限12,408 B、账户名不超过4096 B，超过二维码容量时改用手工密钥。
  - Agent目标选择改为有界复合游标目录（排除revoked，可能不完整时提示）。
  - 规则409区分重名、版本冲突与容量满；威胁情报404为空态；列表“加载更多”冻结筛选条件；报告`server_id`/`kind`规范化；
    `ApiError`携带有界Retry-After；PDF导出区分0/404/409/429/503。
  - 未处理（待批）：改密/撤销全部会话口令错误401致登出；主机响应“返回原始事件”缺`at`。
- M4.511a（**已于2026-10-13完成并记入docs/03**）：前端展示0107的新证据形态（SSH method、FIM operation、蜜罐capacity、WebShell 24条规则、WebLog空
  source_ip），并同步OAS；主线程已对合并web源码复跑Vitest 58文件/589项、vue-tsc、ESLint，全部通过。C10②已满足。原约束保留备查：**只有M4.511a完成并记入docs/03后才可进入冻结点（C10）**。否则新库返回的新形态在旧前端上只能按未知形态
  展示，而且S0的web源码树哈希会冻结一个半成品。

### R6 恢复演练镜像版本与View片段替换

- `Test-PostgresRestore.ps1`有5处硬编码`postgres:16-alpine`，现在会在**16.15**上做目录检查、角色引导、恢复和角色矩阵；运行库是**16.14**。
  pg_dump 16.14生成的dump由16.15恢复，在大版本内兼容。
- 0105、0106、0107不是普通DDL：它们对`pg_get_viewdef`的输出做**精确片段替换**，旧片段必须恰好出现一次，否则以55000失败关闭。
  0107一次涉及11个证据View、共19个以上片段。
  - M4.493a/M4.494a只在16.14、从迁移建出的库上验证过0105/0106。
  - M4.509a在PG16.14的musl（alpine）与glibc（bookworm）两种镜像上，从106升级与从零到107都验证过0107，并证明9种部分替换和
    11种第三形态都会55000回滚。
  - S6则在“pg_restore重建的View + 演练镜像版本的deparse”上执行，所以它首次验证了真实数据副本。但若接受16.15，结论针对的是
    16.15的deparse，不是运行库的16.14。
  - 若接受16.15：S6通过是较强的证据，运行库16.14的deparse与上述隔离结果同版本。若S6仅以55000失败，可能只是16.15的输出差异，
    也可能是真实数据副本的问题，两者无法区分，只能停止。
  - 若先把脚本固定到16.14：版本与运行库一致，证据最强。但这需要另行批准修改`Test-PostgresRestore.ps1`，并重新记录C4哈希。
  - 本清单**不替用户选择**，在批准文本中保留二选一占位。

### R7 其它

- `roles_test.sh`会写入持久夹具，**只能在一次性隔离库运行**（包括S6的生产副本）。运行库中已有`m4113`夹具，本阶段**不清理**；
  在运行库上只用只读catalog查询做ACL验收。
- `Test-MaintenanceCanaryReadiness.ps1`与`Get-MaintenanceCanaryCandidates.ps1`把schema硬编码为101，并按三态统计活动轨道。
  第2阶段前它们会因`control-track-busy`失败，第2阶段后会因`schema-not-101`失败。它们**不是**本阶段的门禁，未来canary前需要单独修订。
- 构建需要联网（goproxy.cn、npm、Alpine apk）。构建失败发生在任何运行态变更之前，按停止处理即可。
- M4.509a消除了清单View的逐包重复解压（2500包从25.9 s降到0.47 s）。在S7之前，S4用owner执行的清单View坏行查询可能较慢；
  owner没有语句超时，只是耗时，不属于失败。
- M4.507a登记的后续项：数据库级部分唯一索引尚未加入，所以滚动期间若旧API副本或owner直接SQL并存，不受应用层重试名额约束。
  本阶段在应用全部停止时迁移和滚动，不存在新旧API并存的窗口。

---

## 一、部署范围决策

### 1.1 迁移清单与依赖（已核对源码）

`center/internal/migrate/sql`中有0001–0107共107个连续文件，最新编号为**0107**。迁移器通过`//go:embed sql/*.sql`
嵌入全部文件，`cmd/migrate`**没有目标版本参数**，会一次应用全部pending版本，每个版本在单独事务中执行。

| 版本 | 内容 | 依赖 | ACL变化 | SHA-256 |
|---|---|---|---|---|
| 0102 | `agent_upgrade_status`增加`reconcile_required`、`execution_unknown`、`cancelled_before_switch`；upgrade/config job增加`claim_epoch`（非pending行置1）；upgrade job增加`reconcile_required_at`；新建不可变观察表 | 0077、0079 | **新增**：观察表SELECT→API | `2bd0e53a383b925ff53e48e18ba7acb70ea2d65f72d819af2e6ed393d1925d27` |
| 0103 | 重建活动唯一索引和三表插入守卫；重建claim/ACK并加入epoch与摘要；新增`sentineledr_upgrade_file_fact_valid`；新增mark/record/finalize三个窄函数 | **0102已提交**（新枚举值不能在同一事务使用） | **替换**：新ACK签名→Ingest；三函数→API；file_fact_valid不授予任何角色 | `22fba625773d44e030a83dd40774e0690a23ad3ce10dff5366da2c7b9ad5189e` |
| 0104 | `CREATE OR REPLACE sentineledr_sweep_alert_delivery_history()`：victim CTE跳过仍被outbox引用的attempt | 0085、0089 | 按原样重申：EXECUTE仅Worker | `7d51a0a972157bf89f0a32c5c17aedb896de79d7bb5f122fe0edc54bf27445ce` |
| 0105 | 对私有`api_audit_activity_v1`做精确片段替换：`finding.assignee_changed`键数6→4，前后负责人接受string或null | 0069/0070（v1）、0088同法 | 按原样重申：v1对PUBLIC/API `REVOKE ALL`；外层`api_audit_activity`对PUBLIC `REVOKE ALL`、对API `GRANT SELECT` | `57de28a6a12e4e4f7b9068c2e158fe89c2c569da9475b5dd7c5ad38f33b9301e` |
| 0106 | 私有v5（ai_setting分支）把v1–v5正则改为任意版本小写UUID，并保留`target_id=org_id`；私有v7（agent_upgrade分支）增加“操作者非空+7键”的finalize终态校验路径，系统ACK终态路径逐字保留 | 0073（v5）、0078（v7）、**0102/0103**（新片段引用`claim_epoch`与观察表） | 按原样重申：v5、v7对PUBLIC/API `REVOKE ALL`；外层对PUBLIC `REVOKE ALL`、对API `GRANT SELECT` | `17dcf906c2818fd077f4a398318ba1264be706ed1fb4d06a349be276dc44defa` |
| 0107 | 对11个`api_event_*_evidence` View各用独立DO块做精确片段替换，补齐Agent合法证据形态。蜜罐View只在末尾追加`max_entries`、`max_decoys`两列；清单View的projected子查询加`OFFSET 0`；FIM新条件以COALESCE保证伪造形态为false而非NULL。依赖0055/0057的0093/0094主机响应候选View随之继承新判定 | 0052、0055、0056、0057、0059、0060、0063、0064、0065、0067、0068（各证据View）、0093/0094（候选View依赖），以及0088/0105/0106同法 | 按原样重申：11个View各一条`REVOKE ALL … FROM PUBLIC`与`GRANT SELECT … TO "sentineledr-api"` | `5885f5723c998b37f558e502147dd4cd892036ed5d9c5996c9bfe4401523c804` |

**ACL核实**：已逐行阅读0105/0106，并用`grep`全量核对0107的语句类别。0107共11个`DO $migration$`块，块内只有
`pg_get_viewdef`读取、`EXECUTE 'CREATE OR REPLACE VIEW …'`和复读校验；末尾第846–867行恰为11对
`REVOKE ALL ON api_event_<x>_evidence FROM PUBLIC` / `GRANT SELECT ON api_event_<x>_evidence TO "sentineledr-api"`；
没有任何其它GRANT、REVOKE、ALTER、DROP或DML。这11个View原本就对API可SELECT、对PUBLIC不可（roles_test.sh第247行表级矩阵本就列出它们），
`CREATE OR REPLACE VIEW`也保留所有者与ACL。因此0105–0107**没有新增、扩大或收窄任何权限**，这与协调方结论一致。

所以S7原有的14项ACL期望**不需要因0107调整**。第二版追加的审计View 7项断言保持不变；第三版只再追加2项证明性断言
（API对11个证据View全部可读、PUBLIC全部不可读）。这些断言用来确认0107的重申与原状态一致，不代表矩阵发生了变化。

本job在0102后应为`claim_epoch=1`，围栏后为2。

### 1.2 两种方案

| | 方案A：只部署0102–0103和围栏所需代码 | 方案B：部署当前全部Center/Web源码（含0104–0107） |
|---|---|---|
| 可构建性 | **不可复现**。仓库不是git，工作树已包含M4.414a–M4.510a的全部修改，无法还原“仅M4.413b”的源码快照 | 当前工作树可直接构建；S0冻结源码树哈希 |
| 迁移 | 必须先从源码树移除0104–0107（代码修改，需另行批准），否则迁移器也会应用它们 | 一次应用0102→0107 |
| 已知缺陷 | 以下全部留在运行面：Finding处置/分派继续必定500（M4.493a P1，且0105与新Go写法必须同批部署）；审计目录500（P2、D-32）；第4阶段finalize会令审计目录500（D-33）；专项证据500（M4.509a）；并发分派500（M4.500a）；控制面panic断连与各类错误码问题（M4.506a）；重复人工重试扇出（M4.507a）；冲突误报404（M4.510a）；M4.481a/M4.482a主机响应500；SSRF与密钥外泄（M4.465a/M4.467a/M4.474a）；其它500（M4.469a/M4.470a/M4.476a/M4.477a）；保留清理停摆（0104） | 一并修复 |
| 运维成本 | 之后还要再做一轮备份、演练、迁移和滚动 | 一轮完成 |
| 风险 | 行为变化少，但会形成混合版本，第4阶段前还要再部署0106 | 行为变化较多（R5），Worker从2026-08-27之后的代码一次追上；候选集扩大 |

**推荐方案B**。M4.493a明确要求与第2阶段同批部署；D-33直接关系到第4阶段finalize能否被正常审计展示；M4.509a要求先迁移后滚API，
同批完成最简单。方案A无法被可靠构建；0104–0107只替换函数或View，并按原样重申ACL；多出来的修复都已有隔离门禁记录。

### 1.3 服务处置（方案B）

| 服务 | 处置 | 原因 |
|---|---|---|
| migrate | 构建新镜像；`run --rm -T --no-deps`一次 | 应用0102–0107（6个版本）；不触发dbroles和postgres重建 |
| api | 构建；`up -d --no-deps --no-build --force-recreate`，**只在S7成功后** | M4.413b、M4.487a、M4.493a（Finding审计写法）、M4.500a、M4.506a、M4.507a、M4.509a（证据读侧，依赖0107新列）、M4.510a及其它全部API修复 |
| ingest | 同上 | M4.413b epoch/503、M4.462a、M4.482a |
| worker | 同上 | M4.462a、M4.467a、M4.474a、M4.470a、M4.495a、M4.496a（自动封禁入队SQL） |
| web | 同上 | M4.413b新状态展示、M4.475a、M4.508a、M4.511a（须已完成） |
| pdf-renderer | 同上 | M4.466a修复同时存在于API客户端和sidecar的`ValidatePrintableHTML`（`reportpdf/http.go`、`chromium.go`）；只滚API不能修复PDF导出500；M4.506a的503依赖API侧识别不可达 |
| postgres `aeb77b2de647` | 只`start`/`stop`，**容器ID必须不变** | 避免镜像标签漂移（16.15）导致重建 |
| redis `df4d65f61362` | 只`start`/`stop`，**ID不变** | 数据卷与ACL不变 |
| installer-renderer `a9c66acd89cb` | 只`start`/`stop`，**ID不变** | 重建会把当前Agent源码（含M4.498a–M4.504a等采集器修复）打进新安装包，这是Agent分发决定，不属于本阶段；M4.464a校验已在API侧生效 |
| dbroles、adminctl、quarantinectl、retirecursorctl | 不运行、不构建 | 角色与槽位没有变化（roles.sh哈希`8f3a1947…`） |

Agent侧的M4.498a–M4.504a（configupdate/upgrade加固、采集器形态修复）不在本阶段部署，已安装Agent也不会因此变化。0107对齐的是
Agent当前源码的产出形态，同时兼容旧Agent已经产生的合法事件。

---

## 二、前置条件（全部可机器验证；任一项不满足就不开始）

| # | 条件 | 验证方式 |
|---|---|---|
| C1 | P0已完成（M4.413c-P0，2026-10-12）；当前`roles_test.sh`为M4.494a版本，SHA-256 `d7ba4af433445a38c9ca95b744a9d5f293f3498c7ca6e8956dd01c31a3f33165`（历史版本：P0 `11b340d7…` → M4.493a `06a1ad60…` → M4.494a当前值；M4.509a已在107库上于musl/glibc两镜像通过）；`roles.sh`仍为`8f3a1947dbbcdb4ee269768ccb6717529271092f93acc0d41698bfdfb5204e27` | `Get-FileHash` |
| C2 | Ubuntu为Stopped | `wsl.exe --list --verbose`中只有一行`Ubuntu  Stopped  2` |
| C3 | 项目10个容器全部Exited，ID与第〇节表一致；没有业务容器自行启动 | `docker ps -a --filter label=com.docker.compose.project=sentineledr-m4306` |
| C4 | 源码冻结：下表文件的哈希与本文一致；`center/`与`web/`源码树哈希在S0记录后、S2结束时复算不变；执行期间不编辑仓库 | S0命令 |
| C5 | 回滚镜像存在：api `9fdf97f6e633`、ingest `d2587bba003d`、worker `dfc8df7fe10b`、web `9b7e81e65b3f`、pdf-renderer `512dbaff0b3f`；标签`pre-m4413c`和`m4413c-candidate`都不存在 | `docker image inspect` / `docker image ls` |
| C6 | C盘可用空间至少20 GiB | `(Get-PSDrive C).Free -ge 20GB`（调研时为181.1 GB） |
| C7 | 没有遗留的`sedr-restore-*`容器或网络 | `docker ps -a` / `docker network ls`（2026-10-13为0） |
| C8 | 运行库为101\|101；job事实与第一节表完全一致；该Agent最后心跳仍为`2026-08-31 07:11:45.723603`；三轨活动数为`1\|0\|0`，且唯一活动项就是本job；`execution_unknown`为0；维护release/job为`0\|0` | S4只读SQL（数据库启动后才能验证；失败只停止，不修复） |
| C9 | API与Ingest各恰好一个LOGIN槽；本地socket为`trust`；actor（job.requested_by）是active owner；除本会话外没有client backend | S4只读SQL |
| C10 | 冻结点必须完整：①M4.495a已✅（满足）；②**M4.511a已在docs/03记为✅且门禁通过**；③S0时docs/03中没有任何进行中的center/web里程碑，也没有线程在修改center/web源码；④批准文本中的恢复演练镜像二选一已勾选；若选“固定16.14”，该脚本修改须已另行批准并完成，C4中`Test-PostgresRestore.ps1`的哈希更新为新值 | 人工核对docs/03与批准文本 |

C4冻结哈希（2026-10-13第三版现场计算；0107与协调方给出的值逐字一致）：

| 文件 | SHA-256 |
|---|---|
| `center/internal/migrate/sql/0102_agent_upgrade_reconciliation_schema.up.sql` | `2bd0e53a383b925ff53e48e18ba7acb70ea2d65f72d819af2e6ed393d1925d27` |
| `center/internal/migrate/sql/0103_agent_upgrade_reconciliation_protocol.up.sql` | `22fba625773d44e030a83dd40774e0690a23ad3ce10dff5366da2c7b9ad5189e` |
| `center/internal/migrate/sql/0104_alert_delivery_retention_outbox_guard.up.sql` | `7d51a0a972157bf89f0a32c5c17aedb896de79d7bb5f122fe0edc54bf27445ce` |
| `center/internal/migrate/sql/0105_finding_assignment_audit_view_shape.up.sql` | `57de28a6a12e4e4f7b9068c2e158fe89c2c569da9475b5dd7c5ad38f33b9301e` |
| `center/internal/migrate/sql/0106_audit_view_default_org_and_upgrade_finalize_shape.up.sql` | `17dcf906c2818fd077f4a398318ba1264be706ed1fb4d06a349be276dc44defa` |
| `center/internal/migrate/sql/0107_event_evidence_producer_shape_alignment.up.sql` | `5885f5723c998b37f558e502147dd4cd892036ed5d9c5996c9bfe4401523c804` |
| `deploy/postgres/roles.sh` | `8f3a1947dbbcdb4ee269768ccb6717529271092f93acc0d41698bfdfb5204e27` |
| `deploy/postgres/roles_test.sh` | `d7ba4af433445a38c9ca95b744a9d5f293f3498c7ca6e8956dd01c31a3f33165` |
| `deploy/docker-compose.yml` | `6e2836f8ef9ed060738a0bd26b700ecbabf65a79a47b1f087071e0afd8192124` |
| `deploy/Test-PostgresRestore.ps1` | `d752a9ec3ea8e4d9d9ddb9ebda5cf5f227e276d49e2e69cfad61933db84a1c85`（2026-10-13 用户在第2阶段批准中选择"固定16.14"：5处`postgres:16-alpine`改为`postgres:16.14-alpine`，该标签解析为`57c72fd2a128`、与运行postgres容器同镜像；PowerShell解析0错误，以该镜像对既有备份`pg_restore --list`通过。原值`25ae7f22…`） |
| `deploy/Backup-Postgres.ps1` | `2d287cd355679b8ca8eaecabecdaf5dca28085eee0dd3c664066a412ba81b9b1` |
| `center/Dockerfile` | `19464ca3ff7766e9f318fd2dadf44f30594eefca04d2fccc0213f84cc88138f2` |
| `web/Dockerfile` | `a8439abaa98f20355ca651a74d8da6d27fddb7147228cfb87f6dff58fdc07d9f` |

`center/`与`web/`源码树哈希**不在本文预先固定**：本清单发布后，center与web源码仍可能因已登记待决项或M4.511a而变化，预先计算的值容易过期。
执行时在S0计算并记录，S2之后复算必须相同；S0时若有任何线程正在修改center/web源码，停止。

`Test-MaintenanceCanaryReadiness.ps1`**不作为**本阶段门禁（见R7）；它对服务、挂载和HTTP的检查会在S10用等价命令执行。

---

## 三、逐步执行（S0–S11）

每步只有在上一步的全部期望值逐字符满足后才能继续。命令都在仓库根目录的PowerShell 7中执行。

```powershell
$Root  = 'C:\Users\77986\Desktop\杀毒'
$P     = 'sentineledr-m4306'
$C     = Join-Path $Root 'deploy\docker-compose.yml'
$Job   = '11220ff8-f7da-4a30-912e-e18b767324bd'
$Agent = '55a0f403-6b03-481d-a7d1-67d0c3f828be'
function Get-PgId { (docker compose -p $P -f $C ps -a -q postgres).Trim() }
function Invoke-PgOwnerRO([string]$Sql) {
  "BEGIN READ ONLY;`n$Sql`nCOMMIT;" | docker exec -i (Get-PgId) psql --no-psqlrc --no-password `
    --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet --username=sentinel --dbname=sentineledr
}
function Invoke-PgAs([string]$Login, [string]$App, [string]$Sql) {
  $Sql | docker exec -i (Get-PgId) psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 `
    --tuples-only --no-align --quiet "dbname=sentineledr user=$Login application_name=$App"
}
function Get-TreeHash([string]$Dir) {
  $base = [IO.Path]::GetFullPath($Dir)
  $lines = Get-ChildItem -LiteralPath $base -Recurse -File |
    Where-Object { $_.FullName -notmatch '\\(node_modules|dist|\.vite)(\\|$)' } |
    Sort-Object FullName | ForEach-Object {
      (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant() + '  ' + $_.FullName.Substring($base.Length)
    }
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
    [Text.Encoding]::UTF8.GetBytes(($lines -join "`n")))).ToLowerInvariant()
}
$AuditBad = "SELECT COALESCE(string_agg(action||'='||n,',' ORDER BY action),'none') FROM (SELECT action,count(*) n FROM api_audit_activity WHERE NOT fields_ok GROUP BY action) t;"
$EvidenceViews = 'ssh','fim','honeypot','webshell','persistence','ssh_residency','security_baseline',
  'privilege_surface','wordpress_integrity','eyoucms_integrity','inventory_snapshot'
$EvidenceBad = "SELECT concat_ws(','," + (($EvidenceViews | ForEach-Object {
  "'$_='||(SELECT count(*) FROM api_event_${_}_evidence WHERE NOT fields_ok)" }) -join ',') +
  ",'host_response_candidates='||(SELECT count(*) FROM api_host_response_candidates));"
$EvidenceArray = "ARRAY[" + (($EvidenceViews | ForEach-Object { "'$_'" }) -join ',') + "]"
```

### S0 冻结快照（无运行态变更，约7分钟）

```powershell
wsl.exe --list --verbose
docker ps -a --filter label=com.docker.compose.project=$P --format '{{.ID}} {{.Names}} {{.Image}} {{.Status}}'
$Frozen = @((Get-ChildItem "$Root\center\internal\migrate\sql\010[2-7]_*.up.sql").FullName) + @(
  "$Root\deploy\postgres\roles.sh", "$Root\deploy\postgres\roles_test.sh", $C,
  "$Root\deploy\Test-PostgresRestore.ps1", "$Root\deploy\Backup-Postgres.ps1",
  "$Root\center\Dockerfile", "$Root\web\Dockerfile")
Get-FileHash -Algorithm SHA256 -LiteralPath $Frozen | Format-Table Hash, Path -AutoSize
(Get-ChildItem "$Root\center\internal\migrate\sql\*.up.sql").Count      # 期望 107
$CenterTree = Get-TreeHash "$Root\center"; $WebTree = Get-TreeHash "$Root\web"; "$CenterTree $WebTree"
(Get-PSDrive C).Free / 1GB
docker ps -a --format '{{.Names}}' | Select-String '^sedr-restore-'
docker network ls --format '{{.Name}}' | Select-String '^sedr-restore-'
```

**期望**：满足C1–C7和C10；13个哈希等于C4表；迁移文件数为107（若出现0108，说明源码又变了，停止）；记录两个源码树哈希。
**停止条件**：任何不一致。**回滚**：无需回滚。

### S1 打回滚标签和取证标签（只增加标签，约2分钟）

```powershell
foreach ($s in 'api','ingest','worker','web','pdf-renderer') {
  $id  = (docker compose -p $P -f $C ps -a -q $s).Trim()
  $img = docker inspect --format '{{.Image}}' $id
  docker image tag $img "${P}-${s}:pre-m4413c"
}
docker image tag sentineledr-m4306-migrate:latest sentineledr-m4306-migrate:pre-m4413c   # 仅取证（0101–0103版本），禁止使用
docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}' | Select-String 'pre-m4413c'
```

**期望**：api `9fdf97f6e633`、ingest `d2587bba003d`、worker `dfc8df7fe10b`、web `9b7e81e65b3f`、pdf-renderer `512dbaff0b3f`、
migrate `ce819fa0c68c`。**停止条件**：标签已存在，或ID不一致。

### S2 构建候选镜像（无运行态变更，约10–25分钟，上限45分钟）

```powershell
docker compose -p $P -f $C build migrate api ingest worker pdf-renderer web
foreach ($s in 'migrate','api','ingest','worker','pdf-renderer','web') {
  docker image tag "${P}-${s}:latest" "${P}-${s}:m4413c-candidate"
  docker image inspect --format "$s {{.Id}} {{.Created}}" "${P}-${s}:m4413c-candidate"
}
"$(Get-TreeHash "$Root\center") $(Get-TreeHash "$Root\web")"     # 必须等于S0记录值
```

**期望**：构建退出码为0；6个候选ID都不同于对应的`pre-m4413c` ID，创建时间都在本次执行窗口内；记录这6个ID；
源码树哈希与S0相同。**停止条件**：任一构建失败（包括网络失败）、ID未变化、源码树哈希变化或超时。
**回滚**：不需要。运行中的容器按镜像ID引用，`latest`被覆盖不影响它们。

### S3 只启动PostgreSQL（第一个运行态变更，约2分钟）

```powershell
docker compose -p $P -f $C start postgres
# 最多等待120秒
docker inspect --format '{{.Id}} {{.Image}} {{.State.Health.Status}} {{.RestartCount}}' (Get-PgId)
```

**期望**：ID以`aeb77b2de647`开头，镜像为`sha256:57c72fd2a128…`（16.14），状态`healthy`，RestartCount为0。
**停止条件**：容器被重建、镜像变化或120秒内不健康。**回滚**：`docker compose -p $P -f $C stop postgres`。

### S4 只读前置核对（约5–7分钟）

```powershell
Invoke-PgOwnerRO @"
SELECT concat_ws('|',(SELECT count(*) FROM schema_migrations),(SELECT max(version) FROM schema_migrations),
  j.status,j.org_id,j.agent_id,j.release_id,r.sha256,r.size_bytes,j.from_version,j.target_version,
  to_char(j.created_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  to_char(j.delivered_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  j.staged_at IS NULL,j.completed_at IS NULL,j.requested_by)
FROM agent_upgrade_jobs j JOIN agent_releases r ON r.id=j.release_id WHERE j.id='$Job';
"@
```

期望（`<REQ>`为requested_by，在本步冻结）：
`101|101|delivered|00000000-0000-0000-0000-000000000001|55a0f403-6b03-481d-a7d1-67d0c3f828be|agent-m4412a-maintenance-capability1-linux-amd64|c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342|8773784|wsl-success-20260827a|m4.412a-maintenance-capability1|2026-08-31 07:11:19.931871|2026-08-31 07:11:45.833072|t|t|<REQ>`

```powershell
Invoke-PgOwnerRO @"
SELECT concat_ws('|',
  (SELECT count(*) FROM agent_upgrade_jobs WHERE status::text IN ('pending','delivered','staged','reconcile_required','execution_unknown')),
  (SELECT count(*) FROM agent_upgrade_jobs WHERE agent_id='$Agent' AND id='$Job' AND status::text='delivered'),
  (SELECT count(*) FROM agent_config_jobs WHERE status::text IN ('pending','delivered','staged')),
  (SELECT count(*) FROM agent_maintenance_upgrade_jobs WHERE status::text IN ('pending','delivered','staged','activated','execution_unknown')),
  (SELECT count(*) FROM agent_upgrade_jobs WHERE status::text='execution_unknown')
    +(SELECT count(*) FROM agent_maintenance_upgrade_jobs WHERE status::text='execution_unknown'),
  (SELECT count(*) FROM agent_maintenance_releases),(SELECT count(*) FROM agent_maintenance_upgrade_jobs),
  (SELECT string_agg(action,',' ORDER BY id) FROM audit_logs WHERE target_type='agent_upgrade' AND target_id='$Job'),
  a.status,a.version,to_char(a.last_heartbeat AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  s.id,s.org_id=a.org_id,s.status::text<>'revoked',s.deleted_at IS NULL)
FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.id='$Agent';
SELECT concat_ws('|',
  (SELECT string_agg(rolname,',' ORDER BY rolname) FROM pg_roles WHERE rolname IN ('sentineledr-api-a','sentineledr-api-b') AND rolcanlogin),
  (SELECT string_agg(rolname,',' ORDER BY rolname) FROM pg_roles WHERE rolname IN ('sentineledr-ingest-a','sentineledr-ingest-b') AND rolcanlogin),
  (SELECT count(*) FROM pg_hba_file_rules WHERE type='local' AND database=ARRAY['all'] AND user_name=ARRAY['all'] AND auth_method='trust'),
  (SELECT count(*) FROM agent_upgrade_jobs j JOIN users u ON u.id=j.requested_by AND u.org_id=j.org_id
     WHERE j.id='$Job' AND u.role='owner' AND u.is_active AND u.deleted_at IS NULL),
  (SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()));
"@
$AuditBadBefore = Invoke-PgOwnerRO $AuditBad; $AuditBadBefore
$EvidenceBadBefore = Invoke-PgOwnerRO $EvidenceBad; $EvidenceBadBefore
```

**期望**：
- 第一行：`1|1|0|0|0|0|0|agent_upgrade.requested|offline|wsl-success-20260827a|2026-08-31 07:11:45.723603|5829c6b8-a83e-4e93-aed6-90cfee0bff77|t|t|t`
- 第二行：`sentineledr-api-<x>|sentineledr-ingest-<y>|1|1|0`，其中每个职责恰好一个槽
- `$AuditBadBefore`：只记录不判定。它是“action=坏行数”列表，预计含`finding.assignee_changed`和/或`ai_setting.*`（R5），用作S7的对照基线。
- `$EvidenceBadBefore`：只记录不判定。它是11个证据View的坏行数，加上主机响应候选总数，用作S7的对照基线。
  清单View在0107前可能较慢（R7）。

本步冻结`$Actor=<REQ>`、`$ApiLogin='sentineledr-api-<x>'`、`$IngestLogin='sentineledr-ingest-<y>'`、`$AuditBadBefore`和
`$EvidenceBadBefore`。

**停止条件**：schema不是`101|101`（尤其是已经出现102–107）；job或Agent任一字段不同，包括心跳时间变化；某个职责有零个或两个LOGIN槽；
本地认证不是trust；actor不合格；存在其它客户端会话；两个基线查询报错。**回滚**：stop postgres。

### S5 备份和篡改契约（约3分钟）

```powershell
& "$Root\deploy\Backup-Postgres.ps1" -ProjectName $P        # 记录 DUMP= / MANIFEST= / SHA256=
$Dump = '<上一行输出的DUMP路径>'
& "$Root\deploy\Test-PostgresBackupContract.ps1" -DumpPath $Dump
Get-Content -Raw ([IO.Path]::ChangeExtension($Dump,'.json'))
```

**期望**：输出`POSTGRES_BACKUP_OK`；manifest为`migration_count=101,migration_max=101,postgres_major=16`；输出`POSTGRES_BACKUP_CONTRACT_TEST_OK`。
**停止条件**：任一失败。**回滚**：stop postgres；保留已生成的制品，不删除。

### S6 隔离恢复、前向迁移和完整角色矩阵（约5–10分钟）

先确认批准文本中的演练镜像选项。选“接受16.15”时，直接运行现有脚本。选“固定16.14”时，必须先完成那次另行批准的脚本修改，
并确认C4中的新哈希。

```powershell
docker image inspect --format '{{range .Config.Env}}{{.}} {{end}}' postgres:16-alpine | Select-String -SimpleMatch 'PG_VERSION=16.15'   # 仅在选“接受16.15”时核对
& "$Root\deploy\Test-PostgresRestore.ps1" -DumpPath $Dump -MigrationImage "${P}-migrate:m4413c-candidate"
```

**期望**：依次出现STAGE artifact-verified → role-bootstrap → restore → validate → forward-migrate → role-matrix；然后输出
`POSTGRES_RESTORE_REHEARSAL_OK`、`RESTORED_SCHEMA=101|101`、`VALIDATED_SCHEMA=107|107`，并写出attestation文件
（`forward_migrated=true`、`validation_migration_max=107`、`role_matrix=true`）；结束后没有`sedr-restore-*`残留。

这一步在生产数据副本上同时证明四件事：
- 0102–0107的数据迁移可以完成；
- 0105/0106/0107的精确片段替换在pg_restore重建的View上成立（包括11个证据View）；
- M4.494a版的完整角色矩阵通过（包括P0、M4.493a的正例与反例，以及夹具收敛）；
- 0105–0107没有改变ACL。

**停止条件**：
- 任一STAGE失败。
- 以`forward-migrate`失败，说明0102–0107某一版不能在生产副本上应用。55000表示View片段不匹配，此时**严禁**在运行库上尝试。
- 以`role-matrix`失败，说明生产副本上存在空库没有的冲突，或者ACL与预期不符。
- `VALIDATED_SCHEMA`不是107\|107，说明候选镜像不对。
- 不得使用`-KeepOnFailure`。

**回滚**：stop postgres。运行库至此未变。

### S7 迁移运行库（应用全部停止，约3–5分钟）

```powershell
docker image inspect --format '{{.Id}}' "${P}-migrate:latest"      # 必须等于S2记录的migrate候选ID
docker compose -p $P -f $C run --rm -T --no-deps migrate
$LASTEXITCODE                                                      # 期望 0
Invoke-PgOwnerRO @"
SELECT concat_ws('|',(SELECT count(*) FROM schema_migrations),(SELECT max(version) FROM schema_migrations),
  j.status,j.claim_epoch,j.reconcile_required_at IS NULL,
  to_char(j.delivered_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  (SELECT count(*) FROM agent_upgrade_reconciliation_observations),
  (SELECT count(*) FROM agent_upgrade_jobs WHERE status='pending' AND claim_epoch<>0),
  (SELECT count(*) FROM agent_upgrade_jobs WHERE status<>'pending' AND claim_epoch<>1))
FROM agent_upgrade_jobs j WHERE j.id='$Job';
SELECT concat_ws('|',
  has_function_privilege('sentineledr-api','public.sentineledr_mark_agent_upgrade_reconcile_required(uuid,uuid,uuid,uuid,timestamptz,text,text,text,text)','EXECUTE'),
  has_function_privilege('sentineledr-ingest','public.sentineledr_mark_agent_upgrade_reconcile_required(uuid,uuid,uuid,uuid,timestamptz,text,text,text,text)','EXECUTE'),
  has_function_privilege('sentineledr-worker','public.sentineledr_mark_agent_upgrade_reconcile_required(uuid,uuid,uuid,uuid,timestamptz,text,text,text,text)','EXECUTE'),
  has_function_privilege('public','public.sentineledr_mark_agent_upgrade_reconcile_required(uuid,uuid,uuid,uuid,timestamptz,text,text,text,text)','EXECUTE'),
  has_function_privilege('sentineledr-ingest','public.sentineledr_ack_agent_upgrade(uuid,uuid,bigint,text,text,text)','EXECUTE'),
  has_function_privilege('sentineledr-api','public.sentineledr_ack_agent_upgrade(uuid,uuid,bigint,text,text,text)','EXECUTE'),
  has_function_privilege('sentineledr-ingest','public.sentineledr_claim_agent_upgrade(uuid)','EXECUTE'),
  has_function_privilege('sentineledr-worker','public.sentineledr_sweep_alert_delivery_history()','EXECUTE'),
  has_function_privilege('sentineledr-api','public.sentineledr_sweep_alert_delivery_history()','EXECUTE'),
  has_table_privilege('sentineledr-api','agent_upgrade_jobs','UPDATE'),
  has_table_privilege('sentineledr-ingest','agent_upgrade_jobs','UPDATE'),
  has_table_privilege('sentineledr-api','agent_upgrade_reconciliation_observations','SELECT'),
  has_table_privilege('sentineledr-api','agent_upgrade_reconciliation_observations','INSERT'),
  has_table_privilege('sentineledr-worker','agent_upgrade_reconciliation_observations','SELECT'));
SELECT concat_ws('|',
  has_table_privilege('sentineledr-api','api_audit_activity','SELECT'),
  has_table_privilege('public','api_audit_activity','SELECT'),
  has_table_privilege('sentineledr-api','api_audit_activity_v1','SELECT'),
  has_table_privilege('sentineledr-api','api_audit_activity_v5','SELECT'),
  has_table_privilege('sentineledr-api','api_audit_activity_v7','SELECT'),
  has_column_privilege('sentineledr-api','audit_logs','id','SELECT'),
  has_sequence_privilege('sentineledr-api',pg_get_serial_sequence('public.audit_logs','id'),'USAGE'),
  (SELECT bool_and(has_table_privilege('sentineledr-api','public.api_event_'||v||'_evidence','SELECT')) FROM unnest($EvidenceArray) v),
  (SELECT bool_or(has_table_privilege('public','public.api_event_'||v||'_evidence','SELECT')) FROM unnest($EvidenceArray) v));
"@
$AuditBadAfter = Invoke-PgOwnerRO $AuditBad; $AuditBadAfter
$EvidenceBadAfter = Invoke-PgOwnerRO $EvidenceBad; $EvidenceBadAfter
```

**期望**：
- 迁移日志为`迁移完成 applied=6`。
- 第一行：`107|107|delivered|1|t|2026-08-31 07:11:45.833072|0|0|0`。
- 第二行：`t|f|f|f|t|f|t|t|f|f|f|t|f|f`。与第一、二版相同，0105–0107不改变这些权限。
- 第三行：`t|f|f|f|f|f|t|t|f`。
  - API只能经外层View读取审计，私有v1/v5/v7不可读。
  - `audit_logs.id`仍不可读，即M4.493a未放宽读权限；预分配所需的序列USAGE仍在。
  - 最后两项是第三版新增：API对11个证据View全部可读、PUBLIC全部不可读，证明0107的重申与原状态一致。
- `$AuditBadAfter`中不再出现`finding.assignee_changed`或任何`ai_setting.`开头的条目，其余每个action的坏行数都不大于`$AuditBadBefore`。
  若仍有其它action的坏行，记录为既有问题，不作为停止条件。
- `$EvidenceBadAfter`中11个View的坏行数都不大于`$EvidenceBadBefore`中的对应值；`host_response_candidates`不小于前值，增量即
  R5所述的候选集扩大，只记录不判定。证据View剩余的坏行记录为既有问题（例如更早版本Agent的形态），不作为停止条件。

**停止条件**：退出码非0；schema不是107\|107；任一字段或ACL不符；审计坏行在某个action上增加，或上述两类仍存在；任一证据View坏行增加，
或候选数减少；任一查询报错。**不重试，不恢复数据库**。
**回滚**：stop postgres。每个版本单独提交，失败时可能停在102–106之间；应用全部停止，不会有进程在半迁移状态上运行（R2：新API依赖0107）。
后续诊断、重试或恢复都需另行批准。不得在运行库执行`roles_test.sh`（R7）。

### S8 活动围栏（API LOGIN槽，约5分钟）

围栏语句如下，文本逐字固定，只有`$Actor`来自S4的冻结值：

```powershell
$Mark = @"
SELECT public.sentineledr_mark_agent_upgrade_reconcile_required(
  '00000000-0000-0000-0000-000000000001'::uuid,
  '11220ff8-f7da-4a30-912e-e18b767324bd'::uuid,
  '55a0f403-6b03-481d-a7d1-67d0c3f828be'::uuid,
  '$Actor'::uuid,
  '2026-08-31 07:11:45.833072+00'::timestamptz,
  'agent-m4412a-maintenance-capability1-linux-amd64',
  'c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342',
  'wsl-success-20260827a',
  'm4.412a-maintenance-capability1');
"@
$Verify = @"
SELECT concat_ws('|',j.status,j.claim_epoch,
  to_char(j.reconcile_required_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  to_char(j.delivered_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  j.staged_at IS NULL,j.completed_at IS NULL,
  (SELECT count(*) FROM audit_logs al WHERE al.target_type='agent_upgrade' AND al.target_id=j.id::text
     AND al.action='agent_upgrade.reconcile_required'),
  (SELECT count(*) FROM audit_logs al WHERE al.target_type='agent_upgrade' AND al.target_id=j.id::text
     AND al.action='agent_upgrade.reconcile_required' AND al.user_id='$Actor' AND al.org_id=j.org_id
     AND al.detail=jsonb_build_object('version',1,'agent_id','55a0f403-6b03-481d-a7d1-67d0c3f828be',
       'release_id','agent-m4412a-maintenance-capability1-linux-amd64','from_version','wsl-success-20260827a',
       'target_version','m4.412a-maintenance-capability1','claim_epoch',2)),
  (SELECT count(*) FROM agent_upgrade_jobs x WHERE x.agent_id=j.agent_id
     AND x.status::text IN ('pending','delivered','staged','reconcile_required','execution_unknown')),
  (SELECT count(*) FROM agent_upgrade_jobs WHERE status::text='execution_unknown')
    +(SELECT count(*) FROM agent_maintenance_upgrade_jobs WHERE status::text='execution_unknown'),
  (SELECT count(*) FROM agent_upgrade_reconciliation_observations WHERE job_id=j.id))
FROM agent_upgrade_jobs j WHERE j.id='$Job';
"@
```

1. **S8a 回滚式预演**：
   ```powershell
   Invoke-PgAs $ApiLogin 'sedr-m4413c-fence-dryrun' "BEGIN;`n$Mark`nSELECT status||'|'||claim_epoch FROM agent_upgrade_jobs WHERE id='$Job';`nROLLBACK;"
   Invoke-PgOwnerRO $Verify
   ```
   期望预演输出`2`和`reconcile_required|2`；回滚后`$Verify`的前两段为`delivered|1`，围栏审计计数为0。
2. **S8b 提交**：`Invoke-PgAs $ApiLogin 'sedr-m4413c-fence' $Mark`，期望恰好输出`2`。
3. **S8c 核验**：`Invoke-PgOwnerRO $Verify`，期望
   `reconcile_required|2|<RRA>|2026-08-31 07:11:45.833072|t|t|1|1|1|0|0`，并冻结`<RRA>`（reconcile_required_at）。
   再执行`Invoke-PgOwnerRO $AuditBad`，结果必须与`$AuditBadAfter`逐字相同：围栏审计不在View允许集内，不新增坏行（R4.4）。
4. **S8d 精确重放幂等**：再次执行`Invoke-PgAs $ApiLogin 'sedr-m4413c-fence-replay' $Mark`，期望仍输出`2`；随后
   `Invoke-PgOwnerRO $Verify`必须与S8c**逐字节相同**（同一个`<RRA>`，审计仍为1条）。这对应函数中
   `status='reconcile_required' → RETURN claim_epoch`分支：不写库，不追加审计。
5. **S8e 不可领取探针（Ingest槽，回滚）**：
   ```powershell
   Invoke-PgAs $IngestLogin 'sedr-m4413c-claim-probe' "BEGIN;`nSELECT (SELECT count(*) FROM public.sentineledr_claim_agent_upgrade('$Agent'::uuid))::text||'|'||(SELECT count(*) FROM public.sentineledr_claim_agent_config('$Agent'::uuid))::text;`nROLLBACK;"
   ```
   期望`0|0`。新claim只选择pending/delivered/staged；config claim遇到活动的reconcile_required会排除该Agent。

**停止条件**：任一返回值不是2（返回0表示某个冻结参数不匹配，**不得修改参数重试**）、报错、审计数量不为1、重放后有任何变化、
审计坏行变化、探针不是`0|0`。
**回滚**：**不滚动任何应用**；stop postgres。状态为schema 107，job维持`delivered`（如提交失败）或已围栏。两者都安全，因为没有Ingest运行。

### S9 启动不变服务并滚动五个服务（约5分钟）

只有在S7为107\|107、S8全部通过后才执行本步（R2）。

```powershell
docker compose -p $P -f $C start redis installer-renderer
# 等待两者 healthy（各最多120秒），核对 ID 前缀 df4d65f61362 / a9c66acd89cb 且 RestartCount=0
docker compose -p $P -f $C up -d --no-deps --no-build --force-recreate pdf-renderer
docker compose -p $P -f $C up -d --no-deps --no-build --force-recreate ingest worker api
docker compose -p $P -f $C up -d --no-deps --no-build --force-recreate web
```

**停止条件**：Redis无法healthy（可能是AOF拒绝加载，**不得修复**）；任一新容器退出、重启或不健康；任一容器的`.Image`不等于对应候选ID。
**回滚**：`docker compose -p $P -f $C stop`，保留新容器用于诊断，见第五节。

### S10 上线验收（只读，约10分钟）

```powershell
foreach ($s in 'postgres','redis','installer-renderer','pdf-renderer','ingest','worker','api','web') {
  $id = (docker compose -p $P -f $C ps -a -q $s).Trim()
  docker inspect --format "$s {{printf `"%.12s`" .Id}} {{.Image}} {{.State.Status}} {{.RestartCount}} {{if .State.Health}}{{.State.Health.Status}}{{end}}" $id
}
docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.Config.User}}' (docker compose -p $P -f $C ps -q pdf-renderer).Trim()
curl.exe -sS -o NUL -w '%{http_code}' http://127.0.0.1:8081/healthz                 # 200
curl.exe -sS -k -o NUL -w '%{http_code}' https://127.0.0.1:8443/healthz             # 200
curl.exe -sS -o NUL -w '%{http_code}' http://127.0.0.1:8081/api/v1/agent-upgrades    # 401
curl.exe -sS -o NUL -w '%{http_code}' http://127.0.0.1:8081/api/v1/agent-maintenance-upgrades  # 401
Invoke-PgOwnerRO $Verify                                                            # 与S8c逐字节相同
Invoke-PgOwnerRO $AuditBad                                                          # 与$AuditBadAfter逐字相同
Invoke-PgOwnerRO $EvidenceBad                                                       # 坏行与$EvidenceBadAfter相同；候选数不小于其值
& "$Root\Get-SentinelEDRStatus.ps1" -ProjectName $P
wsl.exe --list --verbose                                                            # Ubuntu Stopped
```

**期望**：
- 8个服务running且RestartCount为0；带healthcheck的为healthy。
- postgres、redis、installer-renderer的ID前缀不变；五个滚动服务使用候选镜像。
- pdf-renderer为`none true [ALL] [no-new-privileges:true]`，且非root。
- 两个health为200，两个匿名路由为401。
- `$Verify`与S8c相同，说明新Ingest没有改动job；审计坏行与证据坏行不变。
  候选数只可能因Worker处理Redis积压事件而增加，作为记录，不判定。
- 状态脚本中PostgreSQL为`healthy | schema 107/107`，Redis AOF正常，最新备份为S5的制品且带S6 attestation。
- Ubuntu为Stopped。
- 可选：在已有Owner会话中只读打开以下页面，都不做任何写操作：
  - `/agent-upgrades`：确认该job显示为“待只读取证”；
  - 组织审计目录：确认不再整页500；
  - 任一专项证据详情：确认可读。

  Finding处置与分派的恢复、M4.510a的409，都不在本阶段以写入验证。

**停止条件**：任一不符。**回滚**：stop全部，见第五节。

### S11 回到停止态（约3分钟）

```powershell
docker compose -p $P -f $C stop
docker ps -a --filter label=com.docker.compose.project=$P --format '{{.Names}} {{.Status}}'
wsl.exe --list --verbose
```

**期望**：项目容器全部Exited，没有删除任何容器或卷；Ubuntu为Stopped。之后才在`docs/03`和`AGENTS.md`中记录M4.413c，包括：
备份与attestation；候选和回滚镜像ID；源码树哈希；新容器ID；`<RRA>`与actor UUID；审计坏行和证据坏行的前后对照；候选数变化；
以及恢复演练镜像版本。

---

## 四、停止条件总则

- 任一实际输出与期望不逐字一致，就立即停止，不自动重试，不换命令，不调参数，不改源码。
- 出现以下任何情况都立即停止：
  - WSL中Ubuntu变为非Stopped；
  - 任何`execution_unknown`大于0；
  - 对postgres、redis或installer-renderer执行了`start`/`stop`以外的操作（例如重建）；
  - S0之后源码树哈希变化；
  - S7未得到107\|107就试图启动任何新应用容器。
- 从S3启动postgres起计时，90分钟内未到达S11，或者整体超过150分钟：在当前步停止，执行对应回滚，并且只做只读记录。

## 五、回滚方案

| 失败位置 | 数据库状态 | 默认动作 | 需要另行批准的选项 |
|---|---|---|---|
| S0–S2 | 未启动 | 终止；标签和候选镜像可以保留，没有风险 | — |
| S3–S6 | 101，未变 | stop postgres；保留备份和attestation | — |
| S7迁移失败 | 101–106（每版原子） | stop postgres；不重试、不恢复；**不启动任何新应用** | 诊断后重跑迁移，或从S5备份恢复到**新卷**（生产恢复永远需要单独批准） |
| S8围栏失败 | 107，job为`delivered`或已围栏 | **不滚动应用**；stop postgres | 修正冻结事实后重新批准再执行围栏 |
| S9/S10失败 | 107，已围栏 | `docker compose stop`回到执行前的全部停止态；保留新容器和日志用于诊断 | 镜像回退：把`pre-m4413c`重新标记为`latest`后，`up -d --no-deps --no-build --force-recreate`五个服务。旧API配107库可运行（M4.509a）。批准时必须明确接受R2：旧Ingest的daemon/config claim失败、ACK丢失却返回200，旧API的升级列表可能500，Finding处置与分派仍42501，且缺少M4.500a–M4.510a全部修复 |

按铁律#364，本批准**不包含**任何数据卷还原。即使回退镜像，也绝不撤销围栏，绝不直接UPDATE或DELETE job和审计。

## 六、明确不做

- 不启动、不挂载、不导出Ubuntu或其VHD；不执行`wsl -d`，不运行upgrade-observer（第3阶段）。
- 不调用`record_agent_upgrade_observation`或`finalize_agent_upgrade_reconciliation`（第3/4阶段）。
- 不把本job改为任何终态；不重发；不新建daemon、config或维护job；不登记release；不以入队请求验证M4.510a的409。
- 不清理Windows catalog中的`.bin`和manifest、旧备份（包括`20260831T182233Z-7b357bf1`）、旧镜像、旧容器、回滚标签，
  也不清理运行库中的`m4113`夹具或部署前已排队的人工重试。
- 不重建installer-renderer，不升级任何Agent（不部署M4.498a–M4.504a），不修改Agent主机、密钥或证书。
- 不运行dbroles，不轮换数据库或Redis凭据，不读取`.env`的秘密值或任何私钥，不对运行库运行`roles_test.sh`。
- 不打开`HOST_RESPONSE_CHANNEL_ENABLED`、`AUTOBLOCK_ENABLED`或任何默认关闭的开关；不对新增的主机响应候选执行准备或批准；
  不修改compose或`.env`。
- 不修订readiness或候选脚本（R7），不修改迁移或业务代码；`Test-PostgresRestore.ps1`固定16.14只能另行批准。
- 不以写操作验证Finding处置、分派、告警投递、规则或控制任务入队的恢复。

## 七、预计耗时

| 步骤 | 预计 |
|---|---|
| P0（已于2026-10-12完成） | — |
| S0冻结快照（含源码树哈希） | 7分钟 |
| S1打标签 | 2分钟 |
| S2构建（依赖网络）与源码树复算 | 10–25分钟（上限45） |
| S3启动postgres | 2分钟 |
| S4只读核对、审计与证据基线 | 5–7分钟 |
| S5备份和契约 | 3分钟 |
| S6隔离恢复演练（到107） | 5–10分钟 |
| S7运行库迁移（6个版本）与核验 | 3–5分钟 |
| S8围栏、重放和探针 | 5分钟 |
| S9启动和滚动 | 5分钟 |
| S10验收 | 10分钟 |
| S11回到停止态 | 3分钟 |
| **第2阶段合计** | **约60–90分钟**；硬上限150分钟，其中S3→S11不超过90分钟 |

## 八、建议的精确批准文本

**第1段：前置P0——已于2026-10-12完成（M4.413c-P0），原文保留备查，无需再次批准**

> 批准M4.413c-P0：仅修改`deploy/postgres/roles_test.sh`，使其与迁移0102–0103一致。具体为：API表级SELECT矩阵增加
> `agent_upgrade_reconciliation_observations`；daemon/config ACK函数ACL断言与正反调用改为新签名
> `(uuid,uuid,bigint,text,text,text)`和`(uuid,uuid,bigint,text,text)`；新增mark/record/finalize三函数“API=1、
> Ingest/Worker/PUBLIC=0”的断言及调用正反用例；新增`sentineledr_upgrade_file_fact_valid(jsonb,boolean)`对所有服务角色和PUBLIC均无授权的断言。
> 验证只在一次性、internal网络、无宿主端口的PostgreSQL 16中进行：从零迁移到104/104，roles.sh加roles_test.sh全部通过后清理，
> 并记录新文件的SHA-256。不修改迁移、业务代码、compose或`.env`；不启动SentinelEDR容器或Ubuntu；不触碰运行库与job
> `11220ff8-f7da-4a30-912e-e18b767324bd`。

（执行记录：P0文件哈希`11b340d7…`；其后M4.493a、M4.494a续改为当前`d7ba4af433445a38c9ca95b744a9d5f293f3498c7ca6e8956dd01c31a3f33165`，
已在隔离PG16 106/106中通过；M4.509a又在107库上于musl/glibc两镜像通过。）

**第2段：第2阶段**

> 批准M4.413c第2阶段，严格按`docs/17-stage2-deploy-and-fence-checklist.md`（2026-10-13第三版）的S0–S11执行，部署范围为方案B
> （S0冻结时的当前Center/Web源码，须含已完成并记入docs/03的M4.511a，且冻结时没有进行中的center/web修改；C4的13项哈希逐项一致，
> `roles_test.sh`为`d7ba4af433445a38c9ca95b744a9d5f293f3498c7ca6e8956dd01c31a3f33165`，0107为`5885f5723c998b37f558e502147dd4cd892036ed5d9c5996c9bfe4401523c804`）。
> 只对Compose项目`sentineledr-m4306`操作，job固定为`11220ff8-f7da-4a30-912e-e18b767324bd`（Agent
> `55a0f403-6b03-481d-a7d1-67d0c3f828be`，Org `00000000-0000-0000-0000-000000000001`，release
> `agent-m4412a-maintenance-capability1-linux-amd64`/`c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342`，
> `wsl-success-20260827a`→`m4.412a-maintenance-capability1`，delivered_at `2026-08-31 07:11:45.833072 UTC`）。
> 允许：给api/ingest/worker/web/pdf-renderer/migrate打`pre-m4413c`标签；从冻结源码构建这6个候选镜像并打
> `m4413c-candidate`标签；只`start`/`stop`既有的postgres `aeb77b2de647`、redis `df4d65f61362`、installer-renderer
> `a9c66acd89cb`（三者容器ID必须不变）；运行`Backup-Postgres.ps1`、`Test-PostgresBackupContract.ps1`，以及以候选migrate镜像执行的
> `Test-PostgresRestore.ps1`，且必须得到`VALIDATED_SCHEMA=107|107`。
> 恢复演练镜像：□接受 postgres:16-alpine 当前指向的 16.15 □先另行把脚本固定为 16.14。
> 然后以`run --rm -T --no-deps migrate`把运行库从101|101迁移到107|107（仅0102、0103、0104、0105、0106、0107，applied=6）；
> 以S4冻结的唯一active API LOGIN槽，用job的`requested_by`（必须是active owner）作actor，调用`sentineledr_mark_agent_upgrade_reconcile_required`，
> 先做BEGIN/ROLLBACK预演，再提交一次并精确重放一次，结果必须为`reconcile_required`、`claim_epoch=2`、围栏审计恰好1条；
> 以S4冻结的Ingest槽做BEGIN/ROLLBACK claim探针，结果必须为`0|0`；只有在迁移得到107|107且围栏全部通过之后，才对api、ingest、worker、
> web、pdf-renderer执行`up -d --no-deps --no-build --force-recreate`；完成只读验收后执行`docker compose stop`，让全部容器回到停止态
> （保留容器与卷）。时限：整体150分钟，从启动postgres到最终stop不超过90分钟。任一期望不符立即停止，不重试、不调参。
> 回滚只允许stop：迁移前停postgres；迁移或围栏失败时不滚动任何应用并停postgres；应用失败时stop全部并保留schema 107和围栏。
> 镜像回退到`pre-m4413c`、数据库恢复、任何job终态、第3/4阶段都不在本批准内。
> 全程Ubuntu必须保持Stopped，不读取`.env`秘密或私钥，不运行dbroles，不在运行库运行`roles_test.sh`，不打开任何默认关闭的开关，
> 不对主机响应候选执行准备或批准，不以写操作验证业务功能。
