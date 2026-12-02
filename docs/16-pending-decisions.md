# 待决事项决策包（M4.414a–M4.484a 审计推迟项汇总）

状态：**纯调研文档，未实现任何方案**。本文件把 M4.414a–M4.484a 对抗式审计中标注为"待批 / surface-for-decision / 需批准 /
推迟 / backlog / 登记不改"的事项集中成可逐项批准的决策包，并对照 **2026-10-12 的工作树**逐项核实现状。
本轮只读代码与文档，未运行 Docker、数据库、构建或测试；所有 `文件:行号` 均为本次读取时的位置，后续改动可能漂移。

核实口径：

- 记忆（memory）与日志结论仅作线索，每项都回到当前源码 / 迁移重新确认；与当前代码不符的已标注。
- 标"推断"的结论没有在真实运行环境中证实，进入实现前必须先补对应门禁。
- 涉及迁移的方案统一假设下一个编号为 `0105`（当前最大为 `0104_alert_delivery_retention_outbox_guard`）。
  stale-delivered 收敛协议（M4.413b，见 `docs/15`）后续阶段也可能占用 `0105`，批准后须先协调编号。
- 卡住的 daemon job `11220ff8-…` 与 stale-delivered 收敛不在本文范围，以 `docs/15` 为准。

---

## 0. 总表（按建议先做顺序）

| 编号 | 事项 | 严重度 | 推荐 | 需批准 | 预计工作量 |
|---|---|---|---|---|---|
| D-01 | 生产缺 `JWT_SECRET` 时整个资源 API 不鉴权（dev 直通） | 高（一次误配即全开放） | **已部署（M4.514d）**：缺 `JWT_SECRET` 默认拒启动，仅 `API_ALLOW_UNAUTHENTICATED_DEV=1` 直通；运行栈为 JWT 模式；测试待补 | — | 0 |
| D-02 | Agent 遇 Center 400 永久拒收时的队头阻塞（M4.478a P1） | 中高（单条毒事件致整机事件失明） | 先做：Agent 入队镜像 Center Score 校验 + 队头停滞固定告警；后做：单事件二分隔离 | 是（二分隔离改投递语义） | 3–4h；二分隔离另 6–10h |
| D-03 | Redis 流硬 `MAXLEN` 上限决策 + 触顶后 retention 可能被饿死 | 中（后半为推断） | 不加 MAXLEN；先真 Redis 证实，再给 `safeTrimScript` 加 `allow-oom`；可选 ingest 软水位 | 是 | 4–6h（软水位另 4h） |
| D-04 | 被攻陷 Agent 直发超帽字段毒化 findings 列表（ingest per-field 帽，M4.471a–473a 残余） | 中 | 在 `buildFinding` 写侧规范化/截断，不在 ingest 拒收 | 是 | 4–6h |
| D-05 | 事件级 AI 分析无按组织配额 / env 回退密钥无总额上限 | 中低（当前诚实流量为零调用） | 进程内按组织令牌桶 + env 回退全局日上限，超限走既有"无 verdict"路径 | 是（需定数值） | 5–8h |
| D-06 | 告警策略写入存储层未复检 admin 角色（M4.414b(c)） | 低 | **已解决（M4.487a）** | — | 0 |
| D-07 | 无状态 `auth.Middleware` 缺 wiring guard（撤销盲） | 低（当前零生产使用） | 静态守卫测试 + Deprecated 注释 | 是（小） | 1.5–2h |
| D-08 | `vulnerabilities.category` 无 DB CHECK（附带 `findings.score`） | 低（纵深） | 迁移 `0105`：`CHECK … NOT VALID` + `VALIDATE` | 是（迁移） | 2–4h |
| D-09 | pipeline 租约-批量错配致尾部条目被窃取重复处理（M4.463a） | 低（正确性无损） | 混合方案：仅对等待超过 `leaseEvery` 的条目在 pickup 时同步续租 | 是 | 6–10h |
| D-10 | 攻击链关联器内存无过期淘汰（CHAIN-P2 / memory #2） | 低-中（慢泄漏） | Worker 侧按"非活跃 > 24h"淘汰 + `chainKeys` 联动 | 是（策略） | 6–8h |
| D-11 | 可配出网策略（SaaS 形态 RFC1918 / IPv6-ULA IMDS，M4.467a/474a） | 低-中（视部署形态） | 先精确拦截 `fd00:ec2::254`；可配策略待 SaaS 化再做 | 是 | 1–1.5h |
| D-12 | Center API 自身不发安全响应头（M4.475a Finding 3） | 低 | API 统一加 `nosniff` + `Cache-Control: no-store` | 是（小） | 1–2h |
| D-13 | 攻击链时间线子查询不带 org 谓词（M4.414b(b)） | 低（纵深） | **已解决（M4.487a）**；Worker 写路径同类问题另列 D-23 | — | 0 |
| D-14 | Agent `config.Load` 跟随符号链接、无属主/权限校验（运维残余） | 低 | 仅在组/他可写时告警，不阻断 | 是 | 2–3h |
| D-15 | network 采集器 `seen` 去重表在持续不完整快照下无界（M4.415a NET-P1） | 低 | **已解决（M4.488a）**，超限只删未观察键而非整体清空；8 个兄弟采集器另列 D-24 | — | 0 |
| D-16 | 主机响应可自 prepare 自 approve（无四眼） | 产品决策 | 组织级可选"四眼"开关，默认保持现状 | 是（产品） | 4–6h |
| D-17 | `attack_chains` 无 `org_id` 前导索引 | 低（性能） | 迁移加表达式复合索引，先 EXPLAIN 证明收益 | 是（迁移） | 2–3h |
| D-18 | 检测类 PLAUSIBLE 暂缓清单（M4.416a–M4.461a 散项） | 低 | 见 §3 逐项 | 逐项 | 见 §3 |
| D-19 | 其它 LOW 存档项（timestamp、freezeConfig、offset 帽等） | 低 | 见 §4，多数维持现状 | 逐项 | 见 §4 |
| D-20 | M4.414b(a)"自助改密不 bump `auth_version`" | — | **无需处理**（审计误报，见 §2.20） | 否 | 0 |
| D-21 | M4.475a 三个前端 LOW 残余 | — | 两项已满足 / 无需处理，一项并入 D-12 | 否 | 0 |
| D-22 | M4.414a 六个低危 backlog（E-2/E-3/F-1~F-4） | 低 | **已解决（M4.485a/M4.486a）** | — | 0 |
| D-23 | Worker 攻击链写路径（`MergeChains`/`chainEventCount`/`AppendChainEvent`）只按 chain_id、不校验组织（M4.487a 排查） | 低（纵深） | 先评估合并完成语义再定；加谓词可能使跨组织事件被静默留下、计数不一致 | 是 | 3–5h |
| D-24 | 8 个采集器"仅完整时剪枝"去重表（M4.488a 排查） | 低 | **已解决（M4.489a/M4.490a）**：实际只有 process、privesc、vulnscan 存在问题并已加上限；persist、sshkeys、eyoucms、wordpress、siteguard 每轮无条件剪枝，原列入属误判 | — | 0 |
| D-25 | 真实 PG 集成套件两条既有失败 | 中（CI 红） | **测试部分已解决（M4.491a）**：夹具缺组织、清理违反通知外键；产品缺陷另列 D-29 | — | 0 |
| D-26 | `Test-PostgresRestore.ps1` 硬编码已漂移的 `postgres:16-alpine`（现为 16.15，运行库 16.14） | 低（可复现性） | 第 2 阶段前固定为与运行库同一镜像 | 是（小） | 0.5h |
| D-27 | 同类公钥/文件读取加固 | 低 | **部分已解决（M4.498a）**：configupdate 配置公钥、upgrade `digestFile`/`readState` 已加固；仍待：toolupgrade `readPublicKey` 与 bootstrap 双读窗口（与卡住的维护流程相关）、release-tool `-binary`、configupdate 自身 state/artifact/candidate/config 读取；另待决：公钥/状态文件被改坏时 ExecStartPre 失败关闭是否另立回退设计 | 是 | 2–4h |
| D-28 | 配置允许 16,384 个保全 UUID（约 737 KB），但远程配置更新与 export 上限 256 KiB，超过约 5,800 个的主机收不到远程配置（M4.485a 发现） | 低-中 | 提高上限 / 保全 UUID 只放本地注册表 / 写明限制 | 是（设计） | 2–6h |
| D-29 | Finding 状态处置/负责人分派 API 角色 42501（P1）+ 负责人审计安全 View 6/4 键不一致（P2） | 高 | **已部署（M4.413c，运行库 schema 107）** | — | 0 |
| D-30 | Agent 事件 emit 满缓冲（1024）静默丢弃且去重键/基线已提交，被丢检测永不重报；**远程未认证攻击者可用命中 weblog 签名的请求持续占满通道，挤掉 SSH 爆破告警与自动封禁、蜜罐、FIM、进程/网络检测**（M4.492a 核实，docs/18 分析，主线程已复核通道与 weblog 逐行 emit） | **高** | **源码已完成，未部署（M4.512a）**：docs/18 阶段 1–3 已实现——`Emit` 返回 error，受理后才提交；按来源有界背压；SSH/响应审计保留通道、weblog 最多占共享池 512；30 s 等待未实测；测试待补 | 部署需批准（Agent 升级） | 0 |
| D-31 | `stampSite` 原始版本号写入 finding | 低 | **已解决（M4.499a）**：仅合法版本原样写入，否则省略字段；顺带修复非法版本致结构证据读取 500 | — | 0 |
| D-32 | 0073 `ai_setting.*` 审计分支以 v1–v5 UUID 正则校验组织 id，默认组织不满足致审计目录整页 500 | 中 | **已部署（M4.413c）** | — | 0 |
| D-33 | finalize 7 键终态审计与 0078 分支不符，第 4 阶段即整页 500 | 中 | **源码与 View 已部署（M4.413c）**；第 4 阶段 finalize 时生效 | — | 0 |
| D-34 | `StartAlertDelivery`/`CompleteAlertDelivery` 并发同 id 首写 23505 | 低 | **已解决（M4.495a）**；当前生产路径不可达，原"历史行缺失"描述不准确（胜者已提交，仅错误类别失真） | — | 0 |
| D-35 | `roles_test.sh` 遗留在线 Agent 夹具 | 低 | **已解决（M4.494a）** | — | 0 |
| D-36 | Worker 自动封禁 `EnqueueCommand` 在 Worker 槽下必然 42501 | 中 | **已部署（M4.413c）**；自动封禁开关仍默认关闭 | — | 0 |
| D-37 | Worker 对 `reports` SELECT 与 `alert_channels` 表级 SELECT 在当前可达 SQL 中未使用（M4.497a） | 低（最小权限） | 新迁移收回，先经真实 Worker 槽回归 | 是（迁移） | 1–2h |
| D-38 | `sweep_alert_delivery_history/outbox` 的 search_path 未显式含 `pg_temp`（当前因运行角色无 TEMP 权限而安全）（M4.497a） | 低（加固） | 新迁移把 search_path 固定为 `pg_catalog,pg_temp` 并 schema 限定 | 是（迁移） | 0.5–1h |
| D-39 | 权限回归掩盖类别（定制计划常量折叠、owner 池掩盖、缺服务槽） | 中 | **大部分已解决（M4.501a）**：58 个集成用例改走真实服务槽并覆盖通用计划，补齐 ingest/admin/replay 槽；仍待：roles_test 以 PREPARE 执行生产 SQL、合入 M4.496a W-1 正反例（会改变 docs/17 冻结的 roles_test 哈希，宜在第 2 阶段后做）、NotificationPreferences 用例改造 | 否 | 2–3h |
| D-40 | 负责人分派并发失败方得 500 而非 409 | 中 | **已部署（M4.413c）** | — | 0 |
| D-41 | SaveReport 把 42501 映射为 `ErrReportActorUnauthorized`，部署 ACL 漂移会被伪装成授权失败（M4.496a） | 低 | definer 函数改用专用 SQLSTATE 表示 actor 未授权 | 是（迁移） | 1–2h |
| D-42 | trace_key 超 `ix_events_trace` 上限（约 2680 B）致 InsertEvent 54000、事件永久 PEL；非法 UTF-8 膨胀致 Findings 列表 500；证据 NUL 致 22P05 | **高** | **已部署（Agent 侧未部署；Center 落库规范化 M4.514d 上线）**：上线时队列 pending 为 0，无补写；测试待补。余项见 D-51、D-52 | — | 0 |
| D-43 | 合法检测的证据 View 缺口（A/B/C 三组 12 项） | 高 | **已部署（M4.413c，0107）** | — | 0 |
| D-44 | 前端与 Center 约定不一致 | 中 | **②–⑥、⑧–⑫ 已解决（M4.508a）；①⑦ 已部署（M4.514d）**；测试待补。余项：MFA 422 仍显示英文原文 | — | 0 |
| D-45 | Center 实现缺陷 | 中 | **已解决（M4.506a/M4.507a/M4.510a）**；仍待决：列表无分页超上限永久 500、开发直通死路由语义、投递重试名额的数据库级部分唯一索引（需迁移） | 部分需批准 | 2–4h |
| D-46 | CMS 插件清单快照超过 Agent 缓冲 2 MiB 时被丢弃（`event safety limit exceeded`），而 `emitVersionSnapshot` 已记录摘要、内容不变永不重发；单站点 2048 普通插件 + 2048 mu-plugin 即可触发，全机插件漏洞事实冻结（M4.504a 实测，属 D-30 同类"发送失败但已提交"） | 中（攻击者可达） | **源码已完成，未部署（M4.518a）**：受理前按缓冲预算预检（`buffer.Admissible`，新哨兵 `ErrEventTooLarge`）；WordPress/EyouCMS 清单按编码成本升序截断并置 `complete=false`，摘要受理后才提交。余项：其它生产者遇超限仍停本轮，pkginventory 未截断（D-47） | 部署需批准（Agent 升级） | 0 |
| D-47 | `pkginventory` 的 `max_packages` 可配到 10000 以上，此时 View 与 Center 匹配器整份拒收快照（M4.504a） | 低（运维配置） | `New` 中钳到 10000 或配置校验拒绝（与 #392 MaxSites 同类） | 是（小） | 0.5h |
| D-48 | 超过 2048 B 被截断并以 `…` 结尾的展示路径，读侧无法证明其属于哪条规则范围（WordPress/EyouCMS 单事件证据 500；事件、Finding 与列表正常）（M4.504a） | 低 | 读侧识别截断标记并以"路径已截断"展示，或保持失败关闭 | 是 | 1–2h |
| D-49 | Center 账户接口响应上限 8 KiB 小于 otpauth URI 理论最大值 12,408 B，用户名极长且大量需百分号转义时 MFA 设置返回 500（M4.508a 发现） | 低 | 提高该响应上限至 ≥16 KiB，或创建账号时限制转义后长度 | 是（小） | 0.5–1h |
| D-50 | postgres 停止时 Docker 默认 10 秒期限内关闭检查点未完成被 SIGKILL（退出码 137；本机容器磁盘刷写慢，普通检查点约 37 s）。已提交事务因 fsync/synchronous_commit 默认开启而在 WAL 中持久，下次启动走崩溃恢复（M4.413c S11 发现） | 中（运维） | **已闭合（M4.514c/M4.514d）**：postgres `6f17e73de0c6` StopTimeout 120 s、redis `31ea6d283709` StopTimeout 60 s，均在原卷重建且镜像不变 | — | 0 |
| D-51 | Finding/攻击链列表与详情的 2 MiB 整页累计动态预算仍可被打穿：单条 Finding 读侧合法上限约 204 KiB，默认每页 50 条时约 11 条满额行即整页 500；攻击链详情同理（M4.513a 发现） | 中（被攻陷 Agent 或大量合法长文本可达） | 为每条 Finding/时间线步骤设写侧总预算（默认页约 40 KiB、最大页 200 条约 10 KiB），或按累计成本自适应缩页并返回游标；二者都改变读写契约 | 是 | 3–5h |
| D-52 | 事件安全索引列表：events.data 中标题为空、超过 4096 B、含控制字符或首尾空白，或 severity 不在词表内，仍令整页 500（M4.513a 刻意不改原始事件） | 中 | 在 Worker 写库前把投影用的 title/severity 规范到读侧语义（原始 data 另行保留），或在安全 View 中对坏行投影为固定占位值 | 是（涉及 0107 后 View 或落库语义） | 2–4h |
| D-53 | Web 规格与实现小偏差（M4.516a 登记）：①`isCurrentCredentialRejection` 只判 422、不校验 `current credentials are invalid` 文案；②主机处置回链时间正则接受 `+08:00` 等数字偏移；③`2026-02-30` 等日历非法值能通过正则与 `Date.parse` | 低 | 收紧为文案+状态双判；时间只接受 `Z`；用往返格式化校验日期 | 是 | 1h |
| D-54 | 疑似：cmsinventory 组件为空时输出 `"components": null`，而 0068 证据 View 要求 array（M4.518a 发现，未验证；截断后组件数≥1 不触发） | 低（待证实） | 先以真实采集器夹具证实，再决定改为空数组 | 是 | 1h |
| D-55 | 新 updater 的 prepare/commit 对遗留 v1 `state.json`（含终态）失败关闭，手工替换 updater 后服务无法启动（docs/22 §7.1） | 中 | 是否允许"终态 v1 只观察后放行" | 是 | 2–3h |
| D-56 | 发行目录中早于 M4.413b 的 daemon 仍可被入队；Center 不阻止降级，也没有发行禁用接口；入队旧发行会使 job 停在无法围栏的 staged（docs/22 §7.2） | 中 | 增加最低协议版本门槛或发行禁用标记 | 是 | 3–5h |
| D-57 | renderer 与 `New-AgentInstaller.ps1` 把 Agent 版本硬编码为 `m4.329a`，新旧安装上报同一版本（docs/22 §7.3） | 中 | 由冻结源码派生版本串 | 是 | 1h |
| D-58 | `upgrade-observer` 不在安装包资产里，在线主机取证需要额外写入（docs/22 §7.4） | 低 | 纳入安装包固定资产 | 是 | 1–2h |
| D-59 | daemon 升级轨道不交付 updater（设计如此），updater 修复缺少远程交付手段（docs/22 §7.5） | 中 | 设计 updater 的签名交付或只经重装交付 | 是 | 设计先行 |
| D-60 | 0103 `record_observation` 要求本地 state 的 job ID 等于围栏 job；WSL 主机 `state.json` 最可能属于更早的 `f9a9e259…`，第3阶段多半无法记录观察、job 将永久停在 `reconcile_required`（M4.519a F1、docs/22 §7.6） | 中 | 扩展协议，或接受吊销该 Agent 后 job 作为证据永久保留 | 是 | 设计先行 |
| D-61 | `New-AgentRelease.ps1` 与 renderer 的 Go 构建镜像未固定补丁版本，发行构建联网取模块（docs/22 §7.7） | 低 | 固定镜像补丁版本并离线 modcache 构建 | 是 | 1h |
| D-62 | 已部署 Center 对不带 `claim_epoch` 的升级/配置 ACK 整拍以 400 拒收心跳；旧 daemon（含 WSL 主机与现有 renderer 装出的主机）若持有这类待发 ACK，将永远无法心跳（M4.520a 源码推断） | 中 | 新装须等 renderer 重建；WSL 主机建议吊销后重装 | 是 | — |
| D-63 | 测试基础设施小问题（M4.515a 观察）：①`roles.sh` 在 Compose 外未设 `POSTGRES_FINALIZE_LEGACY_LOGINS` 时 `\getenv` 变量未定义导致固定失败；②全仓集成并行跑同库时 `TestAlertDeliveryHistoryConcurrentSameIDIntegration` 偶发 55P03 锁等待超时 | 低（生产不可达） | ①缺省视为 0；②storage 集成单独运行或调大该用例锁期限 | 是 | 1h |

### 0.1 已解决 / 无需处理速查

| 来源 | 事项 | 结论 |
|---|---|---|
| M4.414b(a) | 自助改密不 bump `auth_version` | **与事实不符**：数据库触发器推进版本，旧 access/refresh 全部失效（§2.20） |
| M4.475a | 生产 edge 是否恒发 HSTS | 已满足：[nginx.conf:36](../deploy/nginx/nginx.conf#L36) `always` |
| M4.475a | TLS edge 是否需同步 `Permissions-Policy` | 无需处理：edge 只 `proxy_pass` 到 web:80，上游 `always` 头原样透传 |
| M4.419a weblog A / M4.436a–437a | UA/Referer 不扫描 | 已解决：M4.449a |
| M4.419a weblog D / M4.436a–437a | 裸反引号 / `$(` Critical 误报 | 已解决：M4.441a |
| M4.419a siteguard F2 / M4.433a | Apache `#` 与续行 | 已解决：M4.435a |
| M4.420a pkginventory | dpkg/os-release FIFO 阻塞 | 已解决：M4.432a |
| M4.421a EY-C / EY-A | EyouCMS FIFO 与静默截断 | 已解决：M4.422a |
| M4.430a | startup.go 续行拆分逃逸 | 已解决：M4.431a |
| M4.433a / M4.434a | siteguard / tailer FIFO | 已解决：M4.434a、M4.437a |
| M4.449a P4 / M4.414c WLP 三重编码 | 三/四层百分号编码 | 已解决：M4.457a |
| M4.414c CHAIN-C2 / CHAIN-P1 | 到达序依赖、时间倒挂阶梯 | 设计约束，无需处理 |
| M4.414c CORR-P1/P2/P3 | 去重键不含登录身份、mtime 缓存、竞态 | 已决定不改 / 非攻击面 |
| M4.416a RESP | `BlockIP` 对已活跃 IP 忽略新 TTL（[response.go:250-253](../agent/internal/response/response.go#L250)） | 契约即幂等 no-op，无需处理 |
| M4.465a | 已存行省略 key 改 endpoint 时复用租户自有密钥 | 同信任域，by-design |

### 0.2 测试待补（2026-10-13 功能批次，用户要求"测试先不做，功能先做"）

以下里程碑只跑了 gofmt/build/vet/既有单元测试/lint（Web 另跑既有 Vitest、vue-tsc、ESLint），没有新增测试、单变量证伪或真实 PG16 集成。部署前或下一个测试批次须补齐：

| 里程碑 | 待补测试 |
|---|---|
| M4.512a（D-30） | **已由 M4.517a 补齐**（剩余：FIM/蜜罐跨重启重报、SSH 并发重复告警、消费者吞吐实测）。原清单：各来源受理后才提交的回归（被拒重报、不丢键）；三种背压策略与停机 `ErrStopping`；保留通道与 weblog 上限在泛洪下不挤占 SSH/周期采集器；Sweep 首拒即停；蜜罐按路径部分提交与 MaxDecoys 边界；FIM/蜜罐冷基线摘要待发；tailer 逐行 ctx；30 s 等待的消费者吞吐实测 |
| M4.513a（D-42/D-01/D-50） | **已由 M4.515a 补齐**（含真实 PG16 往返与 D-01 启动矩阵）。原清单：trace 恒等、摘要与幂等；NUL→U+FFFD；entities 与文本预算；PG16 往返（含 54000/22P05 原毒丸样本）；D-01 启动矩阵（未设/0/1/非法值 × 有无 `DATABASE_URL`） |
| M4.514a（D-44①⑦、#244） | **Web 部分已由 M4.516a、Center 部分已由 M4.515a 补齐**。原清单：422 与刷新/登出隔离的 Web 用例；`event_created_at` 的 Handler/Store 用例；真实 PG16 API 槽对 `api_event_assets` 精确一行及跨组织/跨 Server 回归；撤销全部会话 status 0/408 清令牌的 Web 用例 |

---

## 1. 详细条目

### D-01 生产缺 `JWT_SECRET` 时资源 API 整体开放

- **状态**：方案 1 源码已完成，未部署（M4.513a）；测试待补
- **问题**：`buildIssuer` 在 `JWT_SECRET` 为空时返回 `nil, nil`（[main.go:565-572](../center/cmd/api/main.go#L565)），随后整套资源路由（含 `POST /commands`、规则写入和告警策略写入）**无认证挂载**，只打一条 Warn（[main.go:262-293](../center/cmd/api/main.go#L262)）。Compose 默认值为空串（[docker-compose.yml:239](../deploy/docker-compose.yml#L239) `JWT_SECRET: ${JWT_SECRET:-}`）。
- **影响与严重度**：高。触发方是运维误配，攻击者不需要任何前置条件。`.env` 丢失、手工部署或非 Compose 部署漏设变量时，进程会静默以开放模式启动。若同时启用 `tls` profile（edge 在 [docker-compose.yml:442-443](../deploy/docker-compose.yml#L442) 发布 `443:443`）或设置了 `WEB_HTTP_BIND_HOST=0.0.0.0`，等于把未鉴权的特权命令通道暴露到网络上。缓解：一键安装器会生成随机 secret（[Install-SentinelEDR.ps1:161](../Install-SentinelEDR.ps1#L161)）；开放模式下也不挂登录端点，浏览器本来就登不进去（AGENTS §3.2）。所以这种模式实际只服务 curl bring-up，合法用途很少。
- **方案**：
  1. **显式 opt-in 才允许开放**：无 secret 且未设置 `API_ALLOW_UNAUTHENTICATED_DEV=1` 时 fatal 退出。命名对齐既有 `POSTGRES_ALLOW_PLAINTEXT=1`，解析复用现有严格布尔函数。代价：需要开放模式的本地脚本要多设一个变量。与铁律无冲突，但需同步 AGENTS §3.2 表格和 compose 注释。
  2. Compose 改为 `${JWT_SECRET:?…}`：只保护 Compose 部署；手工 / 非 Compose 部署仍然开放，而且会让 dev compose 直接起不来。
  3. 维持现状，只把日志提升为 Error 并周期性重复：成本最低，但防不住静默上线。
- **推荐**：方案 1，2–3h（`buildIssuer` 分支 + `main_test` 正反用例 + compose 默认 `0` + 文档；center 须经 Docker 门禁）。
- **建议批准文本**：「批准修改 `center/cmd/api`：未设置 `JWT_SECRET` 时默认拒绝启动，仅在显式设置 `API_ALLOW_UNAUTHENTICATED_DEV=1` 时保留现有开发直通，同步 compose 默认值、AGENTS.md §3.2 与测试；JWT 模式行为不变。」

### D-02 Agent 遇 Center 400 永久拒收时的队头阻塞（M4.478a P1）

- **状态**：待决
- **问题**：Center 对整批中**任一**事件不合法即整批 400（[server.go:356-364](../center/internal/ingest/server.go#L356)，铁律 #68/#69 要求整批零调用）。Agent transport 把所有非 5xx 一律归为 `errBatchRejected` 且不重试（[client.go:244-248](../agent/internal/core/transport/client.go#L244)）。shipper 对任何发送失败都保留在缓冲中，下一拍从队头重取（[shipper.go:131-133](../agent/internal/core/shipper/shipper.go#L131)）。结果是：一条毒事件会让后面所有事件永不送达，直到缓冲填满（默认 200,000 条，[config.go:380](../agent/internal/core/config/config.go#L380)），`evictOldest`（[bolt.go:238](../agent/internal/core/buffer/bolt.go#L238)）把毒头当成"最旧"淘汰掉，才恢复投递。
- **一个现存的不对称**：M4.462a 只在 Center 加了 `Score∈[0,100]` 校验（[event_boundary.go:47](../center/internal/model/event_boundary.go#L47)），Agent 的 buffer/shipper/transport 都**没有**镜像这条校验（grep 三包零 `Score` 校验）。只要任何 Agent 采集器或关联器产出越界 score，就会立刻变成队头毒丸。本次未穷举所有生产路径能否产出越界 score。
- **影响与严重度**：中高。触发方是 Agent/Center 校验不对齐（版本偏斜、未来 Center 收紧），或一个本地 bug。后果是该主机事件长时间失明，而心跳通道独立，控制台仍显示 Agent 在线，这正是危险所在。数据最终不丢（只淘汰毒头），但失明窗口可达数小时到数天。
- **方案**：
  1. **Agent 入队镜像 Center 已知不变式**：在 buffer `Enqueue` 前按 `MaxEventScore=100` 拒收并计数，常量在两模块间手工同步，与 `MaxEventSequence`（#86）、`classifyReserved` 同类。不改变投递语义，越界事件本来就会被 Center 拒收。
  2. **队头停滞检测**：同一队头 seq 连续 K 次收到 400 时写固定类别 Error 日志。改动小，只解决"看不见"，不解决阻塞。
  3. **单事件二分隔离**：transport 区分 400/413（内容拒收）与 401/403（身份，**绝不**隔离）。批量 400 时退化为逐条发送队头，单条仍 400 的事件移入有界本地死信桶（计数、不再发运）并从主队列 Ack。这真正消除了 HOL，但属于"Agent 侧主动丢弃 Center 拒收事件"的投递语义变更，存在把 Center 侧误判当毒丸丢掉的风险，需批准。
  4. Center 部分接受：与铁律 #68/#69（任一畸形整批 400、Sink 零调用）冲突，不推荐。
- **推荐**：先做 1 + 2（3–4h，agent 包本地可测）；3 单独批准后再做（6–10h，含 transport 状态分类、死信桶上限、崩溃一致性测试）。
- **建议批准文本**：「批准在 agent 入队前镜像 Center 的事件 Score 0–100 校验（手工同步常量）并增加队头连续 4xx 的固定类别告警日志；单事件二分隔离另行批准。」

### D-03 Redis 流硬 MAXLEN 上限决策 + 触顶后 retention 可能被饿死

- **状态**：待决（MAXLEN 部分建议否决；retention 部分为推断，待证实）
- **问题**：
  - Producer 刻意不在 XADD 裁剪（[producer_boundary_test.go:41](../center/internal/pipeline/producer_boundary_test.go#L41) 断言），铁律 #73/#78 明令禁止在热路径使用 `MAXLEN/MINID`，只允许按所有消费组安全水位裁剪。硬 MAXLEN 必然删除未消费的 EDR 事实，与这两条铁律直接冲突。
  - 内存硬界其实已经存在：`maxmemory` + `noeviction`（[entrypoint.sh:195](../deploy/redis/entrypoint.sh#L195)），触顶后原子接受脚本失败，ingest 返回 503，Agent 保留重投（[redis_memory_integration_test.go:140-142](../center/internal/pipeline/redis_memory_integration_test.go#L140)）。
  - **推断（未在真 Redis 证实）**：`safeTrimScript` 第一条写命令是 `SET … NX PX` 租约（[retention.go:22](../center/internal/pipeline/retention.go#L22)），之后才 `XTRIM`（[:98](../center/internal/pipeline/retention.go#L98)）。脚本未声明 `#!lua flags=allow-oom`。按 Redis 7 兼容模式的 OOM 语义，used_memory 超过 maxmemory 时首个 denyoom 写会被拒，于是租约拿不到，裁剪也跑不了。ingest 每腾出一点空间就会被下一批 XADD 吃掉，retention 可能长期饿死，必须靠运维介入。仓内已有先例：cursor 退役脚本为同类原因显式声明了 `allow-oom`（[cursor_retirement.go:35](../center/internal/pipeline/cursor_retirement.go#L35)）。现有内存集成测试覆盖了 ingest、replay、quarantine、retirer 在满载下的行为，**未覆盖 retention**。
- **影响与严重度**：中。外部攻击者不可达（memory `redis-stream-backpressure-dos-swept` 已扫）；触发条件是长时间消费停摆或容量规划不足后触顶。若推断成立，Redis 不会自愈，全租户 ingest 持续 503，Agent 侧只能本地积压。
- **方案**：
  1. 硬 `MAXLEN`（XADD 或 retention 中）：**否决**，违反 #73/#78。
  2. **先证实后修**：在 `redismemory` 门禁中补"满载下运行 `SafeTrim`"用例。若证实租约被拒，就给 `safeTrimScript` 加 `#!lua flags=allow-oom`。脚本自身只写极小的租约键，`XTRIM` 释放内存，与 #78 兼容；ACL 不变。
  3. **可选 ingest 软水位**：在 `atomicBatchAcceptScript` 首个副作用前（[producer_atomic.go:26](../center/internal/pipeline/producer_atomic.go#L26)）检查 `XLEN`，超过配置水位就返回专用错误映射 503，给 Worker 侧的 quarantine/租约写入留出余量。符合 #73（拒写不裁剪）与 #82（首副作用前完成验证）。代价：`XLEN` 是条目数而不是字节数，需要按平均事件尺寸换算。
  4. 只加监控：运维状态 / Prometheus textfile 的指标白名单受 #292/#296 精确 schema 约束，加 XLEN/最老 pending 年龄需要改契约，单独立项。
- **推荐**：方案 2（证实 2h + 修复与回归 2h），方案 3 视容量规划另批（约 4h）。
- **建议批准文本**：「批准在真 Redis 内存门禁中补满载下 retention 裁剪用例；若证实租约被 OOM 拒绝，则给 `safeTrimScript` 增加 `allow-oom` 声明并回归；不引入任何 MAXLEN/MINID 热路径裁剪。」

### D-04 被攻陷 Agent 直发超帽字段毒化 findings 列表（M4.471a–M4.473a "Center 侧残余"）

- **状态**：待决（三次里程碑均为 verified-deferred）
- **问题**：ingest 只校验事件的总预算（3 MiB、65,536 值，[event_boundary.go:50-63](../center/internal/model/event_boundary.go#L50)），没有逐字段上限。测试甚至锁定"title 达到整个预算也接受"（[event_boundary_test.go:34](../center/internal/ingest/event_boundary_test.go#L34)）。`buildFinding` 把 `Title`、`Message`、`Entities` 原样拷进 finding（[processor.go:966-978](../center/internal/analysis/scan/processor.go#L966)）。而读侧按 title 4 KiB、描述 64 KiB、entity 最多 64 个 / 值 8 KiB / key 1–64 B 做**整页 fail-closed**（[findings.go:17-23](../center/internal/storage/findings.go#L17)、[:505-520](../center/internal/storage/findings.go#L505)，属 BY-DESIGN 不可放宽）。采集器侧截断（M4.471a–473a）只防住了诚实采集器。
- **影响与严重度**：中。触发方是已持合法 mTLS 证书的被攻陷 Agent。后果是该租户整个 findings 列表持续 500，被毒化的 finding 往往正好是攻击检测本身，构成反取证。只能伤害自己所在的组织。
- **方案**：
  1. **ingest 逐字段拒收**：直接与 D-02 耦合。Center 新增任何拒收规则，若 Agent 没有先镜像，就会产生新的队头毒丸。还会误拒永远不会成为 finding 的 info 事件，并增加跨包常量同步负担。
  2. **`buildFinding` 写侧规范化**（推荐）：只对派生的 finding 做 rune 截断并加省略标记（与采集器 `truncate` 惯例一致）；entity 中非法 key（空或超过 64 B）丢弃；超出 64 个的按 key 排序保留前 64 个。原始 Event 保持完整、ingest 契约不变，不产生 HOL。攻击链 description/entities 走同一出口时一并处理。
  3. 维持现状：依赖采集器自律，不防被攻陷 Agent。
- **推荐**：方案 2，4–6h（`processor` 单测 + storage 读侧往返用例；center 经 Docker 门禁）。
- **建议批准文本**：「批准在 Center `buildFinding` 写侧对 finding 的 title/description/entities 按读侧预算做 rune 截断与非法 key 规范化（原始 Event 不变、ingest 契约不变），读侧整页 fail-closed 保持不动。」

### D-05 事件级 AI 分析无按组织配额（memory `ai-analyze-billing-amplification-deferred`）

- **状态**：待决
- **问题**：候选门槛刻意很低（[gate.go:21-24](../center/internal/analysis/triage/gate.go#L21)），每个候选都会调用一次计费 `Analyze`，没有任何按组织的配额或令牌桶（[processor.go:382-400](../center/internal/analysis/scan/processor.go#L382)）。未配置 AI 的组织回退到运维 env 配置，花的是运维的密钥（[service.go:214-218](../center/internal/analysis/aiconfig/service.go#L214)）。相比之下，更便宜的 AI 连接测试与报告生成都有准入（[ai_connection_admission.go:11](../center/internal/api/ai_connection_admission.go#L11)、[report_admission.go:18](../center/internal/api/report_admission.go#L18)）。
- **本次新核实的关键事实**：候选必须带 `Data` 中的 `snippet/content/code/sample` 字段（[gate.go:59-70](../center/internal/analysis/triage/gate.go#L59)），而 `agent/internal` 与 `agent/cmd` 生产代码**没有任何采集器写这些键**（grep 为零，与 M4.414b 记录一致）。所以诚实 Agent 当前**零次**触发事件级 AI；能触发的只有伪造事件的被攻陷或恶意 Agent。这同时意味着事件级 AI 分析在产品上处于"实际未启用"状态，需要产品侧确认这是否符合预期。
- **影响与严重度**：中低。自配密钥的组织只会烧自己的钱（self-DoS）；走 env 回退的组织会烧运维密钥，这是唯一的跨方危害。速率受共享消费池上限约束（`DefaultConcurrency=4`，[pipeline.go:45](../center/internal/pipeline/pipeline.go#L45)），但没有按组织的公平性。
- **方案**：
  1. **进程内按组织令牌桶 + env 回退全局日上限**：超限时复用既有"Provider 不可用 → 无 verdict、finding 回落 Agent 自身严重度"路径（[processor.go:380-382](../center/internal/analysis/scan/processor.go#L380)），不丢事件、不改 PEL 语义。按副本计算，多副本时额度相加。
  2. 跨副本精确配额（Redis INCR+TTL 或 PG 计数）：更准确，但要新增 Redis key，需按铁律 #80 逐项调整 ACL，成本 10–14h。
  3. env 回退改为显式 opt-in（按组织白名单）：直接切断跨方成本，但会改变"开箱即用"体验。
- **推荐**：方案 1，5–8h；数值（每组织 burst/速率、env 回退日上限）需运维给出。若产品决定长期不做 snippet 采集，可同时评估方案 3。
- **建议批准文本**：「批准在 Worker 事件处理路径加入按组织的进程内 AI 调用令牌桶（burst=__、速率=__/分钟）及 env 回退密钥全局日上限（__ 次），超限只跳过 AI 判定、保留规则型 finding，不改变 PEL/ACK 语义。」

### D-06 告警策略写入存储层未复检 admin 角色（M4.414b(c)）

- **状态**：**已解决（M4.487a，2026-10-12）**
- **问题**：`authorizeAlertPolicyActor` 只校验 active/未删除，没有角色谓词（[alert_channels_postgres.go:158-176](../center/internal/storage/alert_channels_postgres.go#L158)）。它的同类兄弟都在存储层复检 `role IN ('owner','admin')`（[alert_channel_credentials_postgres.go:120](../center/internal/storage/alert_channel_credentials_postgres.go#L120)、[alert_delivery_outbox_postgres.go:89](../center/internal/storage/alert_delivery_outbox_postgres.go#L89)）。路由层已经由 `RequireRole(RoleAdmin)` 覆盖（[main.go:407-408](../center/cmd/api/main.go#L407)）。
- **影响与严重度**：低。只剩"中间件校验之后、存储事务之前被降级"的极窄 TOCTOU，以及层间不对称。
- **方案**：① 补角色谓词，与兄弟同构；② 维持现状。
- **推荐**：① 1–1.5h（含 PG16 `postgres-acl` 门禁回归）。
- **建议批准文本**：「批准在 `authorizeAlertPolicyActor` 中补 `role IN ('owner','admin')` 复检，与凭据/重试路径一致。」

### D-07 无状态 `auth.Middleware` 缺 wiring guard（memory `jwt-token-crypto-verification-swept` (b)）

- **状态**：待决
- **问题**：无状态 `Middleware` 只验签名和 exp，不查库（[middleware.go:74-76](../center/internal/auth/middleware.go#L74)），撤销、降权和 `auth_version` 对它都不可见。当前生产只用 `SessionMiddleware`（[main.go:305](../center/cmd/api/main.go#L305)）；无状态版本被大量测试使用（例如 [main_test.go:38](../center/cmd/api/main_test.go#L38)），不能简单删除。
- **影响与严重度**：低。当前不可利用，风险在于未来新路由误用。
- **方案**：① 在 `cmd/api` 加静态测试，扫描非测试 Go 源码，禁止出现 `auth.Middleware(`；导出函数加 `Deprecated: test-only` 注释。② 抽出路由装配函数，做行为级路由覆盖测试（有效签名 + 拒绝一切会话的 verifier，断言全部受保护路由 401），更强，但 `main.go` 需重构，6–10h。③ 只写文档。
- **推荐**：① 1.5–2h。
- **建议批准文本**：「批准新增静态守卫测试，禁止生产源码引用无状态 `auth.Middleware`，并为其加 test-only 弃用注释，不改变运行行为。」

### D-08 `vulnerabilities.category` 无 DB CHECK（memory `vulnerabilities-write-boundary-swept`）

- **状态**：待决
- **问题**：列定义是 `category TEXT NOT NULL -- system/web/service`（[0001_baseline.up.sql:372](../center/internal/migrate/sql/0001_baseline.up.sql#L372)），之后所有迁移都没有补 CHECK。应用层是唯一执行点（[vulnerabilities_boundary.go:33-35](../center/internal/storage/vulnerabilities_boundary.go#L33)），INSERT 对 category 不做类型转换（[vulnerabilities_postgres.go:149-152](../center/internal/storage/vulnerabilities_postgres.go#L149)）。同类缺口：`findings.score` 也没有 CHECK（M4.462a 延后项），读投影里已经防御性地写了 `score BETWEEN 0 AND 100`。
- **影响与严重度**：低。只有非 Go 写者或直连 SQL 才能写入越界值，读侧会整页 fail-closed。
- **方案**：
  1. **`ADD CONSTRAINT … CHECK (category IN ('system','web','service')) NOT VALID` 后再 `VALIDATE`**，`findings.score` 同法。`VALIDATE` 只加 `SHARE UPDATE EXCLUSIVE` 锁，不阻塞写入；但遇到历史坏行会失败，需要先只读预检。
  2. 改为 enum 类型：需要改列类型、重写表并检查依赖视图，成本高。
  3. 维持现状。
- **推荐**：方案 1，2–4h（迁移 + `migrate_test` 内容断言 + 全量迁移与 ACL 矩阵门禁）；编号需与 M4.413b 后续阶段协调。
- **建议批准文本**：「批准新增迁移，为 `vulnerabilities.category` 与 `findings.score` 增加 `NOT VALID` 后 `VALIDATE` 的 CHECK 约束（先只读预检历史数据），不改变应用写入语义。」

### D-09 pipeline 租约-批量错配（M4.463a）

- **状态**：待决（verified-deferred，代码未变）
- **问题**：`readMessages` 一次以 `Count=batch`（默认 64，[consumer.go:40](../center/internal/pipeline/consumer.go#L40)、[:345](../center/internal/pipeline/consumer.go#L345)）把条目读进本 consumer 的 PEL，再通过**无缓冲**通道逐个派发给 4 个 worker（[consumer.go:273-301](../center/internal/pipeline/consumer.go#L273)）。续租在 handler 启动后过 `leaseEvery = MinIdle/3` 才首次刷新（[consumer.go:119](../center/internal/pipeline/consumer.go#L119)、[:527-561](../center/internal/pipeline/consumer.go#L527)），所以排队中尚未派发的尾部条目没有任何续租。超过对等副本的 `minIdle` 后，它们会被 XAUTOCLAIM 窃取（[consumer.go:361-384](../center/internal/pipeline/consumer.go#L361)），handler 重复执行。reclaim 批次同样以 `Count=batch` 派发，存在同样的窗口。
- **影响与严重度**：低。正确性有两道防线：`finding_ingest_keys` 幂等（[postgres.go:577](../center/internal/storage/postgres.go#L577) 起）和 owner-aware ACK（[consumer_boundary.go:367](../center/internal/pipeline/consumer_boundary.go#L367)）。代价只是重复的 handler 运行和 DB 往返。结合 D-05 的新事实，诚实流量下没有重复 AI 计费。触发需要多副本 + 持续过载 + 慢 handler 同时成立。
- **方案**：
  1. pickup 时同步续租（日志原方案①）：每条目增加一次 Redis RTT，并且需要改写两个不变量测试的断言意图（[quarantine_test.go:240](../center/internal/pipeline/quarantine_test.go#L240)、[lease_test.go:220](../center/internal/pipeline/lease_test.go#L220)）。
  2. 池读 `Count≈concurrency`（日志原方案②）：没有 RTT 开销，但窗口不能完全消除，读频次上升。
  3. **混合（推荐）**：`runPool` 为每条目记录读入时刻；`handleOne` 只在等待已超过 `leaseEvery` 时才同步 `callRefreshLease`，未续上就放弃，不跑 handler、不 ACK。常态零 RTT，窗口完全关闭；快测试不会走慢路径，两个不变量测试基本不受影响。
- **推荐**：方案 3，6–10h（含真 Redis 多副本计时证伪；现成骨架为 [lease_test.go:64](../center/internal/pipeline/lease_test.go#L64)）。
- **建议批准文本**：「批准在 pipeline Consumer 中仅对派发等待超过 `leaseEvery` 的条目于 handler 前同步复核 PEL 所有权（失败即放弃、不 ACK），并以真 Redis 多副本计时测试验收。」

### D-10 攻击链关联器内存无淘汰（M4.414c CHAIN-P2 / memory `chain-findings-audit-disposition` #2）

- **状态**：待决
- **问题**：核心层声明"不做过期淘汰，交给调用方"（[chain.go:16-17](../center/internal/analysis/chain/chain.go#L16)），但 Worker 只在启动时建一个全局实例（[main.go:258](../center/cmd/worker/main.go#L258)），之后从不淘汰；`chainKeys` 映射同样只增不减。
- **影响与严重度**：低-中。内存在 Worker 生命周期内慢速增长，重启后清零。被攻陷 Agent 用唯一实体可以加速，但每条都要先落库。
- **方案**：① Worker 侧定时调用新增的 `Correlator.Evict(before)`，按"最后活动早于 now−24h"淘汰并联动删除 `chainKeys`。窗口仅 30min，所以 24h 稳态下几乎不会误淘；与日志回放存在张力，需要用事件时间而不是墙钟作参照。② 加硬容量上限，满了淘汰最久未活动的链。③ 维持现状，依赖重启。
- **推荐**：① 并带一个兜底容量上限，6–8h。
- **建议批准文本**：「批准为攻击链关联器新增按最后活动时间（默认非活跃 >24h）的 Worker 侧淘汰与 `chainKeys` 联动清理，并设兜底容量上限。」

### D-11 可配出网策略（M4.467a / M4.474a Deferred）

- **状态**：待决
- **问题**：出网守卫只拒 `unspecified/link_local/multicast/broadcast/reserved`，刻意放行 `private` 与 `loopback`（[egress.go:33-39](../center/internal/alerting/egress/egress.go#L33)）。所以 SaaS 形态下租户 admin 可以探测运维内网 RFC1918；AWS IPv6 IMDS `fd00:ec2::254` 被归类为 private 而放行。
- **影响与严重度**：on-prem 为低；多租户 SaaS 为中。触发方是租户 org-admin，通过告警 webhook/SMTP 或 AI endpoint。
- **方案**：① **精确拦截** `fd00:ec2::254`（只在 egress 包内加单地址判断，不改手工同步的 `ClassifyReserved`）；② 新增部署级 `EGRESS_POLICY=saas|onprem`，SaaS 模式拒 private；③ 维持现状。
- **推荐**：① 立即做，1–1.5h；② 等产品确认 SaaS 形态后再做（约 4–6h）。
- **建议批准文本**：「批准在 Center egress 守卫中精确拒绝 AWS IPv6 IMDS 地址 `fd00:ec2::254`，其余 private/loopback 放行策略不变。」

### D-12 Center API 自身不发安全响应头（M4.475a Finding 3）

- **状态**：待决
- **问题**：API 服务在 Compose 中不发布端口；`/api/` 经 web nginx 反代，并继承 server 级安全头（[web/nginx.conf:31](../web/nginx.conf#L31)，`/api/` location 无 `add_header`，[:48-63](../web/nginx.conf#L48)）。只有非 Compose 直连 API 的部署才缺头。敏感端点已逐个设置 `Cache-Control: no-store`（例如 [account.go:180](../center/internal/api/account.go#L180)）。
- **影响与严重度**：低，仅非标准拓扑。
- **方案**：① API 统一中间件 `Set` `X-Content-Type-Options: nosniff` 与 `Cache-Control: no-store`。经 nginx 时 nosniff 会出现两行，按 Fetch 规范无害；不加 CSP/XFO，避免与 nginx 的值冲突。② 文档要求必须经 nginx 部署。③ 维持现状。
- **推荐**：① 1–2h。
- **建议批准文本**：「批准为 Center 管理 API 增加统一响应中间件，仅设置 `X-Content-Type-Options: nosniff` 与 `Cache-Control: no-store`，不改动 nginx 安全头。」

### D-13 攻击链时间线子查询不带 org 谓词（M4.414b(b)）

- **状态**：**已解决（M4.487a，2026-10-12）**；Worker 写路径同类问题见 D-23
- **问题**：链头查询带 `org_id`（[chain_postgres.go:243](../center/internal/storage/chain_postgres.go#L243)），时间线只按 `chain_id` 过滤（[:278](../center/internal/storage/chain_postgres.go#L278)），而 `attack_chain_events` 表本身没有 `org_id` 列（[0001_baseline.up.sql:403-415](../center/internal/migrate/sql/0001_baseline.up.sql#L403)）。正确性依赖前置链头查询，以后调整语句顺序就容易出错。
- **影响与严重度**：低，纵深防御。
- **方案**：① 时间线 SQL 加 `AND EXISTS (SELECT 1 FROM attack_chains c WHERE c.id=$1 AND c.org_id=$7)`；② 维持现状并加注释。
- **推荐**：① 0.5–1h。
- **建议批准文本**：「批准在 `GetChain` 时间线查询中增加链所属组织的 `EXISTS` 谓词，不改变结果语义。」

### D-14 Agent `config.Load` 跟随符号链接、无属主/权限校验（memory `intra-org-rbac-agent-local-swept`）

- **状态**：待决（运维残余）
- **问题**：`Load` 是裸 `os.ReadFile`（[config.go:526-539](../agent/internal/core/config/config.go#L526)），而其它所有信任材料都走 openat、`O_NOFOLLOW`、euid 与权限校验。M4.479a 只修了离线 `config-tool` 的本地读取，共享 `Load` 未动。
- **影响与严重度**：低。正式部署是 0700 root 目录 + 0600 配置，完全兜住。只有运维把配置或父目录设成组/他可写时，才可能被本机低权用户接管 Agent。
- **方案**：① 只在组/他可写时打一条固定告警，不阻断，零回归；② 严格 `O_NOFOLLOW` + euid 校验：会破坏合法的符号链接部署（chezmoi/stow）和非 root 测试，属于启动路径回归风险；③ 维持现状。
- **推荐**：① 2–3h（注意 config 加载阶段日志器尚未就绪，需要用 stderr 固定串）。
- **建议批准文本**：「批准在 agent 配置加载时对组/他可写的配置文件或父目录输出固定告警（不阻断启动、不改变跟随符号链接行为）。」

### D-15 network `seen` 去重表无界（M4.415a NET-P1）

- **状态**：**已解决（M4.488a，2026-10-12）**，超限策略改为只删本轮未观察到的键（整体清空会造成告警风暴、挤掉其它采集器事件）
- **问题**：`seen` 只在快照完整时剪枝（[network.go:190-213](../agent/internal/collector/network/network.go#L190)）。若 `/proc/net` 持续读取不完整，它会无界增长。
- **影响与严重度**：低，需要持续不完整这种罕见状态。
- **方案**：① 加硬上限，超过时清空（代价是一次重复告警）；② 维持现状。
- **推荐**：① 1–2h。
- **建议批准文本**：「批准为 network 采集器去重表设置硬上限，超限时整体重置。」

### D-16 主机响应自审批 / 无四眼（memory `hostresponse-state-machine-transition-swept` 等）

- **状态**：待决（产品决策）
- **问题**：approve 函数只在"同一 actor 重复批准"时幂等短路（[0095_host_response_jobs.up.sql:209](../center/internal/migrate/sql/0095_host_response_jobs.up.sql#L209)），没有 `prepared_by<>actor` 谓词（[:226](../center/internal/migrate/sql/0095_host_response_jobs.up.sql#L226)）。单个 admin 可以自己 prepare、自己 approve。
- **影响与严重度**：取决于组织合规要求，不是漏洞。两步确认 + 精确 hostname 已经防住误操作，但防不了内部单人越权。
- **方案**：① 组织级"四眼"开关，默认关闭以保持现有行为，开启后在 approve 函数内拒绝 `prepared_by = actor`（需迁移）；② 全局强制四眼：会破坏单管理员部署；③ 维持现状。
- **推荐**：① 4–6h。
- **建议批准文本**：「批准新增组织级可选主机响应四眼开关（默认关闭），开启后批准人不得与准备人相同。」

### D-17 `attack_chains` 无 `org_id` 索引（memory `http-transport-dos-swept`）

- **状态**：待决
- **问题**：表上只有 `ix_chain_server(server_id, created_at DESC)`（[0001_baseline.up.sql:401](../center/internal/migrate/sql/0001_baseline.up.sql#L401)），组织级列表和报告窗口读取需要顺序扫描。
- **影响与严重度**：低。只有性能问题，没有跨租户泄漏。
- **方案**：① 迁移增加 `(org_id, COALESCE(last_at, created_at) DESC, id DESC)` 表达式索引，实施前用代表性数据 EXPLAIN 证明收益；② 维持现状。
- **推荐**：① 2–3h。
- **建议批准文本**：「批准新增 `attack_chains` 组织级排序表达式索引迁移，以 EXPLAIN 证明收益后合入。」

### 2.20（D-20）M4.414b(a) "自助改密不 bump `auth_version`" 的核实结论

- **结论：与事实不符，无需处理**（与另一线程的独立结论一致）。审计线程很可能只看了 Go 层的 SQL，没有看到数据库触发器。
- **证据链**：
  1. `ChangeOwnPassword` 执行 `UPDATE users SET password_hash=$3, must_change_password=FALSE …`，并且事前强制 `expectedHash != newHash`（[accounts_postgres.go:173-190](../center/internal/storage/accounts_postgres.go#L173)），所以 `password_hash` 必然发生变化。
  2. 触发器 `trg_users_auth_version` 为 `BEFORE UPDATE OF password_hash, …`，条件是 `OLD.password_hash IS DISTINCT FROM NEW.password_hash OR …`，执行 `bump_user_auth_version()`，使 `auth_version := OLD+1`。该触发器在 0028 引入，0029/0032 扩展；当前最终定义见 [0033_account_totp_mfa.up.sql:42-68](../center/internal/migrate/sql/0033_account_totp_mfa.up.sql#L42)，之后的迁移没有再删除或禁用它。这与铁律 #240"由触发器推进版本"一致。
  3. 旧 access JWT：`VerifySession` 单条语句要求 `u.auth_version=$4 AND s.auth_version=$4`（[accounts_postgres.go:150-157](../center/internal/storage/accounts_postgres.go#L150)），版本推进后下一次请求即 401。
  4. 旧 refresh 族：轮换要求 `sessionAuthVersion == result.AuthVersion`（[account_sessions_postgres.go:276-306](../center/internal/storage/account_sessions_postgres.go#L276)），版本不一致就拒绝。所以"不吊销既有会话族"的说法同样不成立。
  5. 真 PG 集成测试在 `ChangeOwnPassword` 后断言 `auth_version` 从 2 变为 3（[postgres_config_integration_test.go:5934-5944](../center/internal/storage/postgres_config_integration_test.go#L5934)）。Web 端改密成功后立即登出并跳转登录页（[SettingsView.vue:324-332](../web/src/views/SettingsView.vue#L324)）。
- **附带观察（未在日志登记，仅展示层）**：`ListOwnSessions` 只按 `revoked_at IS NULL` 和是否过期筛选，不比较 `auth_version`（[account_sessions_postgres.go:189-199](../center/internal/storage/account_sessions_postgres.go#L189)）。因此改密或"撤销全部会话"之后，已失效的旧会话行在过期前仍可能出现在"我的会话"清单里。这不影响鉴权。**已于 M4.487a 在 SQL 中加 `auth_version` 过滤解决（仅隐藏不删除，当前会话恒在列）。**
- **建议**：后续在里程碑日志中订正 M4.414b(a) 的表述（本文件不改日志）。

### D-21 M4.475a 三个前端 LOW 残余

- Finding 3（Center 直连时不发安全头）→ 并入 **D-12**。
- Finding 4（确认生产 edge 恒发 HSTS）→ **已满足**：[nginx.conf:36](../deploy/nginx/nginx.conf#L36) 使用 `always`。
- edge 是否需要同步 `Permissions-Policy` → **无需处理**：edge 的 `location /` 全量反代到 web:80（[nginx.conf:38-55](../deploy/nginx/nginx.conf#L38)），edge 只额外 `add_header` HSTS，而 web 层用 `always` 下发的 `Permissions-Policy`（[security-headers.conf:11](../web/security-headers.conf#L11)）会被原样透传。

### D-22 M4.414a 六个低危 backlog

由并行线程处理中（E-2 公钥信任锚权限、E-3 观测流式哈希、F-1 config-tool 导出无界读、F-2 release-tool `readPrivate` LimitReader、F-3 原子 temp+rename 写、F-4 私钥 mode 校验）。

---

## 3. D-18 检测类 PLAUSIBLE 暂缓清单（M4.414a–M4.461a）

均为 agent 采集器侧，只读不变式不受影响。默认建议是"择机单独立项"，每项批准文本可以统一写成「批准按 M4.4xx 惯例对 <项> 做独立读源坐实 + 外科修复 + 单变量证伪」。

| 来源 | 事项 | 现状 | 建议 | 工作量 |
|---|---|---|---|---|
| M4.432a C-2 | dpkg/rpm 单物理行超过 1 MiB（`bufio.ErrTooLong`）时整次清单中止，而不是降级为 `complete=false`（[inventory.go:446-448](../agent/internal/collector/pkginventory/inventory.go#L446)、[rpm.go:72-74](../agent/internal/collector/pkginventory/rpm.go#L72)） | 待决 | 已经 fail-closed、只能由 root 写触发，维持；如要修需换手写有界行读取器 | 4–6h |
| M4.449a / M4.457a P2 | 管道只认 `sh\|bash` | 待决 | 扩展到全部 shell 有误报张力，维持 | — |
| M4.449a / M4.457a P3 | 裸 `concat(`/`sleep(`/`alert(` 误报 | 待决 | 非自动封禁级，回归风险高，维持 | — |
| M4.419a weblog C | URL/UA/Referer 原样回显（M4.471a 后已截断到 1024 rune） | 待决（产品决策） | 数据最小化取舍，需产品决定是否哈希化或脱敏 | 2–4h |
| M4.419a | corecheck F3（非生产 TOCTOU）、siteguard F3（按名字 "root" 而非 UID 0 判定属主） | 待决 | 低，可顺手补 UID 判定 | 1–2h |
| M4.420a cmsdbaudit ①② | 单条异常 DB 行或非规范 `active_plugins` 令整站审计零事件 | 待决（待下游决策） | 产品决定"fail-closed + 日志"还是"发异常事件" | 3–5h |
| M4.420a cmsdbaudit ③④⑤ | 多站点 super-admin 覆盖、`role_id>int32`、非 Linux 回退 | 待决 | 低，维持 | — |
| M4.416a privesc P1 | sudoers 以反斜杠结尾的注释吞掉下一物理行 | 待决 | 需先以 sudo 实际语义坐实 | 2–3h |
| M4.416a privesc P2 | 非标准路径上的良性 cap 静默 | 待决 | 设计取舍，维持 | — |
| M4.415a WS-L2/WS-I3、DD-4/5/6 | 日志未记录细节 | 无法核实 | 审计结论为 CLEAN，视为关闭 | — |
| M4.458a | vhost `include` 未解析、fallback-root 过度发现 | 待决 | flat parser 的固有边界，维持 | — |
| M4.460a | `[client]/[mysql]` 段 `local-infile` 被服务器规则误报、`loose-` 前缀漏检、flag/value 未统一 last-wins | 待决 | 段感知需追踪 `[section]`，可单独立项（须保持 no-regexp） | 3–5h |
| M4.461a | cmsinventory 在 `MaxSites>256` 时核心清单整份丢弃；`sort` 并列未比较 Version | 待决（默认配置不可达） | 维持；tie-break 一行硬化可顺手 | 0.5h |
| M4.414c WLP-P1/P2/P5 | NUL 截断、日志注入 IP 伪造、控制字节证据 | 无需处理 | 取决于 Web 服务器日志配置 | — |

## 4. D-19 其它 LOW 存档项

| 来源 | 事项 | 现状 / 证据 | 建议 |
|---|---|---|---|
| M4.462a | `event.Timestamp` 未在 ingest 边界校验 | 不构成毒丸（默认分区吸收），只影响数据质量 | 维持；可选加 ±N 天窗口，但会与 D-02 耦合 |
| M4.464a | `freezeConfig` 用字符串拼接 YAML（[installer.go:259-272](../center/internal/agentinstaller/installer.go#L259)） | 前置校验已拒 `"`、换行、`\` | 可选改为转义后嵌入，1h，冗余纵深 |
| M4.466a | 属性正则未覆盖 `style=` | 当前模板无动态 style，CSP 加禁网渲染兜底 | 维持 |
| M4.468a ①②③ | `BlockTTLSeconds==0` 与单命令 TTL>0 组合时重启后转为永久封禁；未持久化绝对到期时间 | 非默认组合 | 维持；如需可落盘到期租约（4–6h，新增写路径） |
| M4.469a | API `offset` 无上限 | 只夹负值；查询受 org 作用域限制 | 可统一设 offset 上限（如 100,000），1–2h |
| M4.478a P2 | `ship.Run` 未 join | 最多重复一批，靠去重吸收 | 维持或补 done-chan，1h |
| M4.478a P3 | `emit` 通道满时丢弃事件无计数器（只有日志） | 观测缺口 | 可加计数器并随心跳上报（改 wire 需另评估），1–2h（仅本地计数） |
| memory secret-timing | `RevokeRefreshSession` 用 SQL `=` 比较 csrf 摘要（[account_sessions_postgres.go:391-392](../center/internal/storage/account_sessions_postgres.go#L391)） | 比较对象是 keyed HMAC 摘要，不可枚举 | 维持 |
| memory finding-writepath | Consumer 对普通 handler error 没有一般化死信，永久重投（[consumer.go:450-457](../center/internal/pipeline/consumer.go#L450)） | Handle 坚持"永久拒 → nil"纪律；与该纪律耦合承重 | 维持；若引入投递次数上限需单独设计（与 #76 quarantine 同模式） |
| memory http-transport | 无 `netutil.LimitListener`；ingest 未显式设 `MaxHeaderBytes`（[main.go:132-139](../center/cmd/ingest/main.go#L132)） | 依赖基础设施层限连接 | ingest 可对齐 api 的 32 KiB，0.5h |
| memory data-race | `chain.Correlator.Observe` 的安全只靠外部 `chainMu` 契约 | 当前唯一调用点已持锁 | 可与 D-10 一起加 guard 注释 |
| memory regex #4 | AI 脱敏正则的输入只受 3 MiB 事件预算约束 | 因 D-05 新事实，诚实流量不可达 | 随 D-04/D-05 处理，不单独改 |

## 5. 批准文本汇总（可直接复制）

- D-01：批准修改 `center/cmd/api`：未设置 `JWT_SECRET` 时默认拒绝启动，仅在显式设置 `API_ALLOW_UNAUTHENTICATED_DEV=1` 时保留开发直通，同步 compose 默认值、AGENTS.md §3.2 与测试；JWT 模式行为不变。
- D-02：批准在 agent 入队前镜像 Center 的事件 Score 0–100 校验（手工同步常量）并增加队头连续 4xx 的固定类别告警日志；单事件二分隔离另行批准。
- D-03：批准在真 Redis 内存门禁中补满载下 retention 裁剪用例；若证实租约被 OOM 拒绝，则给 `safeTrimScript` 增加 `allow-oom` 声明并回归；不引入任何 MAXLEN/MINID 热路径裁剪。
- D-04：批准在 Center `buildFinding` 写侧对 finding 的 title/description/entities 按读侧预算做 rune 截断与非法 key 规范化（原始 Event 与 ingest 契约不变）。
- D-05：批准在 Worker 事件处理路径加入按组织的进程内 AI 调用令牌桶（burst=__、速率=__/分钟）及 env 回退密钥全局日上限（__ 次），超限只跳过 AI 判定，不改变 PEL/ACK 语义。
- D-06：批准在 `authorizeAlertPolicyActor` 中补 `role IN ('owner','admin')` 复检。
- D-07：批准新增静态守卫测试，禁止生产源码引用无状态 `auth.Middleware`，并加 test-only 弃用注释。
- D-08：批准新增迁移，为 `vulnerabilities.category` 与 `findings.score` 增加 `NOT VALID` 后 `VALIDATE` 的 CHECK 约束（先只读预检历史数据）。
- D-09：批准在 pipeline Consumer 中仅对派发等待超过 `leaseEvery` 的条目于 handler 前同步复核 PEL 所有权，并以真 Redis 多副本计时测试验收。
- D-10：批准为攻击链关联器新增按最后活动时间（默认非活跃 >24h）的 Worker 侧淘汰与 `chainKeys` 联动清理，并设兜底容量上限。
- D-11：批准在 Center egress 守卫中精确拒绝 `fd00:ec2::254`，其余策略不变。
- D-12：批准为 Center 管理 API 增加仅设置 `nosniff` 与 `Cache-Control: no-store` 的统一响应中间件。
- D-13：批准在 `GetChain` 时间线查询中增加链所属组织的 `EXISTS` 谓词。
- D-14：批准在 agent 配置加载时对组/他可写的配置文件或父目录输出固定告警（不阻断、不改符号链接行为）。
- D-15：批准为 network 采集器去重表设置硬上限，超限整体重置。
- D-16：批准新增组织级可选主机响应四眼开关（默认关闭）。
- D-17：批准新增 `attack_chains` 组织级排序表达式索引迁移，以 EXPLAIN 证明收益后合入。
