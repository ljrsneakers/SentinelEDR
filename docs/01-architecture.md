# SentinelEDR —— 商业级 Linux 服务器安全防护平台

## 技术架构设计文档 (v1.0)

> 定位：轻量化 HIDS + EDR + WAF 日志分析 + 威胁情报 + 自动响应 + 攻击溯源 的一体化平台。
> 对标：Wazuh / OSSEC（HIDS）、CrowdStrike Falcon（EDR/溯源）、Imunify360（Web/PHP 专项）、Fail2ban（封禁）、ClamAV（恶意样本）。

---

## 1. 设计原则

| 原则 | 说明 |
|------|------|
| Agent 轻量 | 常驻内存 < 60MB，空闲 CPU < 2%，单文件二进制，无运行时依赖 |
| 边缘检测 | 检测与本地响应尽量在 Agent 完成，断网也能自保（离线缓冲 + 本地封禁） |
| 中心分析 | 关联分析、溯源链、威胁情报、AI 分析在 Center 完成（算力/数据集中） |
| 安全自证 | Agent 与 Center 全链路 mTLS；所有响应动作可审计（Before/After/Operator/Time） |
| 可扩展 | 规则引擎（YARA-like）+ 插件化采集器，新检测能力不改核心 |
| 多租户 | 从数据模型层支持 organization / site 隔离，天然满足"多站点隔离检测" |
| 故障自愈 | systemd 守护 + 崩溃自恢复 + 配置热更新 + 日志轮转 + watchdog |

**Web交付：M4.374a。** full-session Owner可通过“安装新探针”向导签发主机绑定、短期、只返回一次的
Linux `.run`。API生成的一次性token只在当前请求与无网络Renderer边界内出现，PostgreSQL仅保存
SHA-256摘要和无秘密进度账本；Renderer使用只读根文件系统、丢弃全部capability且不取得数据库或
应用secret。页面可投影注册、在线、Sites发现和升级阶段，但不提供旧包重下载、SSH编排、批量安装、
卸载、文件隔离或进程终止。

---

## 2. 总体架构

```
                          ┌──────────────────────────────────────────┐
   每台被保护服务器         │            Security Center (中心)          │
 ┌───────────────────┐    │                                          │
 │  security-agent   │    │  ┌────────────┐   ┌──────────────────┐   │
 │  (Go, systemd)    │    │  │ Ingest API │──▶│  Event Pipeline  │   │
 │                   │    │  │ (REST/mTLS)│   │ (Redis Stream)   │   │
 │  ┌─────────────┐  │    │  └────────────┘   └────────┬─────────┘   │
 │  │ Collectors  │  │    │                            ▼             │
 │  │  - FIM      │  │    │  ┌──────────────────────────────────┐    │
 │  │  - WebShell │  │mTLS│  │        Analysis Workers          │    │
 │  │  - SSH      │──┼────┼─▶│  规则引擎 / 关联 / 风险评分 /     │    │
 │  │  - Process  │  │HTTP│  │  威胁情报 / 攻击链重建 / AI       │    │
 │  │  - Network  │  │ /2 │  └───────────┬──────────────────────┘    │
 │  │  - WebLog   │  │    │              ▼                           │
 │  └─────────────┘  │    │  ┌──────────────┐   ┌────────────────┐   │
 │  ┌─────────────┐  │    │  │ PostgreSQL   │   │ 告警分发        │   │
 │  │ Local Resp. │◀─┼────┼──│ (+TimescaleDB│   │ Telegram/邮件/  │   │
 │  │ iptables/   │  │下发 │  │  可选)       │   │ Webhook/飞书    │   │
 │  │ nftables/   │  │指令 │  └──────────────┘   └────────────────┘   │
 │  │ 隔离/kill   │  │    │  ┌──────────────────────────────────┐    │
 │  └─────────────┘  │    │  │      Management API (Gin)        │    │
 │  ┌─────────────┐  │    │  └───────────────┬──────────────────┘    │
 │  │ Offline Buf │  │    │                  ▼                       │
 │  │ (bbolt)     │  │    │        Vue3 + TS + Element Plus          │
 │  └─────────────┘  │    │              Dashboard                   │
 └───────────────────┘    └──────────────────────────────────────────┘
```

### 2.1 三层职责

**Agent 层（数据面）**
- 实时采集：文件事件、进程、网络连接、日志尾随、SSH 日志
- 本地检测：FIM 基线比对、WebShell 规则 + PHP AST 污点分析（✅ M3.39a）、SSH 爆破计数、进程/矿工特征（✅ procfs 差分 + 7 规则目录）、可疑外连（✅ /proc/net 快照 + 5 规则目录：C2/矿池/反弹shell/Web异常外连/监听后门）
- 本地响应：iptables/nftables 封禁已落地；文件隔离与pidfd进程终止已有未接生产Agent的Linux本地
  验收执行器，Center/心跳/API/Web仍按[`10-host-response-safety.md`](10-host-response-safety.md)
  分阶段实现，当前不得视为用户可用动作；权限修复尚未实现
- 离线缓冲：断网时事件写入 bbolt，恢复后断点续传
- 自管理：配置热更新、自升级、健康上报（heartbeat）

**Center 层（控制面 + 分析面）**
- Ingest：高并发接收 Agent 事件（gRPC 流式 + mTLS）
- Pipeline：Redis Stream 削峰，Worker 池消费
- 分析：Agent 内置检测 + Center 租户 event-v1 增量规则（✅ M4.3a/M4.37a/M4.38a，只增/抬升 finding；Reader 失败局部合成，成功批次最多 1024 条且二次验证/深拷贝）、跨事件关联、风险评分、威胁情报富化、攻击链重建、AI 分析
- 存储：PostgreSQL（关系+时序）、Redis（缓存/队列/去重/限速）
- 分发：告警多通道；响应指令下发 Agent
- 管理：REST API 给前端；RBAC、审计、多租户

**展示层**
- Vue3 Dashboard：态势总览、服务器/文件/攻击/SSH/进程/溯源/规则/告警/报告

---

## 3. 通信与信任模型

### 3.1 协议选型
| 通道 | 协议 | 说明 |
|------|------|------|
| 事件上报（高频） | **REST over mTLS**（`POST /api/v1/events:batch`，批量） | 当前实现；纯标准库、可完整单测、受限网络友好 |
| 存活心跳（周期） | **REST over mTLS**（`POST /api/v1/heartbeat`，默认 30s） | 当前实现；agent 身份取自客户端证书 CN，Center 再以 DER 指纹核对 Agent/Server 当前未吊销授权，仅 hostname/version 走 body；空闲主机也保持在线，只有行确实缺失时才按呈现指纹自愈补建；反向由 center worker 后台**离线扫描**（默认超 90s=3 拍未心跳）把沉默 agent 及其空置服务器置 offline，心跳回来自动复活 |
| 管理/配置（低频） | REST over HTTPS | 简单、易调试；与 Ingest 复用证书 |
| 指令下发（center→agent） | **搭心跳响应体**（M2.6 已落地）；封禁/解封指令随心跳回包下发，执行 ack 搭下一次心跳请求回传 | 当前实现；agent 主动发起、天然穿透 NAT、复用心跳 mTLS 与节律，无新增监听面；gRPC 反向流留作 P2 |
| 签名升级（center→agent） | **独立升级任务搭心跳 + 固定摘要下载**（M4.328a）；每拍最多一个任务，ACK 与防火墙命令分离 | 只接受Center固定只读目录中已复核的ELF64发行；下载仍复用当前Agent mTLS身份，Agent再验证大小、SHA-256与Ed25519签名后才交给本地helper原子替换 |
| 签名配置（center→agent） | **独立配置任务搭心跳 + 固定摘要下载**（M4.329a）；与升级任务互斥，staged ACK先于重启 | 离线签名schema只管理日志策略、采集器、检测与响应；Center/mTLS、buffer/data、本地基线/CMS凭据引用与蜜罐Deploy保持本机所有；Agent按本机配置作CAS合并并在systemd READY后提交，否则恢复known-good |

> **实现状态（M1.2 已落地，M1.6 补齐心跳）**：事件上报采用 **mTLS 之上的 REST 批量**（`enroll` + `events:batch` + `heartbeat`），纯 Go 标准库（`crypto/tls`、`net/http`、`bbolt`），无需 gRPC 运行时——利于 Agent 轻量化与跨客户机兼容，也便于端到端单测。传输实现藏在 `transport.Client` 接口之后，管线不感知具体协议。
> **Agent 持久投递边界（M4.44a/M4.107a）**：`shipper` 对 Buffer/Transport 的 Enqueue/Dequeue/Send/Ack/Close 全部在当前 goroutine 恢复 panic并合成失败，原始失败值不进入日志。成功 Dequeue 还须满足批量上限、非零严格递增 seq 及 PostgreSQL `BIGINT` 正数上限，ACK 序号在 Transport 获得批次引用前冻结；Dequeue/Send 失败不 ACK，Ack 失败保留整批供下拍重投，保持至少一次语义。Bolt 到达 `9223372036854775807` 后允许读取/ACK 旧事实但拒绝新入队，不得回绕。关机时 Transport/Buffer Close 独立尝试，网络侧失败不得阻断持久缓冲释放。
> **center→agent 命令通道（M2.6/M3.38a/M4.35a/M4.43a/M4.105a）**：不新开反向连接，而是让指令**搭 agent 心跳的响应体下发**。中心按 finding 入队，以 org/证书 CN 围栏身份；M4.105a 再在读取 ACK 前核对证书 DER 指纹与 Agent/Server 当前未吊销状态，Pending/Ack SQL 重复 revoked/deleted 守卫。finding 后 Enqueue panic/error 属 best-effort。M4.43a 起 Agent 侧 Heartbeat panic/error 局部合成并保留待交 ACK，成功批次仍限制 32 条、规范 UUID 与字段/TTL 预算；Executor 对每条 firewall panic/error 独立恢复，固定失败 ACK/日志且后继继续。任何异常不回显底层值，重复 ack/下发仍由双侧幂等承接。**默认关闭**,须运维 `AUTOBLOCK_ENABLED=1` + 已接库显式 opt-in。
> **签名升级与启动失败回滚（M4.328a）**：升级不是通用命令，也不接受URL、路径、正文或Shell。Owner先把由离线私钥签名的manifest登记到管理API；API从固定只读目录按`<sha256>.bin`重新打开文件并复核目录身份、非软链普通文件、大小、摘要、ELF64架构和Ed25519签名，随后才能给一个明确Agent建任务。Ingest每次心跳只下发一个活动任务，摘要下载同时要求当前未吊销mTLS Agent和该任务授权。Agent把产物下载到有界临时文件并再次验证，然后由独立helper在同一文件系统保留known-good、原子替换、启动并等待systemd READY；超时或启动失败立即恢复known-good。终态ACK与系统审计同事务，重复ACK不会复制事实。私钥永不进入Center、容器或控制台；当前不提供批量升级、外部仓库、任意下载地址或远程脚本执行。

> **签名配置与本机所有权（M4.329a）**：配置下发使用与升级分离的签名域、公钥和任务表，协议只携带任务、配置ID、单调修订、大小、SHA-256和签名，不携带YAML、URL、路径、Shell或信任材料。离线工具从完整本机配置导出受管schema并剥离Center/mTLS、数据和队列路径、FIM/蜜罐基线、CMS清单/凭据路径与蜜罐Deploy；Agent严格解析后把受管字段合并进当前本机配置，并以当前配置摘要作CAS防止覆盖并发本机修改。helper保留known-good并原子换位，下一次启动只有在systemd READY后提交；切换中断、未READY或启动失败回滚。回滚过的高修订仍计入单调历史，不能重放旧配置。本阶段是安全的“下次重启生效”，不声称在线热重装配采集器。

> **既有Agent维护CLI初始可信基线（M4.410a）**：旧Agent若从未安装`quarantinekeyctl`，不能直接进入远程maintenance换位，因为不存在可回滚known-good。独立本地bootstrap只在精确Agent身份、Agent已停止、当前CLI不存在、事务根为空且daemon明确声明M4.404能力时工作；固定staging中的candidate须经既有release公钥、签名域、摘要、大小、ELF架构和无副作用自检验证，再以no-replace原子创建固定CLI。它不创建`previous/state.json`、不写Center账本、不替换daemon/updater，也不提供远程入口。成功后仍须重新readiness，并用不同release/version执行另行授权的单Agent Canary。
> **gRPC 流式**（HTTP/2 长连接、双向流、背压）作为 **P2 性能优化**保留：高频/大规模场景下切换为 gRPC 时复用同一套 mTLS 证书与 `enroll`/`agent_id` 模型，REST 端点作为受限网络/调试的等价降级路径长期保留。

### 3.2 Agent 注册与密钥（Enrollment）
1. 旧 bring-up 仍可用 `ENROLL_TOKENS` 播种默认租户一次性 token；M4.327a 的批量安装器改用短暂 `ENROLL_TARGETS_JSON`，每目标独立32字节base64url token，并预建绑定当前组织、规范主机名与架构的 `enrolling` Server。两种路径都只把 SHA-256 写入 PostgreSQL，原文不落库/`.env`/日志
2. Agent 首次启动以本机主机名、同一本地私钥CSR与包内 token 调用 `POST /api/v1/enroll`
3. Center 在 token 行锁内先比较预期主机名，再冻结 Agent UUID、Server与CSR公钥SPKI摘要；错主机不消费，响应丢失后只有同主机+同公钥可重放并复用同一 AgentID，换公钥或过期/撤销统一401
4. Center 以冻结的 AgentID 签发 client 证书，并须在返回200前把证书指纹写入 token 指定的 Org/Server；数据库失败返回503且允许 exact retry，禁止回落默认租户。之后连接使用 **mTLS**，已消费 token 不因重启复活
5. 证书轮换：Agent 在过期前 20% 生命周期自动 `renew`

> 未设置 `DATABASE_URL` 的显式 bring-up 模式仍提供进程内 token store 便于联调；其消费状态随 ingest 重启丢失，启动日志会明确标为 `token_store=memory`，不得用于生产。

### 3.3 防篡改
- Agent 二进制自校验（内置 build hash，启动时比对）
- 配置签名：Center 下发配置带 Ed25519 签名，Agent 校验后才热加载
- 上报去重与重放防护：事件携带 `agent_id + monotonic_seq`；Redis Stream 只负责削峰/至少一次投递，PostgreSQL `event_ingest_keys` 才是跨重启、多副本的持久事实幂等键。Worker 的通用 Handler panic 在每条消费调用边界恢复；panic/error 原始值都不进入日志，只保留固定类别与事件身份。失败条目不 ACK、保留 pending 供 `XAUTOCLAIM` 重试，同批其它事件继续处理

---

## 4. Agent 内部架构

```
security-agent (单进程，多 goroutine)
├── core/
│   ├── supervisor      # 模块生命周期、panic recover、重启退避
│   ├── config          # 加载/校验/热更新 (fsnotify + 签名校验)
│   ├── transport       # mTLS REST client（enroll+batch）、重试退避、离线队列刷写
│   ├── buffer          # bbolt 离线事件队列（持久 seq = 中心去重键）
│   └── shipper         # 至少一次有序投递：Dequeue→Send→Ack 冲刷循环
├── collectors/         # 采集器（生产者），统一产出 Event
│   ├── fim             # fanotify(优先)/inotify 文件事件 + 基线扫描；敏感 PHP 增改就地调 detect/webshell
│   ├── ssh             # auth.log 尾随、失败/成功解析
│   ├── process         # ✅ M2.2 procfs 快照差分 + 7 条规则目录（矿工/反弹shell/Web派生shell/内核线程伪装/下载执行/临时目录/删除二进制）；非 Linux 退化为空；eBPF 待
│   ├── network         # ✅ M2.3 /proc/net 连接快照 + socket inode→pid 归属 + 5 条规则目录（C2端口/矿池端口/反弹shell出站/Web服务异常外连/shell工具监听后门）；非 Linux 退化为空；eBPF connect() 待
│   ├── vulnscan        # ✅ M2.4 安全基线只读核查：SSH/Redis/MySQL 配置 + 敏感文件权限（8+7+6 条）→ vuln 事件
│   ├── pkginventory    # ✅ M3.40a/M3.41a 发行版软件包清单：dpkg 直读 + RPM 固定参数降权查询、变化上送；Center 本地 OSV 离线匹配，不外发清单
│   ├── cmsinventory    # ✅ M4.6a/M4.7a/M4.8a CMS 核心+WordPress 扩展+EyouCMS weapp 版本事件契约：逐 ecosystem 完整性、逐站 instance_key、确定性 digest；无网络/DB/凭据读取
│   ├── persist         # ✅ M2.5 持久化/后门基线只读巡检：UID0/空密码账户 + ld.so.preload + cron/systemd + rc.local/profile.d → integrity 事件（attack_type 映射 ATT&CK persistence）；永不写/执行/有界读；非 Linux 退化为空；LKM rootkit/eBPF 待
│   ├── weblog          # nginx/apache access.log 尾随、攻击特征
│   ├── corecheck       # ✅ M4.5a 本地逐版本 SHA-256 清单引擎：编译期产品范围、FD 锚定逐段 O_NOFOLLOW、权限/路径/大小/数量围栏、缺失/修改/额外/非普通文件；绝不外发内容或哈希
│   ├── wordpress       # ✅ M3.4a/M4.5a/M4.6a/M4.7a WordPress 专项只读巡检 + core checksum + 逐站核心/插件/主题 CVE 事实；扩展仅读官方 8 KiB 元数据头，不读 DB
│   ├── eyoucms         # ✅ M3.5a/M4.5a/M4.6a/M4.8a EyouCMS 专项只读巡检 + core/ checksum + 逐站核心/weapp CVE 事实；weapp 仅读官方 config 字面量，明确排除 DB/凭据
│   ├── honeypot        # ✅ M3.6a 蜜罐诱饵文件主动 tripwire：专用蜜罐目录布放诱饵(.env/wp-config.bak/config.php/SQL 转储)+ 周期 stat-only 差分(改/删/新增即高危、可选 atime 只读命中·write 压制 read)→ type=honeypot 事件；JSON 原子基线跨重启·缺失/损坏优雅退空；可选 deploy 幂等布放(O_EXCL 永不覆盖·hpWithin 绝不越界·凭据全非功能占位)；**全程只 stat 绝不读诱饵内容**(防假凭据入内存 + 防 atime 自污染 + 用不可伪造 ctime 抓改写)；attack_type 经中心 tacticLookup 推进 kill chain；非 Linux 退化；实时 fanotify/中心专表落库待
│   ├── siteguard       # ✅ M3.7a 多站点隔离基线只读核查：nginx/apache vhost 解析 + 宝塔根目录发现 → 站点清册(Info,M3.7b 起携带结构化 site_records) + 6 项隔离审计(跨站共享 docroot·嵌套 docroot·world-writable docroot·docroot root 属主·无用户隔离·跨站符号链接)→ type=vuln 事件；vhost 读有界(io.LimitReader 512KB)·docroot walk 有界(深度4/2万项·不跟随符号链接)·跨扫描去重+alive-prune 回归再报；**只 stat + 有界读配置 绝不写/执行/改**；绝不回显 DB 口令/密钥字节；跨站 symlink/嵌套/world-writable 经中心 tacticLookup 推进 kill chain；非 Linux/无站点退化为空；✅ M3.7b 中心侧 sites 注册表 census-replace 入库(缺席软删·重复折叠·空清册永不清库·更新保原 id)+ 任意 event/finding 按最长 docroot 前缀盖 site_id；M4.91a 起文件路径命中优先，Agent 声明只可在证书绑定服务器的活跃清册内按 canonical UUID/唯一域名解析，越权或歧义引用置空(store 不支持则旁路),零迁移
│   └── privesc         # ✅ M3.9a/M4.9a/M4.10a 提权面只读核查：setuid/setgid + Linux file capabilities + 有界 sudoers/include/alias 词法审计；高风险 NOPASSWD root 授权与既有四类精确键均推进 privilege_escalation；自定义 runas_default、否定列表、转义 glob 等复杂边界 fail-closed；只 stat/getxattr/安全有界读，绝不执行 sudo/visudo，策略正文不出事件；零迁移
├── detect/             # 本地检测引擎（消费内容/Event → Finding）
│   ├── webshell        # ✅ M2.1/M3.39a PHP webshell 静态引擎：20 条兼容签名 + 多层去混淆 + 混淆熵 + 有界 lexer/表达式 AST/函数作用域污点分析（多跳赋值·数组·动态 callable·eval/命令/include sink）→ 0–100；证据仅合成分类元数据，绝不复制源码字节（由 FIM 触发，纯标准库/确定性）
│   ├── detect          # Agent 本地内置检测（不受租户规则覆盖）
│   └── scorer          # 风险评分
├── response/           # 本地响应执行器
│   ├── firewall        # ✅ iptables / nftables 抽象
│   ├── hostaction      # M4.377a本地执行器完成；M4.378a状态机/心跳wire完成，生产协调器仍未接
│   ├── quarantine      # 规划：锚定根的加密文件隔离（未接线）
│   ├── process         # 规划：pidfd身份绑定的进程终止（未接线）
│   └── perm            # 规划：权限/属主修复（未实现）
└── selfguard/          # 自我保护：watchdog、防卸载、审计本地日志
```

**采集→检测→响应 流水线（Agent 内）**
```
Collector ──Event──▶ ring buffer ──▶ detect(ruleengine+scorer)
                                          │
                          ┌───────────────┼───────────────┐
                          ▼               ▼               ▼
                    上报 transport    本地即时响应       写审计日志
                    (含离线缓冲)      (高分自动处置)
```

**关键实现选择**
- systemd `Type=notify` + `WatchdogSec=30` 通过 Unix datagram 上报 READY/WATCHDOG。M4.50a 起状态仅允许两个固定字面量，socket 地址、dial/write/close error/panic/短写均合成；READY/Watchdog 只写固定失败类别，Watchdog 后续节拍继续，未配置 NOTIFY_SOCKET 为安全 no-op，取消正常结束。现有 systemd capability/Restart/WatchdogSec 未改。
- 结构化日志使用 slog JSON + lumberjack 轮转。M4.49a 起目录与精确日志文件在启动时探测可写，失败只暴露固定类别；文件/控制台 fan-out 逐 sink 隔离 error/panic/短写，任一健康即完成记录，文件端运行时故障不再阻断备用控制台，全部失败也不回显底层路径或正文。
- 配置热更新 Watcher 运行在 supervisor 之外。M4.48a 起 fsnotify 初始化/Add/通道关闭、Load、onChange 与日志均为局部不可信边界：错误/panic 合成且不回显路径/解析正文，通道关闭直接退出而非零值忙循环，入口对活跃期任何退出按 30 秒固定退避重建；context 取消正常结束。当前回调仍只记录“采集器下次重启应用”，未授权实时 FIM或运行时重装配。
- Collector Supervisor 每模块独立 goroutine + 指数退避重启。M4.47a 起 Module `Name/Run` 及诊断 Handler 都是局部不可信边界：名称只安全读取一次并规范为最多 64 字节 ASCII，Run error/panic 统一为固定失败类别，日志自身 panic 也不阻断下一轮重启；context 取消仍按正常停机处理。
- 统一事件消费者运行在 collector supervisor 之外。M4.46a 起 sink/Correlator/Responder panic 按单事件/单分支隔离，派生回调类型固定；本地响应只接精确 `recommend=block_ip` 且最多 16 并发，饱和不阻塞持久上报。关机顺序锁定为“消费者初排空→等待在途响应→同步排空迟到 response 审计→Shipper 最终冲刷/关闭”，避免防火墙动作已发生但审计证据永久丢失。
- 自动响应的 Manager/TTL sweep 运行在 collector supervisor 之外。M4.45a 起 Firewall `Name/List/Block/Unblock` 与审计 emit 全部局部恢复 panic、合成 error，后端正文不进入日志/事件/ACK；Block 失败释放预留供重试，显式与 TTL Unblock 失败则保留 active/TTL 租约，只有后端成功才提交状态删除，避免“规则仍在但事实已丢”的孤儿封禁。
- 文件监控优先 **fanotify**（支持挂载点级、可拿到 PID/属主，性能优于逐目录 inotify）；不可用时降级 inotify + 定时全量 rehash。
- 进程监控优先 **eBPF**（`sched_process_exec` tracepoint，拿到完整 argv/父进程/属主，无轮询丢失）；不可用时降级 `/proc` 差分轮询。
- 网络：`AF_NETLINK`(INET_DIAG) 直接读 socket 表，避免 fork `ss`。
- 日志尾随：自研轮询 tailer（记录 inode+offset，处理 logrotate、截断、重建）。M4.51a 起单行默认限 256 KiB、硬上限 1 MiB，超限整行丢弃后继续；parser/emitter panic 仅影响当前行。每次 drain 保存固定 64 字节尾部指纹，可识别 `copytruncate` 在轮询间截断后快速长过旧 offset 的窗口；新文件必须完成 open/stat/seek 后才原子替换旧句柄，轮转短暂缺失不使采集器失明。该机制仍为普通日志轮询，不属于实时 FIM。
- Agent mTLS Transport 在 M4.52a 收紧响应事实边界：batch 仅当 200 JSON 的 `acked_seq` 不低于本批最大 seq、`accepted` 位于 `[0,batch_size]` 才向 Shipper 报成功，否则整批保留并重投；enroll/batch/heartbeat 响应统一执行 1 MiB 硬上限、单 JSON 文档与无越界尾部校验。网络/TLS/文件/Center 正文错误均合成为固定类别；客户端证书激活前独立验证本地密钥匹配、配置 CA 链、ClientAuth EKU、当前有效期及 RFC4122 v4 UUID CN。Enrollment JSON 的展示性 agent_id/fingerprint/not_after 不作为额外拒绝依据，Agent 侧身份真相只取已验签证书 CN；M4.105a 起 Center 还必须用证书原始 DER 指纹查询当前 Agent/Server 授权，CA 签发本身不再等同于未吊销。
- CMS core checksum 生成工具在 M4.53a 与运行时共享 scope、文件/清单大小和路径打开语义：只接受绝对发行根，目录项/文件数分别限 80,000/20,000，单文件 32 MiB、最终格式化 JSON 8 MiB；根目录身份在完成前复核。输出使用同目录临时文件完整落盘后 hard-link `O_EXCL` 等价提交，避免失败半写与覆盖不可变版本事实。生成器仍不下载、不执行、不替代厂商签名/哈希验证，发行包来源可信度仍由隔离构建供应链负责。
- 周期 FIM 在 M4.54a 锁定基线事实链：配置持久 bbolt 后，open/load/坏记录/panic 失败关闭并由 Supervisor 退避重试，禁止回退空内存基线后把当前磁盘状态误授权为可信。基线最多 200,000 文件，扫描最多访问 400,000 项；任何根/子项遍历、stat、hash 或预算不完整均整次失败并保留上一完整快照。冷启动先完整持久化再提交摘要；周期变更逐项按“emit 到统一持久事件管线→Store Save/Delete→内存提交”，后两步失败允许至少一次重复告警但不允许未送达事实被基线吞没。依赖 error/panic 均固定分类，不回显路径/正文。
- M4.55a 将 FIM 的哈希与可选 Webshell 内容读取统一到根目录 FD 锚定入口：Linux 监控根从 `/` 逐段 `openat(O_DIRECTORY|O_NOFOLLOW)`，子路径逐段拒绝符号链接，末段 `O_NONBLOCK|O_NOFOLLOW` 且 fstat 普通文件；中间目录替换不能逃逸到站点外，FIFO/设备不能卡死扫描。根路径身份在完整 walk 后复核，变化则整次拒绝。Webshell 是 best-effort 增强，read/判定 panic 只抑制关联内容事件，不抑制基础 FIM 事实。
- M4.236a 在用户授权后新增默认关闭的 Linux inotify 唤醒层：目录 watch 经同一固定根逐段打开并按 FD 身份注册，内核事件绝不直接授权读文件或提交基线；500 ms 合并、5 秒最小完整扫描间隔和 65,536 watch 硬上限约束资源。溢出、watch 丢失或树结构变化会重建并再跑完整扫描，失败则继续依赖30秒周期权威扫描。详见 `docs/08-realtime-fim.md`。
- 蜜罐在 M4.56a 将“采集器只 stat”下沉到 Linux syscall 边界：配置根逐段锚定，目录只以小批 `Readdirnames` 枚举名称，文件仅 `O_PATH|O_NOFOLLOW` 后 fstat，内容不可读仍能发现且扫描前后 atime 不变；软链目录/文件均不跟随。持久基线坏文档或依赖错误/panic 不再重建信任；变更事件全部送达后才原子保存并更新内存。唯一写路径 Deploy 仍须显式 opt-in，且持久基线先验证；目录逐段 `openat(O_NOFOLLOW)`，文件 `O_EXCL|O_NOFOLLOW` 创建并 fsync，不覆盖、不删除、不跨出根。
- M4.57a 进一步固定蜜罐 JSON 基线父目录身份：store 生命周期持有从 `/` 逐段 `openat(O_DIRECTORY|O_NOFOLLOW)` 获得的目录 FD，Load/临时创建/清理/`renameat`/目录 fsync 均只相对该 FD；配置路径在每次读写前后重新安全打开并以 `os.SameFile` 校验。父目录 rename 或替换时拒绝继续读写，避免状态被重定向或写入已脱离配置路径的旧目录；最终 baseline 名若被换成软链，原子 rename 只替换目录项，不跟随或修改链外目标。

---

## 5. Center 内部架构

```
security-center
├── cmd/
│   ├── ingest          # 事件接入服务（gRPC+REST，mTLS）
│   ├── api             # 管理 API（Gin，JWT/RBAC）
│   └── worker          # 分析 worker（可水平扩容）
├── internal/
│   ├── pipeline        # Redis Stream 生产/消费、消费组、重试、死信
│   ├── analysis/
│   │   ├── scan        # 事件处理 + 租户 event-v1 增量规则热求值（只增不减）
│   │   ├── correlate   # 跨事件/跨主机关联（时间窗+实体图）
│   │   ├── scoring     # 主机/事件风险评分模型
│   │   ├── chain       # 攻击链重建（滑动窗口关联器 → Timeline）✅（含跨事件关联，见 §6.1）
│   │   ├── threatintel # AbuseIPDB/Spamhaus/OTX 富化 + 本地缓存
│   │   ├── ai          # LLM 分析（代码研判）✅（M3.2a，provider 抽象 + 脱敏）
│   │   └── report      # AI 安全报告：聚合(纯)→叙述(AI/回退)→渲染(双语 HTML/MD)✅（M3.3a，见 §6.2）
│   ├── responder       # 生成响应决策 → 搭心跳下发封禁指令 Agent ✅（M2.6，analysis/scan/responder.go）
│   ├── alerting        # 多通道告警、去重、抑制、升级（telegram/webhook/email + 每通道实体级固定哈希滑动窗口✅）
│   ├── store           # 仓储层（PostgreSQL/GORM + 原生 SQL 热点）
│   ├── auth            # 认证、RBAC、租户上下文
│   └── model           # 领域模型 + DTO
└── pkg/                # 复用库：证书、DSL、日志、指标
```

### 5.1 事件流水线
```
Ingest ──▶ Redis Stream (events:raw) ──▶ Worker 消费组
                                              │
   ┌──────────────────────────────────────────┤
   ▼                ▼                ▼          ▼
 规则求值        威胁情报富化      关联/去重    风险评分
   │                                            │
   └────────────▶ 落库(PostgreSQL) ─────────────┘
                        │
                        ├─▶ 命中高危 → responder → 指令下发
                        └─▶ 命中告警 → alerting → 多通道
```
- **削峰**：Ingest 只做鉴权+基本校验+入队，永不阻塞采集端。
- **背压与保留**：Producer 不在写入热路径裁剪，也不用降采样伪造已接受完成；Redis 容量/写入失败使 ingest 返回 503，Agent 在本地持久队列保留整批重投。M4.99a 起只有 Worker 能在单个原子操作证明所有现存消费组的 ACK/PEL 安全水位，并叠加默认 24h retention 后有界裁剪已确认历史；quarantine 仍不裁剪。运维须对 Redis 磁盘、内存、backlog 与 quarantine 独立监控。
- **持久幂等**：Worker 在同一 PostgreSQL 事务内先认领 `(agent_id,seq)`，插入原始事件后把 `event_id` 回填到 `event_ingest_keys`；重投复用既有 ID。actionable finding 同理经 `finding_ingest_keys(event_id)` 原子认领。若首次处理在 event 与 finding 之间失败，重投会补齐 finding；若 finding 已存在，则不重复告警、攻击链更新或响应动作。Redis 的进程内/TTL 游标仅作流量优化，不承担业务事实。站点归属属于 best-effort 辅助元数据：M4.36a 起 SiteStore 的清册读取/写入 panic/error 均局部合成；M4.143a 起 Agent/Center 共同限制每次替换清册最多 128 条/2 MiB，任一坏项整批零 Upsert，SQL 以 CASE/fields_ok/LIMIT 129 隔离坏历史行，Store 成功值验证失败时保留旧 resolver 并下次重试。上述失败绝不阻断原始事实或令已提交 inventory 事件重投。
- **PostgreSQL 连接边界**：M4.110a 起 storage、migrate、API、ingest、Worker 与两个带外工具只经共享入口建池。入口在任何 pgx client/Ping 前限制 `DATABASE_URL` 为最多 2 KiB、单一 TCP host、显式端口/用户/口令/数据库，拒绝 keyword/service/passfile、Unix socket、多 host、fragment、未知 query、`PG*` 连接环境与 `pool_*`。默认只接受 `sslmode=verify-full` 并固定 TLS≥1.2/主机名校验；受控同机或 Compose core 网络使用 `sslmode=disable` 时还必须显式 `POSTGRES_ALLOW_PLAINTEXT=1`。连接超时与 Max/Min/Idle/Lifetime/Health 使用固定预算，初始化 parser/factory/Ping/Close 的 error/panic 只映射合成类别，DSN、密码和底层正文不得进入启动日志。Compose 的 opt-in 只是诚实声明明文边界，不提供链路加密；跨主机部署须把 CA 纳入系统信任并使用 verify-full。
- **管理 API 运行期诊断边界**：M4.111a 起所有 API Store/service 普通失败只记录固定 operation 类别，诊断 helper 的类型签名不接受 error 或请求动态字段，因此 PostgreSQL Detail、SQL 参数、DSN 与第三方正文不会被交给 slog，恶意 `Error()` 也不会被调用。slog Handler panic 在局部恢复，HTTP 仍返回既有通用 500；受控 NotFound/Conflict 映射保持 404/409。本边界不覆盖 Store 调用自身 panic、SQL deadline 或数据库权限。
- **管理 API 运行期调用边界**：M4.112a 起 24 个 Store/service/JWT 签发调用均由具体调用点的泛型边界包围；panic 不再上浮到 `net/http` 服务器恢复、不会记录 recovered value/堆栈或中断连接，而是清空成功值并走 M4.111a 固定类别 JSON 500。自定义 error 的 `Is/Unwrap` panic 同样被隔离。局部边界不承诺回滚 panic 前已提交的依赖副作用，也不覆盖任意 Handler 代码 panic。
- **管理 API HTTP 传输与停机边界**：M4.116a 起 API 固定 5s header、15s 请求读取、90s 响应写入、120s keep-alive 空闲与 32 KiB header 预算；Handler 的正文 byte cap 与连接到达时间分别受限。SIGINT/SIGTERM 统一进入 10s `Shutdown`，超时后强制 Close；监听/停机失败只保留固定诊断，Store defer 会在最终进程退出前执行。该边界不等于 Handler/数据库事务总 deadline，强制关闭仍可能形成提交完成不明。
- **公开登录完成边界**：M4.144a 起登录在准入、账户查询与 Argon2 前严格读取唯一 4 KiB JSON 对象，拒绝非法 UTF-8、null、未知/重复字段与尾随文档；组织 ID 冻结为规范 UUID。账户 username 在 PostgreSQL 物化前经 `octet_length + CASE + fields_ok` 限为 4 KiB，Storage/API 再验证用户/组织 UUID、精确组织绑定、角色词表和 username 成本后才允许 KDF/JWT。JWT issuer/TTL/token 均有可表示预算，成功 JSON 完整编码进 8 KiB 缓冲后才提交 200。username 大小写仍以数据库 `lower()`/collation 为准；本边界不是 JWT 撤销、会话管理或跨副本防爆破。
- **带外账户写入完成边界**：M4.145a 起 `adminctl` 只从 `ADMIN_PASSWORD` 接收口令，命令行明文口令、未知参数、坏 UTF-8 与超过 4 KiB 的未来登录信封均失败关闭；依赖失败只返回合成类别且日志不记录 username/password。`UserWriter` 在事务前冻结规范 org、username、PHC 和 role，返回 ID 验证为规范 UUID 后才提交；inactive 账户默认不更新，只有显式 `--reactivate` 才可恢复。该边界不约束 owner 直接 SQL，也不提供 schema CHECK、JWT 撤销或跨 collation username 规范键。
- **远程账户生命周期与授权撤销边界**：M4.262a 起只有JWT owner可读取同组织无凭据账户目录并纯创建新用户，重复用户名不会覆盖口令、角色或复活账户。M4.263a 起JWT携带数据库用户授权版本；所有受保护请求在RBAC前回查当前组织、角色、active、未删除和版本，改密、角色/状态或删除会立即使旧令牌401。owner的角色/启停更新必须携带版本CAS，在同一组织事务锁内重新证明actor并保护最后一个active owner，变化与固定审计原子提交；API仍无跨用户密码、删除或授权版本写权。该应用锁不约束direct SQL，滚动部署也必须先迁移再排空全部旧API副本，不能让新旧认证中间件长期混跑。
- **临时口令与首次改密隔离边界**：M4.264a 起owner可为同组织其它账号设置一次性临时密码，重置不改变角色或active状态且明文/摘要不回显、不记录。Web创建和重置账号均设置`must_change_password`；临时密码登录只能获得最多15分钟、purpose隔离且仅可调用本人改密端点的JWT，所有普通资源在RBAC前拒绝该会话。完成改密会原子更换摘要、清除flag并递增授权版本，随后必须重新登录。上线顺序仍是先迁移、再排空旧API副本，混跑不构成隔离保证。
- **账号软删除与历史身份保留边界**：M4.265a 起owner可用版本CAS软删除同组织其它账号；自删除和最后一个active owner删除失败关闭，停用、`deleted_at`、授权版本与固定审计共享事务，旧JWT立即撤销。用户行不会物理删除，Finding负责人、评论作者、通知接收者和审计继续保留稳定UUID；同名新账号只能获得新UUID，不继承旧身份或历史。
- **账号分阶段恢复边界**：M4.266a 起owner可通过单独的已删除身份目录选择原UUID，并以版本CAS和新临时密码恢复。恢复事务清除`deleted_at`但固定保持inactive、设置首次改密并写`user.restored`；用户名已被新UUID占用时失败，绝不合并身份。只有后续独立启用事务才能恢复登录，因此旧凭据、旧JWT和误恢复不会同时获得权限。
- **账号级全部会话撤销边界**：M4.267a 起当前用户可在重新验证口令后撤销本人全部既有JWT，owner可用目标版本CAS撤销同组织其它未删除账号的全部JWT。应用只获`session_generation`列级写权，数据库触发器据此把`auth_version`恰好增加一次；口令、角色、启停、删除与首次改密事实保持不变，变化和固定`user.sessions_revoked`审计共享事务。旧JWT随后在既有每请求版本复核中统一401；这是账号级全部退出，不是设备会话表、单设备撤销、refresh token或MFA。
- **本人口令证明资源边界**：M4.268a 起本人改密与本人撤销全部会话在严格请求、完整会话验证之后先竞争共享2槽Argon2准入，再消费独立于公开登录的进程级burst 4、每秒补1的持续token。槽满不消耗token；token获准后无论身份结果、依赖失败、panic、取消或成功都不退款。耗尽固定返回429/`Retry-After: 1`且不读取账户或执行KDF。该边界只限制单个API副本的持续密码证明成本，不建立来源/账户锁定、跨副本协调、登录历史、设备会话或MFA。
- **TOTP MFA 与恢复码边界**：M4.269a 起已启用MFA账户只有在口令验证后再原子消费TOTP counter或恢复码摘要才能签发JWT；缺因子固定428，错误/重放因子统一401。TOTP secret使用独立`MFA_MASTER_KEY`派生的AES-256-GCM密钥加密，并以组织/用户UUID作associated data；8个恢复码只保存域分离HMAC且每个单次消费。设置与停用都经过本人安全操作预算，启用/停用经数据库触发器推进授权版本并使旧JWT失效。该能力不等于WebAuthn、设备会话、登录历史、refresh token、可信设备或主密钥在线轮换。
- **组织 AI 设置持久边界**：M4.245a 起admin/owner可管理组织级Provider、模型、端点和写入式API key；密钥只以`AI_SETTINGS_MASTER_KEY`派生的AES-256-GCM、组织UUID AAD密文保存，管理响应只返回`has_api_key`。数据库已有记录时它是Worker唯一来源，显式关闭不得被环境变量重新打开。M4.298a起无密钥写入在SQL前固定为非nil空`bytea`密文/nonce对，避免pgx把nil切片编码成NULL导致首次禁用保存或显式清除失败；两列NOT NULL与同步空/非空CHECK保持不变。M4.324a起管理投影还返回`version`：环境兼容源固定v0，持久记录从v1单调推进；省略`api_key`仍保留当前密文，`clear_api_key=true`仍明确清除。该设置不提供主密钥在线轮换、费用配额、跨组织共享或第三方模型可用性保证。
- **本人成功登录历史边界**：M4.270a 起口令及可选第二因子成功后，Center只有在按当前授权版本推进本人登录generation、写入100槽环形事实后才返回token。本人full session可按字符串generation读取最近记录；历史只含固定验证方式、完整/临时改密会话和数据库时间。当前双层代理无法证明真实客户端来源，故IP、XFF/X-Real-IP、UA、Host、URI、username、token、MFA code及失败尝试一律不持久化。该事实表示凭据已签发并记账，不证明HTTP已送达，也不是设备会话或单设备撤销。
- **服务端访问会话边界**：M4.271a 起JWT携带UUID sid，每个受保护请求在账号授权版本之外还要证明16槽`user_sessions`中的同一会话未撤销、未过期且purpose一致。登录会话与成功历史原子提交，本人可列出并逐项撤销；账本不含IP、UA、代理头或设备自由文本。该能力只覆盖短期access JWT的选择性撤销，不包含refresh token、Cookie、CSRF、设备指纹或长期登录。
- **浏览器Refresh Family边界**：M4.272a 起full session可把长期凭据放在HttpOnly、SameSite=Strict Cookie中，access JWT只驻Web内存。refresh token以sid/generation/MAC自证来源，数据库仅存域分离摘要；行锁轮换与30秒同后继重放收敛响应丢失，窗口外有效旧generation复用撤销整个sid。refresh/logout还要求精确公开Origin、保留端口的Host和session-bound CSRF；明文Cookie仅限显式loopback开发模式。该边界不识别设备/IP/UA，也不承诺抵抗同源XSS。
- **Refresh主密钥轮换边界**：M4.279a 起API可同时识别一个active和一个previous主密钥，新family只由active签发；旧family的token MAC一旦匹配某个钥槽，其存储摘要、确定性后继和CSRF证明继续绑定该槽，使切钥期间30秒同后继重放仍逐字节稳定。轮换必须先在全部副本部署双钥识别，再交换active/previous，旧钥从最后签发时刻保留完整30天后才能退役。该边界保持`sr1`与现有数据库摘要结构，不提供即时密钥撤销、任意长度keyring或WebAuthn。
- **本人恢复码剩余计数边界**：M4.280a 起full-session本人资料只通过数据库数组cardinality得到`0..8`的未用恢复码数量；应用不读取摘要正文，Owner目录、审计、登录历史和会话清单也不传播该值。MFA关闭必须为0，启用后0只表示备用码耗尽且TOTP仍可使用。该只读快照不改变凭据、授权版本、会话或审计，也不提供恢复码回读或托管。
- **保留当前SID的其它会话撤销边界**：M4.281a 起full-session本人可在服务端重新证明当前org/user/sid后，以单条原子SQL撤销其它最多15个会话；当前sid硬排除且不推进账号授权版本或代次。`revoked_at`同时终止对应access与refresh authority，零目标/完成未知可安全重试；Web重读清单而不退出当前浏览器。该动作不接收目标列表，不建立设备、IP、UA、指纹、位置或可信会话身份。
- **Owner MFA恢复边界**：M4.273a 起owner可对同组织其它未删除账号执行带`auth_version` CAS的MFA恢复。Store在组织事务锁中重新证明actor、锁定目标并要求MFA当前已启用；成功只清除TOTP密文/nonce、重放counter与恢复码摘要，保持口令、角色、active与首次改密状态不变，并与固定`user.mfa_reset`审计原子提交。目录只暴露固定`mfa_enabled`策略位；自操作被拒绝，当前owner仍必须走本人验密与第二因子流程。该能力不是MFA托管、恢复码回读、邮件找回或绕过本人证明。
- **adminctl MFA灾难恢复边界**：M4.274a 起唯一active Owner遗失全部第二因子时，可由admin数据库身份通过双显式命令门执行带外恢复。运行身份只获固定`SECURITY DEFINER`函数EXECUTE，函数内部按组织锁和Owner行锁证明资格，清除MFA材料、推进授权版本并写固定审计；它不读取或改变口令、角色、active、deleted与首次改密。任意原本未启用MFA的账号不会被当作成功，只有同目标、同当前版本的既有灾备审计可令完成未知重跑收敛。
- **当前会话显示名称边界**：M4.275a 起full session本人可为JWT当前sid设置最多64个UTF-8字节的显示备注；Store只更新同组织、同用户、未撤销、未过期的当前会话，API不接受其它sid。新登录覆盖16槽时名称固定清空，避免旧备注迁移到新身份。该值不来自IP、UA、转发头或指纹，不是可信设备、来源证明或风险信号。
- **TOTP二维码本地呈现边界**：M4.276a 起Web只在二次验证固定Base32与`otpauth://totp`契约后，用随前端构建发布的SVG renderer在浏览器本地生成二维码。含secret的URI不发送给远程服务，也不进入二维码节点属性、日志、遥测或动态HTML；既有手工密钥与显式TOTP链接继续作为无扫描回退。该表现层能力不新增Center、数据库或MFA信任事实，也不等于WebAuthn、设备身份或秘密托管。
- **待确认TOTP设置取消边界**：M4.277a起前端取消必须等待full-session本人API把数据库中尚未启用的TOTP ciphertext/nonce同时清除，不再只清除浏览器响应状态。该操作不推进授权版本、不改口令/角色/账户状态/counter/恢复码；无pending重试幂等，已启用MFA或并发账户变更固定冲突。确认与取消依赖同一用户行的数据库条件重检保证仅一方提交；传输完成未知时只保守清本地secret并提示重新开始可覆盖旧pending。
- **待确认TOTP设置有效期边界**：M4.283a起PostgreSQL在Begin同一UPDATE写入十分钟`mfa_pending_expires_at`，Confirm只在数据库时钟证明deadline仍为未来且密文/nonce仍匹配时启用MFA；应用时钟和页面倒计时均不构成授权事实。读取侧在SQL中隐藏过期pending密文，迁移前未知年龄的pending直接清除；重新开始会原子覆盖旧密钥和deadline。没有后台sweep时过期密文可能仍静态留库，但绝不能再进入解密或确认路径。
- **过期pending TOTP物理清扫边界**：M4.284a起Worker启动后以固定一分钟节拍调用无参数受限数据库函数；函数借部分索引按deadline与UUID稳定锁定最多256行，重检仍未启用且仍是同一过期deadline后才同时清除ciphertext、nonce和deadline。多副本可用`SKIP LOCKED`分担，但清扫只是秘密生命周期维护，不参与确认授权；失败时过期secret仍不可确认。Worker只获函数EXECUTE，不获得用户表或MFA秘密列通用权限。
- **MFA主密钥身份启动边界**：M4.285a起API把`MFA_MASTER_KEY`域分离为仅用于一致性比较的32字节身份，并在HTTP监听前通过数据库受限函数原子绑定或验证。legacy库若已有MFA材料，首次绑定还要先由当前密钥认证一条现存TOTP AEAD密文；任一副本身份不匹配、证明失败、结果畸形或数据库不可达都固定拒绝启动。数据库身份不是密钥、不能解密，但仍不进入日志/API/审计；该边界不等于在线轮换、恢复码重哈希、旧钥安全退役或WebAuthn。
- **MFA主密钥双钥状态边界**：M4.292a起数据库为每份TOTP密文和非空恢复摘要集合保存域分离的稳定密钥身份，并以单例`active/next/previous`状态机授权prepare、activate与previous退役。API最多装配两把规范且不同的主密钥；读取只按行身份精确选择，所有新秘密/摘要写入在与切换相同的advisory事务锁域核对当前active。prepare期间旧单钥副本可继续服务但不能取消next；activate后其新写固定失败。previous必须同时证明旧TOTP依赖为零且旧非空恢复摘要依赖为零才可原子清除。恢复码HMAC不可逆，旧集合只能等待消费至零、本人重生成或停用；M4.292a尚不自动重封装旧TOTP，不等于完整无人值守轮换或WebAuthn。
- **旧TOTP密文有界换封与进度边界**：M4.293a起只有持有新active与旧previous两把钥的API副本可在显式`MFA_TOTP_REWRAP_ENABLED=1`后运行换封；Worker永不持钥。每拍最多64条，逐条以旧钥和原org/user AAD认证，再用新随机nonce及同一AAD换封；0045受限函数与切换共享advisory锁，只在数据库精确处于`active=new,previous=old,next=NULL`时，以org/user/旧cipher/旧nonce/旧identity完整CAS提交，且只改变cipher、nonce和身份。管理设置页只返回当前组织的旧TOTP与旧非空恢复码集合计数，不暴露身份、用户或虚假全局百分比。恢复HMAC仍不可逆且不自动变换；必须在全部API副本先具备双钥、完成activate并再次滚动确认后才能开启自动换封。
- **MFA旧主密钥全局退役就绪边界**：M4.294a起带外admin capability可通过无参数受限函数读取全局`single_key|prepared|active_previous`阶段和previous TOTP/非空恢复摘要集合聚合数量；只有active_previous且两项均为0才表示可进入清除previous配置的下一运维步骤。函数与切换/换封共享advisory锁，异常或未标记依赖返回无效状态；Storage/CLI对阶段、非负计数和非active阶段零计数二次验证。输出不含key identity、组织、用户、密文或摘要；API/Worker/PUBLIC无EXECUTE，admin无users/keyring直接SELECT。该检查本身不删除previous、不修改配置、不替代全副本滚动确认，也不把数据库就绪冒充密钥托管或生产变更授权。
- **PostgreSQL权威TOTP验证时刻边界**：M4.286a起所有实时TOTP验证码都在密码学验证前从PostgreSQL读取并冻结一次`statement_timestamp()`，不再信任各API副本的进程时钟；共享的重放counter因此只由共享时钟域计算。时刻读取异常或畸形成功值在secret解密与状态写前固定失败，恢复码证明不查询时钟；counter唯一消费仍由既有条件UPDATE负责。本边界不把secret或验证码交给数据库，也不提供NTP、漂移告警、主密钥轮换或WebAuthn。
- **访问会话登录证明边界**：M4.287a起会话槽在创建时原子保存`password|password_totp|password_recovery`，本人会话清单把该建立事实与可立即撤销的sid放在同一行展示。迁移前行只能是`unknown`，不得从独立登录历史推断；该值不进入JWT/refresh token，不采集来源，也不代表设备身份、当前可信度或自动风控结论。
- **Refresh轮换权威时刻边界**：M4.288a起既有family的轮换先在事务中锁定sid，再以后一条PostgreSQL语句冻结授权时刻；family到期、30秒previous重放、复用撤销、access expiry、JWT issued-at与Cookie寿命共享该事实。首次登录初始family/JWT时刻后由M4.290a闭合；JWT验证时钟仍不在本边界，也不把数据库提交到HTTP响应冒充跨系统原子完成。
- **管理员引导与登录会话数据库完成边界**：M4.289a起adminctl只能经固定搜索路径、固定参数的受限函数读取冲突目标并完成账户引导，不再持有用户表通用读写能力；登录账户查询和access/refresh会话提交必须以真实API LOGIN角色在PostgreSQL上验证。数据库时间按语义相等比较，初始JWT NumericDate按整秒冻结，避免合法PG微秒往返或JWT秒精度造成已提交会话被误判失败。
- **首次登录权威签发时刻边界**：M4.290a起full与password-change初始access只向Store提交有界TTL，不提交API绝对时刻；Store先以用户generation UPDATE取得行锁，再在同事务下一条语句读取PostgreSQL时刻并整秒冻结，统一计算access expiry、full会话的refresh family expiry、`last_login_at`、会话与登录历史。API只在事务提交后用`IssueSessionUntil`或purpose隔离签发入口生成JWT，Cookie使用同一数据库结果。失败可能留下未交付的有界会话，故仍不等于数据库/HTTP exactly-once；JWT verifier时钟、NTP、MFA主密钥轮换与WebAuthn继续独立。
- **受保护请求JWT权威验证时刻边界**：M4.291a起生产`SessionMiddleware`先在零数据库调用下限制4 KiB、固定HS256签名、issuer、主体、purpose以及必填UTC整秒`iat/nbf/exp`的静态关系与Issuer TTL，再把已验签时态随身份交给既有Session Store。Store只用原有一次SQL的同一个`statement_timestamp()`同时证明`nbf<=authority`、`exp>authority`、账户授权事实和服务端会话未过期；故快慢API副本都不能提前拒绝或越过JWT自身expiry放行。纯`Middleware`继续使用本机时钟完整验证；数据库error/panic固定503且不回退本机时间。本边界不要求`user_sessions.expires_at=token.exp`，refresh后的旧access仍只活到自身exp；不新增迁移、时钟缓存、NTP、签名密钥轮换、MFA主密钥轮换、WebAuthn或跨数据库/HTTP exactly-once。
- **JWT签名密钥滚动轮换边界**：M4.295a起`JWT_SECRET`为active，`JWT_PREVIOUS_SECRET`为最多一把previous；两者须至少32字节且互异，previous单独存在、弱钥或重复配置均启动失败。新JWT只由active签发并携带域分离HMAC产生的稳定公开`kid`，有`kid`输入只能由精确槽验签；历史无`kid`令牌只在最多两钥中有界验证。滚动必须先让全副本prepare=`old/new`，再activate=`new/old`，从最后一个old-active副本停止签发起等待完整配置JWT TTL后才移除previous。该轮换保持M4.291a的PostgreSQL权威时态与会话撤销语义，不提供密钥泄漏即时撤销、自动轮换、任意长度keyring或密钥托管。
- **Refresh主密钥数据库身份与退役边界**：M4.296a起API从每把Refresh主密钥域分离出不可用于token签名、摘要或CSRF的稳定身份，并在监听前把`active/previous`配置交给PostgreSQL `active/next/previous`状态机预检。新family事务只接受数据库当前active；既有family一生沿用原钥身份，legacy NULL行只有原始token先通过MAC且其摘要命中当前/前驱槽时才能原子补绑。全局只读退役状态以PostgreSQL时钟只计数未撤销、未过期的previous与unknown family，任一非零都拒绝finalize；不自动改环境配置，不返回身份、sid、用户或摘要。
- **本人恢复码重生成边界**：M4.278a起full session本人必须同时证明当前口令和实时6位TOTP，才能在单事务中消费counter、整组替换8枚恢复码摘要、推进会话代次并写固定审计；恢复码自身绝不具备生成新恢复码的权限。同counter并发只有一个赢家，旧恢复码与旧access/refresh会话同时失效。明文新码只在no-store响应出现一次；响应完成未知时不可从数据库摘要回读，只能以TOTP重新登录并再次生成。
- **管理 API selector 输入边界**：M4.146a 起 Findings、Vulnerabilities、Agents、Chains、Recordings、Commands 的 UUID query selector，以及 Server/Chain/Recording/Report 的详情、raw、replay path ID，均在调用 Store 前冻结为标准小写 UUID。畸形 selector 固定400且不触达依赖；合法未知或跨租户 UUID 仍按原有空页/404收敛，避免形成存在性预言机。该边界不代替 Store 直接调用校验、JWT claim 验证或 RLS。
- **手工报告请求正文边界**：M4.147a 起 `POST /api/v1/reports` 只把零字节正文视为省略；非空正文必须在任何生成准入和副作用前完整证明为 ≤8 KiB、有效 UTF-8、唯一非 null JSON 对象、六个已知且不重复的 string 字段并到达 EOF。坏正文固定 400且不消耗报告槽/令牌，也不触发窗口查询、AI 或落库；query 优先于 body 的既有参数合并语义保持不变。
- **录像列表文本 selector 边界**：M4.148a 起 `GET /api/v1/recordings` 的空 `trace_key/session_kind` 仍表示无筛选；非空 trace key 保持原大小写与 Unicode，但必须为至多 1 KiB 的有效 UTF-8且无 NUL/CR/LF，session kind 只接受四个精确枚举。坏值在 Store 前固定 400且不回显，未知类别不得通过写侧归一化变成 `other`。该边界不改变参数化 SQL、录像回放成功值或仍需确认的 Agent 特权采集/摄取协议。
- **JWT 输入与身份 Claims 边界**：M4.149a 起外部 Bearer token 在解析前限 4 KiB；HS256/issuer/exp 通过后仍须验证 uid/org 为规范小写 UUID、role 为四态词表且 sub==uid，失败统一401且不把 parser/claims 正文带出认证层。只有 context 完全无 Claims 的 dev-open 模式才回落默认组织；签名空 org 不得重新解释成默认租户。该边界不提供撤销、账户状态实时回查、aud/jti 或刷新会话。
- **Authorization 单值边界**：M4.151a 起 JWT 模式的认证中间件在 Bearer/JWT 解析前要求 Authorization 恰好一个 header value；缺失或重复（包括相同值重复）统一401且后继 Handler 不执行，避免代理、审计层和应用采用不同 first/last-value 语义。单字段逗号拼接仍作为非法 token 拒绝；若外部代理已先丢弃重复值，应用无法恢复原始多重性，边缘代理策略仍须独立对齐。
- **管理列表 query 基数边界**：M4.152a 起九个管理列表端点对各自声明的 limit/offset/before/server_id/agent_id/fixed/kind/trace_key/session_kind 执行显式 singleton 清单校验；同键重复在字段解析与 Store 前固定400。severity/status/action 等数组筛选继续允许重复键和逗号 any-of，未知 query 继续忽略；`/servers` 仍不声明也不消费 server_id。该边界不限制 offset 数值，也不等于 keyset/快照分页。
- **公开登录媒体类型边界**：M4.153a 起无需 Authorization 的登录入口在读取正文与消耗 Argon2 准入/速率预算前要求恰好一个 `Content-Type: application/json`，仅允许唯一 `charset=utf-8` 参数；缺失、重复、逗号合并、simple `text/plain`/form、vendor JSON 或其它参数固定415。生产 Web 已固定发送 JSON，当前 API/双层代理不发跨源放行头，因此浏览器跨源调用必须预检且不能获准；这只减少 drive-by simple POST 的可达性，不等于完整 CORS/CSRF、DNS rebinding、Host/Origin allowlist 或直接 HTTP 防爆破。
- **Security Rules JSON 解释一致性边界**：M4.154a 起规则 POST/PUT 在 Store、版本检查与启用容量事务前完整读取至多 16 KiB 的有效 UTF-8 JSON；显式栈扫描每个对象的解码后键，顶层、conditions、data_equals 以及数组内对象均拒绝重复键，再进入既有强类型/未知字段/EOF 校验。错误固定400且不回显键值，避免代理、审计与 Go last-key-wins 对 enabled/version/conditions 得出不同持久语义；本边界不改变 M4.139a 的 PostgreSQL 原子准入。
- **特权命令 JSON 重复键边界**：M4.155a 起 `POST /api/v1/commands` 在规范 Agent/IP、保留地址判定、Store 与审计前复用无递归对象键扫描；同一对象内解码后相同的 agent_id/action/ip/ttl_sec/reason（含转义同名）固定400，禁止代理/审计与 Go last-key-wins 对防火墙动作方向、目标或租约产生歧义。既有 4 KiB、UTF-8、null/未知字段、幂等去重及 ACK/Agent 执行语义保持不变。
- **告警策略 JSON 启停解释边界**：M4.156a 起 `PUT /api/v1/alert-channels/{kind}` 在 Store 前完整读取至多4 KiB的有效 UTF-8 单对象信封，并复用无递归键扫描拒绝同值、异值及转义同名重复键；`enabled` 必须显式给出非 null boolean，省略或 null 不再静默变成 false 并关闭通道。名称/严重度规范、租户绑定、M4.141a 成功值与 Worker 投递语义保持不变。
- **特权命令 JSON 媒体类型边界**：M4.157a 起 `POST /api/v1/commands` 在读取正文、规范防火墙动作、Store 与审计前要求最终到达 Go 的 Content-Type 恰好一个且为 `application/json`，仅兼容唯一 `charset=utf-8` 参数；缺失、重复、逗号合并、text/plain、form、vendor JSON 或其它参数/字符集固定415。该规则与公开登录共用解析器，但不改变外层 JWT/RBAC，也不冒充 CORS/CSRF 防护。
- **告警策略 JSON 媒体类型边界**：M4.158a 起 `PUT /api/v1/alert-channels/{kind}` 在读取正文和 Store 前复用同一唯一 `application/json` 规则；非法 kind 继续先于媒体类型返回400，合法 kind 的缺失、重复、逗号合并、simple/form/vendor JSON 或其它参数/字符集固定415。M4.156a 的 enabled presence、信封预算与 Worker 投递语义保持不变。
- **Security Rules JSON 媒体类型边界**：M4.159a 起规则 POST/PUT 在读取正文、版本与启用容量事务前复用唯一 `application/json` 规则；PUT 继续先验证 path UUID，非法 ID 优先400，合法 ID/POST 的缺失、重复、逗号合并、simple/form/vendor JSON 或其它参数/字符集固定415。M4.154a 严格信封、M4.139a 跨副本启用容量与 Worker 缓存语义保持不变。
- **手工报告可选正文媒体类型边界**：M4.160a 起报告 POST 继续允许真正零字节且未声明 Content-Type 的 query/default 调用；非空正文必须唯一声明 `application/json`，仅兼容唯一 `charset=utf-8`。显式坏类型在正文前415，缺失类型须在既有8 KiB有界读取确认存在字节后415；正确类型的坏 JSON 仍400，二者都先于生成准入、AI、渲染和落库。
- **管理 JSON 写请求内容编码边界**：M4.161a 起公开登录、特权命令、告警策略、Security Rules 与手工报告都把 `Content-Encoding` 视为不受支持的表示层；该 header 必须完全缺失，空值、identity、压缩算法、逗号合并或重复行均在正文与业务依赖前固定415。路径 UUID、告警 kind、报告 singleton query 与 Content-Type 的既有错误顺序保持不变；报告零正文兼容不允许携带编码声明。
- **Findings 稳定复合游标**：M4.162a 起告警列表以 `(created_at DESC,id DESC)` 为全序；满页响应的 `next_before/next_before_id` 必须成对回传，数据库以时间更早或同时间下 UUID 更小继续读取，从而不再跳过同一时间戳中落在下一页的告警。Storage/API 对页内顺序和重复 ID 二次验证；旧时间单游标仅为兼容保留，Web 遇缺失 UUID 游标会停止继续翻页而不退回弱语义。
- **命令审计稳定复合游标**：M4.163a 起命令历史同样以 `(created_at DESC,id DESC)` 形成不可变全序；新控制台只使用成对时间/UUID游标并以“加载更多”累积记录，过滤或刷新会同时清空列表与双游标。旧 offset API 保留给滚动升级客户端，但不得与游标组合；Storage/API 会整页拒绝乱序或重复成功值。该读面加固不得改变命令写入、心跳搭载、Agent 执行或 ACK 完成语义。
- **报告元数据稳定复合游标**：M4.164a 起报告列表按 `(created_at DESC,id DESC)` 形成不可变全序；Storage、Generator 与 API 逐层拒绝乱序或重复成功页，满页才成对发出时间/UUID游标。Web 清空双游标后刷新并以“加载更多”累积，半游标失败关闭。旧 offset 仅作兼容且仍有并发漂移；该读面改造不影响报告生成、cadence lease、正文或持久化完成语义。
- **Findings 列表成功值边界**：M4.132a 起 `GET /api/v1/findings` 的动态 TEXT/JSONB 在 PostgreSQL 物化前按 `octet_length` 文本成本执行 CASE + valid-bit 隔离；Storage/API 再验证 UUID、枚举、数值、时间、UTF-8、实体与 2 MiB 整页预算，完整分页 JSON 经 16 MiB 缓冲编码成功后才提交 200。任一坏行整页固定失败，不截断、不跳行。本边界只保护列表读取，刻意不收紧 Finding 写入，避免把新的永久错误留在 Redis PEL。
- **Finding 人工处置边界**：M4.246a 起列表同时返回1..2^53-1内、可被浏览器精确往返的 `version`。analyst 及以上更新状态时须携带 `expected_version`；PostgreSQL 行锁与版本条件防止并发覆盖，冲突返回409。实际状态变化、版本递增与 append-only 审计记录在同一事务提交，审计失败即整体回滚；同状态响应丢失重试只返回当前版本，不重复审计。API capability 只有 Finding 的 `status/version/updated_at` 列级 UPDATE、审计 INSERT 与对应 sequence USAGE，不能修改检测正文或改写审计历史。M4.247a 又为已认证viewer开放单Finding的固定状态历史投影：只返回from/to状态与版本、时间、持久actor ID和当前用户名，按字符串BIGINT游标分页；通用detail、IP及其它action不出API，无JWT开发模式不挂载。M4.248a 再以完全独立的 `assignee_version` 为同组织负责人分配提供CAS：viewer可见当前负责人，analyst以上只能从同组织active用户目录选择或取消分配；真实变化与`finding.assignee_changed`审计同事务提交，相同目标重试幂等，分派不会篡改状态版本或状态历史链。
- **Finding 协作评论边界**：M4.249a 起评论落入独立`finding_comments`追加表，不复用状态/负责人版本，也不把自由文本混进通用审计detail。viewer可按字符串BIGINT identity读取同组织时间线，analyst以上只能追加4KiB有界正文；调用方UUID经组织唯一约束提供响应丢失幂等，同UUID表达不同事实固定冲突。API没有评论UPDATE/DELETE权限或路由，无JWT开发模式不挂载含操作者身份的协作面。
- **Finding 批量处置边界**：M4.250a 起批量状态更新不是客户端循环单条PATCH，而是最多100条、单目标状态的数据库原子事务。每条携带独立CAS version，Store以稳定UUID顺序锁行，任何目标/版本/审计失败整批回滚；真实状态变化仍各自产生不可变审计，已达目标状态的重放不重复写入。批量写仅挂analyst以上JWT路由。
- **Finding 批量负责人边界**：M4.251a 起列表携带当前负责人最小投影与独立assignment version；批量分派/解除也不是循环单条PATCH，而是最多100条、固定UUID锁序的单事务CAS。任何目标、版本、负责人资格或审计失败整批回滚；真实变化逐条沿用`finding.assignee_changed`，同目标重放无额外版本或审计。账户密码、邮箱、MFA等字段不进入Finding读面。
- **Finding 负责人历史读边界**：M4.252a 起已认证viewer可读取`finding.assignee_changed`固定投影；API只返回稳定用户UUID、当前显示名/active、独立版本链、操作者与时间，不开放通用审计detail/IP。BIGINT审计ID以字符串keyset分页，SQL物化前限界并由Store/API复验完整链，前端失败时不接受部分历史。
- **Finding 负责人工作视图边界**：M4.253a 起Finding列表可按负责人UUID、未分配或“我”过滤；“我”只由已验证JWT uid派生，无Claims开发模式不能制造当前用户。筛选谓词保持在同组织、同一复合游标查询中，viewer可形成个人队列，analyst以上可复用有界候选目录查看指定负责人；本条不建立通知、工单或SLA状态机。
- **Dashboard 个人队列边界**：M4.254a 起概览以独立失败域读取最多8条当前用户未终结Finding，不把近期窗口称为总量或未读；个人请求失败不得拖垮全局KPI。`/findings?assignee=me`及其它单值筛选可由URL恢复并随浏览器历史切换，筛选变化统一丢弃旧选择与游标。本条没有通知持久化、推送或工单生命周期。
- **Finding 首屏详情焦点边界**：M4.255a 起Dashboard告警预览是可聚焦路由链接，`finding`只在当前筛选已加载页内恢复详情；严格UUID、状态约束和缺失目标提示防止静默打开错误事实。该焦点不是任意历史Finding的永久资源地址，不允许自动无界翻页，也没有新增详情API、通知或未读状态。
- **Finding 稳定详情读取边界**：M4.256a 起Center以`GET /api/v1/findings/{id}`按调用方组织和Finding UUID精确返回与列表同构的有界投影；Web `/findings/:id`可独立刷新，旧首屏焦点缺页时仅做一次同端点回退。核心Finding与状态历史、负责人、负责人历史、评论不是同一数据库快照，各子资源失败只降级自己的面板；该地址不等于不可删除归档，也不建立通知/未读或工单模型。
- **Dashboard 未分配队列边界**：M4.257a 起概览复用既有负责人筛选，以独立失败域读取最多8条`assignee=unassigned`且未终结的近期Finding；团队漏接窗口与个人队列、总览Promise彼此隔离。列表只表达近期预览并直达稳定详情，不能冒充总量、未读、SLA、通知中心或工单生命周期。
- **Finding 详情返回来源边界**：M4.258a 起Dashboard三类告警只以`return_to=dashboard`闭集标记来源，详情关闭使用命名路由返回概览；没有标记时返回保留筛选的Finding列表。任意URL、路径、重复或未知来源在读取Finding前失败，禁止开放重定向或依赖不可恢复的浏览器历史猜测。
- **Finding 工作量精确统计边界**：M4.259a 起JWT Dashboard通过独立`GET /api/v1/findings/workload`读取当前用户与未分配的未终结Finding精确总数。两值在同一PostgreSQL语句快照内计算，用户身份只能来自已验证claims；8条列表仍是独立近期预览，统计失败不得用页长冒充总量。本边界不是跨请求快照，也不建立通知、未读、工单或SLA模型。
- **本人未读通知有界前台轮询边界**：M4.360a 起Web外壳只复用JWT作用域的`GET /api/v1/notifications/unread-count`：页面可见时挂载立即读取，此后最多每60秒读取一次；隐藏时停止，重新可见时立即刷新并恢复周期，同一调度器最多一个请求在途。失败保留最后可信值，尚无成功值时保持未知；Store重置代次使旧账号迟到响应失效，退出与卸载清理定时器、监听器和快照。轮询只取count，不读取列表/正文、不标记已读、不改变Center/schema/API契约，也不构成实时能力；SSE、WebSocket、Service Worker、浏览器通知、声音、邮件和push均不在本边界内。
- **已保存 AI 配置点状连接测试边界**：M4.361a 起只有admin/owner完整会话可`POST /api/v1/settings/ai/test`，严格请求仅含正数`expected_version`；测试必须命中数据库中已保存、启用且同版本的配置，环境fallback、停用、缺密钥或脏表单均不能测试。Service从一次冻结快照解密并以固定提示、随机nonce、16-token和15秒预算构造独立Provider，调用只能经过`ai.CompleteProvider`；只接受128字节内精确nonce，模型正文、身份、Endpoint、Model、密钥、HTTP/SDK error和panic值均不出响应或日志。Provider成功后复读并逐字段比较完整设置，变化固定409。单API进程全局最多4个、同组织单飞且每次尝试冷却60秒；这是best-effort防滥用，不跨副本或重启持久，响应丢失重试可能二次计费。成功只证明该保存版本在该时刻完成一次最小调用，不证明持续健康、模型质量、隐私、费用、Worker采用、报告/事件路径或exactly-once；测试不自动运行、不生成管理活动历史，也不改变schema。
- **本人通知稳定水位全部已读边界**：M4.362a 起viewer以上完整JWT会话可`PUT /api/v1/notifications/read-through`，严格正文只接受本人当前收件箱中已观察到的规范十进制`through_id`。Store先用调用方组织与uid证明水位归属，再只更新本人`id<=through_id AND read_at IS NULL`，已有`read_at`不改写；跨组织、他人和缺失水位统一404。通知INSERT与read-through共用按收件人的事务级advisory lock，且身份序列只在写锁内分配，从而消除PostgreSQL序列分配早于提交造成的低ID迟到误读风险。Web冻结首屏最高ID，响应丢失只用同一水位重试；成功后重读通知页与精确未读数，不乐观清零，水位之后的新通知保持未读。本边界不新增schema/ACL、通用审计、实时推送、邮件或通知偏好。
- **当前负责人状态变化通知边界**：M4.363a 起单条与批量Finding状态真实变化可向锁内观察到的当前负责人追加固定`status_changed`通知，但仅限负责人非空且操作者不是本人；目标状态no-op、未分配与本人操作不通知。状态、版本、固定`finding.status_changed`审计和通知同事务，通知以审计identity作为唯一来源，任何失败整笔回滚。批量按规范UUID排序去重收件人锁后才写状态，继续服从M4.362a稳定水位线性化。0080只扩展通知kind约束，API/Web仍仅开放固定kind、Finding UUID与时间；状态值、actor、标题、证据、评论、审计详情和HTML均不进入收件箱。本边界不建立评论通知、旧负责人撤销通知、偏好、retention、SSE/WebSocket、邮件/push或outbox。
- **当前负责人评论通知边界**：M4.364a 起首次提交评论在Finding`FOR SHARE`锁下冻结当前负责人，仅当非空且不同于作者时追加`comment_added`。不可变评论identity直接作为唯一`source_comment_id`，评论和通知同事务；失败回滚评论，并发同request_id和之后的精确重放均不得重复或按新负责人重新决策。来源约束按kind强制audit/comment恰好一个，API只获得新来源列INSERT而不能读取或改写。收件箱继续只暴露固定kind、Finding UUID与时间，评论/请求/来源identity、作者、正文、标题、状态、证据和HTML不可达。本边界不通知前任/其他评论者/Owner/Admin，不建立mentions/watchers、偏好、retention、实时推送、邮件/push、附件、编辑删除、摘要或outbox。
- **本人通知偏好线性化边界**：M4.365a 起完整JWT用户可通过`GET/PUT /api/v1/notifications/preferences`管理本人未来的`status_changed`与`comment_added`，无行默认均开启；`assigned`固定true且写请求不接受该字段。偏好以版本CAS收敛同目标响应丢失重放，旧版本不同目标固定409；Owner没有跨用户代改入口。偏好写与通知生成复用同一收件人事务锁，因此先提交的偏好决定后续事实是否建通知，而已经提交的通知永久保留。关闭不删除/标读/改写历史，重启不补发静音期事实；状态审计、状态/评论业务事实仍正常原子提交。API角色仅获偏好表精确列级SELECT/INSERT/UPDATE，无DELETE。本边界不建立retention、mentions/watchers、前任通知、实时推送、邮件/push、批量摘要或outbox。
- **告警通道连接测试凭据隔离与完成未知边界**：M4.366a/M4.370a/M4.371a 起admin/owner只能把固定kind、规范request_id与已保存策略版本排入`alert_channel_tests`；测试请求、测试表与测试响应不接收或回显Telegram/Webhook/Email凭据。Worker先原子认领并提交`running`，再按组织、通道和冻结版本读取租户密文或旧环境兼容源，脱离生产Finding/dedup发送固定短消息；成功、未配置/精确版本不可读、认领前策略过期与完成未知分别收敛为`succeeded|unavailable|stale|unknown`。任何claimed请求都不自动重发，崩溃过期只改unknown；双Worker借`SKIP LOCKED`只有一方发送，响应丢失精确重放返回原请求。API只有测试列SELECT/INSERT，Worker看不到actor且只有测试状态时间UPDATE。本边界不等于自动重试/确认、通用outbox或未授权新通道。
- **生产告警投递历史最小证据边界**：M4.367a/M4.371a 起Worker在生产Finding通过策略与去重准入后、调用Telegram/Webhook/Email sender前尽力写`running`，明确成功才写`accepted`；sender error、panic、timeout或完成不明统一写`unknown`。尝试ID由Finding与kind确定性派生，历史开始/完成写的error或panic只产生固定诊断，不阻断健康sender、不改变dedup提交且不触发Redis重投。viewer以上`GET /api/v1/alert-deliveries`只按组织返回Finding、kind、固定状态和时间；标题/正文、dedup、地址、凭据、Provider响应和error从不落表或出API。超过两分钟仍running只在读面显示unknown且不自动重发；存储故障可能留下缺口。本边界不是送达确认、失败重试、outbox、实时推送或未授权新通道。
- **告警投递历史保留与容量边界**：M4.368a 起Worker每分钟通过固定`SECURITY DEFINER`函数清理一次，保留最近90天并把每组织历史收敛到最新100,000行；每拍最多删除1,000行，多副本用`FOR UPDATE SKIP LOCKED`协作。Worker仍无表级`DELETE`，API/PUBLIC不能执行函数；过期选择只依赖无秘密身份与时间，`running`同样按年龄/容量回收，不推断外发结果。Store error/panic、负数或超量成功值只产生固定诊断并等待下一拍，不影响sender、dedup、Finding持久化或Redis ACK。容量上限是后台稳态收敛值，瞬时写入可暂时越过；本边界不新增送达确认、重试、outbox、导出、法律保全或按租户自定义保留策略。
- **告警投递接受证据与显式人工重试边界**：M4.369a/M4.371a/M4.372a 起生产终态`accepted`只表示Telegram/Webhook上游接口或SMTP服务器明确接受请求，不表示下游送达、值班人员已读或处置。API每页固定返回机器可读契约`accepted_evidence=upstream_acceptance`、`delivery_receipt=unsupported`、`unknown_retry=manual_confirmation_only`；两分钟陈旧`running`继续诚实投影为`unknown`。M4.372a只为首次发送前已持久化且仍在七日窗口内的AES-256-GCM密文开放人工新尝试：full-session admin/owner必须提交独立request UUID并明确确认重复风险，API只写无正文排队元数据和固定审计，Worker用独立`ALERT_OUTBOX_MASTER_KEY`解密后一次领取、一次调用当前租户通道。任何error、panic、timeout或完成不明都不会自动领取、回收或再次发送；陈旧materializing/running只收敛为unavailable/unknown。accepted成功立即清除密文，过期密文由每拍最多1,000行的受限函数清理。本边界不声称exactly-once、送达或已读，不提供正文读取、自动重试、回执Webhook、飞书或主密钥在线轮换。
- **租户告警凭据只写不读边界**：M4.370a/M4.371a 起JWT full-session的admin/owner可在告警设置页原子替换Telegram的token+chat ID、签名Webhook的HTTPS URL+HMAC secret，或Email的SMTP server/username/password/from/recipients完整组。Email强制STARTTLS且收件人最多50个。响应只返回`environment|database|disabled`、是否已保存和共享策略版本；不返回原文、密文、nonce、地址或环境可用性。API以独立32字节`ALERT_CREDENTIALS_MASTER_KEY`执行AES-256-GCM，组织UUID与通道kind共同作为AAD；Worker按真实Agent组织在每次发送时读取当前版本，连接测试只读取已认领请求冻结的精确版本。旧组织无控制台记录或`credentials_managed=false`继续兼容环境变量；明确清除后进入disabled且禁止回退。凭据更新与策略共用CAS版本并只复用无秘密`alert_policy.updated`审计事实。本边界不提供凭据回读、部分PATCH、HTTP Webhook、无STARTTLS SMTP、主密钥在线轮换、自动重试、送达回执或其它新通道。
- **攻击链读取成功值边界**：M4.133a 起链头与时间线的动态 TEXT/JSONB 在 PostgreSQL 物化前按文本成本执行 CASE + valid-bit 隔离；时间线查询以 `LIMIT 4097` 证明 4,096 步硬上限，Store/API 再验证规范身份/IP、枚举、时间、严格递增 seq、实体与 2 MiB 累计预算，并在 16 MiB 缓冲完整编码后才提交 200。两次查询允许观察并发 append 的不同快照，故不伪造 EventCount 与 Timeline 精确相等；超限历史链固定失败并需带外修复。
- **漏洞列表读取成功值边界**：M4.134a 起漏洞的动态 TEXT 与 detail JSONB 在 PostgreSQL 物化前按 `octet_length + CASE + valid-bit` 隔离；detail 只接受有界 `summary` 与 `aliases`，并按 `jsonb::text` 而非压缩磁盘尺寸计费。Storage/API 再验证规范 UUID、枚举、时间、UTF-8、detail 类型与 4 MiB 整页成本，深拷贝后在 32 MiB 缓冲完整编码才提交 200。任一坏行整页固定失败；本边界刻意不收紧 Worker 的 Replace 写入，避免制造普通永久 Handler error 与无限 PEL。
- **录像读取成功值边界**：M4.135a 起 session/actor/trace/storage-ref 与 timeline JSONB 在 PostgreSQL 物化前按 `octet_length + CASE + jsonb_typeof + valid-bit` 隔离；timeline 必须是至多 10,000 项的数组，并以 `jsonb::text` 64 MiB 预算阻止压缩大值进入 Go。Storage/API 再验证规范 UUID/IP、精确枚举、时间顺序、4 KiB detail、EventCount 一致性及列表/详情累计成本，深拷贝后分别在 16/64 MiB 缓冲完整编码才提交 200。异常整页或整条固定失败；它只加固 Center 既有回放读面，不开启 Agent 特权采集或摄取协议。
- **资产读取成功值边界**：M4.136a 起 Servers 列表/详情与 Agents 列表的 hostname/version/OS/panel 等无 CHECK TEXT 在 PostgreSQL 物化前按 `octet_length + CASE + valid-bit` 隔离；Storage/API 再验证规范 UUID/IP、状态、时间、UTF-8 控制字符与当前 1:1 schema 的 AgentCount，列表动态成本限 256 KiB。替代 Store 结果会深拷贝时间指针，完整响应先在 2 MiB 缓冲编码成功才提交 200；任一坏行整页或整条固定失败。本边界不改变 Agent 入册、心跳、自愈和离线扫描写路径。
- **命令历史读取成功值边界**：M4.137a 起 `GET /api/v1/commands` 的 reason/detail 在 PostgreSQL 物化前按 `octet_length + CASE + valid-bit` 隔离；Storage/API 再验证规范 UUID/IP、block/unblock 动作、四态状态、INT TTL 与时间顺序，列表仍限 50/200 且动态成本最多 1 MiB。替代 Reader 结果会深拷贝时间指针，完整分页 JSON 先在 8 MiB 缓冲编码成功才提交 200；任一坏行整页固定失败。本边界不改变命令入队、心跳下发、ACK 或自动响应完成语义。
- **租户规则管理读取成功值边界**：M4.138a 起管理端 event-v1 规则使用 50/200 offset 分页，停用历史不再与 Worker 的 1,024 条启用上限混淆；Worker SQL 只取 1,025 条作为超限探针。name/category/conditions 在 PostgreSQL 物化前经 `octet_length + CASE + valid-bit` 隔离，conditions 必须为不超过 16 KiB 的 object 并严格拒绝未知字段。Storage/API 双验并深拷贝集合，list/create/update 完整编码进 16 MiB buffer 后才提交 2xx；坏行整页失败，不截断启用规则或删除管理历史。
- **租户启用规则跨副本准入**：M4.139a 起创建启用规则与 disabled→enabled 更新必须在同一 PostgreSQL 事务内，以组织 UUID 和专用非零 seed 派生 advisory transaction lock，再用第 1,024 条 `EXISTS` 探针占用容量。跨 API 副本并发争抢最后名额时至多一笔提交；enabled→enabled 编辑不因历史超限失去修复能力，停用/创建停用规则也不占用容量。容量满固定返回 409，不能用进程内计数或先查后写冒充原子准入。
- **持久化威胁情报读取边界**：M4.140a 起 `threat_intel` 的 categories/sources/country 在 PostgreSQL 物化前经 CASE + valid-bit 隔离：类别最多 64 项且单项 64 B，sources 必须为至多 32 项、逻辑 JSON 文本不超过 4 KiB 的 object，country 最多 2 B。Storage/API 再验证规范查询 IP、0–100 分数、排序唯一小写 token、来源分数、大写国家码与时间并深拷贝；完整单条 JSON 在 64 KiB 缓冲编码后才提交 200。该读链与 M4.32a analysis/Worker 成功值清洗互补，不改变 Provider、写穿、缓存或 finding 语义。
- **告警策略管理成功值边界**：M4.141a/M4.371a 起控制台只接受每组织唯一的 telegram/webhook/email 三条固定策略，列表 SQL 用第 4 条作为超量探针且不预先过滤未知 kind；name/kind 在 pgx 前经 CASE + valid-bit 限制为 320/8 B。Storage/API 再验证规范 UUID、1–80 rune 无控制字符名称、kind/severity 词表与时间顺序，upsert 结果还须精确绑定已冻结输入；list/upsert 完整 JSON 在 64 KiB 缓冲后才提交 200。`config` 永不进入 SELECT/RETURNING/DTO，本边界不改变 Worker 的 M4.33a fail-open 投递策略或环境凭据。
- **特权命令写完成边界**：M4.142a 起 `POST /api/v1/commands` 只接受 4 KiB 内单一完整、有效 UTF-8且无未知字段的 JSON；Agent UUID 与 IP 在 Store 前规范化，reason/TTL 必须同时满足 Agent 文本与 PostgreSQL INT 表示域。Store 非空 ID 只有规范小写 UUID 才能进入审计/响应；queued/duplicate JSON 在 4 KiB 缓冲完整编码后提交，审计 logger panic 不得改变已经入队或去重的事实。本边界不改变自动 responder、心跳投递、Agent 防火墙复核或 ACK/PEL 语义。
- **Nginx 双层代理传输边界**：M4.118a 起默认 Web 入口与可选 TLS edge 均固定 5s header、15s body、32 KiB body、60s 客户端写入及 65s keep-alive 空闲间隔，并在代理位置启用请求缓冲、5s connect 与 15s upstream send。API 90s WriteTimeout、内层 95s read、外层 100s read 形成严格次序，合法报告不会再被旧 60s 内层值先截断；超 32 KiB 正文进入 Go 前返回 413。这些值是相邻 I/O 的 inactivity timeout，不是 Handler 总墙钟期限，宿主 L4/CDN 仍须独立对齐。
- **TLS edge 与 Agent CA 密钥域**：M4.119a 起 Agent 身份 CA 仅位于 ingest 可写的 `deploy/certs`；公网 edge 证书只位于 `deploy/edge-certs`，并以两个精确 Compose file secret 挂载到 Nginx `/run/secrets`。edge 不再获得 CA 目录，ingest 也不引用 edge secret，公网反代失陷不能再借共享挂载直接取得 Agent 签发根。standalone Compose file secret 不是加密 secret manager；宿主管理员、edge 自身私钥读取和已有部署旧副本清理仍是运维信任边界。
- **PostgreSQL 客户端运行期限**：M4.117a 起 `New/NewWithPool` 在构造点统一安装窄 deadline adapter。每个非事务池操作固定 45s并覆盖 Acquire 等待、QueryRow Scan 与 rows 完整迭代；事务从 Begin 起共享单一 45s，全部 SQL 和 Commit 不得逐条刷新。Rollback 使用脱离已取消事务的独立 5s cleanup context，内部事务接口不暴露 `Conn/CopyFrom/SendBatch` 等旁路。调用方更早期限优先；Commit 超时仍属完成不明，不能自动重试或送入永久错误队列。
- **PostgreSQL 服务权限与凭据轮换边界**：M4.113a 起 bootstrap owner 只存在于 PostgreSQL 与一次性 `dbroles`，不再注入 migrate/ingest/api/worker/三个工具；M4.115a 起七个无后缀角色固定为 NOLOGIN capability，继续持有原对象 owner/ACL，每个职责由 `-a/-b` 两个无继承 LOGIN 槽认证并在登录后自动 `SET ROLE` 到唯一 capability。PUBLIC 失去数据库 CONNECT/TEMP 与 public schema CREATE，migrator capability 是唯一应用对象 owner；运行 capability 按现有 SQL 精确取得表动作，worker 只获两个 identity sequence，槽位没有表/schema 直授权限。active 与可选 previous 最多形成两槽重叠；旧槽仍有 `session_user` 时清 previous 必须失败，脚本不自动终止连接。首次从无后缀 LOGIN 升级也只准备槽位，旧连接归零后才允许显式 finalize。这里是进程横向能力与滚动认证隔离，不是即时会话撤销或 PostgreSQL RLS，表内租户隔离仍由查询的 `org_id` 谓词承担。
- **PostgreSQL 服务端等待边界**：M4.114a 起同一 `dbroles` 为 ingest/api/worker/admin/replay/retire 固定每语句 30s、每次锁等待 5s、事务内空闲 30s；migrator 为 240s/30s/60s，仍小于命令 5 分钟总预算。M4.115a 将三项设置复制到两个 LOGIN 槽，因为 PostgreSQL `SET ROLE` 不会重新装载目标 capability 的 role-specific GUC。迁移串行化改用每 100ms 一拍、最多 30s 的 `pg_try_advisory_lock`，避免阻塞式 session lock 在 `lock_timeout` 响应竞态中完成不明；明确 false 才安全重试，加锁 error/panic/丢响应或解锁 false/error/panic/丢响应都销毁专用会话。服务端参数分别约束一条 statement、一次 lock acquire 与事务内无命令时段，不是总事务/网络/连接池 deadline，也不是任意 SQL 失陷后的不可关闭沙箱。
- **Redis 信封与消费完成边界**：M4.92a 起 Producer 在首次 `XADD` 前整批冻结 1–1,024 条、规范 v4 Agent UUID、唯一非零 seq、8 MiB 总编码与共享 Event 预算，信封 `ts` 取 Center 接收时钟而非 Agent 观察时间。Consumer 不信任队列成功值：每条重新限制规范身份、单个完整 UTF-8 JSON、8 MiB、深度 20、Event 预算和 RFC3339Nano 时间；畸形记录只写固定类别并 ACK 丢弃，正文不进日志。Worker 的 `ResolveAgent` 只读取 enroll/heartbeat 已建立映射，Redis 内容不得创建默认租户资产。M4.93a 起 Consumer 并发最多 64、单次最多 1,024 条，名称/阻塞/空闲阈值均有界；`XREADGROUP/XAUTOCLAIM` 返回的 stream、数量、Stream ID 与 next-start 须二次验证，PEL 游标推进至 `0-0` 再回绕。成功 Handler 的 ACK 脱离取消但只有 5 秒完成窗口；失败仍保留 PEL。M4.94a 起新组从 `0-0` 消费 Worker 启动前 backlog，Producer 不再携带 `MAXLEN/MINID` 裁剪，Redis 使用 `noeviction`，容量失败回到 Agent 持久重投边界。M4.95a 起共享建连入口在 `NewClient/Ping` 前限制 2 KiB URL、TCP scheme/host/port/DB、查询白名单、连接池/重试/超时，并强制 `rediss://` 校验证书；`redis://` 仅能由部署者显式允许。初始化与关闭失败只保留合成类别。M4.96a 起活跃 Handler 每 `MinIdle/3` 原子核对 PEL owner 并刷新 idle；owner 丢失或续租异常立即取消 Handler并废弃迟到结果，ACK 也须原子确认仍由当前 consumer 持有。M4.97a 起格式合法但尚未建档的 Agent 先保持 pending 等 heartbeat 自愈；只有超过默认 15 分钟宽限期且至少投递 2 次，才在单个 Lua 操作内核对 owner/delivery、读取原信封、写入不裁剪的 `events:quarantine` 并 ACK 原 PEL。M4.98a 起 XADD 使用固定 `agent_id/event/ts/sig_v/kid/mac` 六字段，独立 HMAC-SHA256 active key以长度前缀覆盖 domain/version/stream/kid/Agent/精确 JSON/时间；Consumer 在 JSON 解析、查库与 Handler 前用最多 active+previous 两把 key常量时间验签，缺失、未知、篡改或额外字段固定诊断并 owner-aware ACK。Quarantine 完整保留签名字段。M4.99a 起 Worker 后台 Lua 原子枚举全部现存消费组，每组以 `min(last-delivered-id, earliest-pending-id)` 计算候选，叠加默认 24h 时间 floor 后执行有批量上限的 Redis 7 `XTRIM MINID ~`；最早 PEL 只用 `XPENDING ... - + 1` 读取一条，Stream ID 按字符串比较，多 Worker 用短 TTL lease 节流，任一异常整拍零裁剪。M4.100a 起另一个后台 Lua 只枚举当前 managed group，先完整验证最多 4,096 个 consumer，再单拍删除最多 256 个非当前实例、idle 达阈值且 `pending=0` 的陈旧元数据；优雅退出也用原子 XPENDING 零记录证明后才自删。有 pending 的旧 owner 始终保留给 XAUTOCLAIM，清理路径绝不 DESTROY/SETID/重建组。M4.103a 起生产 Server 不再使用进程内 SeqTracker：`Producer.AcceptBatch` 在单个 Lua 线性化点读取按 stream 摘要+Agent UUID命名的持久 cursor，只 XADD `seq>high` 的已签名信封，最后 SET 新 high；序号全程使用规范十进制字符串比较，成功返回的 high/accepted/Stream ID 再由 Go 有界验证。M4.105a 起任何生产 batch 在读取正文/触碰 Redis 前还须以证书 CN + DER 指纹匹配 PostgreSQL 当前未吊销 Agent/Server；未知身份固定 503 留在 Agent 本地，生产 Redis 不允许缺授权库启动。普通数据库/Handler 错误不走隔离；远超 Worker 时钟的信封时间拒绝，防止伪造未来时间无限绕过宽限期。吊销前已接受的 backlog 刻意继续按原租户处理。M4.106a 起现存 quarantine 只能由一次性带外工具逐条回放：Redis I/O 前用当前 Agent UUID+证书 DER 指纹重做 M4.105a 授权，运维必须显式确认旧 12 字段未保存原 TLS 指纹；原 HMAC/Event/来源元数据严格复验后以 active key重签，并由 quarantine+raw+摘要 marker 三键 Lua 幂等写回，原证据永不删除。该工具不自动扫描，也不把当前授权伪称为旧来源证书绑定。M4.107a 起 Agent、HTTP、Producer/Lua cursor、Consumer 与 Storage 统一把事件序号限定为 `1..9223372036854775807`，与 PostgreSQL `BIGINT` 幂等键一致；直接写入 Redis 的合法签名越界记录也在 Handler/数据库前按 poison 处置。M4.108a 起永久退役 Agent 的 cursor 只能由一次性工具逐个回收：Redis I/O 前要求 Agent 自身 revoked tombstone、规范证书指纹精确匹配，并要求永久退役与 ingest 已静默两个显式确认；单键 Lua 只删除规范 cursor，坏值保留，父 Server 状态不替代 Agent 自身证明，`ProvisionAgent` 也不得复活 revoked 行。Redis 7 内部 AOF 加载仍借关闭的 default 用户复核事务权限，因此部署让 default 保持 off、无密码且外部不可认证，同时保留内部重放命令/key能力，避免 Lua 传播的 MULTI/EXEC 在恢复时被 NOPERM 跳过。M4.109a 起 AOF 固定 `appendfsync always` 且 rewrite 期间不跳过 fsync，Redis 在向客户端返回写成功前完成持久同步；尾部截断固定拒绝启动，禁止自动丢弃最后不完整命令后带残缺事实上线。Quarantine 不裁剪，容量须监控。新组只保证看到当前保留头部，删除/重建消费组是破坏性操作。这仍是至少一次：标准 Agent 单在途批次的跨 ingest 副本重放被持久 cursor 收敛，但两个独立批次逆序、Lua 运行时错误无回滚、HMAC 有效信封重放、网络分区、进程停顿、下游提交结果不明、宿主/存储虚假兑现 fsync 与 Redis→PostgreSQL 跨系统提交仍可形成重复或完成不明；Handler 必须幂等，不声称 exactly-once。
- **Agent 永久吊销控制面**：M4.299a 起只有full-session Owner可按`lifecycle_version` CAS永久吊销同组织Agent；Storage在同事务重证当前Owner、父Server同组织谱系，并把Agent墓碑、`revoked_at`、版本推进和固定审计原子提交。精确完成未知重放必须由同一actor/target/result-version审计证明，其他操作者或旧版本固定冲突。吊销只阻断后续batch、heartbeat和命令授权，刻意保留Agent UUID、父Server绑定、证书指纹、历史命令、事件与证据；吊销前已接受backlog继续处理。Redis cursor/raw/quarantine/marker、Server状态、CA/CRL和证书文件均不自动变化，cursor退休仍只能另行执行M4.108a的`retirecursorctl`并完成独立静默证明。
- **单 Agent 详情读取边界**：M4.300a 起`GET /api/v1/agents/{id}`复用资产列表的有界投影与成功值验证，并同时证明当前组织、未软删除父Server和Agent→Server谱系；未知、跨租户或不可用父级统一404，响应不暴露证书指纹或凭据。Web身份档案把Agent事实与按`agent_id`过滤的命令历史放在独立失败域中，父Server可导航，Owner永久吊销仍沿用M4.299a的精确UUID确认与版本CAS。该只读面不提供替换、重新注册、升级、回滚、卸载、批量动作、Server生命周期或Redis/证书清理能力。
- **Sites 管理只读边界**：M4.301a 起`GET /api/v1/sites`与`GET /api/v1/sites/{id}`只投影`id/server_id/hostname/domain/doc_root/system_user/cms/php_version/created_at`；列表支持父Server过滤与`(created_at,id)`复合游标，offset仅作兼容。读取必须同时证明当前组织、活跃Site、活跃父Server及二者组织谱系；跨组织异常行不得以过滤隐藏，整批失败关闭，未知/跨租户/任一软删统一404。数据库API capability只获上述投影与判断所需列的SELECT，Worker内部`labels`及Site写面均不可达。Web目录统计只说明已加载窗口，详情以Server→Site→Runtime拓扑和只读边界提示展示清册，不提供编辑、重扫、删除或替换能力。
- **原始事件管理安全投影**：M4.302a 起`GET /api/v1/events`和`GET /api/v1/events/{id}?at=...`只读取迁移0051的安全屏障View；API capability不获得`events`基础表SELECT。固定投影只含十进制字符串ID、Server/Site历史血缘、类型、标准标题/严重度/评分和观测时间；任意`data.detail`、message/entities、trace key、Agent序号及组织字段均不出浏览器。列表按`(created_at,id)`倒序并支持Server/Site/类型/闭开时间窗过滤，详情必须用分区主键完整二元组定位。父资产软删不抹除已接受证据，但跨组织或断裂谱系整页/整项失败。分类正文由后续SSH/进程/网络/FIM/蜜罐各自的字段白名单读面承担，不能恢复通用JSON下载。
- **SSH事件类型证据投影**：M4.303a 起`GET /api/v1/events/{id}/ssh?at=...`只读取迁移0052的第二个安全屏障View，并继续以`(id,created_at)`完整身份和组织/资产谱系定位。成功登录联合只含规范来源IP、`password|publickey`和来源端口；爆破联合只含阈值钳制计数、窗口、触发样本`invalid_user`及固定`block_ip`建议。当前collector没有持久化parser已识别的username/outcome，管理面不得推断补齐；fail_count不冒充真实总数，建议不冒充已执行命令。基础events、`ssh_logs.raw`、auth.log、message、通用JSON、trace与Agent序号仍不可达，私有/保留IP的本地显示也不会触发外发、情报查询或封禁。
- **进程事件类型证据投影**：M4.304a 起`GET /api/v1/events/{id}/process?at=...`只读取迁移0053的独立安全屏障View，并以完整事件身份和组织/资产谱系定位。View交叉证明七条规则的rule/attack_type/title/severity/score/固定evidence、PID/PPID/UID实体、可执行路径与trace语义；API只返回进程/父进程名、PID/PPID/UID、规范绝对路径、采集时state/has_cmdline/删除标志及可选RSS，固定evidence由rule映射派生。Cmdline/argv、环境、原始Detection.Evidence、recording_v1、message、通用JSON、trace与Agent序号不进入读面；路径仅作纯文本，不读取文件。状态、RSS与PID都只代表周期轮询命中时刻，不构成实时进程清单或kill/quarantine授权。
- **网络事件类型证据投影**：M4.305a 起`GET /api/v1/events/{id}/network?at=...`只读取迁移0054的独立安全屏障View，按完整身份交叉证明五条collector规则的rule/attack_type/title/severity/score/固定evidence、端点、状态、UID及可选进程实体与trace语义。响应严格区分外联和监听：外联返回本地与远端规范端点，监听只返回绑定端点并删除原始占位远端。该读面只是30秒轮询命中时的部分清册，不是实时连接、完整socket清单、NetFlow或PCAP；不开放packet/payload、计数器、DNS/SNI、cmdline、通用JSON，也不授权情报外查、封禁、断连、kill或quarantine。
- **FIM事件类型证据投影**：M4.306a 起`GET /api/v1/events/{id}/fim?at=...`只读取迁移0055的独立安全屏障View，并继续以完整`(org_id,event_id,created_at)`定位。严格联合把首次完整扫描基线限制为`event_id/created_at/kind/file_count`，监控根`paths`不进入View；变更只返回`added|modified|deleted`、规范绝对路径、当前/旧哈希、是否跳过哈希、敏感路径标记和最后已知的size/mode/uid/gid/inode/mtime。删除元数据是删除前快照，`sensitive=true`只表示配置命中的关注路径，不等于恶意判定；空哈希也只有`hash_skipped=true`时才明确表示因大小跳过。读面不读取文件、正文或Webshell扫描结果，不开放下载、打开、恢复、隔离、删除、实时watch或任何文件处置入口；inotify仍仅是唤醒完整扫描的提示层。
- **蜜罐事件类型证据投影**：M4.307a 起`GET /api/v1/events/{id}/honeypot?at=...`只读取迁移0056的独立安全屏障View，并以完整事件身份返回六种严格联合：基线只含诱饵计数；目录不可读只含不可读目录数与沿用基线数；read/modified/deleted/intruder只含固定规则映射、诱饵类别、纯文本规范路径与对应stat时间/大小/mode/inode变化。配置`dirs`与`unreadable_dirs`路径、诱饵正文、message/evidence、通用entities/detail、trace和Agent序号均不投影。可见性退化不是攻击，read只表示显式开启后的atime变化且可能受备份/杀软/relatime影响，intruder类别仅由文件名推断；读面不开放读取、下载、恢复、隔离、删除或Deploy，采集器仍保持正文零读取，唯一写路径仍是显式opt-in且`O_EXCL`的Agent Deploy。
- **WebShell事件类型证据投影**：M4.308a 起`GET /api/v1/events/{id}/webshell?at=...`只读取迁移0057的独立安全屏障View，并按完整事件身份区分固定签名与仅混淆两种静态分类器形态。只开放`php_webshell`、规范纯文本路径、当前规则目录ID、混淆/解码层、实际扫描前导字节和匹配计数；合成evidence只作库内完整性证明。PHP正文、匹配片段、message/evidence、通用entities/detail、trace和Agent序号不投影，页面无文件操作，并明确有界前导扫描不是文件总大小、完整扫描、当前状态或执行证明。
- **WebLog事件类型证据投影**：M4.309a 起`GET /api/v1/events/{id}/weblog?at=...`只读取迁移0058的独立安全屏障View，以完整事件身份交叉证明`rce/lfi/sqli/upload/xss/scan`固定优先目录、精确producer标题/严重度/评分、实体/detail键集、trace来源IP与有序唯一`matched`。API只返回主分类、匹配分类、规范来源IP、方法、状态、响应字节和可选日志时间；URL/路径、query、referer、User-Agent、认证用户、message、原始日志、通用JSON、trace与Agent序号不可达。页面不构造请求目标、不提供跳转/重放/封禁/发送，并明确这是单条规则命中样本而非速率聚合或利用成功证明。
- **主机持久化事件类型证据投影**：M4.310a 起`GET /api/v1/events/{id}/persistence?at=...`只读取迁移0059的独立安全屏障View；`integrity`类型不是授权条件，View只纳入persist采集器九种固定标题，并按完整事件身份交叉证明`account/preload/schedule/startup`类别、rule/attack_type、严重度/评分、规范artifact路径、trace目标与精确entities/detail联合。API只返回机制身份、纯文本路径及规则独占的账户名、物理行号、八项固定合成signal或loader库计数；其它`integrity`生产者、命令/配置正文、URL、passwd/shadow原文、口令哈希、message、detail/evidence/target、通用JSON、trace与Agent序号不可达。页面无账户、文件、进程或自动处置动作，并明确该结果只是周期只读基线观察，不证明当前存在、实时执行或载荷成功。
- **SSH authorized_keys/PAM驻留事件类型证据投影**：M4.311a 起`GET /api/v1/events/{id}/ssh-residency?at=...`只读取迁移0060的独立安全屏障View；共享`integrity`类型不是授权条件，View只纳入sshkeys采集器八种精确标题，并按完整事件身份交叉证明`sshkey|pam`类别、rule/attack_type/technique、严重度/评分、文件与可选用户实体、trace及严格detail联合。authorized_keys形态只返回纯文本路径、账户及规则独占的UID、key数量、mode、规范key type与OpenSSH SHA256不可逆身份；PAM形态只返回`/etc/pam.d/<service>`、固定模块类别、service与隐藏指令的合成SHA256身份。公钥blob、注释、forced-command、PAM模块路径/参数、message、detail/evidence/target、通用JSON、trace和Agent序号不可达；页面没有密钥、账户、PAM、进程或自动处置动作，并明确十分钟级只读基线不证明密钥仍有效、登录发生或模块成功执行。
- **CMS核心发行清单事件类型证据投影**：M4.312a 起`GET /api/v1/events/{id}/cms-core?at=...`只读取迁移0061的独立安全屏障View；共享`integrity`类型不是授权条件，仅把复用`sentineledr-core-checksum-v1`契约的WordPress/EyouCMS八种精确producer规则纳入同一读面。完整事件身份还须交叉证明产品/版本/issue/rule/category/attack_type、唯一file实体、trace、`site`与对应stamped version十三项detail键，并按产品验证发行面作用域。API只返回产品、版本、问题/规则、固定schema、纯文本路径与64项`truncated`状态；预期/实际SHA-256、manifest正文/路径/文件清单、目标文件正文、message、detail/evidence、通用JSON、trace和Agent序号不可达。页面无文件操作，并明确截断表示问题清册不完整，manifest缺失不产事件且无事件不证明核心干净；CMS DB审计不复用该边界。
- **CMS数据库审计事件类型证据投影**：M4.313a 起`GET /api/v1/events/{id}/cms-db-audit?at=...`只读取迁移0062的独立安全屏障View；共享`integrity`类型不是授权条件，仅纳入账号观察/异常账号、WordPress插件观察/异常插件四种精确producer标题，并按完整事件身份验证CMS、标题/严重度/评分、账号或插件独占实体、detail和trace。API只返回`observed|unexpected`策略分类、`cms_db_account_inventory|cms_active_plugin_inventory`、纯文本站点根、`matches_expected_set`及账号/角色/启停或插件相对路径；`matches_expected_set=false`在未配置期望集合时仍可是observed，不能代替producer分类。数据库名、凭据文件/路径、审计账号/口令、Unix socket、SQL、密码/哈希、邮箱/电话/session、原始meta/options、完整期望集合、账号内部ID、message、通用JSON、trace和Agent序号不可达。页面无账号、插件或数据库动作，并明确结果只是一项新出现/变化观察，不是实时完整清册，消失项也不会生成removed事件。
- **WordPress站点结构事件类型证据投影**：M4.314a 起`GET /api/v1/events/{id}/wordpress-integrity?at=...`只读取迁移0063的独立安全屏障View；共享`integrity`类型或宽泛attack type都不是授权条件，只有WordPress采集器15种精确结构安全标题可进入。完整事件身份还须交叉证明标题/严重度/评分、固定category/rule/attack_type、唯一file实体、站点根内规范artifact、`wordpress:<artifact>` trace以及各规则独占detail形态。API只返回固定分类、规则、攻击类别、纯文本站点根/产物路径、可选版本和仅`uploads_php`允许的`location|location+content`判定基准；PHP/config/log/plugin源码字节、evidence/reason/markers、凭据标记名称和值、message、通用JSON、trace与Agent序号均不可达。页面没有文件或插件动作，并明确十分钟级预算观察不是完整/实时文件清单，`location`也不是内容命中证明；EyouCMS结构producer保持独立后续边界。
- **EyouCMS站点结构事件类型证据投影**：M4.315a 起`GET /api/v1/events/{id}/eyoucms-integrity?at=...`只读取迁移0064的独立安全屏障View；共享`integrity`类型和宽泛attack type都不是授权条件，只有EyouCMS/ThinkPHP采集器14种精确结构安全标题可进入。完整事件身份须交叉证明标题/严重度/评分、固定category/rule/attack_type、唯一file实体、站点根内规范artifact、`eyoucms:<artifact>` trace和各规则独占detail/路径作用域。API只返回固定分类、规则、攻击类别、纯文本站点根/产物路径、可选版本，以及仅debug规则允许的`app_trace_enabled`布尔值；PHP/template/config/plugin/runtime/SQL dump字节、数据库凭据、口令哈希、evidence/message、通用JSON、trace与Agent序号均不可达。页面没有文件或插件动作，静态目录PHP只表述为位置判定，并明确十分钟级预算观察不是完整或实时文件清单；WordPress结构producer保持在独立边界。
- **主机安全基线事件类型证据投影**：M4.316a 起`GET /api/v1/events/{id}/security-baseline?at=...`只读取迁移0065的独立安全屏障View；共享`vuln`类型和`misconfig`都不是授权条件，只有vulnscan当前SSH八条、Redis四条、MySQL三条与敏感权限六条固定producer规则可进入。完整事件身份须交叉证明标题/严重度/评分、category/rule、唯一file实体、`vuln:<target>` trace、严格detail键集和规则路径/mode作用域。API只返回固定category/rule/service、纯文本target，以及仅权限规则允许的四位POSIX mode；配置行/指令值、Redis/MySQL凭据与真实口令、authorized_keys/主机私钥/shadow字节或哈希、evidence/message、通用JSON、trace与Agent序号均不可达。页面没有编辑、重启、修复、封禁或自动处置，并明确十五分钟级周期观察不是CVE/版本漏洞、在线弱口令探测、实时状态或修复证明；siteguard、privesc与清单producer保持独立边界。
- **多站点隔离事件类型证据投影**：M4.317a 起`GET /api/v1/events/{id}/site-isolation?at=...`只读取迁移0066的独立安全屏障View；共享`vuln`类型不是授权条件，只有siteguard当前共享/嵌套文档根、全局可写、root所有者、无独立系统用户与跨站软链六条固定producer规则可进入。完整事件身份须交叉证明标题/严重度/评分、category/rule/attack_type、file/user实体、trace、严格detail键集和路径/mode/count作用域。API只返回固定类别与规则、纯文本路径、站点标签、系统用户、mode或受影响数量；vhost正文与路径、完整站点清册、软链解析目标、evidence/message、通用JSON、trace与Agent序号均不可达。页面没有站点、文件、权限或自动修复动作，并明确十五分钟级拓扑观察不是实时攻击或修复证明。
- **提权面事件类型证据投影**：M4.318a 起`GET /api/v1/events/{id}/privilege-surface?at=...`只读取迁移0067的独立安全屏障View；共享`vuln`类型不是授权条件，只有privesc当前setuid/setgid、文件capability与免密sudo三类十条固定规则可进入，动态sudo producer规则在完整联合验证后规范为两个固定wire规则。完整事件身份须交叉证明标题/严重度/评分、category/rule/attack_type、规范target、严格detail键集，以及规则独占的mode、路径分类、capability集合、主体/命令分类和策略行号。API只返回合成权限类别、固定规则、纯文本目标及对应有界事实；sudoers/include正文、用户名/别名、命令路径和参数、原始xattr、evidence/message、通用JSON、trace与Agent序号均不可达。页面没有chmod/chown/setcap、sudoers编辑、执行、删除、隔离或自动修复动作，并明确十五分钟级只读观察不是当前状态、用户授权或提权成功证明。
- **软件包/CMS清单事件覆盖证据投影**：M4.319a 起`GET /api/v1/events/{id}/inventory-snapshot?at=...`只读取迁移0068的独立安全屏障View；共享`vuln`类型不是授权条件，只纳入`package_inventory`与`cms_inventory`两种精确producer标题，并联合验证info/0、固定message/attack type、schema、`inventory:<ecosystem>` trace、digest、数组种类/数量和各生态条目形态。API仅返回`package|cms`、固定生态、条目数量与`complete`；包/组件名称和版本、站点根/实例身份、OS元数据、digest、message、通用JSON、trace与Agent序号均不可达。`complete=true`只授权漏洞匹配器考虑关闭本轮缺席旧事实，不表示清单永久完整、无漏洞或已经修复；`complete=false`仍可保留阳性匹配但不得闭合旧事实。页面是只读覆盖封条，不是软件包、插件或站点管理器。
- **已提交管理活动安全目录**：M4.320a 起Admin/Owner可读`GET /api/v1/audit-activities`，只经迁移0069的`security_barrier=true`安全View公开十三种已持久提交事实：Finding状态/负责人、账号创建/授权/管理员重置口令/删除/恢复/撤销会话、MFA重置/启用/停用/重生恢复码及Agent永久吊销。API按BIGINT十进制字符串倒序keyset分页，可按目标、动作、actor和target筛选；只返回当前actor/target标签与每种动作允许的类型化变化字段。组织ID、原始detail、请求IP、口令/哈希、令牌、TOTP与恢复码均不可达；未来未知action被排除且不阻断，白名单内畸形事实使整页固定失败。API capability对`audit_logs`全部原始列SELECT已撤销，Finding历史与账号/Agent回放证明也统一改读该View。该目录明确不是“所有操作”审计；后续动作按以下独立里程碑逐项纳入，登录历史仍保持独立读面。
- **人工处置命令事务审计**：M4.321a 起已认证Analyst/Admin/Owner新建人工`block_ip|unblock_ip`命令时，`agent_commands`与`command.enqueued`由同一SQL语句原子提交；actor还须是同组织当前有效用户。pending/delivered去重返回不产生第二条事实，Worker自动响应的空actor路径也不冒充人工活动。迁移0070把安全目录扩为十四种动作，`target_type=command`只投影命令UUID、当前Agent父主机名、动作与Agent UUID；目标IP、reason、TTL、请求正文和原始detail仍不可达。命令投递/ACK/Agent执行/防火墙结果不在本事实语义内。目录排序显式使用底层BIGINT列，避免审计ID到两位数后被文本别名按字典序错排。
- **租户安全规则事务审计**：M4.322a 起JWT规则写端点把actor UUID下推，Store与账号管理共用组织事务锁并证明actor同组织、有效且未删除；`security_rules`创建/版本CAS更新与`security_rule.created|updated`在同一事务提交，审计失败回滚规则。同名创建重试仍由唯一索引拒绝，旧版本更新重试由CAS拒绝，均不新增活动；同值PUT仍真实推进版本并产生一条更新事实。迁移0071把目录扩为十六种动作，只投影当前规则名、结果版本、启用状态、严重度和分数；历史detail不保存名称/类别，`conditions`、`data_equals`、DSL、原始JSON及失败尝试均不可达。当前无DELETE语义，规则命中与Worker缓存刷新也不在管理活动目录内。
- **告警策略版本CAS与事务审计**：M4.323a/M4.371a 起telegram/webhook/email控制台策略带单调`version`，PUT必须提交`expected_version`：0只允许首次创建，正数须精确匹配当前版本；同值PUT仍推进版本，旧版本或重复提交固定409且不产生第二条事实。JWT Admin/Owner端点把actor UUID下推，Store在同一组织事务锁内证明actor仍同组织、active且未删除，并把策略创建/更新与`alert_policy.created|updated`原子提交，审计失败回滚策略。迁移0072/0088的安全目录只投影当前有界策略名、kind、结果版本/启停/最低严重度及更新前状态；历史detail不保存名称，`config`、token、chat_id、webhook URL、SMTP账号/口令/地址、请求JSON和失败尝试均不可达。只有`managed_by_console=true`的固定闭集策略进入该目录；Worker凭据、投递结果和通知去重不属于这两种管理事实。
- **AI设置密钥保留CAS与事务审计**：M4.324a 起`PUT /api/v1/settings/ai`必须提交`expected_version`：v0只允许把环境兼容投影首次持久化，正数须精确命中当前组织记录；同值PUT仍推进版本，旧版本或响应丢失重放固定409。省略密钥时Service先按该版本读取并只在运行期必要时解密，Store在同一版本CAS内保留原密文；显式替换/清除沿用写入式密钥语义，失败或冲突均不改密文。JWT actor在组织事务锁内再次证明有效，设置写入与`ai_setting.created|updated`原子提交。迁移0073把安全目录扩为二十种动作，只投影固定“AI 设置”目标、Provider、启停、是否存在持久密钥与前后版本；model、endpoint、API key、密文、nonce、原始请求和失败尝试均不可达。事实不证明模型可用、Worker已刷新或第三方调用成功；报告审计仍是后续独立边界。
- **报告生成来源、原子审计与手工请求幂等**：M4.325a 起手工与定时报告都通过固定`sentineledr_save_report_with_audit`边界提交，报告行与唯一`report.generated`事实同语句原子成立。手工来源只允许API登录槽调用，事务内再次证明actor同组织、active、未删除且至少Analyst；定时来源只允许Worker登录槽且actor固定为空/system，双方不能冒充。API与Worker对`reports`的直接INSERT均撤销，Worker也未获得通用`audit_logs`权限。迁移0074把安全目录扩为二十一种动作，只投影固定“安全报告”目标、`manual|scheduled`来源与可选服务器UUID，并链接报告详情；正文、storage_ref、AI叙述/Provider/模型、窗口内Finding/Chain敏感事实、原始detail和失败尝试均不可达。M4.326a/0075 又为manual POST加入必填规范UUID `request_id`及不出wire的64字节规范请求指纹，`(org_id,request_id)`部分唯一；同组织、同actor、同规范参数重放在任何窗口读/AI/渲染与生成配额前返回原报告200，不增报告或审计，不同事实复用固定409。数据库并发winner仍由同一函数返回完整投影和`inserted`状态，首次201、竞态loser 200；scheduled始终不使用客户端request_id。多API实例在首次查重后仍可能同时计算，但持久报告与审计严格收敛为一份，不把它夸大为模型调用exactly-once。
- **可选规则降级**：租户 event-v1 规则在原始事件持久化后加载；M4.37a 起 Reader panic/error 在 singleflight 装载点恢复，失败不缓存、只记录固定类别并按无租户规则继续。M4.38a 起成功值也不受信：每租户最多 1024 条，逐条验证 schema/启用状态/UUID与字段/集合预算，缓存使用深拷贝不可变快照；超量或任一畸形整批失败且不缓存。Agent/AI 已成立的检测事实不受配置面故障影响，事件也不会因此进入 pending 重投。
- **漏洞事实 fail-safe**：软件包/CMS 清单事件先作为原始事实落库，再做本地离线匹配。M4.39a 起解析错误只写固定类别；Matcher panic 局部恢复，成功值最多 20,000 条并二次验证字段预算、完整快照组件身份与 aliases 快照。异常时不调用 Replace、不关闭旧事实并正常 ACK 清单事件；事实 Store 自身失败仍保持 durable-or-retry，用重投补偿两次写入之间的故障。
- **后台维护故障域**：Worker 的 agent/server 离线状态清扫与威胁信誉过期清扫不位于 Redis 事件消费边界。M4.40a 起两者各自在同一 goroutine 内包裹 Store 调用，panic、error 或成功负计数都只令当前拍失败并写固定类别，下一拍继续；扩展错误正文不进入日志，单个清扫实现不能终止整个 Worker。
- **定时报告故障域**：安全报告是可重建派生产物。M4.41a 起定时调度器在同一 goroutine 内隔离 Generator/ReportStore panic，生成 error/panic 只令本拍失败、写固定类别并等待下一拍；成功日志只使用调度器自有窗口，不信任 Store 回读元数据。单拍仍受两分钟子 context 约束，父 context 取消正常收尾。
- **漏洞 feed 热刷新故障域**：Directory 先完整构建再原子发布索引；M4.42a 起 Worker 刷新循环再隔离 Reload panic/error，失败固定日志、保留最后成功索引并等待下一拍。成功 Stats 需满足非负及完整生态≤生态≤affected，畸形统计整拍拒绝；本地路径、文件系统与 JSON 解析正文不进入周期日志。

### 5.2 风险评分（双层）
- **事件级**：规则命中分 × 置信度 × 威胁情报权重（0–100）。
- **主机级**：滑动窗口内事件加权衰减求和 + 攻击链阶段加权（越接近"持久化/提权"分越高），映射到 Low/Medium/High/Critical。

---

## 6. 攻击溯源链（核心能力）

以**实体图**为核心：节点 = {IP, 进程, 文件, 用户, URL, 会话}；边 = {访问, 上传, 写入, 执行, 派生, 创建, 提权}。

```
攻击IP ─访问→ URL(漏洞入口) ─上传→ 文件(webshell)
   │                                   │
   └─────────────────────────────执行→ 进程 ─派生→ 进程(下载器)
                                          │            │
                                     创建→ 用户      外连→ C2 IP
                                          │
                                     持久化→ crontab/systemd unit
```
- 事件带 `trace_key`（IP / 会话 / 文件 inode / PID 谱系）用于跨事件缝合。
- 输出标准 **Attack Timeline**（时间序 + 阶段标注 + 风险等级），映射到 MITRE ATT&CK 战术（Initial Access → Execution → Persistence → Privilege Escalation → C2）。

### 6.1 已落地实现（关联引擎 + 存储 + 只读 API + worker 接线）✅

对应开发计划 M3.1a（内部里程碑代号 M2）。当前落地的是**实体图缝合的时间线视图**（完整的图查询/可视化留待前端 Dashboard），四层如下：

- **关联引擎**（`center/internal/analysis/chain`）：纯内存、纯标准库、**完全确定性**的滑动窗口关联器。按「主机隔离 + 共享实体（`trace_key`/`src_ip` + `file`/`session`/`user`/`url` 实体令牌倒排索引）+ 事件时间窗口（默认 30min）」把 finding 缝成链；一条新信号桥接多条既有链时按 **union-find**（创建序最小者存活）合并、成员按 `OccurredAt` 重排重编 seq。窗口判定基于**事件时间而非墙钟**、链标识用自增计数器 ——回放/乱序/单测均可复现。汇总：`totalScore` = 峰值分 + 杀伤链广度加成（封顶 100、单调不减），`stage` 取成员中最靠后的 ATT&CK 战术（14 阶段、只进不退）。**非并发安全**，由单 worker 串行驱动。
- **存储**（`storage/chain_postgres.go` + `chain_merge.go`）：接口按消费者切分（`ChainReader` 只读 / `ChainWriter` 落库 / `ChainMerger` 合并再挂靠 / `ChainCorrelationStore` = writer+merger 供 worker 装配）。合并落库为**单事务**「先迁事件后删空壳链（规避 `attack_chain_events` 对 `attack_chains` 的 `ON DELETE CASCADE`）→ 按 `occurred_at` 整体重排 seq → 删空壳（org 作用域）→ 点算」。复用 0001 基线表，**无新增迁移**。
- **只读 API**（`api/chains.go`）：`GET /api/v1/chains`（severity/status 过滤 + limit/offset 分页，按 `COALESCE(last_at,created_at)` 倒序）、`GET /api/v1/chains/{id}`（链头 + 按 `seq` 升序时间线，404）。随 dev-open / JWT 保护两分支挂载。
- **worker 接线**（`analysis/scan/chainglue.go`）：finding **durably 入库后**尽力而为地缝进攻击链——Create/Append/Merge/Rollup 各经同 goroutine panic/error 合成边界，原始值不写日志、不触发事件重投；Append/Merge 失败仍继续刷新 Rollup，外层兜底恢复未知关联 panic。关联器 + `chainKeys`（内部 Key→DB uuid）共享可变，整段持 `chainMu` 串行化且 defer 保证异常解锁；`CHAIN_WINDOW` 可配，bring-up（无存储）自动禁用。

### 6.2 AI 安全报告（聚合内核 + AI 叙述 + 双语渲染 + REST + 定时调度）✅

对应开发计划 M3.3a。把攻击链/finding 聚合成可发布的结构化安全报告，**确定性内核**与 **AI 叙述**分层——报告在 AI 关闭时照常生成，AI 仅做增强。复用 0001 基线 `reports` 表，**无新增迁移**。

- **确定性内核**（`center/internal/analysis/report`，纯函数 + 时间外注入）：`Aggregate(findings, chains, window, now)` 不读时钟、不改入参、不触网，产出 severity/类型直方图、最受影响服务器 TopN、Top 攻击来源 IP（合并 `chains.SrcIP` 与 findings 的 `src_ip/ip/remote_addr/client_ip` 实体键、同 finding 只计一次）、攻击链阶段分布/覆盖阶段/TopChains、关键事件时间线；所有切片带确定性平手键、字节级稳定。`Render(rep, format)` 双引擎：HTML 走 `html/template`（上下文感知转义防 XSS，自带内联 CSS 的独立可打印文档）、Markdown 走 `text/template`（GitHub 风格、单元格转义防破表）；`zh/en` 仅切文案数据同源，渲染任何 map 前先按 `SeverityOrder`/键排定、绝不 `range` map；未知 format 返回 error。
- **AI 叙述**（`narrate.go`）：`Narrate(ctx, provider, data, lang)` 复用 `analysis/ai` 的 `Provider`（单发 `Complete`）生成「执行摘要 / 关键风险 / 处置建议」三段；`provider==nil` 或调用/解析出错即优雅降级为基于聚合数据的规则化中英文叙述（`Source="deterministic"`），成功则 `Source="ai:<provider>"`。M4.13a 起，所有会进入 prompt 的服务器、来源和攻击链字符串先复制、逐字段走共享 `Redactor`，避免报告出口绕过常规 AI 脱敏且不污染本地数据；M4.14a 再把响应限制为 256 KiB，摘要/风险/建议限长限项并清除 NUL/控制字符，越界即确定性回退。**永不 panic、不返回 error**，切片恒非 nil。
- **编排**（`generator.go`）：`Generator` 是本包唯一有副作用层——窗口读（`ClampReportScan` 上限，命中即标 `ReportData.Truncated`、**不静默截断**）→ `Aggregate` → `Narrate` → `Render` → `SaveReport` → 回读。`Aggregate`/`Render` 纯、`Narrate` 无 AI 时确定，故整段对注入的 store/provider 完全可控，用内存 fake + nil provider 即可端到端确定性单测。
- **存储**（`storage/reports.go` 契约 + `reports_postgres.go`）：按消费者切分 `ReportReader`（窗口读 findings/chains + 报告列表/详情）/ `ReportWriter`（落报告产物）/ `ReportStore`（并集，经类型断言取用、不并入主 `Store`）。窗口读投影逐字复用 `ListFindings`/`chainColumns`/`scanChain`；`SaveReport` 空 server 落 NULL（机构级）；`GetReport` 跨 org 不可见（`ErrNotFound`）。
- **REST**（`api/reports.go`）：`POST /api/v1/reports`（按需生成，query 优先/JSON body 回退，from/to 成对 + RFC3339、format/lang 白名单，201 + 落库报告）、`GET /api/v1/reports`（分页/过滤列表）、`GET /api/v1/reports/{id}`（含正文）、`GET /api/v1/reports/{id}/raw`（按 Format 定 `Content-Type` 直出正文，供浏览器查看/打印）。随 dev-open / JWT 保护两分支挂载。
- **worker 定时调度**（`cmd/worker` `startReportScheduler`）：`REPORT_SCHEDULE` 留空默认关闭，启用后只允 1h–30d；`REPORT_WINDOW` 默认 24h 且只允 1h–90d。两者在 Store/AI/ticker 前以 64 字节输入预算失败关闭，坏值不回显。M4.131a 起定时路径仅在 Worker Redis 成功建连后启动，每拍先以 stream 摘要精确键竞争不释放的全周期 cadence lease，跨副本每周期最多启动一次。类型断言 `store.(storage.ReportStore)` 成功才启，单 goroutine 同步生成、不重叠，单次裹 2 分钟超时。租约是 at-most-one-start 而非 exactly-once；获锁者崩溃可缺报，Redis 丢 key/分区或生成跨越整个租期仍可重复。
- **PDF 导出**（M4.234a）：`GET /api/v1/reports/{id}/pdf` 只接受已通过 Store 成功值边界的 HTML 报告；API 经 Unix socket 调用无网络、非 root、只读根文件系统的 Chromium sidecar，完整验证 16 MiB 内 PDF 后才提交 200。Markdown 继续下载原文，不做隐式转换。

### 6.3 会话录像存储、回放与 Agent 元数据摄取 ✅

对应开发计划 M3.8a/M4.237a。M3.8a 先落中心侧 `session_recordings` 存储契约与列表/详情/replay 只读回放 API；用户批准后，M4.237a 又把默认关闭的可疑进程元数据帧接入既有 Event 管道。Agent 只在 process 规则命中时生成一条 `exec` 帧，Center 先持久化原始 Event，再以 Event ID 幂等保存录像。它不采集 PTY 原文、argv/env、进程内存、可执行路径或文件正文，也不需要 ptrace/eBPF 权限；见 `docs/09-agent-recording.md`。

- **脱敏(第一纪律,前置于存储层)**：一条录像**只承载** who(`actor_user`)/from(`src_ip`)/when(`ts`)/**一句脱敏动作摘要**(`detail`)——中心**绝不解析、绝不回显任何凭据/密文字节**,脱敏由 agent 侧采集时完成;中心只做**长度/条数夹取与类别归一**,永不做内容处理。`SanitizeTimeline` 夹条数(≤10000)+ 夹单条 `detail` 长度(≤4096,`utf8.RuneStart` 回退**绝不切断 rune**)+ 归一 `kind`(白名单 `exec`/`file`/`net`→`other`),返回全新切片不改入参;`NormalizeSessionKind` 把未知会话类别收敛为 `other`;`validINET` 用 `net.ParseIP` 兜掉畸形 `src_ip`(落 NULL、防 `::inet` 转型连累整行写入)。
- **存储**（`storage/recordings.go` 契约 + `recordings_postgres.go`）：按消费者切分 `RecordingWriter`（兼容手工写入）、`EventRecordingWriter`（Worker严格摄取）、`RecordingReader`（列表/详情）与 `RecordingStore`（旧写读并集，**不并入主 Store**）。`SaveEventRecording` 在 SQL 前严格验证并以 `source_event_id` 幂等，重放返回原 UUID；`GetRecording` 仍按 `id+org` 双条件定位，`pgx.ErrNoRows→ErrNotFound`，跨组织不可见。
- **REST**（`api/recordings.go`,直接依赖 `storage.RecordingReader` 无生成器包装）：`GET /api/v1/recordings`（分页/按 server/trace/kind 过滤列表,`assetListResponse` 信封、nil items 强制 `[]`、`limit`/`offset` 非数字→400、负 offset→0）、`GET /api/v1/recordings/{id}`（含时间线的 `StoredRecording`,`ErrNotFound`→404）、`GET /api/v1/recordings/{id}/replay`（**直出**有序时间线 JSON 数组供播放器逐帧遍历,nil 恒为 `[]`）。随 dev-open / JWT 保护两分支挂载。
- **接线**（`cmd/api` `buildRecordingsHandler`）：`RecordingReader` 不并入主 `Store`,`buildRecordingsHandler(st storage.Store, log)` 形参是**接口**(不能对具体 `*Postgres` 断言),内部 `st.(storage.RecordingReader)` 成功才挂路由、否则告警跳过(诚实接线而非 panic);与 `ReportStore` 同款类型断言风格。
- **Agent与完成语义**：M4.237a 已用既有 Event 管道接通默认关闭的 metadata-only process 帧；坏帧保留原始 Event 并 ACK，数据库失败留 PEL，来源 Event 重放幂等。原始 PTY、ptrace/eBPF 全行为、专用实时通道、retention/对象存储均不在本轮授权范围内，未来需要时必须重新独立设计。

---

## 7. 部署架构

**Center（docker-compose）**
```
services: web(Nginx/Vue) · api · ingest · worker(×N) · installer-renderer · pdf-renderer · postgres · redis
volumes: pgdata · redisdata · certs · installersocket · pdfrendersocket；文件隔离库仍未接入Compose
```

**Agent**
- 交付：Center 端 `New-AgentInstaller.ps1` 可从 `-TargetHostnames` 或 `-TargetFile` 一次生成
  最多64个单文件自解压 `.run`；Agent二进制只编译一次，每包包含默认配置、Center CA、
  目标主机名、独立一次性 enrollment token 与 `security-agent.service`
- 安装路径：`/opt/security-agent/`（bin/config/data/quarantine/logs）
- 运行：systemd（`Restart=always`、`WatchdogSec`、`MemoryMax`、最小权限 capabilities）
- 完成语义：目标 Linux 一条 `sudo bash ...run` 命令完成包内 SHA-256 校验、首次安装、
  mTLS 注册和服务验证；客户端证书落盘后，安装器必须先原子清除 YAML 明文 token 再重启。
  `.run` 在 token 被消费前属于敏感凭据，只能可信传输且成功后删除；不以 URL 或命令行传 token。
  批量器先完成全部包，再一次播种全部摘要并以空token重建Ingest，避免按主机反复滚动。

**PostgreSQL 可验证备份与隔离恢复演练**
- `deploy/Backup-Postgres.ps1`只在运行中的Compose PostgreSQL 16内生成custom-format dump，
  先验证catalog和迁移账本，再以同目录临时文件、精确大小、SHA-256及固定manifest原子提交一对制品；
  失败只清理本轮临时文件，既有成功备份保持不变。
- `deploy/Test-PostgresRestore.ps1`先离线复核manifest、大小、摘要和dump catalog，再创建随机内部
  Docker网络及无宿主端口的全新PostgreSQL 16。它等待官方镜像完成临时初始化并切换到最终服务，
  以单事务恢复后核对迁移账本、审计投影及完整角色/ACL矩阵，最后删除临时凭据、容器和网络。
- 该演练证明当前dump可由同主版本恢复并通过应用权限门禁；备份对仍须复制到独立受保护存储。
  自动保留删除、生产恢复、Redis一致性快照、PITR和HA切换不在M4.330a范围内。

**只读运维就绪状态**
- 根目录`Get-SentinelEDRStatus.ps1`按本仓库Compose文件自动识别唯一运行项目，并检查固定七个
  长驻服务；它通过容器内本地socket读取PostgreSQL数据库大小、服务端主版本与迁移账本，
  通过Redis容器已有的`REDISCLI_AUTH`环境读取内存/AOF固定字段，口令不进入argv或结果。
- 最新备份状态只接受精确键集、固定schema、最多256个manifest和最多64个同dump演练证明；
  dump不超过默认1 GiB时复算SHA-256。恢复证明只有在dump身份/摘要、PG16、迁移账本及
  catalog/restore/audit/role-matrix全部匹配时才成立。日期解析同时兼容Windows PowerShell 5.1
  字符串和PowerShell 7自动DateTime物化，所有输出均为固定非敏感状态与计数。
- 默认24小时备份年龄预警、72小时严重，备份所在文件系统可用空间低于20%预警、低于10%严重；
  状态面只提供诊断，不删除旧备份、不执行恢复/上传/重启，也不声称PostgreSQL与Redis形成
  跨系统一致性点。`一键状态检查.cmd`只是Windows入口，不扩大脚本权限。
- M4.354a通过独立`Get-SentinelEDRMonitoringProfileState.ps1`只读查询同一已解析Compose项目的
  `monitoring` profile：两个监控容器都不存在合成为`disabled`，两者都存在且running合成为
  `running`，其余部分存在/停止状态为`abnormal`，命令失败、重复/畸形输出或running不属于present
  为`unavailable`。只输出固定枚举与0..2计数，不回显容器ID、命令输出或底层错误。
- 监控状态只增加在人类输出；既有`sentineledr-operational-status-v1` JSON精确键集、固定七核心服务
  与overall重算保持不变，避免未启用的可选profile把核心栈误判critical。`running`只证明容器状态，
  不做HTTP/metrics探测，不读取日志、环境或指标正文，不证明可达、抓取、规则评估或通知。

**备份保留只读规划**
- `Get-PostgresBackupRetentionPlan.ps1`不内置业务保留期；操作者必须同时给出`KeepLatest`和
  `OlderThanDays`。规划冻结一个UTC时刻，先按创建时间及文件名形成确定性全序，始终保留最新
  N份，并保留不早于排他年龄截止线的全部备份；只有同时落在两项保护外的验证备份才进入候选。
- 每份验证备份必须具备精确命名/键集/PG16迁移账本、普通非重解析点dump、完整大小/SHA-256，
  并且所有同名演练证明都精确绑定摘要、账本和四项成功门禁。缺失、篡改、额外键、未来时间、
  超预算或任一畸形证明均不能成为候选；拒绝项只计数，不回显异常正文或绝对路径。
- 单dump默认最多哈希1 GiB，整轮最多8 GiB，元数据最多32 MiB；任一全局成本预算耗尽时整份
  计划失败，不输出不完整候选。JSON契约为`sentineledr-postgres-retention-plan-v1`。该能力只计算
  保留清单、候选清单和可回收字节，不删除/移动/重命名/上传/恢复/调度任何制品；真实清理须另行
  冻结legal hold、无证明备份、并发与中断恢复语义并获得明确批准。

**运维监控探针边界**
- `Test-SentinelEDROperationalReadiness.ps1`只消费完整、最多1 MiB的
  `sentineledr-operational-status-v1`，逐层要求精确键集、固定状态枚举、数字/时间预算、七服务
  集合、备份容量重复事实一致，以及健康PostgreSQL迁移账本和Redis AOF联合。它不信任上游
  `overall`，会从五个组件重新计算并拒绝不一致结果。
- 成功输出只有一行固定字段摘要，不含项目名、绝对路径、备份文件名/摘要、容器ID、原始JSON、
  错误正文或凭据；退出码固定为0=healthy、1=warning、2=critical、3=unknown/invalid。离线
  `StatusFile`同样拒绝重解析点、超限和额外字段，异常统一合成为`UNKNOWN`。
- 探针没有定时器、持久状态或网络sender，不读取Worker的Telegram/Webhook环境，也不把安全事件
  专用的内存去重器误作运维恢复状态机。通知通道、检查周期、连续失败/恢复阈值、抑制窗口及
  响应丢失后的pending/commit语义须在后续里程碑单独冻结。

**连续运维判定与确认式本地outbox**
- `Update-SentinelEDROperationalAlertState.ps1`要求操作者显式给出`FailureThreshold`、
  `RecoveryThreshold`和专用状态目录，不内置检查周期。warning/critical/unknown都作为非健康拍
  连续计数，但信封保留触发拍的独立severity；unknown既不冒充critical，也不清除故障。
  初始healthy只建立基线，只有已ACK提交的firing连续恢复达到阈值才产生recovered。
- 同时最多一个pending。存在pending时不重新采样、不推进committed状态，只原样重放同一信封；
  ID由固定域、状态实例、单调generation及transition/from/to计算SHA-256，落盘后不再重算。
  只有精确`AcknowledgeEnvelope`才提交to_state并清pending；`last_committed_id`使ACK响应丢失后的
  同ID重试幂等成功。错误ID、坏状态或generation耗尽固定失败且旧文件保持不变；这里只保证
  信封至少一次可重放，不声称外部通知exactly-once。
- Windows专用状态目录须先由显式初始化模式创建，ACL继承被关闭且只允许当前SID、SYSTEM和
  Builtin Administrators；目录、lock、state均拒绝重解析点或异常ACL。状态/信封为精确schema且
  ≤64 KiB；同目录CreateNew临时文件完整flush后原子replace。独占文件锁最多等待显式有界秒数，
  busy不修改状态。所有诊断固定分类，不回显路径、JSON、信封summary之外的输入或底层错误。
- 本地outbox不注册任务、不发送Telegram/Webhook、不读取Worker凭据、不写Center数据库，也不
  自动修复、删除/恢复备份或部署Prometheus。外部sender、周期、升级通知及持久抑制仍是后续边界。

**Prometheus textfile运维指标边界**
- `Export-SentinelEDROperationalMetrics.ps1`只调用M4.333a探针并解析其固定ASCII摘要，不绕过探针
  读取原始Compose/PostgreSQL/Redis事实。输出是固定顺序、固定HELP/TYPE、无任何label的Gauge；
  只投影总体码、七服务计数、备份年龄/状态、备份盘空闲百分比、PG迁移账本、Redis内存百分比/
  AOF状态和本次探针时间。项目名、主机、组织、路径、备份名/SHA、容器ID和错误正文均不可达。
- stdout模式只预览。文件模式要求操作者显式给绝对`.prom`路径；父目录必须预存在、不能是卷根或
  重解析点。既有文件只有在普通、≤16 KiB且首行为固定managed sentinel时才可替换，避免覆盖
  任意同名文件。内容限定ASCII/LF和≤16 KiB，经同目录CreateNew临时文件完整flush后原子replace；
  独占路径锁有界等待，并发运行不会产生半文件。
- 探针UNKNOWN、畸形摘要或输入无效时仍原子发布最小`probe_success=0/status_code=3`快照并返回3，
  不把旧healthy组件值继续留给采集器；组件指标在UNKNOWN快照中全部省略。若安全写入失败则旧文件
  保持完整且固定返回4，外部监控应结合textfile mtime判断陈旧。
- 本能力不安装或配置node_exporter、Prometheus、Grafana、OpenTelemetry，不开放监听端口、不注册
  计划任务/服务、不联网发送、不读取Worker凭据、不创建或ACK运维告警outbox，也不触碰备份制品。

**Prometheus textfile陈旧性只读探针**
- `Test-SentinelEDROperationalMetricsFreshness.ps1`强制操作者提供绝对`.prom`路径和1..2,592,000秒
  的`MaxAgeSeconds`，没有默认检查周期或新鲜度策略。文件必须普通、非重解析点、≤16 KiB、严格
  ASCII/LF且只有一个尾换行；读取前后长度/mtime必须稳定，避免把并发换位中的混合视图当成功。
- 探针重新验证managed sentinel、固定HELP/TYPE/sample顺序、指标白名单、无label/重复及有限非负
  数值，并复核七服务、组件状态与overall、健康PG迁移账本和Redis AOF联合。UNKNOWN只允许精确的
  `probe_success=0/status_code=3/timestamp`三指标形态，已知状态允许备份年龄因上游`n/a`省略。
- 新鲜度只以`sentineledr_operational_probe_timestamp_seconds`为权威；mtime仅证明文件写入不早于
  内嵌时间且不在未来。touch/copy刷新mtime不能使过期样本重新健康；未来时间、内嵌时间晚于mtime、
  超龄、未知或任一契约异常统一输出固定UNKNOWN并返回3。fresh状态以固定非敏感一行摘要透传0/1/2。
- 该能力严格只读，不修改textfile、不保存历史时钟、不生成Prometheus规则、不安装collector、
  不注册计划任务/服务、不监听或发送网络请求、不读取Worker凭据，也不操作告警outbox或备份。

**Prometheus告警规则模板生成边界**
- `New-SentinelEDROperationalPrometheusRules.ps1`只生成YAML，不接入Prometheus。操作者必须显式给出
  `StaleAfterSeconds`、warning/critical/unknown/stale四类`ForSeconds`及unknown/stale的
  `warning|critical`严重度；所有时间均有限且无默认策略。规则固定为status 1、status 2、
  probe失败/status 3/未来时间，以及`time()-probe_timestamp`超阈四类，labels和annotations均为
  固定非敏感英文，不接受job、instance、路径或自由文本输入。
- 文件模式只接受显式绝对`.rules.yml/.rules.yaml`；父目录须预存在、非卷根且非重解析点，旧目标
  必须是≤64 KiB、普通非重解析点并带固定managed sentinel。ASCII/LF内容在同目录CreateNew临时
  文件完整flush后原子replace，独占路径锁有界等待；stdout模式不写文件。
- 模板刻意不生成`absent()`或`up`规则：没有显式scrape job与目标inventory时，全局缺失不能证明
  某个预期实例消失。也不生成`node_textfile_scrape_error`规则，以免把同一node_exporter上其它
  textfile的错误误归因给SentinelEDR。逐实例缺失/collector错误须在实际接线设计中单独冻结。
- Prometheus的`for`只表示规则连续成立时间，不是M4.334a的持久pending/ACK协议；进程重启和
  Alertmanager恢复通知语义均不由模板保证。生成器不安装/配置/reload Prometheus或node_exporter，
  不注册任务/服务、不联网调用Alertmanager/sender、不读凭据、不触碰outbox或备份。

**受管Prometheus规则文件只读验真**
- `Test-SentinelEDROperationalPrometheusRules.ps1`要求绝对`.rules.yml/.rules.yaml`及与生成时相同的
  七项显式策略。输入必须普通非重解析点、≤64 KiB、ASCII/LF单尾换行，读取前后长度/mtime稳定；
  validator以同一PowerShell版本的生成器stdout重新构造期望字节并逐字节比较，不用宽松YAML解析
  接受别名形态。因此额外group/rule/key、重复键、tag/anchor/alias、表达式、for、severity、注释或
  顺序任何变化都会整体UNKNOWN。
- 成功只输出固定策略摘要并返回0；不存在、外来、超限、换位中、策略不匹配或任一篡改统一输出
  固定UNKNOWN、返回3，不回显路径、规则正文、差异或秘密。读取不写文件，不修复或规范化坏模板。
- 该验证只证明SentinelEDR managed模板与操作者给出的策略逐字节一致，不执行PromQL，不替代目标
  版本`promtool check rules`，也不证明规则已被Prometheus加载或告警已送达。它不安装/reload、
  不接线scrape inventory/Alertmanager、不注册任务、不联网、不读凭据、不操作outbox或备份。

**Prometheus规则测试夹具生成边界**
- `New-SentinelEDROperationalPrometheusRulesTest.ps1`强制接收绝对受管rules路径、同一七项策略及
  1..3,600秒evaluation interval；生成前后均调用上述只读验真器，任何规则或策略漂移都固定失败。
  rules文件名只允许有界ASCII安全字符，fixture只引用同目录basename，不写入绝对路径。
- 固定生成warning、critical、unknown、stale四组`promtool test rules`用例，每组验证`for`前无告警、
  持续达到阈值后出现精确severity/annotations、恢复后无告警。stale从严格大于阈值的首个evaluation
  开始累计`for`；样本按显式interval离散计算，每序列最多4,096个，超限整份失败而非截断。
- stdout只预览；文件模式只接受与rules同一普通非reparse目录的绝对`.test.yml/.test.yaml`，既有目标
  必须是≤64 KiB、ASCII/LF单尾换行且带固定managed sentinel。写入使用有界锁、同目录临时文件、
  flush与原子replace；外来文件不覆盖。该能力不运行或下载promtool、不解释PromQL、不修改
  Prometheus配置、不reload/调度/联网/发通知，也不接触凭据、outbox或备份。

**受管Prometheus规则测试夹具只读验真**
- `Test-SentinelEDROperationalPrometheusRulesTest.ps1`要求绝对RulesFile/TestFile、相同七项策略与
  1..3,600秒evaluation interval。两文件必须同一普通非reparse目录；test须普通非reparse、
  64..65,536字节、ASCII/LF单尾换行且读取前后长度/mtime稳定。先要求M4.338a规则验真精确成功，
  再调用M4.339a stdout重建唯一fixture并逐字节比较。
- 因此rule basename、evaluation interval、等待/触发/恢复时点、stale严格大于边界、input series、
  expected alerts、severity、annotations、顺序、额外/重复键、YAML tag/anchor/alias或编码任一漂移
  都整份UNKNOWN。成功只输出固定策略摘要；失败不回显路径、正文、diff、底层错误或秘密。
- 验真器只读且不修复、重排或重写rules/test。它只证明managed字节与显式策略一致，不解析或执行
  PromQL、不替代`promtool test rules`、不证明加载或投递；不下载/执行外部程序，不部署/reload、
  调度、联网、通知或接线inventory/Alertmanager，也不读取凭据或触碰outbox/备份。

**Prometheus预期抓取目标inventory生成边界**
- `New-SentinelEDROperationalPrometheusInventory.ps1`只生成未来逐实例证明所需的权威输入，不接线
  Prometheus。操作者须显式给出受限小写ASCII job、1..256个实例、`http|https` scheme、5..3,600秒
  interval及1..300秒timeout，且timeout严格小于interval；metrics path固定为`/metrics`。
- 每个实例必须是DNS或IP加1..65,535端口。DNS转小写、移除唯一末尾点并验证逐label语法；IP用
  标准库规范化，IPv6必须`[addr]:port`且拒绝zone，IPv4-mapped转为IPv4。未指定、广播、组播及
  规范化后重复身份整份失败。最终按ASCII序确定性排序，无时间戳、路径或自由文本。
- stdout默认预览；文件模式仅接受绝对`.inventory.yml/.inventory.yaml`，父目录须预存、非卷根与
  非reparse；旧目标必须是≤64 KiB、ASCII/LF单尾换行、普通非reparse且带固定managed sentinel。
  有界锁、同目录CreateNew临时文件、完整flush及原子replace保证并发完整性，外来/损坏文件不覆盖。
- inventory schema只含job、scheme、固定metrics path、interval、timeout与有序expected instances。
  不接受用户名/口令/token、证书路径、headers、proxy、URL query、任意labels/relabel。生成器不联网
  探测，不生成`static_configs/scrape_configs/up/absent`，不修改/reload/install/调度Prometheus或
  node_exporter，不接Alertmanager/sender，不读凭据、不碰outbox/备份，也不证明目标存在或可达。

**受管Prometheus预期抓取inventory只读验真**
- `Test-SentinelEDROperationalPrometheusInventory.ps1`强制接收绝对`.inventory.yml/.inventory.yaml`、
  job、1..256个ExpectedInstance、scheme及有限interval/timeout；metrics path仍固定而非参数。输入文件
  须普通非reparse、64..65,536字节、ASCII/LF单尾换行，读取前后长度与mtime稳定。
- validator只在30秒有界的本地PowerShell后台进程中调用仓库固定M4.341a生成器stdout，保证完整数组
  不受Windows命令行长度影响；任务无论成功、失败或超时都stop/remove。生成结果补唯一LF并与文件
  逐字节比较，不用宽松YAML解析接受别名表示。
- job/scheme/interval/timeout、规范实例集合、固定path、实例顺序、schema、额外/重复键、tag/anchor/
  alias或编码任一漂移整份UNKNOWN。成功只摘要job、scheme、周期和实例数；失败不回显路径、实例、
  文件正文、diff、底层错误或秘密。验证只读，不修复、重排或重写文件。
- 该能力只证明managed inventory与显式预期字节一致，不解析或查询DNS、不联网探测、不证明目标存在、
  可达或被Prometheus加载，不生成missing/up/absent/static_configs/scrape_configs。除调用仓库固定生成器
  外不执行用户程序；不下载/执行promtool，不修改/reload/install/调度监控组件，不接Alertmanager、
  sender、凭据或outbox。逐实例missing规则仍须后续独立授权。

**inventory绑定的Prometheus抓取配置生成边界**
- `New-SentinelEDROperationalPrometheusScrapeConfig.ps1`强制接收M4.342a同组绝对InventoryFile、job、
  1..256实例、scheme、interval及timeout；生成前后均在30秒有界本地PowerShell任务中要求inventory
  validator精确成功。canonical实例只从M4.341a stdout取得，稳定读取的inventory SHA-256仅写注释。
- 输出固定为一个`job_name`，并固定`honor_labels: false`、scheme、`metrics_path: /metrics`、scrape
  interval/timeout以及唯一`static_configs.targets`；targets按inventory canonical Ordinal顺序完整输出。
  不允许labels/relabel、params、认证、TLS、headers、proxy、服务发现或自由文本，以保持逐实例missing
  规则依赖的精确job/instance身份。
- stdout默认预览；文件模式只接受与inventory同一普通非reparse目录的绝对`.scrape.yml/.scrape.yaml`。
  旧目标须managed普通非reparse、≤64 KiB、ASCII/LF单尾换行；有界独占锁、CreateNew临时文件、完整
  flush和原子replace保证并发完整。外来或损坏目标不覆盖，策略/inventory漂移不创建或修改配置。
- 生成物只是候选抓取配置，不表示已合并或加载。该能力不执行或下载promtool，不修改Prometheus配置、
  reload/install/调度，不联网/DNS探测，不接Alertmanager/sender，不读取凭据或触碰outbox/备份；也不
  证明目标存在、可达、成功抓取或missing规则已生效。

**受管Prometheus抓取配置只读逐字节验真**
- `Test-SentinelEDROperationalPrometheusScrapeConfig.ps1`强制接收同目录绝对InventoryFile/
  ScrapeConfigFile及M4.342a全部job/instances/scheme/interval/timeout；config只接受
  `.scrape.yml/.scrape.yaml`普通文件，两文件父目录须非卷根、非reparse。
- validator先要求M4.342a inventory验真精确成功，再稳定完整读取普通非reparse、64..65,536字节、
  ASCII/LF单尾换行配置；以60秒有界本地PowerShell任务调用仓库固定M4.347a stdout，补唯一LF后
  逐字节比较，最后再次验inventory。任务无论成功、失败或超时均stop/remove，两文件只读。
- exact compare锁定managed sentinel、inventory SHA注释、唯一scrape_configs job、精确job_name、
  `honor_labels: false`、scheme、`/metrics`、interval/timeout、唯一static config及canonical target顺序。
  target增删重复改序、第二job/static config、labels/relabel/params/auth/TLS/proxy/service discovery、
  额外/重复key、tag/anchor/alias或编码任一漂移整份UNKNOWN。
- 成功只输出job、scheme、周期和实例数；失败不回显路径、target、hash、正文、diff、底层错误或秘密。
  该能力不解析或执行Prometheus配置、不替代promtool、不证明加载/可达/抓取成功或规则生效；不修改/
  reload/install/调度、不联网/DNS探测、不接Alertmanager/sender、不读凭据、不碰outbox/备份。

**inventory绑定的逐实例missing规则生成边界**
- `New-SentinelEDROperationalPrometheusMissingRules.ps1`接收M4.342a全部inventory参数，另强制显式
  1..604,800秒`MissingForSeconds`及`warning|critical`严重度。生成前后均要求M4.342a精确成功；
  另由M4.341a stdout取得规范有序实例，并对稳定读取的inventory记录SHA-256注释，不放入label。
- 每个expected instance恰好一条同名alert，表达式只能是精确
  `absent(up{job="<job>",instance="<instance>"})`。每条固定写入受限job和规范expected instance labels、
  severity、for及固定英文annotations；禁止全局absent、regex、OR或目标合并。`up==0`是已配置目标
  抓取失败，与“精确up序列完全缺失”语义不同，本轮不混入。
- stdout默认预览；文件模式仅接受与inventory同一普通非reparse目录的绝对
  `.missing.rules.yml/.missing.rules.yaml`。旧目标须普通非reparse、≤64 KiB、ASCII/LF单尾换行且带
  managed sentinel；有界锁、CreateNew临时文件、flush及原子replace保证完整提交。规则过多或实例
  过长导致超限时整份失败，不截断inventory或静默漏掉目标。
- 该生成器不运行promtool，不把YAML解析冒充PromQL验收；不修改`prometheus.yml/rule_files`、不
  reload/install/调度/联网/DNS探测、不接Alertmanager/sender、不读凭据、不碰outbox/备份。生成规则
  未被加载、评估或发送，missing也不证明inventory中的目标本应由当前Prometheus负责。

**受管逐实例missing规则只读验真**
- `Test-SentinelEDROperationalPrometheusMissingRules.ps1`强制接收绝对MissingRulesFile、绝对
  InventoryFile、M4.342a全部inventory期望及M4.343a missing for/severity；两文件必须位于同一普通
  非reparse、非卷根目录，rules扩展名只能是`.missing.rules.yml/.missing.rules.yaml`。
- validator先要求M4.342a inventory验真精确成功，再稳定读取普通非reparse、64..65,536字节、
  ASCII/LF单尾换行rules；以60秒有界本地PowerShell任务调用仓库固定M4.343a stdout，补唯一尾换行
  后逐字节比较，完成后再次验inventory。任务总会stop/remove，验证前后两份文件都不改写。
- inventory SHA注释、group/alert、每实例exact selector、canonical顺序、for、severity、identity labels、
  annotations及任意YAML/编码漂移整份UNKNOWN。全局absent、regex、OR、`up==0`、规则增删改序、重复
  key、tag/anchor/alias不会因宽松YAML等价而获准；失败不回显路径、实例、hash、正文、diff或底层错误。
- 该能力只证明managed规则字节与已验真inventory及显式策略一致，不解析/执行PromQL、不替代
  promtool、不证明Prometheus已加载/评估/发送或目标在线；不修改配置/reload/install/调度、不联网/
  DNS探测、不接Alertmanager/sender、不读凭据、不碰outbox/备份。

**逐实例missing规则测试夹具生成边界**
- `New-SentinelEDROperationalPrometheusMissingRulesTest.ps1`强制接收同目录绝对InventoryFile/
  MissingRulesFile、M4.344a全部显式期望及1..3,600秒evaluation interval；生成前后均在有界本地
  PowerShell任务中要求M4.344a精确成功。canonical实例只取M4.341a stdout，fixture只引用最多192字符
  的ASCII安全rules basename，不写绝对路径。
- 单个确定性test让全部精确`up{job="...",instance="..."}`序列从t=0缺失，在`for`前断言空、按
  evaluation interval向上取整达到持续时间后断言每实例一条alert，下一拍全部序列恢复为1并断言空。
  firing labels精确含job、instance、severity、sentineledr_job及sentineledr_expected_instance，annotations固定。
- 每序列最多4,096样本、全部序列合计最多32,768样本，整份≤64 KiB；任何超限整份失败，不截断
  inventory或expected alerts。stdout默认预览；文件只允许同目录绝对`.missing.test.yml/.yaml`，managed
  普通非reparse ASCII/LF单尾换行旧目标以有界锁、CreateNew临时文件、flush和原子replace提交。
- 该生成器不下载/执行promtool，不把YAML结构验收冒充PromQL通过，不修改Prometheus配置或rule_files，
  不reload/install/调度/联网/DNS探测、不发通知或接Alertmanager/sender、不读凭据、不碰outbox/备份；
  fixture不证明规则已加载、评估或投递，也不把missing与`up==0`混同。

**受管逐实例missing规则测试夹具只读验真**
- `Test-SentinelEDROperationalPrometheusMissingRulesTest.ps1`强制接收同目录绝对InventoryFile/
  MissingRulesFile/TestFile、M4.344a全部显式策略及M4.345a evaluation interval；test只允许
  `.missing.test.yml/.missing.test.yaml`普通文件，三者父目录须非卷根、非reparse。
- validator先要求M4.344a精确成功，稳定读取64..65,536字节、ASCII/LF单尾换行fixture；再于180秒
  总硬期限内以最多30秒等待切片调用M4.345a stdout，补唯一LF后逐字节比较，最后再次复验M4.344a。
  子任务无论完成、失败或超时均stop/remove；三份受管文件只读，不修复、重排或规范化。
- exact compare同时约束安全rules basename、evaluation interval、唯一测试组、每实例exact up series、
  `_`缺失与值1恢复、pre/fire/recovery时点、逐实例alert数量/顺序、job/instance/severity/双identity
  labels及固定annotations。任何增删改序、重复key、tag/anchor/alias或编码漂移整份UNKNOWN。
- 成功只输出无路径/实例的固定策略摘要；失败不回显路径、实例、hash、正文、diff、底层错误或秘密。
  该能力不解析/执行PromQL、不替代promtool、不证明加载/评估/通知或目标在线；不修改配置/rule_files、
  reload/install/调度/联网/DNS探测、不接Alertmanager/sender、不读凭据、不碰outbox/备份。

**Prometheus六制品离线部署候选manifest生成边界**
- `New-SentinelEDROperationalPrometheusDeploymentManifest.ps1`只接收同一普通非reparse、非卷根目录的
  六项静态受管文件：inventory、scrape config、通用rules、通用rules test、逐实例missing rules及
  missing rules test。动态textfile `.prom`持续变化，不进入静态哈希清单；六路径须互异且basename为
  安全ASCII及角色专属扩展名。
- 生成前后分别要求三个最高层validator返回精确成功：M4.340a通用rules test、M4.346a missing rules
  test与M4.348a scrape config；全部既有通用策略、两类evaluation interval、inventory/scrape策略及
  missing策略均须显式给出。文件稳定完整读取，限制64 KiB、ASCII/LF单尾换行，并计算lowercase SHA-256；
  两次事实的role/purpose/basename/bytes/hash任一漂移整份失败。
- manifest固定schema `sentineledr-operational-prometheus-offline-deployment/v1`，并固定
  `deployment_authorized: false`和`runtime_applied: false`。内容只含策略摘要、实例数量及六项固定顺序
  的安全basename、role、purpose、bytes与SHA-256；不写绝对路径、target列表、mtime、主机名、时间戳、
  凭据、Prometheus主配置路径、部署命令或服务身份。deployable-candidate与validation-only角色明确分离。
- stdout默认预览；文件模式只允许六制品同目录绝对`.deployment.manifest.yml/.yaml`，managed普通
  非reparse、≤64 KiB、ASCII/LF旧目标以有界锁、CreateNew临时文件、完整flush和原子replace提交。
  外来/损坏目标不覆盖。该manifest不是安装计划或执行证明；不下载/执行promtool，不修改/合并配置、
  reload/install/调度/联网/DNS探测，不接Alertmanager/sender，不读凭据、不碰outbox/备份。

**Prometheus六制品离线部署候选manifest只读验真边界**
- `Test-SentinelEDROperationalPrometheusDeploymentManifest.ps1`接收M4.349a manifest、同目录六项静态
  受管制品及全部既有策略；七路径须绝对、互异、同一普通非reparse、非卷根目录，manifest只接受
  `.deployment.manifest.yml/.yaml`安全ASCII basename。每个文件稳定读取64..65,536字节、ASCII/LF单尾换行。
- validator先冻结七份长度、mtime、lowercase SHA-256与完整字节，在1,200秒总硬期限和最多30秒等待切片内
  调用仓库固定M4.349a stdout重建唯一清单，补唯一LF后逐字节比较；任务无论成功、失败或超时均清理，
  随后重新读取七文件并要求身份与完整字节均未漂移。验证不修复、不规范化、不重排或改写任何文件。
- exact compare同时锁定managed sentinel、注释、schema、`deployment_authorized: false`、
  `runtime_applied: false`、全部策略、六角色固定顺序、purpose、安全basename、bytes与SHA-256。
  任一增删改序、空白/编码、策略或源制品漂移均整份UNKNOWN/3；成功只输出无路径、target、hash的策略摘要，
  失败不回显正文、diff、异常或秘密。
- 该能力仍不解析/执行Prometheus配置或PromQL，不下载/执行promtool，不修改主配置/rule_files、
  reload/install/调度/联网/DNS探测，不接Alertmanager/sender、不读凭据、不碰outbox/备份，也不证明
  安装、加载、抓取、评估或通知。

**manifest绑定的Prometheus离线人工部署交接计划生成边界**
- `New-SentinelEDROperationalPrometheusDeploymentPlan.ps1`接收M4.350a全部七文件和显式策略；七路径仍须
  绝对、互异、同一普通非reparse、非卷根目录。生成前后分别在1,500秒总硬期限、最多30秒等待切片内
  要求M4.350a返回精确成功，并稳定读取比较manifest安全basename、bytes、lowercase SHA-256与完整字节。
- 固定schema为`sentineledr-operational-prometheus-offline-deployment-plan/v1`，阶段为`pre-deployment`、
  模式为`human-only`；`deployment_authorized`、`runtime_applied`与`approval_record_present`永久false。
  九个有序门禁分别为manifest复验、可信promtool验证、离线规则验证、备份/回滚准备、显式人工批准、
  人工配置合并、人工reload、部署后运行验证及必要回滚，`gates_completed=0`且状态全部`not-performed`。
- plan只含来源manifest安全basename、bytes、SHA-256及上述固定状态；不得接受或写入操作者、批准时间、
  签名、target、绝对路径、Prometheus主配置路径、服务身份、reload endpoint、凭据、命令或自由文本，
  避免候选文件伪造批准或运行事实。
- stdout默认预览；文件模式只允许同目录绝对`.deployment.plan.yml/.yaml`，managed普通非reparse、
  ≤64 KiB ASCII/LF旧目标以有界锁、CreateNew临时文件、完整flush和原子replace提交。该能力只生成、
  不执行；不下载/运行promtool，不修改配置/rule_files，不reload/install/调度/联网/DNS探测，不接
  Alertmanager/sender、不读凭据、不碰outbox/备份，也不证明任何门禁已完成。

**受管Prometheus离线人工部署计划只读逐字节验真边界**
- `Test-SentinelEDROperationalPrometheusDeploymentPlan.ps1`接收M4.351a plan、M4.350a七源及全部显式
  策略；八路径须绝对、互异、同一普通非reparse、非卷根目录，plan只接受安全ASCII basename的
  `.deployment.plan.yml/.yaml`普通文件。全部文件限制64..65,536字节、ASCII/LF单尾换行。
- validator先冻结八份role/basename/length/mtime/lowercase SHA-256与完整字节，在3,300秒总硬期限和
  最多30秒等待切片内调用仓库固定M4.351a stdout，补唯一LF后与plan逐字节比较；任务始终stop/remove，
  随后重读八文件并要求全部事实和字节未漂移。验证不修复、不规范化、不重排或改写。
- exact compare锁定sentinel、两条声明注释、schema、`pre-deployment`、`human-only`、三个false状态、
  source manifest安全basename/bytes/hash、gates 9/0，以及九个固定有序且全部`not-performed`的gate。
  任一字段、顺序、状态、空白、编码或源事实漂移均UNKNOWN/3，失败不回显路径、文件名、target、hash、
  bytes、正文、diff、底层error或秘密。
- 该能力只证明plan字节与当前七源/策略一致；不下载/执行promtool，不修改/合并配置或rule_files，
  不reload/install/调度/联网/DNS探测，不接Alertmanager/sender、不读凭据、不碰outbox/备份，也不证明
  九个gate、批准、安装、加载、抓取、评估、通知或回滚发生。

**默认关闭的本地Prometheus textfile profile边界**
- `deploy/docker-compose.yml`提供显式`monitoring` profile，固定Prometheus `v3.5.5` LTS与
  node_exporter `v1.12.1`镜像标签；普通`docker compose up`和普通一键安装均不包含这两个服务。
  `Install-SentinelEDR.ps1 -WithMonitoring`才把profile加入启动参数，`-NoStart`即使与该开关组合也只补
  缺失的loopback端口、端口号和保留期配置，不运行Compose。
- node_exporter用`--collector.disable-defaults`关闭全部默认采集器，只显式开启textfile collector并只读
  挂载`deploy/monitoring/textfile`；因此不会把Docker Linux VM或容器指标冒充Windows宿主机事实，也不
  发布宿主端口。Prometheus只在独立internal网络抓取`node-exporter:9100`，UI默认仅发布到
  `127.0.0.1:9090`。
- 基础`prometheus.yml`只含固定单job抓取，不含`rule_files`且Compose不启用
  `--web.enable-lifecycle`。M4.337a-M4.352a生成和验证的候选规则不会自动装载；规则合并仍须可信
  promtool、备份/回滚、明确人工批准、人工apply/reload和部署后验收。
- `Test-SentinelEDRMonitoringProfileContract.ps1`在PowerShell 7与Windows PowerShell 5.1下证明安装器
  解析、隔离`-NoStart`无Compose调用且秘密不回显、普通/显式profile服务集合、固定镜像/loopback/
  textfile-only/no-lifecycle/no-rule-files以及运行容器集合不变。该契约只验证仓库候选，不拉取镜像、
  不启动监控、不证明目标可达、抓取成功、规则加载或告警投递。
- M4.355a新增纯ASCII/CRLF的`一键安装含监控.cmd`作为Windows显式选择入口；它只调用同一
  `Install-SentinelEDR.ps1 -WithMonitoring %*`，保留系统`powershell.exe`、带引号的入口相对路径、
  全参数透传及固定退出码。普通`一键安装.cmd`逐字节保持不含监控开关；CMD不解析业务参数、不接收
  或输出口令/secret，也不复制Compose逻辑。仓库契约只以假PowerShell捕获argv，不执行真实安装器。
- M4.356a新增`Test-SentinelEDRMonitoringActivationReadiness.ps1`与ASCII/CRLF双击入口，只读检查
  Docker/Compose可用性、默认与显式profile固定服务集合、M4.354a容器态、loopback端口瞬时监听表和
  两固定镜像本地缓存。只输出固定state/reason、profile与镜像0..2计数及port枚举，不输出项目名、路径、
  实际端口、PID、容器/image ID、daemon版本、原始命令输出或error。
- 预检`ready/0`要求profile disabled、Compose精确、端口快照available且镜像2/2已缓存；
  `already-running/1`只表示两个容器running；已知profile/端口/Compose/配置阻塞或缺镜像为`blocked/2`，
  不可判为`unknown/3`。缺镜像reason固定`pull-required`，绝不联网下载；端口只是一拍快照，不能预约，
  全部状态都不证明Prometheus可达、抓取、规则评估或通知。
- M4.357a新增`Enable-SentinelEDRMonitoring.ps1`与ASCII/CRLF双击入口。已有运行态幂等返回且不要求批准；
  其它状态只有`ready`或精确`blocked/pull-required`可继续，交互须逐字输入固定ASCII批准短语，自动化须
  显式传独立批准开关。预检、普通“继续”、安装开关与旧批准记录都不能代替本次启用批准。
- 变更白名单固定为Compose profile中的`node-exporter,prometheus`：仅缺镜像时执行精确service pull，
  再次要求预检ready后以`--no-deps --no-build --pull never`启动两项；从不对核心服务执行通用up，
  也不调用restart/down/remove-orphans、删除镜像或加载规则。任何pull失败都不启动，启动尝试后的
  命令、容器态或HTTP就绪失败只stop/rm两监控容器，镜像、卷和网络缓存可能保留，不能宣称完整回滚。
- 独立Prometheus就绪探针只访问已验证loopback端口的固定`/-/ready`，禁用代理与重定向、限制响应头和
  总期限、使用headers-only完成模式且从不读取/输出正文。HTTP 200只证明Prometheus自身ready；不证明
  node_exporter scrape、textfile事实、规则加载/评估、Alertmanager或通知。M4.357a契约以Fake Docker与
  Fake HTTP覆盖批准、短路、有限回滚、200/非200/redirect/timeout/connect failure/大秘密正文，未真实启用。
- M4.358a新增`Disable-SentinelEDRMonitoring.ps1`与ASCII/CRLF双击入口。Compose精确且profile disabled时
  零修改幂等成功；running或abnormal才允许进入当次批准，交互须逐字固定ASCII短语，自动化须显式独立
  开关。unknown/unavailable、Compose漂移、项目歧义和批准后状态漂移均在变更前失败关闭。
- 停用命令白名单只有同一固定Compose/project/profile下的`stop -t 10 prometheus node-exporter`，随后
  `rm -f -s prometheus node-exporter`且明确不带`-v`。无论原生命令是否丢失响应，均以再次执行有界预检
  得到的权威disabled状态收敛；未disabled只报固定失败，不自动重新启用。禁止down/kill/restart/pull/up/
  build/prune及任何image/volume/network删除，不读取HTTP/logs/metrics，也不触碰七核心服务。
- 该能力只能称“停用并移除监控容器”：固定镜像、`prometheusdata`命名卷、monitoring网络、Compose配置与
  textfile全部保留，便于后续重新启用。真正purge/uninstall必须另立破坏性里程碑并获得单独授权。
  M4.358a双引擎契约只用Fake Docker验证幂等、批准、running/abnormal、并发收敛、stop/rm错误与最终态，
  真实项目仅只读快照；本轮没有执行真实停用器。
- M4.359a新增`Manage-SentinelEDRMonitoring.ps1`和ASCII/CRLF的`一键管理监控.cmd`，一次菜单固定映射：
  1=`Get-SentinelEDRStatus.ps1`、2=启用预检、3=启用、4=停用并保留数据、0=退出；每次只调用一项后退出。
  管理器不调用Docker/Compose/HTTP，不读写配置、日志、metrics或textfile，不实现purge，也不接收、拼接或
  透传任意路径/参数；只能执行四个同目录、普通非reparse的固定脚本。
- 菜单选择只是导航，绝不注入批准短语或向3/4传批准开关；启用和停用脚本仍在各自新进程要求当次批准，
  旧批准、ready/running、“请继续”或重复打开菜单均不能继承。0、空白、EOF与非法选择零子调用；子脚本
  退出码原样传回。M4.359a双引擎契约仅使用含空格隔离目录的四个stub与Fake Docker哨兵，未运行真实
  管理入口、真实子脚本、Docker或HTTP探测。

**高可用（Center）**
- api/ingest/worker 无状态可多副本；PostgreSQL 主从 + Redis 哨兵；对象存储放隔离样本/录像。

---

## 8. 安全编码与合规

- 最小权限：Agent 用 Linux capabilities（`CAP_NET_ADMIN` 封禁、`CAP_DAC_READ_SEARCH` 读文件）替代裸 root。
- 输入即不可信：所有 Agent 上报数据在 Center 侧重新校验、限长、类型白名单。
- 命令执行零拼接：响应动作用系统调用/库（go-iptables、netlink），不用 `sh -c` 拼字符串。
- 隔离样本：加密封存（AES-GCM）+ 只读，防二次触发。
- 审计不可抵赖：所有响应写审计表（append-only），关键操作双人/二次确认（可配）。
- 数据脱敏与模型边界：AI 外发前对 `Finding` 全部动态字段及报告聚合字符串逐字段打码，覆盖密钥/密码、Authorization/Cookie/JWT、Redis `requirepass`、OpenSSH 公钥材料与 PII；普通攻击载荷保留供研判。动态证据经脱敏后 UTF-8 安全夹取并封装成单一 JSON，事件/报告 prompt 分别硬限 256/96 KiB；provider 禁止重定向/第三方正文回显，响应有网络层与业务层双重上限，无 JSON/无效 JSON 只产生固定解析错误类别。事件与报告共用 `CompleteProvider`，统一恢复 Complete/Name/Model panic、合成非 context Provider/SDK error；Provider/Model 身份经控制字符清洗及 64/128 字节上限后才可进入日志、finding、报告。共享文本清洗器最多读取输出预算 4 倍的原始字节并保持 UTF-8 边界，使输出上限同时成为 CPU/内存成本上限。事件继续 best-effort，报告回退确定性叙述。结构化文本清除控制字符后才可落库/告警。模型 verdict 进入事实层后遵守**只抬不降**：AI 恶意风险不能降低 Agent/规则/情报已经成立的 finding 严重度，告警与自动响应消费同一有效值；benign verdict 不参与标题或 ATT&CK 战术归类。可切换本地模型。
- 告警去重边界：每通道固定长度 SHA-256 身份覆盖 Agent、攻击分类、事件/站点、主文件与全部有序实体。pending reservation 不等于成功窗口，sender 成功才按 ticket `Commit`，失败 `Rollback`；迟到结果不覆盖新窗口。已允许路由在单批内并行发送，慢/坏通道不延迟其它健康通道；批次仍等待全通道并继承 Handler context。每个 route 的最外层 panic 边界与普通 sender error 分支都回滚自身 ticket，只记不含原值的固定类别并让其它 route 继续。租户告警策略读取 panic/error 时 fail-open 回退环境策略，无效 severity 有界清洗且不回显。内置 Telegram/Webhook/Email 请求均受 10 秒总超时与 context 双重约束；Email额外要求STARTTLS和TLS 1.2以上，最多50个收件人。所有可能携带第三方正文、URL或SMTP凭据的错误都转换为合成错误。告警动态字段按 UTF-8 字节预算格式化，最坏 Markdown 转义后正文仍不超过 4096 字节。全局键上限 8192、单键 pending 上限 64，满载 fail-open。被抑制的仅是通知，事实层不受影响。
- 威胁情报扩展边界：`Service` 在包内同 goroutine 调用 Provider `Name/Lookup` 与 Store `Get/Put`，统一恢复 panic、吞掉任意 error 正文并只写固定失败类别；单个坏 provider 标记本轮不完整、走短负缓存，但健康 provider 继续聚合。Provider 名称原始扫描最多 256 字节并规范为最多 64 字节小写 ASCII 后才进入 Sources、数据库或 finding。AbuseIPDB/OTX/GreyNoise 共用严格 1 MiB 响应读取器（多读一字节判超限，禁止截断解析）；成功 Assessment 与 Store 读穿 Verdict 统一限制类别/来源集合、标签、国家码、分数，Store IP 重绑查询键且 Reserved 清零，超限无序 Sources 不进入缓存。

---

## 9. 技术栈总览

| 层 | 选型 |
|----|------|
| Agent | Go 1.22+、fanotify/inotify、eBPF(cilium/ebpf)、netlink、bbolt、标准库 mTLS/REST（P2 起可选 gRPC） |
| Center 后端 | Go、Gin、gRPC、GORM、Redis(go-redis)、Ent 可选 |
| 存储 | PostgreSQL 16（+ TimescaleDB 可选做时序）、Redis 7 |
| 前端 | Vue3、TypeScript、Vite、Element Plus、ECharts、Pinia |
| 规则 | Agent 内置检测独立演进；Center `event-v1` 租户增量 DSL（JSON、AND、有界、只增不减），不伪装跨模块共享 |
| AI | OpenAI 兼容接口 / 本地 vLLM，抽象 provider |
| 部署 | Docker Compose（Center）、systemd（Agent）、GitHub Actions CI |
| 可观测 | Prometheus 指标、结构化日志(zap)、OpenTelemetry 可选 |

---

## 10. 扩展能力（需求附加项）落位

| 能力 | 落位设计 |
|------|----------|
| 多站点隔离检测 ✅（M3.7a + M3.7b，见 §9 collectors/siteguard） | 数据模型 `site`（vhost/域名/系统用户/根目录）为一级实体；FIM、WebLog、WebShell 事件均绑定 `site_id`；越权跨站访问/写入触发告警。Agent 侧 `siteguard` 采集器**只读**解析 nginx/apache vhost（`io.LimitReader` 512KB 有界）+ 宝塔根目录发现，产出站点清册（Info）与 6 项隔离审计：跨站共享 docroot、嵌套 docroot、world-writable docroot、docroot root 属主、无用户隔离、跨站符号链接 → `type=vuln` 事件；docroot walk 有界（深度 4/2 万项·不跟随符号链接）、跨扫描去重 + alive-prune 回归再报；跨站 symlink/嵌套/world-writable 经中心 `tacticLookup` 推进 kill chain（纯配置弱点如 shared_docroot/owner_drift 故意不推进）。**只 stat + 有界读配置 绝不写/执行/改**；绝不回显 DB 口令/密钥字节；非 Linux/无站点退化为空。✅ M3.7b 中心侧把 agent 清册（`site_records`）结构化入库到 per-server `sites` 注册表（census-replace + 缺席软删 + 重复折叠 + 空清册永不清库 + 更新保原 id），并对**任意**来源 event/finding 按最长 docroot 前缀盖 `site_id`；M4.91a 起文件路径命中优先，Agent 显式引用仅可在证书绑定服务器的活跃清册内按 canonical UUID/唯一域名解析，跨服务器、歧义或未知引用一律置空（store 不支持 `SiteStore` 则整体旁路），只搬 domain/doc_root/system_user/cms/php_version 五个非机密字段，**零迁移** |
| 可疑进程元数据录像 ✅（M3.8a/M4.237a，见 §6.3） | M3.8a 提供 Center 存储与只读回放；M4.237a 在默认关闭的 Agent process 检测命中上附加单个 metadata-only `exec` 帧，并经现有 Event 管道按来源 Event 幂等落入 `session_recordings`。只记录合成身份、时间与动作摘要；不采集 keystroke、PTY 输出、argv/env、内存、路径、文件正文或完整网络动作。 |
| 蜜罐文件 ✅（M3.6a，见 §9 collectors/honeypot） | Agent 在专用蜜罐目录布放诱饵文件（`.env`/`wp-config.bak`/`config.php`/SQL 转储），周期 **stat-only** 差分：任何修改/删除/目录新增即高危、可选 atime 只读命中（几乎零误报）→ `type=honeypot` 事件经中心 `tacticLookup` 推进 kill chain。JSON 原子基线跨重启、缺失/损坏优雅退空；可选 `deploy` 幂等布放（`O_EXCL` 永不覆盖·绝不越界·凭据全非功能占位）；**全程只 stat 绝不读诱饵内容**（防假凭据入内存 + 防 atime 自污染 + 用不可伪造 ctime 抓改写）。实时 fanotify/中心专表结构化落库待 |
| AI 自动安全报告 + PDF 导出 ✅（M3.3a/M4.234a，见 §6.2） | Worker 定时/按需将主机事件、攻击链、评分聚合成结构化安全报告（HTML/Markdown，中英文）；HTML 可经隔离 Chromium sidecar 按需导出 PDF，AI 失败仍确定性降级 |
| 提权面核查 ✅（M3.9a/M4.9a/M4.10a，见 §9 collectors/privesc） | Agent `privesc` 只读核查 setuid/setgid、Linux 文件能力与 sudo 授权语义。M4.9a 有界解析 sudoers include/续行/User·Runas·Cmnd_Alias，只报告明确非 root 主体以 root 免密执行 ALL、命令目录/glob 或无限制命令执行原语；默认密码型管理员、复杂/混合标签语法静默。M4.10a 对抗审计后进一步把自定义 `runas_default` 下的隐式 RunAs、User/Runas/Cmnd_Alias 与命令列表否定语义、转义 glob、解释器前缀仿冒名全部 fail-closed。Linux 对策略路径逐段 `openat(O_NOFOLLOW)`；事件仅含源文件/行号/合成类别，不含用户名、原始规则或参数。`sudo_privilege_escalation` 与既有精确键均推进 privilege_escalation；只 stat/getxattr/安全有界读，绝不执行或修改，零迁移/零 API 变化。in-memory 提权、内核 exploit、进程时能力变更仍不在这个无特权基线范围内。 |

---

## 11. 里程碑对齐

- **Phase 1**：Agent 框架 + FIM + SSH 检测 + 日志采集 + 上报 + Telegram 告警 + Center 最小 Ingest/存储；中心现已扩展为 Telegram + HMAC-SHA256 签名 Webhook 双通道，租户策略分别热控制，通道凭据仅驻留 Worker 环境。
- **Phase 2**：WebShell 检测（规则引擎 ✅ M2.1 + PHP AST 污点分析 ✅ M3.39a + 静态分类器安全证据读面 ✅ M4.308a）+ 进程安全（✅ M2.2：procfs 差分 + 7 规则）+ 网络监控（✅ M2.3：/proc/net 快照 + inode→pid 归属 + 5 规则）+ 漏洞扫描（✅ M2.4：SSH/Redis/MySQL 配置 + 敏感文件权限基线；✅ M3.40a/M3.41a：Debian/Ubuntu/Rocky/Alma/RHEL 包清单；✅ M4.6a/M4.7a/M4.8a：WordPress/EyouCMS 核心、WordPress 插件/主题及 EyouCMS weapp 私有 ecosystem → Center 本地 OSV 格式精确匹配与逐站漏洞事实）+ 主机持久化/后门基线（✅ M2.5）+ 自动封禁（✅ M2.6）+ 威胁情报
- **Phase 3**：攻击溯源链（✅ M3.1a）+ AI 分析（✅ M3.2a）+ AI 安全报告与隔离 PDF（✅ M3.3a/M4.234a）+ WordPress 专项（✅ M3.4a/M4.5a/M4.6a/M4.7a/M4.235a）+ EyouCMS 专项（✅ M3.5a/M4.5a/M4.6a/M4.8a/M4.235a）+ 蜜罐诱饵文件（✅ M3.6a）+ 多站点隔离核查（✅ M3.7a/M3.7b）+ Center 录像回放与 Agent 可疑进程元数据摄取（✅ M3.8a/M4.237a）+ 提权面核查（✅ M3.9a/M4.9a/M4.10a）+ 完整管理后台

详见 `03-development-plan.md`。
