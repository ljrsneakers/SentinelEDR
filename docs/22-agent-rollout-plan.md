# M4.520a Agent 侧变更上线规划（规划稿）

状态：**只读调研后起草的规划，不是可执行清单，不构成任何批准。** 本文回答"源码里尚未部署的 Agent 侧改动怎样安全地到达
已安装 Agent"，给出交付路径、门禁、顺序、风险和需要依次取得的批准。每一个会改变运行态、主机、数据库、镜像或签名制品的
步骤，都必须在后续单独起草的执行清单（带逐字批准文本）获批后才能做。

调研口径：2026-10-14 读取源码、docs/03、docs/11–docs/18、docs/20 与 AGENTS.md；只做了只读的 `docker ps -a`、
`docker images`、`docker inspect`（非秘密字段）和 `wsl --list --verbose`。没有构建、签名、读取私钥或 `deploy/.env`、
查询数据库、启动 WSL 发行版或改动任何容器。标"推断"的结论来自源码阅读，未在真实主机上实测。

---

## 〇、结论摘要（先读）

1. **实际要"滚"的主机只有一台。** 三个已登记 Agent 中，只有 Ubuntu WSL 内的 `55a0f403-…` 对应真实主机；另两个
   （hostname `m4113`、`audit-command-probe`）是 roles_test.sh 与集成测试写入运行库的夹具身份，没有主机、从未心跳，
   **不能当 canary**。
2. **未部署的 Agent 侧改动远不止 M4.485a–M4.512a。** WSL 上的 daemon 是 `wsl-success-20260827a`（2026-08-27），
   运行中的 installer-renderer 镜像 `8f61c476…` 构建于 2026-08-29T19:42Z（M4.402a），按里程碑顺序二者都早于 M4.403a。
   所以待交付的是 M4.403a–M4.512a 的全部 Agent 侧改动（再加并行中的 M4.518a），其中 M4.404a（维护 CLI wire）与
   M4.413b（`claim_epoch` 协议、v2 本地状态）会改变协议。
3. **已部署 Center 与旧 Agent 的控制轨道不兼容。** Center 自 M4.413c 起要求升级/配置 ACK 携带 `claim_epoch>0` 和
   release 摘要，否则整次心跳 400（`center/internal/ingest/request_boundary.go` 第 54–64 行）。旧 daemon 的 ACK 不带这两个
   字段，因此 **任何旧 daemon（包括 WSL 主机和当前 renderer 新装出来的主机）都无法经 Center 升级轨道完成原地升级**。
   WSL 主机还被围栏 job `11220ff8-…`（`reconcile_required`）占住控制槽。结论：路径 (b) 对 WSL 不可用，与 docs/15
   第3/4阶段结果无关。
4. **daemon 升级轨道只替换 `security-agent`，不替换 updater 和 CLI。** M4.413b 的 v2 状态解析、M4.414a 换位 fsync、
   M4.486a/M4.498a 的 updater 侧加固都在 `security-agent-updater` 里，只能通过新装或手工交付。
5. **建议顺序：** 等 M4.517a（M4.512a 测试）与 M4.518a（D-46）合入 → 合并门禁并冻结 Agent 源码 → 重建并单服务滚动
   installer-renderer → 在一台**新的一次性 Linux 主机**上做新装 canary → 在该主机上做第一次 M4.413b 协议下的签名原地升级
   canary → docs/15 第3/4阶段 → 再决定 WSL 主机怎么处置（建议撤销后重装，或保持冻结作证据）。

---

## 一、当前事实

| 对象 | 事实 | 来源 |
|---|---|---|
| Center 运行栈 | 项目 `sentineledr-m4306`，M4.514d 起保持运行（`LIVE_SINCE_UTC=2026-10-13T18:20:14Z`），schema 107/107 | docs/03 M4.514d |
| 运行容器 | web `d71e2c58a6f0`、api `8f4b52f2abea`、ingest `525af4844a73`、worker `bc9cc62ef1a9`、redis `31ea6d283709`、postgres `6f17e73de0c6`、pdf-renderer `97b57830035a`、installer-renderer `a9c66acd89cb` 均为 Up；migrate-1 `c3265a05011f`、dbroles-1 `7185aac85206` 为 Exited | 本次 `docker ps -a` |
| installer-renderer | 容器 `a9c66acd89cb`，镜像 `sha256:8f61c47661fd…`（`:latest`），RestartCount 0；已有旧回滚标签 `pre-m4402-20260830`（`356e02b213c3`） | 本次 `docker inspect`/`docker images` |
| renderer 内 Agent 版本串 | Dockerfile 以 `-X main.version=m4.329a` 硬编码；`New-AgentInstaller.ps1` 同样硬编码 `m4.329a` | `deploy/agent-installer-renderer.Dockerfile` 第 19、24 行 |
| WSL | `Ubuntu` Stopped，`docker-desktop` Running | 本次 `wsl --list --verbose` |
| WSL Agent | `55a0f403-6b03-481d-a7d1-67d0c3f828be`，Server `5829c6b8-…`，org `…0001`，版本 `wsl-success-20260827a`，amd64，offline | docs/12、docs/15 |
| 围栏 job | `11220ff8-f7da-4a30-912e-e18b767324bd`：`reconcile_required`，claim_epoch 2，围栏时间 `2026-10-13 14:36:51.786151` | docs/03 M4.413c |
| 另两个 Agent | `m4113`：roles_test.sh 第 111–121 行的固定夹具（org `10000000-…-0001`）；`audit-command-probe`：集成测试夹具（推断）；版本/架构/心跳均为 unknown/never | docs/03 M4.408a、roles_test.sh |
| 发行目录 `deploy/agent-releases` | 3 个发行，全部早于 M4.413b：`wsl-success-20260827a`（8,351,896 B）、`wsl-rollback-20260828a`（8,351,896 B，名称与历史 rolled_back job 对应，推断为回滚演练构建）、`m4.412a-maintenance-capability1`（8,773,784 B，`c84f2606…`） | 本次读取 manifest 公开字段 |
| 签名私钥 | `deploy/release-keys/release-signing.key`（只确认文件存在，未读取） | 目录列表 |

---

## 二、Agent 侧变更清单

### 2.1 本批（M4.485a–M4.512a，加并行中的 M4.518a）

类别说明：**协议** = 改 wire/ACK/状态机；**事件形态** = 事件内容变化但 wire 不变；**本地行为** = 只影响本机采集与管线；
**信任读取** = 本机文件读取加固，权限不合格时会失败关闭；**运维工具** = Windows 侧签名工具。

| 里程碑 | 一句话内容 | 所在二进制 | 类别 |
|---|---|---|---|
| M4.485a | release-tool/config-tool 句柄级有界读取、Linux 私钥属主/权限校验、无覆盖原子输出；新增 `coreconfig.Parse`（`Load` 行为不变） | Windows 运维工具；共享配置包 | 运维工具 |
| M4.486a | 发行公钥信任锚单句柄读取（root 属主、无 g/o 写、单链接、≤256 B）；observer 流式哈希 | daemon（Stage）、updater（换位/提交）、upgrade-observer | 信任读取 |
| M4.488a | network `seen` 上限 16,384，超限只删本轮未观察键 | daemon | 本地行为 |
| M4.489a | process 16,384 / privesc 4,096 去重上限 | daemon | 本地行为 |
| M4.490a | vulnscan 去重上限 16,384 | daemon | 本地行为 |
| M4.492a | eyoucms/wordpress `missingChecksums` 每轮剪枝，日志只写 `<invalid>` 标签 | daemon | 本地行为 |
| M4.498a | 配置公钥与 updater `digestFile`/`readState` 单句柄有界读取；`state.json` 为符号链接时失败关闭 | daemon、updater | 信任读取 |
| M4.499a | `stampSite` 只写合法版本令牌，否则省略 `wp_version`/`eyou_version` | daemon | 事件形态 |
| M4.502a | fim/honeypot/process/network 展示路径净化（U+FFFD、2048 B 截断） | daemon | 事件形态 |
| M4.503a | weblog/sshkeys/siteguard/privesc/persist 展示净化、IPv4-mapped 规范化、siteguard 删除 Center 不消费的两个字段 | daemon | 事件形态 |
| M4.504a | WordPress 片段 NUL 压平、cmsinventory 坏组件只丢该项并标 `complete=false`、wp/ey 展示净化 | daemon | 事件形态 |
| M4.512a | D-30：`Emit` 返回受理结果、受理后才提交；周期采集器最多等 30 s；SSH/响应审计保留通道；weblog 共享池上限 512 | daemon | 本地行为（重大） |
| M4.518a | D-46 修复（并行编写中，内容以合入时为准） | daemon（推断） | 待定；若改 wire 或事件形态须在冻结前复核 |

### 2.2 更早尚未到达任何主机的 Agent 侧改动（M4.403a–M4.484a）

| 范围 | 内容 | 类别 |
|---|---|---|
| M4.403a / M4.404a | 维护 CLI 签名升级事务、三拍协调器、updater 三个维护子命令、`quarantinekeyctl -self-test`、维护 wire 与摘要下载 | **协议** |
| M4.410a | `-maintenance-cli-capability` 固定能力输出；`maintenance-bootstrap`（不进安装包） | 本地 |
| M4.413b | daemon/config 命令与 ACK 携带 `claim_epoch`+release 摘要；本地状态 v2；ACK 503 时保留 ACK 与重启意图；带 ACK 的心跳不同拍领取新任务；新增 `upgrade-observer` | **协议** |
| M4.414a | retention 分页卡死、updater 换位前 fsync、keySet 还原 | 本地（含 updater） |
| M4.414c–M4.461a | 约 70 处采集器与检测修复（FIFO 安全打开、遍历上限、签名误报/漏报、配置语义） | 本地行为 / 事件形态 |
| M4.468a、M4.471a–M4.473a、M4.478a、M4.479a、M4.483a、M4.484a | 自动封禁 TTL 启动重建、finding 字段截断与路径帽、离线缓冲计数竞态、config-tool 拒符号链接、关联器 passwd FIFO、去重 TTL 饱和 | 本地行为 / 事件形态 / 运维工具 |

### 2.3 按二进制归集：哪条路径能送达

| 二进制 | 含哪些改动 | (a) 新装 | (b) daemon 升级轨道 | 维护 CLI 轨道 | (c) 手工 |
|---|---|---|---|---|---|
| `security-agent`（daemon） | 绝大多数采集器、管线、Transport、M4.413b 协议 | 是 | 是（仅限已是 M4.413b 之后的 daemon） | 否 | 是 |
| `security-agent-updater` | M4.403a、M4.413b v2 状态、M4.414a、M4.486a、M4.498a | 是 | **否**（设计上不替换稳定 updater，#361） | 否 | 是 |
| `security-agent-quarantinekeyctl` | M4.396a–M4.400a 模式、M4.404a `-self-test` | 是 | 否 | 是（仅限已有可信基线的主机） | 是 |
| `security-agent-retentionctl` | M4.387a 及之后 | 是 | 否 | 否 | 是 |
| `upgrade-observer` | M4.413b/M4.486a/M4.498a | **否**（不在安装包资产清单里） | 否 | 否 | 是 |
| release-tool / config-tool | M4.485a、M4.479a | 不适用：发行脚本每次从源码重新编译 | — | — | — |

---

## 三、兼容性

### 3.1 新 Agent（冻结源码）与已部署 Center（M4.514d、schema 107）

- **协议兼容。** 两端都在 M4.413b 之后：升级/配置 ACK 带 epoch 和摘要；ACK 存储失败时 Center 返回 503，Agent 保留 ACK；
  Ingest 每拍对 `delivered/staged` 任务以同一 epoch 重投（0103 claim 函数），Agent 的 Stage 对同 job/epoch/release 幂等。
- **事件形态兼容。** 0107（M4.509a）已对 M4.502a–M4.504a 登记的 12 项形态缺口做 View 对齐，M4.513a 的落库规范化也已上线；
  这些只在隔离 PG16 上验证过。
- **仍未证明：** 新 Agent 从未在真实 systemd 主机上连接已部署 Center 跑通 注册→心跳→事件→升级 全链路；M4.328a 的升级回滚
  只在单元/集成测试和历史 WSL（旧协议）上发生过。
- **已知残余：** D-48（截断路径致 WordPress/EyouCMS 单事件证据 500）、D-47（`max_packages>10000`）、D-51/D-52（Center 整页预算），
  新 Agent 不会消除它们。

### 3.2 旧 Agent（WSL 主机，以及当前 renderer 新装出的主机）与已部署 Center

- 不带任何升级/配置 ACK 时，心跳、事件批、防火墙命令照常工作。
- 一旦旧 daemon 持有升级或配置 ACK（无 epoch），**整次心跳 400 且永远拿不到 200**：存活不再刷新、防火墙命令不再下发，
  事件批不受影响（docs/17 R3）。旧 daemon 只在 ACK 成功后才重启换位，所以任务会停在 `delivered/staged`。
- Center 下发的 `maintenance_upgrade`、`host_response` 是旧 daemon 不认识的顶层字段；旧客户端心跳解码不拒绝未知字段，会
  **静默忽略**，维护任务因此卡在 `delivered`（推断）。
- 结论：**不得给任何 M4.413b 之前的 daemon 创建 daemon、配置、维护或主机响应任务。** 当前 renderer 新装出的主机同样属于此类。

### 3.3 混装组合（只在手工路径中会出现）

| 组合 | 后果（源码推断，未实测） |
|---|---|
| 新 daemon + 旧 updater | 新 daemon 下一次 Stage 写 v2 `state.json`；旧 updater 只认 v1，`ExecStartPre=…updater prepare` 失败，unit 无法启动（`Restart=always` 加 `StartLimitBurst=10` 后进入 failed） |
| 新 updater + 遗留 v1 `state.json` | 新 `upgrade.Prepare` 对 schema 不是 v2 的任何状态（**包括终态 succeeded/rolled_back**）返回错误（`agent/internal/upgrade/helper.go` 第 27–29 行），`configupdate.Prepare` 同理；ExecStartPre 失败，服务无法启动 |
| 旧 daemon + 新 Center 的 daemon 任务 | 见 3.2：ACK 被 400 拒绝，任务卡住 |

WSL 主机曾有 `bc532364`（succeeded）、`f9a9e259`（rolled_back）两个历史 job，现行代码在终态后保留 `state.json`，所以该主机
**很可能有 v1 `state.json`**（推断，须第3阶段只读确认）。手工替换 updater 之前必须先处理它。

### 3.4 目录中的旧发行

发行目录里的 3 个发行都是 M4.413b 之前的 daemon。Center 只拒绝"目标版本等于当前版本"，**不拒绝降级**，也没有退役或删除发行的
接口。Owner 若把其中任一发行入队给新 Agent：新 daemon 能正常 Stage 并换位到旧二进制，但旧 daemon 不认识 v2 状态，也发不出带
epoch 的 ACK，任务会卡在 `staged`；而卡在 `staged` 的任务无法用 mark 函数围栏（docs/17 R4.3）。`wsl-rollback-20260828a`
推断是一个故意不能 READY 的回滚演练构建。**这三个发行永远不得再次入队。**

### 3.5 新 daemon 读取旧 `agent.yaml`

WSL 主机的配置写于 2026-08；若之后删除或改名了配置键，新 daemon 的严格解析可能拒绝启动。任何手工就地替换之前，都必须先用新源码
离线解析该配置（只读拷贝），本文未核实。

---

## 四、交付路径与门禁

### 4.1 路径 (a)：重建 installer-renderer，供新装使用

**作用**：只影响以后签发的新安装包（Web"安装新探针"），**不改变任何已安装 Agent**。`install.sh` 拒绝覆盖已有安装（第 145 行）。

**前提**

1. M4.517a、M4.518a 合入，对合并后的 Agent 源码复跑完整门禁（`golang:1.22.12-bookworm`、`--network none`、`GOPROXY=off`、
   源码只读；gofmt、`go vet ./...`、`go test -count=1 ./...`、改动包 `-race`；golangci-lint v2.12.2 读取仓库根配置），WordPress
   等文件语义用例在 Linux tmpfs 中运行；记录 agent/center 源码树 SHA-256 作为冻结值。
2. 决定版本串：renderer 与 `New-AgentInstaller.ps1` 都硬编码 `m4.329a`，新旧两批主机会报同一个版本，无法从 Center 区分谁跑的是
   哪份源码。建议改为构建参数并取 `m4.5xxa-install1` 一类可识别值（属代码改动，须单独批准）。
3. 决定构建镜像：renderer 的 agent 构建阶段用 `golang:1.22-alpine`，本机缓存为 `1699c10032ca`（2025-02-05，即 1.22.12 末版）；
   门禁用 `1.22.12-bookworm`。CGO 关闭，差异主要是可复现性。是否固定为 `golang:1.22.12-alpine` 一并决定。
4. renderer 构建会经 `GOPROXY=https://goproxy.cn,direct` 联网下载模块（`go mod download || true`），由 go.sum 校验。

**执行要点**（参照 M4.388a、M4.401a、M4.402a 与 #346、#359、#360）

- 给当前镜像 `8f61c476…` 打新回滚标签（例如 `pre-m4520-<日期>`），保留旧 `pre-m4402-20260830`。
- 构建新镜像后、替换服务前离线证明：amd64/arm64 五个二进制均为对应 ELF（machine 62/183）且有执行位；amd64 daemon 输出新版本串，
  `-maintenance-cli-capability` 精确输出 `maintenance-cli-upgrade-v1`；`quarantinekeyctl` 的 `-self-test` 输出 `status=ok`，四个高权限
  模式缺批准时固定拒绝；真实资产 Builder 门禁（#346）通过。
- 运行栈现在是运行状态，只用 `docker compose -p sentineledr-m4306 up -d --no-deps installer-renderer`；API 的
  `depends_on` 不会因 `--no-deps` 被重启。替换的几秒内 Web 签发会失败。
- 上线后证明：容器 `USER app`、network none、只读根、drop ALL、no-new-privileges、healthy、RestartCount 0，socket 0600；经运行中
  socket 用**无生产权限的占位 token** 签发一个 amd64 包，客户端复算摘要并在受限容器中 `install.sh --verify-only`；含 token 的
  临时卷立即删除；其余 9 个项目容器 ID 逐一不变。
- 执行时只读确认 `AGENT_INSTALLER_ENDPOINT` 是否已配置，只输出"是否存在/长度"，不打印值（docs/20 第二节同法）。

**回滚**：把回滚标签重新标为 `:latest`，`--no-deps --force-recreate installer-renderer`。不涉及数据库。

**不能证明**：真实主机上能装上并注册；已安装 Agent 被更新（不会）；arm64 运行；D-30 在真实负载下的表现。

**建议**：在路径 (a) 完成前，**暂停经 Web 或 `New-AgentInstaller.ps1` 签发新安装包**，否则每装一台就多一台无法原地升级的旧协议主机。

### 4.2 路径 (b)：经 Center 升级轨道做签名 daemon 原地升级

**适用范围**：只适用于 daemon **和** updater 都已是 M4.413b 之后版本的主机，也就是路径 (a) 重建后新装的主机。WSL 主机与当前 renderer
新装的主机都不适用（见 3.2）。

**前提**

1. 一台路径 (a) 新装、在线、与 Center 身份一致的 canary 主机（见第五节）。
2. 同一冻结源码、版本号不同的签名发行 V1（例如 `m4.5xxa-canary1`）。签名前必须先通过 `deploy/Test-AgentDaemonReleaseGate.ps1`
   全门禁（#370、#371：运行器失败或 lint 告警都要停在读私钥之前）。
3. `deploy/New-AgentRelease.ps1` 每次从源码编译 Linux daemon 和 Windows `release-tool.exe`，后者在 Windows 上原生读取私钥签名
   （私钥不进容器、不进 Center）。注意该脚本用 `golang:1.22-alpine`，没有挂模块缓存也没有 `GOPROXY=off`，构建时会联网取依赖；
   执行清单须固定镜像摘要并记录 `go version`。
4. 发行写入 `deploy/agent-releases`（API/Ingest 只读挂载）后，Owner 经 API 登记，API 会重新验证普通文件、大小、摘要、Ed25519 与
   ELF 架构；再为单个 Agent 入队一个任务。

**逐阶段预期**（心跳间隔 30 s）

| 阶段 | 发生了什么 | 建议时限 |
|---|---|---|
| pending → delivered | Ingest claim：状态改 delivered、`claim_epoch` 加一并写 `delivered_at`；之后每拍以同一 epoch 重投 | 2 分钟 |
| delivered → staged | Agent 经 mTLS 摘要端点下载、校验大小/SHA-256/签名/ELF/架构，写 `staged` 与 v2 `state.json(pending)`，下一拍 ACK（带 epoch 与摘要）；ACK 存储失败得 503 并保留 ACK | 3 分钟 |
| staged → succeeded / rolled_back | ACK 成功后 Agent 自我停止，systemd 重启；updater prepare 换位；新进程 READY 后 commit 写 succeeded 并**删除 previous**；新 daemon 下一拍 ACK succeeded。未 READY 则 prepare 恢复 known-good 并 ACK rolled_back | 3 分钟 |
| 总计 | 任一阶段超时或身份漂移即停止新动作 | 10 分钟 |

**超时处置（M4.412d 教训与新协议）**

- `delivered` 不等于失败，也不等于未执行（#372）。新协议下 Ingest 每拍重投，所以"主机持续心跳而任务仍停在 delivered"本身就是异常信号。
- 超时后：不重发、不重启 Agent、不建第二个任务、不直接 UPDATE/DELETE；只能按 #373 先用 API LOGIN 槽调用
  `sentineledr_mark_agent_upgrade_reconcile_required` 围栏（只接受 `delivered` 或已 `reconcile_required`；**卡在 `staged` 的任务无法围栏**），
  再只读取证、`record_observation`、按证据矩阵 `finalize`。这些函数没有 API 路由，只能在 postgres 容器内经本地 socket 以 API 槽执行
  （docs/17 R1）。
- `upgrade-observer` 不在安装包里。canary 主机上取证要么另行投放该二进制（主机写入，须批准），要么只用 root shell 的只读命令
  （`stat`、`sha256sum`、读取 `state.json`）。
- 终态 `execution_unknown` 会持续阻断该 Agent 的三条控制轨道；canary 主机可一次性使用，最终兜底是撤销该 Agent 后重装。

**回滚**：只有"新版本未 READY"时由 updater 自动恢复 known-good。一旦 `succeeded`，previous 已删除，**没有本机一键回退**；
行为回归（例如 D-30 的 30 s 等待造成扫描滞后）只能通过再签发一个修正版本 V2 前滚。不得把目录里的旧发行当回退版本（3.4）。

**不能证明**：updater 本身的更新（轨道不换 updater）；多主机批量；arm64；网络分区下的完成语义（仍是至少一次，不是 exactly-once）。

### 4.3 路径 (c)：手工

| 方式 | 说明 | 结论 |
|---|---|---|
| (c1) `New-AgentInstaller.ps1` | 旧的 M4.244a/M4.327a 流程：改写 `.env` 的 token/SAN 槽并重建 Ingest，包内只有 daemon+updater，没有 retentionctl/quarantinekeyctl，版本串也硬编码 `m4.329a` | 运行栈在线时**不推荐**；Web 签发（M4.374a）经数据库函数播种 token，不重启 Ingest |
| (c2) 撤销 + 手工卸载 + 重新新装 | Owner 按 M4.299a 永久吊销旧 Agent（保留墓碑与历史），在主机上停用并移走 `/opt/security-agent`（产品没有卸载器，需单独设计步骤与备份），再用路径 (a) 签发新包 | 协议最干净；Agent UUID 会变；需决定是否另建 Server 行与 Redis cursor 回收（`retirecursorctl`） |
| (c3) 就地手工替换二进制 | 停服务后同时替换 daemon、updater 并补装两个 CLI，保留证书、配置和缓冲 | 绕过签名事务、known-good 与 READY 回滚（#289），未证明；必须同时换 daemon 与 updater，且先处理 v1 `state.json`（3.3）与旧配置解析（3.5）；须先立设计里程碑 |

### 4.4 维护 CLI 轨道（附带）

路径 (a) 重建后，新装主机会自带含 `-self-test` 的 `quarantinekeyctl`，docs/13 的"初始可信基线 bootstrap"问题对新装主机不再存在。
维护 CLI canary（docs/11/12）可以改在新 canary 主机上做，但不在本规划的关键路径上，须另行批准。

---

## 五、顺序与依赖

```text
M4.517a 测试 + M4.518a D-46 合入
        │
        ▼
合并门禁 + 冻结 Agent 源码哈希（含版本串、构建镜像决定）
        │
        ▼
路径 (a)：重建并单服务滚动 installer-renderer ──► 恢复 Web 签发
        │
        ▼
新的一次性 Linux canary 主机：新装 + 观察期
        │
        ▼
路径 (b)：同一主机上的签名原地升级 canary（可选：回滚演练）
        │
        ▼
（独立链）docs/15 第3阶段离线只读取证 ──► 第4阶段按证据终结
        │
        ▼
WSL 主机处置决定：保持冻结 / (c2) 撤销重装 / (c3) 就地替换
```

1. **docs/15 第3/4阶段必须先于任何 WSL 动作。** 但它们完成后 WSL 仍不能走路径 (b)（3.2）。按现有函数，第4阶段可达的结局（推断，取决于第3阶段事实）：
   - 无 `state.json`、无 staged/previous、当前二进制等于 known-good → 可终结为 `cancelled_before_switch`，控制槽释放；
   - `state.json` 是本 job 的 v1 pending → 只能 `execution_unknown`，控制槽永久阻断；而且一旦开机，旧 updater 会把它换位到 `c84f2606…`；
   - `state.json` 属于更早的 job（例如 `f9a9e259` 的 rolled_back）→ `record_observation` 要求状态里的 job_id 等于围栏 job（0103 第 413 行），
     观察记不进去，也就无法 finalize，任务一直停在 `reconcile_required`。
   这三种情况都应写进第3阶段执行清单的期望表。
2. **另两个 Agent 不能当 canary。** 它们没有主机，也没有可用的客户端证书与私钥。可以用 M4.299a 吊销它们以清理候选列表，但不是必需项，须单独批准。
3. **canary 必须是新主机，而且不能是 `Ubuntu` 发行版。** 可以是新的 WSL 发行版（须开启 systemd）、Hyper-V 虚拟机或其它一次性 Linux。
   它必须能路由到 Agent 端点（M4.374a 记录的默认值是 `https://192.168.50.234:8443`），并信任 `deploy/certs/ca.crt`。
4. **建议先重建 renderer。** 它是唯一能让主机同时获得新 daemon 与新 updater 的受支持路径，也是路径 (b) canary 的前提；影响面是一个无网络、
   无数据库权限的服务，有回滚标签。
5. **M4.517a/M4.518a 之后才冻结。** 两者若再改源码，冻结值和全部离线证明都要重做；不建议为提前一两天滚两次 renderer。

---

## 六、风险

| 编号 | 风险 | 处置建议 |
|---|---|---|
| R1 | **D-30 行为变化（M4.512a）**：周期采集器最多等 30 s（未实测），weblog 等到受理或停机，SSH 不等待；被拒后下一轮重报，同一 IP 的爆破告警可能各发一次；整体是"宁重复不漏"。consumer 是 bbolt 写入，慢盘（例如 WSL VHD）上更容易进入等待 | 先完成 M4.517a，包括 docs/18 第 4.4 节的吞吐实测；canary 观察期（建议 ≥24 h）只读看管线计数日志；受控泛洪测试单列批准 |
| R2 | **D-46**：>2 MiB 的 CMS 清册快照在 `buffer.Enqueue` 处被拒时已受理，摘要已提交且不再重发 | 以 M4.518a 合入版本为准；冻结前复核其是否改变 wire 或事件形态 |
| R3 | **M4.512a 测试债**：docs/16 第 0.2 节列出的回归、背压、保留通道、Sweep、蜜罐、FIM/蜜罐冷基线、tailer、吞吐测试都尚未存在 | 冻结门槛：M4.517a 全部通过；若测试暴露缺陷导致改码，冻结点后移 |
| R4 | **发行私钥**：单把 Ed25519 私钥放在 Windows 工作目录，没有 HSM 与轮换；Windows 上 release-tool 不校验 ACL（`Perm()` 是合成值）；公钥已固化进所有安装包，renderer 只读挂载 `release-signing.pub` | 签名只在门禁通过后、由原生 `release-tool.exe` 按文件读取；私钥绝不挂进容器、绝不交给 Center；签名记录只留公开字段 |
| R5 | **Ubuntu 不得启动**：一旦开机，旧 updater 可能把本 job 换位（若本地是 v1 pending），旧 daemon 也可能带 ACK 被 400 卡住 | 全程保持 Stopped，直到第3/4阶段与 WSL 处置分别获批 |
| R6 | **WSL 全局停止**：`wsl --shutdown` 会停掉 `docker-desktop`，也就停掉正在运行的 Center | 任何 WSL canary 只用 `wsl --terminate <精确发行版名>` |
| R7 | **canary 的真实副作用**：签发会在生产库建 Server/Agent 行（只能吊销，不能物理删除）；canary 事件会进 Findings，若已配置告警通道还可能对外投递 | 在 A4 批准文本中明示；必要时先只读确认告警通道启用状态 |
| R8 | **版本串硬编码 `m4.329a`**：新旧安装包同号，Center 和候选脚本都无法区分源码 | A2 中参数化 |
| R9 | **旧发行可被入队且不阻止降级**（3.4） | 操作规则禁止；另登记待决项，是否增加发行禁用/最小版本门槛 |
| R10 | **updater 不随 daemon 轨道更新**：新装主机的 updater 会永久停在冻结点 | 登记为结构性限制；以后的 updater 修复须新装或另立安全交付机制 |
| R11 | **新 updater 对任何 v1 状态失败关闭**（3.3），使手工替换 updater 后服务无法启动 | (c3) 之前必须设计 v1 状态的证据保全与处置；另登记待决项 |
| R12 | **卡在 `staged` 的任务无法围栏**（docs/17 R4.3）；主机若在 staged 后永久消失，该 Agent 的控制槽就无法释放 | canary 选用可长期保留的一次性主机；最终兜底为吊销 |
| R13 | **observer 不在安装包**：在线 canary 超时取证需额外投放二进制 | 在路径 (b) 执行清单中预先决定取证方式 |
| R14 | **构建可复现性**：发行脚本与 renderer 用 `golang:1.22-alpine`，门禁用 `1.22.12-bookworm`；发行脚本还会联网取模块 | 执行清单固定镜像摘要、记录 `go version` 与 go.sum 哈希 |
| R15 | **没有卸载器**：(c2) 需要手工停用并移走 `/opt/security-agent` | 单独设计，先备份证书、配置与缓冲 |

---

## 七、建议新登记的待决项（编号由 docs/16 统一分配，本文不改 docs/16）

1. 新 updater 的 `prepare/commit` 对遗留 v1 `state.json`（包括终态）失败关闭，导致手工替换 updater 后服务无法启动；是否允许"终态 v1 只观察后放行"。
2. 发行目录中 M4.413b 之前的 daemon 仍可被入队，Center 不阻止降级，也没有发行禁用接口。
3. renderer 与 `New-AgentInstaller.ps1` 硬编码 Agent 版本 `m4.329a`。
4. `upgrade-observer` 不在安装包资产里，在线主机取证需要额外写入。
5. daemon 升级轨道不交付 updater（设计如此），updater 修复缺少远程交付手段。
6. `record_observation` 要求状态 job_id 等于围栏 job；若 WSL 主机的 `state.json` 属于更早 job，第4阶段无法记录观察，job 将永久停在 `reconcile_required`。
7. `New-AgentRelease.ps1` 与 renderer 的 Go 构建镜像未固定补丁版本，发行构建联网取模块。

---

## 八、需要用户依次给出的批准

每一项都只授权该段描述的范围；"请继续"之类笼统回复不跨越任何一项。

**A1（只起草，只读）：Agent 源码冻结与 installer-renderer 重建执行清单。** 起草 `docs/23`，把第四节 4.1 的前提、离线证明、单服务滚动、
上线验收、停止条件、回滚和逐字批准文本写成可执行清单。M4.517a/M4.518a 未合入前，冻结哈希留作占位，合入后补齐。可以马上开始，
批准文本见本节末尾。

**A2（代码改动，不部署）：源码前置小改与合并门禁。** 在 M4.517a/M4.518a 合入后：把 renderer（以及是否同步 `New-AgentInstaller.ps1`）的
Agent 版本串改为构建参数并取可识别值；决定是否把 Go 构建镜像固定到 `golang:1.22.12-alpine`；对合并源码跑完整 Agent 门禁并记录冻结哈希。
不构建 renderer 镜像、不滚动服务、不签名。

**A3（运行态，单服务）：按 docs/23 重建并滚动 installer-renderer。** 允许构建一个镜像（构建期联网取模块）、打回滚标签、离线证明资产、
`up -d --no-deps installer-renderer`、用占位 token 经 socket 签发一个测试包并 `--verify-only`、删除临时卷。不写数据库、不签发真实安装包、
不触碰其它 9 个容器、不启动任何 WSL 发行版。

**A4（新主机，写生产库）：新建一次性 canary 主机并完成一次真实新装。** 明确主机类型与名称（不得是 `Ubuntu`）；Owner 经 Web 签发一个包
（会在生产库建 Server/Agent 行）；在该主机安装并验证注册、令牌清空、心跳在线、版本串、能力串、事件入库与无 4xx；开始观察期。
需明示对外告警可能被触发。不做升级，不做泛洪测试。

**A5（签名与升级）：在 A4 主机上做第一次 M4.413b 协议下的签名原地升级。** 门禁通过后用 Windows 发行私钥签发一个 V1，登记一个发行并为
该 Agent 入队一个任务，总时限 10 分钟；超时只允许围栏→只读取证→按证据终结，不重发、不重启、不改库。回滚演练（故意不能 READY 的
版本）若需要，单列子项批准。

**A6（WSL 取证）：docs/15 第3阶段。** 先另行起草清单，证明能以只读方式附加 Ubuntu VHD（不能证明就停止），并把第五节第 1 点的三种
情况写进期望表；再单独批准执行。全程不启动 Ubuntu。

**A7（WSL 终结）：docs/15 第4阶段。** 看到第3阶段证据后另行批准 record/finalize；制品、观察、审计与原 job 保留。

**A8（WSL 处置）：保持冻结、(c2) 撤销后重装，或 (c3) 就地替换。** 建议在 (c2) 与"保持冻结作证据"之间选择；(c3) 需先完成第七节第 1、6 项
的设计。

可选：吊销两个夹具 Agent；第七节各待决项的实现，均须单独批准。

**A1 可直接批准的文本：**

> 批准 M4.520b：只起草 `docs/23-agent-source-freeze-and-renderer-rebuild-checklist.md`（中文、LF），内容为按 docs/22 第四节 4.1 的
> Agent 源码冻结与 installer-renderer 单服务重建/滚动执行清单及其逐字批准文本；M4.517a/M4.518a 未合入前，冻结哈希以占位符表示。
> 允许的核实只限读取源码与文档、计算文件与源码树 SHA-256、`docker ps`/`docker images`/`docker inspect`（只输出非秘密字段）和
> `wsl --list --verbose`。禁止构建或拉取镜像、运行门禁容器、修改代码/compose/`.env`、读取私钥或 `.env` 正文、启动/停止/重建任何容器、
> 启动任何 WSL 发行版、查询或写入数据库、签发安装包或签名。

---

## 九、本规划明确不做、不证明

- 不构建、不签名、不登记发行、不创建任务、不滚动任何服务、不启动或挂载 Ubuntu、不查询数据库。
- 不证明新 Agent 在真实主机上可用，不证明 D-30 的 30 s 取值合适，不证明 arm64 运行，不证明 Ubuntu 主机上的任何本地事实。
- 不修改 docs/03、docs/16、AGENTS.md 或代码；第七节只是登记建议。

---

## 十、引用

- AGENTS.md 铁律 #288–#290（签名新装/升级/配置）、#346、#353、#359–#374、#393；用户所列 #400 在当前铁律列表中不存在（止于 #399），
  本文按 M4.400a 进度行理解，它与本次上线的关系仅在于 `quarantinekeyctl` 的版本。
- docs/03：M4.402a、M4.404a–M4.412d、M4.413a–M4.413c、M4.485a–M4.512a、M4.514d。
- docs/11–docs/15（维护 CLI canary、bootstrap、daemon 能力升级、stale-delivered 收敛）；docs/16 D-30、D-46；docs/17 R1–R4；docs/18 第四节。
- 源码：`center/internal/ingest/request_boundary.go`、`center/internal/ingest/server.go`、
  `center/internal/migrate/sql/0103_agent_upgrade_reconciliation_protocol.up.sql`、`agent/internal/upgrade/{upgrade,helper,observation}.go`、
  `agent/internal/configupdate/helper.go`、`agent/internal/core/transport/{client,wire}.go`、`agent/cmd/update-helper/main.go`、
  `deploy/agent-installer-renderer.Dockerfile`、`deploy/docker-compose.yml`、`deploy/New-AgentRelease.ps1`、`deploy/New-AgentInstaller.ps1`、
  `deploy/agent-installer/install.sh`、`deploy/systemd/security-agent.service`、`center/internal/agentinstaller/installer.go`。
