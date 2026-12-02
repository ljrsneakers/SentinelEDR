# 第3阶段（M4.519a）不开机离线只读取证执行清单

> 2026-10-14 第一版。对应 `docs/15` 第四节第3步“不启动发行版的离线只读取证”。

状态：**只读调研完成，第3阶段未执行任何步骤**。本文件冻结执行范围、命令、证据分类、停止条件与收尾边界；它本身不授权复制或读取
Ubuntu磁盘、启动任何容器、写入数据库或启动WSL发行版。调研只使用了 `wsl.exe --help/--list --verbose/--version`、注册表只读、
文件元数据、Windows事件日志只读查询、`docker ps/inspect/image ls/volume ls/version/info` 与仓库源码阅读；**没有打开、哈希、复制、
附加或挂载 VHDX，没有执行 `wsl --mount`，没有启动任何发行版，没有查询数据库**。

固定对象（全文引用）：

| 项目 | 值 |
|---|---|
| Ubuntu 发行版 | `Ubuntu`（WSL2，默认发行版`*`），调研时 `Stopped` |
| 原始磁盘 | `C:\Users\77986\AppData\Local\wsl\{4f758c85-c813-450d-a675-1986f44ec91f}\ext4.vhdx` |
| 原始磁盘元数据（调研时） | 长度 6,940,524,544 B；创建 `2026-03-30T12:00:31.844Z`；最后写入 `2026-09-17T08:02:51.957Z`；属性 `Archive`；非只读 |
| daemon job | `11220ff8-f7da-4a30-912e-e18b767324bd`，当前应为 `reconcile_required`，`claim_epoch=2`，RRA `2026-10-13 14:36:51.786151` |
| Agent / Server / Org | `55a0f403-6b03-481d-a7d1-67d0c3f828be` / `5829c6b8-a83e-4e93-aed6-90cfee0bff77` / `00000000-0000-0000-0000-000000000001` |
| actor | `db0e8665-4fe8-4c06-9f0a-f452f12553d5`（job 的 `requested_by`，M4.413c S8 同一人） |
| 本 job release | `agent-m4412a-maintenance-capability1-linux-amd64`，SHA-256 `c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342`，8,773,784 B |
| 预期 known-good | `wsl-success-20260827a-linux-amd64`，SHA-256 `b3f5ed505c965b31aef0879cecc1f76203bc8850a64533af3b76d0ff7e3e1d66`，8,351,896 B（job `bc532364-58e9-424f-8a97-e3331d507191` succeeded） |
| 前一回滚 release | `wsl-rollback-20260828a-linux-amd64`，SHA-256 `34522db9d92b7a6c5b6e902d83a50a59020dfd728d47397890fb8be69ef88c0c`（job `f9a9e259-b89c-430d-a4bf-b49a0d3e30eb` rolled_back） |
| 发行公钥 | `deploy/release-keys/release-signing.pub`，73 B，SHA-256 `a7a5818f93b54efc53379e7fe8e4fc3317744bf43eb23aabeb7761e13cdc356b` |
| 运行栈（M4.514d起在线） | postgres `6f17e73de0c6`、redis `31ea6d283709`、api `8f4b52f2abea`、ingest `525af4844a73`、worker `bc9cc62ef1a9`、web `d71e2c58a6f0`、pdf-renderer `97b57830035a`、installer-renderer `a9c66acd89cb` |
| 取证目录 | `C:\Users\77986\sedr-m4519-forensics`（调研时不存在；继承用户目录仅 SYSTEM/Administrators/本人 的ACL） |

`known-good`与回滚release的SHA-256来自 `deploy/agent-releases/*.json` 公开manifest（只读读取版本字段）与 docs/03 M4.328a 后批次记录，
**尚未以数据库证实**；F3 会在运行库只读核对，不一致即停止。

---

## 〇、可行性结论与风险（执行前必须先读）

### V1 可行性结论：采用“字节副本 → 只读派生 → 只读loop → ro,noload”，只读可以分层证明

本机事实（2026-10-14 只读核实）：WSL 2.6.3.0、内核 6.6.87.2-1；Docker Desktop 29.7.2（WSL2 后端，overlayfs，内核
`6.6.87.2-microsoft-standard-WSL2`）；当前 PowerShell **未提升**（`ADMIN=False`）；`Mount-VHD`（Hyper-V 模块）与
`Mount-DiskImage`（Storage 模块，有 `-Access` 参数）存在；`wsl --mount` 只有 `--vhd/--bare/--name/--type/--options/--partition`，
**没有对磁盘附加本身设只读的选项**（`--options ro` 只作用于其后的文件系统挂载，`--bare` 时不挂载）。本地镜像中**没有任何含
`qemu-img` 的镜像**；有 `alpine:3.24`（`28bd5fe8b56d`）与 `golang:1.22.12-bookworm`（`3d699e4d15d0`）。

| 方法 | 前提 | 能否证明只读 | 结论 |
|---|---|---|---|
| **A** Windows侧字节复制 → 副本以 `:ro` bind 进 `--network none` 容器 → `qemu-img -U` 转为稀疏 raw → `losetup --read-only` → 超级块门禁 → `mount -o ro,noload` → overlay(tmpfs上层)+chroot 运行原版观察器 | 无需管理员；需一次联网 `apk` 构建工具镜像；Docker Desktop privileged 容器可用 loop/overlay | **能**：①原盘只被 `Get-FileHash` 与 `File.Copy` 以读方式打开，前后 SHA-256、长度、最后写入时间相同；②副本前后 SHA-256 相同；③容器内副本为只读 bind，`qemu-img -U` 只读共享打开；④loop 设备 `blockdev --getro`=1，内核拒绝任何块写入；⑤ext4 以 `ro,noload` 挂载（不重放 journal）；⑥卸载后 `qemu-img compare` 证明派生 raw 与副本逐块一致 | **采用** |
| B `wsl --mount --vhd <副本> --bare` + 容器内 `blockdev --setro` | 需管理员（当前会话非提升） | **宿主层不能证明**：WSL 以读写方式打开 VHDX，VHDX 层可能改写头部/日志；只能靠副本哈希事后发现 | 不采用；需另行批准 |
| C `Mount-VHD -ReadOnly` / `Mount-DiskImage -Access ReadOnly` | 需管理员 | 宿主层可只读附加，但 Windows 不能原生读 ext4；把只读磁盘再经 `wsl --mount \\.\PHYSICALDRIVEn` 直通给 VM 未经验证 | 不采用 |
| D 启动 Ubuntu、`wsl --export`、对原盘 `wsl --mount` | — | 原盘以读写方式附加；若本地 state 为 pending，systemd `ExecStartPre=updater prepare` 会**不经 Center 自主换位** | **禁止**（docs/15 第3步） |
| E 7-Zip 等 Windows 侧 ext4 解析 | — | 只读，但拿不到 uid/nlink 与逐段 `O_NOFOLLOW` 语义，无法生成 0103 可接受的观察 | 不采用 |
| F `qemu-nbd --read-only` | WSL2 内核 nbd 模块（未核实） | 可 | 未核实，不采用 |

**结论：第3阶段可行，采用方法A，只读在宿主文件、容器挂载、块设备和文件系统四层都可证明，且原盘从不被附加。**
方法A的硬前提是 F2 工具镜像构建成功、F5 超级块门禁为 `clean` 且无 `needs_recovery`。任一不满足即停止，**不退化为方法B–D**。

### V2 原盘在 2026-09-17 被写入过，而 docs/03 没有任何对应记录

- 原盘最后写入时间为 `2026-09-17T08:02:51.957Z`，晚于全部已记录的 Ubuntu 活动（最后一次为 M4.412d，2026-08-31，随后“精确终止Ubuntu恢复Stopped”）。
  docs/03、AGENTS.md 中没有 2026-09-17 的任何条目。
- Windows 事件日志只读查询（07:00–09:30Z）：`Hyper-V-Compute-Operational/Admin` 无事件；`Hyper-V-VmSwitch-Operational` 只有周期性
  OID_GEN_STATISTICS 告警（两块 vNIC）；System 日志显示 07:52:32Z Windows 更新安装了 `OpenAI.Codex`。**无法据此确定是谁、以何种方式打开了磁盘**。
  Ubuntu 是默认发行版，任何不带 `-d` 的 `wsl.exe`/`bash.exe` 调用都会启动它。
- 含义：当时 Center 全部停止（2026-08-31 至 2026-10-13），即使 Ubuntu 曾启动并运行 Agent，也不会留下心跳。若彼时本地 state 为本 job 的
  `pending`，已安装的旧 updater 会在 `ExecStartPre` 自主换位，current 可能已是候选 `c84f…`。F5 读取的超级块 `Last mount time/Last write time`
  与固定文件 mtime/ctime 用于解释这次写入，但只记入证据，不进入数据库。
- 执行窗口内同样存在被意外启动的风险：执行期间不得运行可能调用 WSL 默认发行版的工具；F4 与 F9 以“Stopped + 长度/最后写入时间/哈希不变”收口。
  若 F0 时最后写入时间已不再是 `2026-09-17T08:02:51.957Z`，说明本清单之后磁盘又被写过，停止并重新起草。

### V3 观察器不支持根前缀，只能 chroot 运行原版二进制

`agent/cmd/upgrade-observer` 只要有任何参数就固定失败（`len(os.Args)!=1`），路径在 `internal/upgrade/observation.go` 中硬编码：

| 观察字段 | 固定路径 | 是否允许缺失 | 读取上限 | 是否保留正文 |
|---|---|---|---|---|
| state（决定 outcome） | `/opt/security-agent/update/state.json` | 是（缺失=`no_durable_state`） | 8 KiB | 是（解析、验签） |
| `current` | `/opt/security-agent/bin/security-agent` | 否 | 128 MiB | 否（流式哈希） |
| `staged` | `/opt/security-agent/update/staged` | 是 | 128 MiB | 否 |
| `previous` | `/opt/security-agent/update/previous` | 是 | 128 MiB | 否 |
| `updater` | `/opt/security-agent/bin/security-agent-updater` | 否 | 128 MiB | 否 |
| `unit` | `/etc/systemd/system/security-agent.service` | 否 | 1 MiB | 否 |
| `public_key` | `/opt/security-agent/certs/release-signing.pub` | 否 | 1 KiB | 是（用于验 state 中 release 签名） |

Linux 实现从 `/` 起逐段 `openat(O_DIRECTORY|O_NOFOLLOW)`，末段 `O_NONBLOCK|O_NOFOLLOW`，要求普通文件、`size>0`、不超上限、`nlink==1`，
前后 `fstat` 的 dev/ino/size/mtime 不变；输出 `sentineledr-agent-upgrade-observation-v1` 单行 JSON，最后一个字段 `evidence_sha256`
是去掉该字段后的规范 JSON 的 SHA-256。失败时只输出 `status=unknown reason=observation_failed` 并退出 1。

为了不改源码、又保持“从根逐段不跟随符号链接”的原语义，F5 在 ext4 只读挂载之上叠一层 overlay（下层只读、上层为容器内 tmpfs），只把观察器
放进上层根目录，然后 `chroot` 运行。overlay 不会写下层，块设备本身也是只读。F5 另以 `stat`/`sha256sum` 对同一组路径做独立交叉核对，
两者任一不一致即停止。

### V4 0103 证据矩阵对本 job 的实际可达性（关键发现）

`sentineledr_record_agent_upgrade_observation`（0103 第343–468行）只接受四种 state 组合：
①`none/none/no_durable_state` 且四个 state 字段全为 NULL；②`none/invalid/invalid` 且四个字段全为 NULL；③`release-v1` 且
`state_job_id=本job`、`claim_epoch` 为 NULL 或 0、release 摘要与 from_version 一致；④`release-state-v2` 且 epoch 等于当前 epoch。
另外要求 job 为 `reconcile_required|execution_unknown` 且 epoch=2，`known_good_sha256` 必须等于同 Agent 某个 `succeeded` 且
`target_version=wsl-success-20260827a` 的 job 的 release 摘要，六个文件事实必须通过 `sentineledr_upgrade_file_fact_valid`
（存在时恰7键、`regular=true`、uid=0、nlink=1、size 1..128 MiB、mode 0..511；current/updater/unit/public_key 必须存在）。

代码阅读得出的推论（**未经磁盘证实**）：

1. **state.json 不会被终态清除。** `Commit` 写 `succeeded` 后只删 `previous`；`markRolledBack` 只改状态；`Stage` 只有在下载、验签、ELF
   验证都成功后才覆盖 state.json。所以 2026-08-28 job `f9a9e259…` 回滚后留下的 v1 `rolled_back` state 会一直保留，除非 M4.412d 的旧 Agent
   完成了 Stage。
2. 因此**最可能的观察结果是“他 job 残留 state”**：`outcome=rolled_back`、`state_job_id=f9a9e259-…`、`state_release_sha256=34522db9…`、
   staged/previous 不存在、current=`b3f5…`。这实际意味着“本 job 从未形成持久 Stage”，但 0103 **四个分支都要求 `state_job_id=本job`**，
   该结果**无法记录**，函数返回 NULL。docs/17 R4.2 认为对本 job“唯一可达的确定终态是 `no_durable_state → cancelled_before_switch`”，
   实际上这条路径也被残留 state 挡住，需要另立里程碑扩展协议。**本清单不设计、不实施该扩展**，遇到即在 F7 停止（只保留本地证据）。
3. 若旧 Agent 完成了 Stage（或 V2 那次启动发生了自主换位），state 为本 job 的 v1。0103 可以记录，但第4阶段只能 finalize 为
   `execution_unknown`（R4.2：`succeeded/rolled_back` 要求 v2）。
4. 两个早于 M4.413b 的二进制都不会写 v2；若出现 v2，属于无法解释的异常，停止。
5. `invalid`（state 存在但解析或验签失败）在 0103 中可记录，但原因可能只是旧格式兼容问题。本清单把它视为**需人工分析的歧义**，停止不记录。

所以本阶段**只在 N1 与 J1 两类（第四节）时写入 Center**；其余一律停止，只保留本地证据。

### V5 运行栈在线的影响

- Center 自 M4.514d（LIVE_SINCE `2026-10-13T18:20:14Z`）在线。新 Ingest 对 `reconcile_required` 的 job 不领取（M4.413c S8e 探针 `0|0`），
  Ubuntu 保持 Stopped，Agent 不会连接。本阶段只通过 `docker exec` 进入运行中的 postgres 执行列出的只读查询与 record 函数，
  **不启停、不重建任何运行栈容器**。
- 没有 API 路由调用 record/finalize（docs/17 R1 仍成立），唯一路径是 postgres 容器内经本地 trust socket 以 **API LOGIN 槽**
  `sentineledr-api-a` 运行 psql；不需要也不得读取任何口令。actor 只能由运维声明，沿用 job 的 `requested_by`。
- 0103 的 record 写入不可变观察表并追加 `agent_upgrade.observation_recorded` 审计；该 action 不在 `api_audit_activity` 允许集内
  （docs/17 R4.4），**不展示，也不会导致审计目录500**，验收直接查 `audit_logs`。API 没有观察表的 UPDATE/DELETE，提交后**无法撤销**。

### V6 秘密与敏感副本

- 本流程**不需要任何秘密**：不读 `deploy/.env`、`release-signing.key`、`config-keys`、证书私钥，不读容器环境变量值，psql 走本地 trust。
- 但**副本与派生 raw 含 Ubuntu 整盘内容**，包括 Agent mTLS 私钥、配置与系统凭据文件。因此：副本只放在继承“仅本人/SYSTEM/Administrators”
  ACL 的 `C:\Users\77986\sedr-m4519-forensics`，**不放 `C:\tmp`**（调研时 `C:\tmp` 对 Everyone 为 FullControl）；派生 raw 放在
  专用 Docker 卷，取证完成后**立即删除**；取证脚本只读七个固定路径与八个固定目录的元数据，不读其它任何文件正文。
- privileged 容器理论上可访问 Docker VM 的全部设备。只运行本文冻结的脚本，`--network none`、根文件系统只读、只挂四个指定目录/卷。

### V7 其它

- **journal**：若超级块含 `needs_recovery` 或状态不是 `clean`，`noload` 只能看到 journal 之前的旧视图，可能恰好漏掉最后一次 state 写入；
  而重放 journal 需要写。此时 F5 以 `GATE=needs_recovery|not_clean` 停止。在第二个一次性派生上重放 journal 属于另一项批准，不在本清单内。
- **captured_at** 是观察器在容器中运行时的时钟，不是复制时刻。二者之间 Ubuntu 一直 Stopped、原盘哈希不变，所以观察等于记录时的盘上事实。
  PostgreSQL 会把纳秒四舍五入到微秒；重放用同一字面值，结果相同。
- **补充事实**（文件 mtime/ctime、update 目录名清单、超级块挂载/写入时间、`.staged.tmp` 等残留）在 0102/0103 中没有对应列，
  只写入本地证据并记入 docs/03，不进入数据库。
- **ACL 位置**：观察中的 `mode` 是十进制权限位（如 0700→448），`stat %a` 是八进制，交叉核对时须换算。
- **默认发行版**：本流程不修改 WSL 默认发行版，也不执行任何会启动它的命令。

---

## 一、前置条件（全部可机器验证；任一项不满足就不开始）

| # | 条件 | 验证 |
|---|---|---|
| G1 | 用户已逐字批准第九节文本 | 人工核对 |
| G2 | `wsl --list --verbose` 只有 `Ubuntu Stopped 2` 与 `docker-desktop Running 2` | F0 |
| G3 | 注册表 Ubuntu 的 `BasePath` 等于固定对象表路径；原盘长度、最后写入时间、属性与固定对象表一致 | F0 |
| G4 | 运行栈8个容器ID与固定对象表一致且 running；记录 RestartCount/StartedAt 基线。`loong-pg`、`discord-bot`、`findx_redis`、`findx_postgres` 只记录基线 | F0 |
| G5 | 下表 18 项文件 SHA-256 逐项一致；`agent\internal\upgrade` 非测试 `.go` 文件恰 11 个；迁移文件恰 107 个 | F0 |
| G6 | `golang:1.22.12-bookworm` 为 `3d699e4d15d0…`，`alpine:3.24` 为 `28bd5fe8b56d…`；不存在名称以 `sedr-m4519` 开头的容器、卷或镜像 | F0 |
| G7 | modcache 含 `golang.org\x\sys@v0.4.0` 及 `cache\download\golang.org\x\sys\@v\v0.4.0.zip` | F0 |
| G8 | C 盘可用空间不少于 40 GiB（副本 6.94 GB + Docker 数据盘内 raw 至多同量 + 余量） | F0 |
| G9 | `C:\Users\77986\sedr-m4519-forensics` 不存在；创建后其 ACL 只有 SYSTEM、BUILTIN\Administrators、`没有清风了\77986` 三项 FullControl（可另有一项 `S-1-15-3-…` 仅 Traverse），没有 Everyone/Users/Authenticated Users | F1 |
| G10 | 运行库 job、围栏、三轨、Agent、审计、观察计数、LOGIN 槽与历史 job 与 F3 期望逐字节一致 | F3 |
| G11 | 执行期间不编辑仓库，不运行任何可能调用 WSL 默认发行版的程序 | 人工 |

冻结哈希（2026-10-14 调研时现场计算）：

| 文件 | SHA-256 |
|---|---|
| `agent/cmd/upgrade-observer/main.go` | `bd74cf4acef3a5a799d49c56b33546d7e0ba5410f8483b6f9f5e7eb391802619` |
| `agent/internal/upgrade/executor.go` | `8ae6897669ed56eebc8fd59d61b861a0bb711531638041313ae26d8249a0f563` |
| `agent/internal/upgrade/helper.go` | `9f9e6790bc8563cf9577dd5095eb1862ba34d16e575d9bcdadf0925896793bc5` |
| `agent/internal/upgrade/observation.go` | `d909ae3ab4208e2ebabce84cc151e893013690a8e7f8afd22c76ba483f8a2deb` |
| `agent/internal/upgrade/observation_linux.go` | `5657e8549c39fc3ba2e85d9a5a78c0232856ffbd1dbfa310f9b76d6719b6ee06` |
| `agent/internal/upgrade/observation_other.go` | `ae41e3a2a052a4bedbdac0c8f15237a9cd07bf973428334e494556e207aeece5` |
| `agent/internal/upgrade/rooted_open_linux.go` | `4abb0ae40ce7f7475afcad8bf3d1eae21fbabea811a20194a93ce33654628cd8` |
| `agent/internal/upgrade/trust_anchor_linux.go` | `019cb24d43c3628863a8bf95998de0206c35f7bb68d6fe9112c2030bbc838ab7` |
| `agent/internal/upgrade/trust_anchor_other.go` | `9cb6284f55dafa2f228ebb7ad9daaa03e0631422611ff5d7d5b2621073aff6e7` |
| `agent/internal/upgrade/update_file_linux.go` | `18a5910124b225ddae51617835c795f163ffd71d4ddb712936fd42c065edefdc` |
| `agent/internal/upgrade/update_file_other.go` | `41f70335c1b48c842d1674196df8ecd2a18602626a9033f70a3ef7c82aa571a4` |
| `agent/internal/upgrade/upgrade.go` | `1f48aff3d964627fd9f71a6ef7e414a33641e639d62e800f12d3139a0c0fd090` |
| `agent/go.mod` | `ee1f74f41adcdaa3f04f348a42fca916052164e4f217bc611276fe385cadfbc7` |
| `agent/go.sum` | `187d3a5d805474d9929e5822477b6b35ee663278f7486577b8bad6de95797196` |
| `center/internal/migrate/sql/0102_agent_upgrade_reconciliation_schema.up.sql` | `2bd0e53a383b925ff53e48e18ba7acb70ea2d65f72d819af2e6ed393d1925d27` |
| `center/internal/migrate/sql/0103_agent_upgrade_reconciliation_protocol.up.sql` | `22fba625773d44e030a83dd40774e0690a23ad3ce10dff5366da2c7b9ad5189e` |
| `deploy/docker-compose.yml` | `783badf69103762ed445328dd75a891ef8ccf9f3e9fff2afbf8e9f3817dbf174` |
| `deploy/release-keys/release-signing.pub` | `a7a5818f93b54efc53379e7fe8e4fc3317744bf43eb23aabeb7761e13cdc356b` |

第三节 F5 的取证脚本由 F1 从本文件逐字节抽取，抽取结果 SHA-256 必须为
`734b2c1e7a694f3e706ca7bf2518a7e716ba0b9fe691ea84bf7111f39b069988`。

---

## 二、辅助定义

每次调用都先在 PowerShell 7 中加载以下定义。命令中不得出现中文引号（M4.514d 偏差教训）。

```powershell
$Root   = 'C:\Users\77986\Desktop\杀毒'
$F      = 'C:\Users\77986\sedr-m4519-forensics'
$Vhd    = 'C:\Users\77986\AppData\Local\wsl\{4f758c85-c813-450d-a675-1986f44ec91f}\ext4.vhdx'
$Job    = '11220ff8-f7da-4a30-912e-e18b767324bd'
$Agent  = '55a0f403-6b03-481d-a7d1-67d0c3f828be'
$Org    = '00000000-0000-0000-0000-000000000001'
$Actor  = 'db0e8665-4fe8-4c06-9f0a-f452f12553d5'
$Rel    = 'c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342'
$KnownGoodExpected = 'b3f5ed505c965b31aef0879cecc1f76203bc8850a64533af3b76d0ff7e3e1d66'
$RollbackRel = '34522db9d92b7a6c5b6e902d83a50a59020dfd728d47397890fb8be69ef88c0c'
$PubKeySha = 'a7a5818f93b54efc53379e7fe8e4fc3317744bf43eb23aabeb7761e13cdc356b'
$Pg     = '6f17e73de0c6'
$ApiLogin = 'sentineledr-api-a'
$Tools  = 'sedr-m4519-forensics-tools:local'
$RawVol = 'sedr-m4519-raw'
$Stack  = 'postgres','redis','api','ingest','worker','web','pdf-renderer','installer-renderer'
$Others = 'loong-pg','discord-bot','findx_redis','findx_postgres'
$env:WSL_UTF8 = '1'
function Get-Sha([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }
function Get-VhdFacts([string]$Path) {
  $i = Get-Item -LiteralPath $Path
  '{0}|{1}|{2}' -f $i.Length, $i.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $i.Attributes
}
function Get-ContainerBaseline {
  foreach ($s in $Stack) { docker inspect --format '{{.Name}} {{printf "%.12s" .Id}} {{.State.Status}} {{.RestartCount}} {{.State.StartedAt}}' "sentineledr-m4306-$s-1" }
  foreach ($n in $Others) { docker inspect --format '{{.Name}} {{printf "%.12s" .Id}} {{.State.Status}} {{.RestartCount}} {{.State.StartedAt}}' $n }
}
function Invoke-PgOwnerRO([string]$Sql) {
  "BEGIN READ ONLY;`n$Sql`nCOMMIT;" | docker exec -i $Pg psql --no-psqlrc --no-password `
    --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet --username=sentinel --dbname=sentineledr
}
function Invoke-PgAs([string]$Login, [string]$App, [string]$Sql) {
  $Sql | docker exec -i $Pg psql --no-psqlrc --no-password --set=ON_ERROR_STOP=1 `
    --tuples-only --no-align --quiet "dbname=sentineledr user=$Login application_name=$App"
}
$JobRow = @"
SELECT concat_ws('|',(SELECT count(*) FROM schema_migrations),(SELECT max(version) FROM schema_migrations),
  j.status,j.claim_epoch,j.org_id,j.agent_id,j.release_id,r.sha256,r.size_bytes,j.from_version,j.target_version,
  to_char(j.created_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  to_char(j.delivered_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  to_char(j.reconcile_required_at AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  j.staged_at IS NULL,j.completed_at IS NULL,j.requested_by)
FROM agent_upgrade_jobs j JOIN agent_releases r ON r.id=j.release_id WHERE j.id='$Job';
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
$Tracks = @"
SELECT concat_ws('|',
  (SELECT count(*) FROM agent_upgrade_jobs WHERE status::text IN ('pending','delivered','staged','reconcile_required','execution_unknown')),
  (SELECT count(*) FROM agent_upgrade_jobs WHERE id='$Job' AND agent_id='$Agent' AND status::text='reconcile_required'),
  (SELECT count(*) FROM agent_config_jobs WHERE status::text IN ('pending','delivered','staged','reconcile_required','execution_unknown')),
  (SELECT count(*) FROM agent_maintenance_upgrade_jobs WHERE status::text IN ('pending','delivered','staged','activated','execution_unknown')),
  (SELECT count(*) FROM agent_upgrade_jobs WHERE status::text='execution_unknown')
    +(SELECT count(*) FROM agent_maintenance_upgrade_jobs WHERE status::text='execution_unknown'),
  (SELECT count(*) FROM agent_maintenance_releases),(SELECT count(*) FROM agent_maintenance_upgrade_jobs),
  (SELECT string_agg(action,',' ORDER BY id) FROM audit_logs WHERE target_type='agent_upgrade' AND target_id='$Job'),
  (SELECT count(*) FROM agent_upgrade_reconciliation_observations WHERE job_id='$Job'),
  a.status,a.version,to_char(a.last_heartbeat AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US'),
  s.id,s.org_id=a.org_id,s.status::text<>'revoked',s.deleted_at IS NULL)
FROM agents a JOIN servers s ON s.id=a.server_id WHERE a.id='$Agent';
"@
$Slots = @"
SELECT concat_ws('|',
  (SELECT string_agg(rolname,',' ORDER BY rolname) FROM pg_roles WHERE rolname IN ('sentineledr-api-a','sentineledr-api-b') AND rolcanlogin),
  (SELECT count(*) FROM pg_hba_file_rules WHERE type='local' AND database=ARRAY['all'] AND user_name=ARRAY['all'] AND auth_method='trust'),
  (SELECT count(*) FROM users WHERE id='$Actor' AND org_id='$Org' AND role='owner' AND is_active AND deleted_at IS NULL));
"@
$History = @"
SELECT concat_ws('|',
  (SELECT count(*) FROM agent_upgrade_jobs WHERE agent_id='$Agent'),
  (SELECT string_agg(concat_ws(':',j.id,j.status,j.target_version,r.sha256),',' ORDER BY j.created_at,j.id)
     FROM agent_upgrade_jobs j JOIN agent_releases r ON r.id=j.release_id WHERE j.agent_id='$Agent'),
  (SELECT string_agg(DISTINCT r.sha256,',') FROM agent_upgrade_jobs j JOIN agent_releases r ON r.id=j.release_id
     WHERE j.agent_id='$Agent' AND j.status='succeeded' AND j.target_version='wsl-success-20260827a'));
"@
$AuditBad = "SELECT COALESCE(string_agg(action||'='||n,',' ORDER BY action),'none') FROM (SELECT action,count(*) n FROM api_audit_activity WHERE NOT fields_ok GROUP BY action) t;"
# record 调用与核验模板：__OBS__ 由观察器原始单行 JSON 逐字替换，__KNOWN_GOOD__ 由 F3 冻结值替换
$RecTemplate = @'
SELECT public.sentineledr_record_agent_upgrade_observation(
  '00000000-0000-0000-0000-000000000001'::uuid,
  '11220ff8-f7da-4a30-912e-e18b767324bd'::uuid,
  '55a0f403-6b03-481d-a7d1-67d0c3f828be'::uuid,
  'db0e8665-4fe8-4c06-9f0a-f452f12553d5'::uuid,
  2::bigint,
  o.j->>'outcome', o.j->>'state_schema', o.j->>'state_status',
  (o.j->>'state_job_id')::uuid, (o.j->>'state_claim_epoch')::bigint,
  o.j->>'state_release_sha256', o.j->>'state_from_version',
  'c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342',
  '__KNOWN_GOOD__',
  o.j->'current', o.j->'staged', o.j->'previous', o.j->'updater', o.j->'unit', o.j->'public_key',
  o.j->>'evidence_sha256', (o.j->>'captured_at')::timestamptz)
FROM (SELECT $sedrobs$__OBS__$sedrobs$::jsonb AS j) o;
'@
$ObsMatchTemplate = @'
SELECT concat_ws('|',count(*),bool_and(
    o.org_id='00000000-0000-0000-0000-000000000001' AND o.agent_id='55a0f403-6b03-481d-a7d1-67d0c3f828be'
    AND o.claim_epoch=2 AND o.recorded_by='db0e8665-4fe8-4c06-9f0a-f452f12553d5'
    AND o.outcome=x.j->>'outcome' AND o.state_schema=x.j->>'state_schema' AND o.state_status=x.j->>'state_status'
    AND o.state_job_id IS NOT DISTINCT FROM (x.j->>'state_job_id')::uuid
    AND o.state_claim_epoch IS NOT DISTINCT FROM (x.j->>'state_claim_epoch')::bigint
    AND o.state_release_sha256 IS NOT DISTINCT FROM x.j->>'state_release_sha256'
    AND o.state_from_version IS NOT DISTINCT FROM x.j->>'state_from_version'
    AND o.release_sha256='c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342'
    AND o.known_good_sha256='__KNOWN_GOOD__'
    AND o.current_fact=x.j->'current' AND o.staged_fact=x.j->'staged' AND o.previous_fact=x.j->'previous'
    AND o.updater_fact=x.j->'updater' AND o.unit_fact=x.j->'unit' AND o.public_key_fact=x.j->'public_key'
    AND o.evidence_sha256=x.j->>'evidence_sha256' AND o.captured_at=(x.j->>'captured_at')::timestamptz),
  string_agg(o.id::text,','))
FROM agent_upgrade_reconciliation_observations o, (SELECT $sedrobs$__OBS__$sedrobs$::jsonb AS j) x
WHERE o.job_id='11220ff8-f7da-4a30-912e-e18b767324bd';
'@
$ObsAuditTemplate = @'
SELECT concat_ws('|',
  (SELECT count(*) FROM audit_logs WHERE target_type='agent_upgrade' AND target_id='11220ff8-f7da-4a30-912e-e18b767324bd'
     AND action='agent_upgrade.observation_recorded'),
  (SELECT count(*) FROM audit_logs WHERE target_type='agent_upgrade' AND target_id='11220ff8-f7da-4a30-912e-e18b767324bd'
     AND action='agent_upgrade.observation_recorded' AND user_id='db0e8665-4fe8-4c06-9f0a-f452f12553d5'
     AND org_id='00000000-0000-0000-0000-000000000001'
     AND detail=jsonb_build_object('version',1,'agent_id','55a0f403-6b03-481d-a7d1-67d0c3f828be',
       'claim_epoch',2,'observation_id','__OBSID__','outcome','__OUTCOME__')),
  (SELECT count(*) FROM audit_logs WHERE target_type='agent_upgrade' AND target_id='11220ff8-f7da-4a30-912e-e18b767324bd'
     AND action IN ('agent_upgrade.cancelled_before_switch','agent_upgrade.execution_unknown',
                    'agent_upgrade.succeeded','agent_upgrade.rolled_back')));
'@
```

---

## 三、逐步执行（F0–F9）

每步只有在上一步全部期望逐字满足后才能继续。F4 是第一次读取原盘，F8 是唯一的数据库写入。

### F0 冻结快照（只读，约5分钟）

```powershell
wsl.exe --list --verbose
Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' | ForEach-Object {
  $p = Get-ItemProperty -LiteralPath $_.PSPath; "$($p.DistributionName)|$($p.BasePath)|$($p.State)|$($p.Version)|$($p.VhdFileName)" }
$VhdF0 = Get-VhdFacts $Vhd; $VhdF0
$BaseF0 = @(Get-ContainerBaseline); $BaseF0
$Frozen = @("$Root\agent\cmd\upgrade-observer\main.go") + @((Get-ChildItem "$Root\agent\internal\upgrade\*.go" |
  Where-Object Name -notlike '*_test.go' | Sort-Object Name).FullName) + @("$Root\agent\go.mod", "$Root\agent\go.sum",
  "$Root\center\internal\migrate\sql\0102_agent_upgrade_reconciliation_schema.up.sql",
  "$Root\center\internal\migrate\sql\0103_agent_upgrade_reconciliation_protocol.up.sql",
  "$Root\deploy\docker-compose.yml", "$Root\deploy\release-keys\release-signing.pub")
Get-FileHash -Algorithm SHA256 -LiteralPath $Frozen | ForEach-Object { "$($_.Hash.ToLower()) $($_.Path.Substring($Root.Length+1))" }
(Get-ChildItem "$Root\agent\internal\upgrade\*.go" | Where-Object Name -notlike '*_test.go').Count
(Get-ChildItem "$Root\center\internal\migrate\sql\*.up.sql").Count
docker image inspect --format '{{.Id}}' golang:1.22.12-bookworm alpine:3.24
"LEFTOVER=[" + ((@(docker ps -a --format '{{.Names}}'; docker volume ls --format '{{.Name}}';
  docker image ls --format '{{.Repository}}') | Where-Object { $_ -like 'sedr-m4519*' }) -join ',') + "]"
Test-Path 'C:\Users\77986\go\pkg\mod\golang.org\x\sys@v0.4.0'
Test-Path 'C:\Users\77986\go\pkg\mod\cache\download\golang.org\x\sys\@v\v0.4.0.zip'
"FREE_GB=$([math]::Round((Get-PSDrive C).Free / 1GB, 1))"
Test-Path $F
```

**期望**：
- WSL 两行为 `Ubuntu Stopped 2`、`docker-desktop Running 2`（Ubuntu 带 `*`）。注册表 Ubuntu 行为
  `Ubuntu|C:\Users\77986\AppData\Local\wsl\{4f758c85-c813-450d-a675-1986f44ec91f}|1|2|ext4.vhdx`。
- `$VhdF0` 为 `6940524544|2026-09-17T08:02:51.957Z|Archive`。
- 运行栈8行的ID前缀等于固定对象表且为 running；记录全部12行基线。
- 18项哈希等于第一节表；两个计数为 `11` 与 `107`；两个镜像ID分别以 `sha256:3d699e4d15d0`、`sha256:28bd5fe8b56d` 开头；
  `LEFTOVER=[]`；两个 modcache 检查为 True；`FREE_GB` 不小于 40；`Test-Path $F` 为 False。

**停止条件**：任何不一致，尤其原盘最后写入时间变化（见V2）。**回滚**：无。

### F1 建立取证目录、抽取取证脚本、离线构建观察器（约3分钟）

```powershell
New-Item -ItemType Directory -Path $F | Out-Null
foreach ($d in 'copy','bin','scripts','evidence') { New-Item -ItemType Directory -Path (Join-Path $F $d) | Out-Null }
(Get-Acl -LiteralPath $F).Access | ForEach-Object { "$($_.IdentityReference)|$($_.FileSystemRights)|$($_.AccessControlType)" } | Sort-Object
$md = [IO.File]::ReadAllText("$Root\docs\21-stage3-offline-forensics-checklist.md")
$b = $md.IndexOf("#!/bin/sh`n# sedr-m4519-forensics.sh")
$EndMark = "# end sedr-m4519-forensics.sh`n"
$e = $md.IndexOf($EndMark, $b)
$ScriptText = $md.Substring($b, $e + $EndMark.Length - $b)
[IO.File]::WriteAllText("$F\scripts\sedr-m4519-forensics.sh", $ScriptText, [Text.UTF8Encoding]::new($false))
Get-Sha "$F\scripts\sedr-m4519-forensics.sh"
docker run --rm --pull never --network none --name sedr-m4519-observer-build `
  -e GOPROXY=off -e GOFLAGS=-mod=readonly -e GOTOOLCHAIN=local -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH=amd64 `
  -e GOCACHE=/tmp/gocache -e GOMODCACHE=/go/pkg/mod `
  -v "$Root\agent:/src:ro" -v "C:\Users\77986\go\pkg\mod:/go/pkg/mod:ro" -v "$F\bin:/out" -w /src `
  golang:1.22.12-bookworm go build -trimpath -buildvcs=false -o /out/upgrade-observer ./cmd/upgrade-observer
$LASTEXITCODE
$ObsBin = Get-Sha "$F\bin\upgrade-observer"; $ObsBin
docker run --rm --pull never --network none -v "$F\bin:/obs:ro" golang:1.22.12-bookworm `
  sh -c 'go version -m /obs/upgrade-observer | grep -E "^\s+(path|build\s+(CGO_ENABLED|GOARCH|GOOS))"'
```

**期望**：ACL 满足 G9；脚本 SHA-256 等于第一节冻结值；构建退出码 0；记录 `$ObsBin`；`go version -m` 输出
`path github.com/sentineledr/agent/cmd/upgrade-observer`、`build CGO_ENABLED=0`、`build GOARCH=amd64`、`build GOOS=linux` 四行。
**停止条件**：任一不符（包括只读 modcache 导致构建失败；不得改为可写 modcache 或联网）。**回滚**：无需；取证目录与二进制保留。

### F2 构建取证工具镜像（本阶段唯一联网步骤，约3–10分钟）

```powershell
docker run --pull never --name sedr-m4519-tools-build alpine:3.24 `
  apk add --no-cache qemu-img e2fsprogs e2fsprogs-extra util-linux coreutils
$LASTEXITCODE
docker commit --change 'CMD ["/bin/sh"]' sedr-m4519-tools-build $Tools
docker rm sedr-m4519-tools-build
docker image inspect --format '{{.Id}}' $Tools
docker run --rm --pull never --network none $Tools sh -c 'cat /etc/alpine-release; apk info -v 2>/dev/null | grep -E "^(qemu-img|e2fsprogs|e2fsprogs-extra|util-linux|losetup|blockdev|mount|coreutils)-" | sort; losetup --version; mount --version; blockdev --version; qemu-img --version | head -n 1; command -v dumpe2fs blkid chroot stat sha256sum base64'
docker run --rm --pull never --network none -v "$F\bin:/obs:ro" $Tools /obs/upgrade-observer
"RC=$LASTEXITCODE"
```

**期望**：`apk add` 退出码 0；记录工具镜像ID、Alpine 版本与包版本；三个 `--version` 都标明 `util-linux`；`qemu-img` 有版本行；
`command -v` 列出6个路径；最后一条（不在 chroot 中，固定路径都不存在）只在 stderr 输出 `status=unknown reason=observation_failed`
且 `RC=1`，证明静态二进制可执行并失败关闭。
**停止条件**：任一不符（网络失败按停止处理，不换镜像源、不换方法）。**回滚**：若临时构建容器残留，`docker rm sedr-m4519-tools-build`。

### F3 Center 只读核对（运行中 PostgreSQL，owner 只读事务，约3分钟）

```powershell
Invoke-PgOwnerRO $JobRow; Invoke-PgOwnerRO $Verify; Invoke-PgOwnerRO $Tracks; Invoke-PgOwnerRO $Slots
Invoke-PgOwnerRO $History
Invoke-PgOwnerRO $ObsMatchTemplate.Replace('__KNOWN_GOOD__', $KnownGoodExpected).Replace('__OBS__', '{}')
Invoke-PgOwnerRO $AuditBad
```

**期望**（逐字节）：
- `$JobRow`：`107|107|reconcile_required|2|00000000-0000-0000-0000-000000000001|55a0f403-6b03-481d-a7d1-67d0c3f828be|agent-m4412a-maintenance-capability1-linux-amd64|c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342|8773784|wsl-success-20260827a|m4.412a-maintenance-capability1|2026-08-31 07:11:19.931871|2026-08-31 07:11:45.833072|2026-10-13 14:36:51.786151|t|t|db0e8665-4fe8-4c06-9f0a-f452f12553d5`
- `$Verify`：`reconcile_required|2|2026-10-13 14:36:51.786151|2026-08-31 07:11:45.833072|t|t|1|1|1|0|0`
- `$Tracks`：`1|1|0|0|0|0|0|agent_upgrade.requested,agent_upgrade.reconcile_required|0|offline|wsl-success-20260827a|2026-08-31 07:11:45.723603|5829c6b8-a83e-4e93-aed6-90cfee0bff77|t|t|t`
- `$Slots`：`sentineledr-api-a|1|1`
- `$History`：`3|bc532364-58e9-424f-8a97-e3331d507191:succeeded:wsl-success-20260827a:b3f5ed505c965b31aef0879cecc1f76203bc8850a64533af3b76d0ff7e3e1d66,f9a9e259-b89c-430d-a4bf-b49a0d3e30eb:rolled_back:wsl-rollback-20260828a:34522db9d92b7a6c5b6e902d83a50a59020dfd728d47397890fb8be69ef88c0c,11220ff8-f7da-4a30-912e-e18b767324bd:reconcile_required:m4.412a-maintenance-capability1:c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342|b3f5ed505c965b31aef0879cecc1f76203bc8850a64533af3b76d0ff7e3e1d66`
- 观察匹配查询：`0`；`$AuditBad`：`none`。

冻结 `$KnownGood` 为 `$History` 第三段（必须恰为一个值且等于 `$KnownGoodExpected`）。
**停止条件**：任一不同或报错（例如历史 job 多于3个、known-good 不唯一）。**回滚**：无（只读）。

### F4 原盘哈希与字节复制（第一次读取原盘，约5–10分钟）

```powershell
wsl.exe --list --verbose
$VhdF4a = Get-VhdFacts $Vhd; $VhdF4a
$Sha0 = Get-Sha $Vhd; $Sha0
[IO.File]::Copy($Vhd, "$F\copy\ext4.vhdx", $false)
$ShaCopy = Get-Sha "$F\copy\ext4.vhdx"; $ShaCopy
(Get-Item -LiteralPath "$F\copy\ext4.vhdx").IsReadOnly = $true
$Sha1 = Get-Sha $Vhd; $Sha1
$VhdF4b = Get-VhdFacts $Vhd; $VhdF4b
(Get-Item -LiteralPath "$F\copy\ext4.vhdx").Length
wsl.exe --list --verbose
"VHD_F0=$VhdF0`nVHD_F4A=$VhdF4a`nVHD_F4B=$VhdF4b`nSHA0=$Sha0`nSHA_COPY=$ShaCopy`nSHA1=$Sha1`nOBS_BIN=$ObsBin" |
  Set-Content -LiteralPath "$F\evidence\vhdx-facts.txt" -Encoding utf8NoBOM
```

**期望**：前后两次 Ubuntu 都为 Stopped；`$VhdF4a`、`$VhdF4b` 都等于 `$VhdF0`；`$Sha0`、`$ShaCopy`、`$Sha1` 三者相同；副本长度 6940524544。
只读取原盘内容，不改原盘任何属性（最后访问时间可能由 Windows 策略更新，属卷元数据，不作为门禁）。
**停止条件**：任一不符；复制报共享冲突（说明有进程持有原盘）。**回滚**：不删除副本（是否删除见第六节）；停止。

### F5 隔离取证容器（约15–30分钟，上限45分钟）

取证脚本（F1 已逐字节抽取，`/bin/sh` 运行；只读七个固定路径与八个固定目录的元数据，不读其它文件）：

```sh
#!/bin/sh
# sedr-m4519-forensics.sh (M4.519a, fixed; do not edit)
set -eu
umask 077
LOOP=''
cleanup() {
  set +e
  umount /mnt/merged 2>/dev/null
  umount /mnt/ov 2>/dev/null
  umount /mnt/src 2>/dev/null
  if [ -n "$LOOP" ]; then losetup -d "$LOOP" 2>/dev/null; fi
  LOOP=''
  echo "CLEANUP=done"
}
trap cleanup EXIT
echo "STEP=in-hash"
echo "IN_SHA256=$(sha256sum /in/ext4.vhdx | cut -d' ' -f1)"
echo "STEP=work-free"
df -Pk /work | tail -n 1
echo "STEP=qemu-info"
echo "QEMU_INFO=$(qemu-img info -U --output=json -f vhdx /in/ext4.vhdx | tr -d '\n')"
echo "STEP=convert"
qemu-img convert -U -f vhdx -O raw /in/ext4.vhdx /work/ext4.raw
LOOP=$(losetup --find --show --read-only /work/ext4.raw)
echo "LOOP_RO=$(blockdev --getro "$LOOP")"
[ "$(blockdev --getro "$LOOP")" = 1 ] || { echo "GATE=loop_not_ro"; exit 3; }
echo "STEP=probe"
blkid -p -o export "$LOOP" | grep -E '^(TYPE|BLOCK_SIZE)=' | sed 's/^/PROBE_/'
SB=$(dumpe2fs -h "$LOOP" 2>/dev/null)
printf '%s\n' "$SB" | grep -E '^(Filesystem state|Filesystem features|Filesystem created|Last mount time|Last write time|Mount count|Last checked):' | sed 's/^/SB|/'
if printf '%s\n' "$SB" | grep '^Filesystem features:' | grep -qw needs_recovery; then echo "GATE=needs_recovery"; exit 3; fi
printf '%s\n' "$SB" | grep -Eq '^Filesystem state: +clean$' || { echo "GATE=not_clean"; exit 3; }
echo "GATE=clean"
mkdir -p /mnt/src /mnt/ov /mnt/merged
mount -t ext4 -o ro,noload,nosuid,nodev,noexec "$LOOP" /mnt/src
awk '$2=="/mnt/src"{print "SRC_MOUNT="$4}' /proc/mounts
echo "STEP=crosscheck"
for d in opt opt/security-agent opt/security-agent/bin opt/security-agent/update opt/security-agent/certs etc etc/systemd etc/systemd/system; do
  stat -c "DIR|/$d|%F|%u|%a" "/mnt/src/$d"
done
for f in opt/security-agent/update/state.json opt/security-agent/bin/security-agent opt/security-agent/update/staged opt/security-agent/update/previous opt/security-agent/bin/security-agent-updater etc/systemd/system/security-agent.service opt/security-agent/certs/release-signing.pub; do
  p="/mnt/src/$f"
  if [ -e "$p" ] || [ -L "$p" ]; then
    stat -c "FILE|/$f|%F|%s|%u|%a|%h|%y|%z" "$p"
    if [ -f "$p" ] && [ ! -L "$p" ]; then echo "SHA|/$f|$(sha256sum < "$p" | cut -d' ' -f1)"; fi
  else
    echo "FILE|/$f|absent"
  fi
done
p=/mnt/src/opt/security-agent/update/state.json
if [ -f "$p" ] && [ ! -L "$p" ]; then echo "STATE_B64=$(head -c 8193 "$p" | base64 | tr -d '\n')"; fi
echo "STEP=update-dir"
ls -lan --time-style=full-iso /mnt/src/opt/security-agent/update | sed 's/^/UPD|/'
echo "STEP=observe"
mount -t tmpfs -o size=64m,mode=0700 tmpfs /mnt/ov
mkdir -m 0755 /mnt/ov/up
mkdir -m 0700 /mnt/ov/wk
mount -t overlay overlay -o lowerdir=/mnt/src,upperdir=/mnt/ov/up,workdir=/mnt/ov/wk /mnt/merged
cp /obs/upgrade-observer /mnt/merged/.sedr-m4519-upgrade-observer
chmod 0755 /mnt/merged/.sedr-m4519-upgrade-observer
rc=0
chroot /mnt/merged /.sedr-m4519-upgrade-observer > /mnt/ov/obs.out 2> /mnt/ov/obs.err || rc=$?
echo "OBS_RC=$rc"
echo "OBS=$(head -c 8193 /mnt/ov/obs.out | tr -d '\n')"
echo "OBS_ERR=$(head -c 256 /mnt/ov/obs.err | tr -d '\n')"
cleanup
trap - EXIT
echo "LOOPS_LEFT=$(losetup -j /work/ext4.raw | wc -l)"
echo "STEP=compare"
qemu-img compare -U -f vhdx -F raw /in/ext4.vhdx /work/ext4.raw
echo "FORENSICS_DONE"
# end sedr-m4519-forensics.sh
```

```powershell
docker volume create --label sentineledr.milestone=m4519a $RawVol
docker run --rm --pull never --privileged --network none --name sedr-m4519-forensics `
  --read-only --tmpfs /mnt:rw,mode=0700,size=1m --tmpfs /tmp:rw,mode=0700,size=16m `
  -v "$F\copy:/in:ro" -v "$F\bin:/obs:ro" -v "$F\scripts:/scripts:ro" -v "${RawVol}:/work" `
  $Tools sh /scripts/sedr-m4519-forensics.sh 2>&1 | Tee-Object -FilePath "$F\evidence\forensics.log"
"DOCKER_RC=$LASTEXITCODE"
```

**期望**（按出现顺序）：
- `IN_SHA256` 等于 `$Sha0`（容器经只读 bind 看到的是同一份字节）；`/work` 可用空间不少于 20 GiB；记录 `QEMU_INFO`（`format` 为 `vhdx`，
  记录 `virtual-size`）；`LOOP_RO=1`；`PROBE_TYPE=ext4`；记录全部 `SB|` 行；`GATE=clean`；`SRC_MOUNT=` 以 `ro,` 开头且含 `noload`。
- 8条 `DIR|` 全为 `directory`、uid 为 `0`（不得出现 `symbolic link`）；7条 `FILE|` 中 current、updater、unit、public_key 为 `regular file`，
  uid `0`，链接数 `1`；public_key 的 `SHA|` 为 `$PubKeySha`、大小 73；记录 state.json、staged、previous 的存在与时间。
- 记录 `UPD|` 目录清单（只含名称与元数据），特别是 `.staged.tmp`、`.state.tmp`、`.failed` 是否存在。
- `OBS_RC=0`，`OBS=` 后为单行 JSON，`OBS_ERR=` 为空；随后 `CLEANUP=done`、`LOOPS_LEFT=0`、`Images are identical.`、`FORENSICS_DONE`；
  `DOCKER_RC=0`。

**停止条件**：任一不符；出现 `GATE=needs_recovery`、`GATE=not_clean` 或 `GATE=loop_not_ro`（退出码3）；`OBS_RC` 非0（观察器在缺件、
符号链接、链接数≠1、文件变化时都会失败关闭）；`IN_SHA256` 与 `$Sha0` 不同；比较结果不一致。停止时仍执行 F6。
**回滚**：容器以 `--rm` 退出，脚本 `trap` 卸载并分离 loop；由 F6 复核并删除派生卷。

### F6 副本复核与派生清理（约5分钟）

```powershell
$ShaCopy2 = Get-Sha "$F\copy\ext4.vhdx"; $ShaCopy2
docker run --rm --pull never --privileged --network none -v "${RawVol}:/work" $Tools `
  sh -c 'losetup -j /work/ext4.raw | cut -d: -f1 | xargs -r -n1 losetup -d; echo "LOOPS_LEFT=$(losetup -j /work/ext4.raw | wc -l)"'
docker volume rm $RawVol
"LEFTOVER=[" + ((@(docker ps -a --format '{{.Names}}'; docker volume ls --format '{{.Name}}') | Where-Object { $_ -like 'sedr-m4519*' }) -join ',') + "]"
```

**期望**：`$ShaCopy2` 等于 `$Sha0`（副本未被改动）；`LOOPS_LEFT=0`；派生卷删除成功；`LEFTOVER=[]`。
**停止条件**：副本哈希变化（所有观察作废，不得记录）；loop 无法分离或卷无法删除（保留现场，只读记录后停止）。
**说明**：派生卷含整盘明文，删除它是本批准内的明确破坏性清理；它只是本流程创建的派生物，不是证据。

### F7 证据分类（纯计算，约2分钟）

```powershell
$Log = Get-Content -LiteralPath "$F\evidence\forensics.log"
$ObsLine = (@($Log | Where-Object { $_.StartsWith('OBS=') }) | Select-Object -First 1).Substring(4)
$ObsLine | Set-Content -LiteralPath "$F\evidence\observation.json" -NoNewline -Encoding ascii
"SHAPE=" + ($ObsLine.Length -le 8192 -and $ObsLine -cmatch '^\{[\x20-\x7e]*\}$' -and -not $ObsLine.Contains('$') -and
  -not $ObsLine.Contains("'") -and -not $ObsLine.Contains('\'))
$m = [regex]::Match($ObsLine, ',"evidence_sha256":"([0-9a-f]{64})"\}$')
$Canon = $ObsLine.Substring(0, $m.Index) + '}'
"EVIDENCE_RECOMPUTED=" + ($m.Success -and ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
  [Text.Encoding]::ASCII.GetBytes($Canon))).ToLowerInvariant() -ceq $m.Groups[1].Value))
$o = $ObsLine | ConvertFrom-Json -AsHashtable
$Req = 'schema','outcome','state_schema','state_status','current','staged','previous','updater','unit','public_key','captured_at','evidence_sha256'
$Opt = 'state_job_id','state_claim_epoch','state_release_sha256','state_from_version'
"KEYS=" + ((@($Req | Where-Object { -not $o.ContainsKey($_) }).Count -eq 0) -and
  (@($o.Keys | Where-Object { $_ -notin ($Req + $Opt) }).Count -eq 0) -and $o.schema -ceq 'sentineledr-agent-upgrade-observation-v1')
$Paths = [ordered]@{ current='/opt/security-agent/bin/security-agent'; staged='/opt/security-agent/update/staged';
  previous='/opt/security-agent/update/previous'; updater='/opt/security-agent/bin/security-agent-updater';
  unit='/etc/systemd/system/security-agent.service'; public_key='/opt/security-agent/certs/release-signing.pub' }
$Cross = foreach ($k in $Paths.Keys) {
  $fact = $o[$k]; $fl = @($Log | Where-Object { $_.StartsWith("FILE|$($Paths[$k])|") })[0] -split '\|'
  $sl = @($Log | Where-Object { $_.StartsWith("SHA|$($Paths[$k])|") }); $sha = if ($sl) { ($sl[0] -split '\|')[2] } else { '' }
  if ($fact.present -eq $false) { "$k=" + ($fact.Count -eq 1 -and $fl[2] -eq 'absent') } else {
    "$k=" + ($fact.Count -eq 7 -and $fact.regular -eq $true -and $fl[2] -eq 'regular file' -and $fact.sha256 -ceq $sha -and
      [int64]$fl[3] -eq $fact.size -and [int64]$fl[4] -eq 0 -and $fact.uid -eq 0 -and
      [Convert]::ToInt32($fl[5], 8) -eq $fact.mode -and [int64]$fl[6] -eq 1 -and $fact.nlink -eq 1) } }
$Cross
$StateLine = @($Log | Where-Object { $_.StartsWith('FILE|/opt/security-agent/update/state.json|') })[0]
"STATE_PRESENCE=" + (($o.outcome -eq 'no_durable_state') -eq ($StateLine -like '*|absent'))
"PUBKEY=" + ($o.public_key.sha256 -ceq $PubKeySha -and $o.public_key.size -eq 73)
$Absent = { param($x) $x.present -eq $false -and $x.Count -eq 1 }
$HasState = @($Opt | Where-Object { $o.ContainsKey($_) }).Count -gt 0
$Class =
  if ($o.outcome -eq 'no_durable_state' -and $o.state_schema -eq 'none' -and $o.state_status -eq 'none' -and -not $HasState) {
    if ((& $Absent $o.staged) -and (& $Absent $o.previous) -and $o.current.sha256 -ceq $KnownGood) { 'N1' } else { 'N2' } }
  elseif ($o.outcome -eq 'invalid') { 'I' }
  elseif ($o.state_schema -eq 'sentineledr-agent-release-state-v2') { 'J2' }
  elseif ($o.state_schema -eq 'sentineledr-agent-release-v1' -and $o.state_job_id -ne $Job) {
    if ($o.state_job_id -eq 'f9a9e259-b89c-430d-a4bf-b49a0d3e30eb' -and $o.state_status -eq 'rolled_back' -and
        $o.state_release_sha256 -ceq $RollbackRel -and $o.state_from_version -ceq 'wsl-success-20260827a' -and
        (& $Absent $o.staged) -and (& $Absent $o.previous) -and $o.current.sha256 -ceq $KnownGood) { 'F1' } else { 'F2' } }
  elseif ($o.state_schema -eq 'sentineledr-agent-release-v1' -and $o.state_job_id -eq $Job -and -not $o.ContainsKey('state_claim_epoch') -and
          $o.state_release_sha256 -ceq $Rel -and $o.state_from_version -ceq 'wsl-success-20260827a' -and
          $o.outcome -ceq $o.state_status -and $o.outcome -in 'pending','switching','booting','succeeded','rolled_back') { 'J1' }
  else { 'X' }
"CLASS=$Class OUTCOME=$($o.outcome) STATE_JOB=$($o.state_job_id) CURRENT=$($o.current.sha256)"
```

**期望**：`SHAPE=True`、`EVIDENCE_RECOMPUTED=True`、`KEYS=True`、6行交叉核对全为 True、`STATE_PRESENCE=True`、`PUBKEY=True`。
任一为 False 即归为 X。分类结果与动作见第四节：**只有 `CLASS=N1` 或 `CLASS=J1` 才进入 F8，其余跳过 F8 直接执行 F9。**

### F8 记录观察（唯一数据库写入，API LOGIN 槽，约5分钟）

```powershell
$Rec      = $RecTemplate.Replace('__KNOWN_GOOD__', $KnownGood).Replace('__OBS__', $ObsLine)
$ObsMatch = $ObsMatchTemplate.Replace('__KNOWN_GOOD__', $KnownGood).Replace('__OBS__', $ObsLine)
```

1. **F8a 回滚式预演**：
   ```powershell
   Invoke-PgAs $ApiLogin 'sedr-m4519-observe-dryrun' "BEGIN;`n$Rec`nSELECT count(*) FROM agent_upgrade_reconciliation_observations WHERE job_id='$Job';`nROLLBACK;"
   Invoke-PgOwnerRO $ObsMatch; Invoke-PgOwnerRO $Verify
   ```
   期望预演输出两行：一个小写 UUID 与 `1`；回滚后 `$ObsMatch` 为 `0`，`$Verify` 与 F3 逐字节相同（末段为 `0`）。
   预演会消耗一个审计序列值，属预期。
2. **F8b 提交**：`$ObsId = (Invoke-PgAs $ApiLogin 'sedr-m4519-observe' $Rec).Trim(); $ObsId`，期望恰为一个小写 UUID（不同于预演值）。
3. **F8c 核验**：
   ```powershell
   $ObsAudit = $ObsAuditTemplate.Replace('__OBSID__', $ObsId).Replace('__OUTCOME__', $o.outcome)
   Invoke-PgOwnerRO $ObsMatch; Invoke-PgOwnerRO $ObsAudit; Invoke-PgOwnerRO $Verify; Invoke-PgOwnerRO $Tracks
   Invoke-PgOwnerRO $JobRow; Invoke-PgOwnerRO $AuditBad
   ```
   期望：`$ObsMatch` 为 `1|t|<ObsId>`；`$ObsAudit` 为 `1|1|0`；`$Verify` 为
   `reconcile_required|2|2026-10-13 14:36:51.786151|2026-08-31 07:11:45.833072|t|t|1|1|1|0|1`；`$Tracks` 为
   `1|1|0|0|0|0|0|agent_upgrade.requested,agent_upgrade.reconcile_required,agent_upgrade.observation_recorded|1|offline|wsl-success-20260827a|2026-08-31 07:11:45.723603|5829c6b8-a83e-4e93-aed6-90cfee0bff77|t|t|t`；
   `$JobRow` 与 F3 逐字节相同（job 仍为 `reconcile_required`、epoch 2、completed_at 为空）；`$AuditBad` 为 `none`。
4. **F8d 精确重放幂等**：`Invoke-PgAs $ApiLogin 'sedr-m4519-observe-replay' $Rec` 必须输出与 `$ObsId` 相同的 UUID；随后 F8c 的六个查询
   输出必须与 F8c **逐字节相同**（函数的精确匹配分支只返回原ID，不写库、不追加审计）。

**停止条件**：预演返回空（函数返回 NULL，表示 job 状态、epoch、known-good 或 state 分支不匹配）或报错（`22023` 表示文件事实不合格）；
任一核验不符；重放返回不同ID或有任何变化。**返回 NULL 时不得修改任何参数重试。**
**回滚**：观察表不可变、API 无 UPDATE/DELETE，提交后无法也不得撤销；若提交后核验失败，只读记录全部输出后停止，交由人工分析。
**本步绝不调用 `sentineledr_finalize_agent_upgrade_reconciliation` 或 `sentineledr_mark_agent_upgrade_reconcile_required`。**

### F9 收尾只读验收（无论 F7 结论如何都执行，约5分钟）

```powershell
wsl.exe --list --verbose
Get-VhdFacts $Vhd
Get-Sha $Vhd
Get-Sha "$F\copy\ext4.vhdx"
$BaseF9 = @(Get-ContainerBaseline); Compare-Object $BaseF0 $BaseF9
Invoke-PgOwnerRO $Verify; Invoke-PgOwnerRO $Tracks
"LEFTOVER=[" + ((@(docker ps -a --format '{{.Names}}'; docker volume ls --format '{{.Name}}') | Where-Object { $_ -like 'sedr-m4519*' }) -join ',') + "]"
Get-ChildItem -LiteralPath $F -Recurse -File | Select-Object @{n='Rel';e={$_.FullName.Substring($F.Length+1)}}, Length
```

**期望**：Ubuntu Stopped；原盘事实仍为 `6940524544|2026-09-17T08:02:51.957Z|Archive`；原盘与副本哈希仍为 `$Sha0`；`Compare-Object`
无输出（运行栈与其它四个容器的ID、状态、RestartCount、StartedAt 未变）；`$Verify`、`$Tracks` 与 F8c（已记录）或 F3（未记录）相同；
`LEFTOVER=[]`；取证目录只有 `copy\ext4.vhdx`、`bin\upgrade-observer`、`scripts\sedr-m4519-forensics.sh`、`evidence\vhdx-facts.txt`、
`evidence\forensics.log`、`evidence\observation.json`。之后在 docs/03 与 AGENTS.md 记录执行结果（含分类、补充事实与 V2 的解释），
第4阶段须另行批准。

---

## 四、证据分类矩阵（F7）

| 类别 | 观察特征 | F8 | 第4阶段可提案的唯一方向（另行批准） |
|---|---|---|---|
| **N1** 无持久 state、换位前无痕 | `no_durable_state`，staged/previous 均不存在，current=`b3f5…` | **记录** | 可提案 `cancelled_before_switch`（0103 第一条 finalize 分支）；不得声称任务从未执行 |
| N2 无 state 但有残留或 current 非 known-good | `no_durable_state`，但 staged/previous 存在或 current≠`b3f5…` | 停止 | 需人工分析 |
| **F1** 他 job 残留 state（**最可能**） | v1、`state_job_id=f9a9e259…`、`rolled_back`、release `34522db9…`、staged/previous 不存在、current=`b3f5…` | 停止（0103 无法记录） | 需新里程碑扩展协议，本清单不设计 |
| F2 其它他 job state | v1 且 `state_job_id≠本job`，不符合 F1 | 停止 | 需人工分析 |
| **J1** 本 job v1 state | v1、`state_job_id=本job`、无 epoch、release `c84f…`、from `wsl-success-20260827a`，状态为 pending/switching/booting/succeeded/rolled_back | **记录** | 只能 `execution_unknown`（R4.2：v1 不能收敛为 succeeded/rolled_back），持续阻断三条控制轨道 |
| J2 本 job v2 state | `release-state-v2` | 停止 | 早于 M4.413b 的二进制不写 v2，属异常 |
| I state 无效 | `invalid` | 停止 | 可能只是旧格式兼容问题，须先人工分析 `STATE_B64` |
| E 观察器失败 | `OBS_RC≠0` | 停止 | 缺件、符号链接、链接数≠1 或读取期间变化 |
| X 任一核对失败 | SHAPE/EVIDENCE/KEYS/交叉核对/公钥/状态存在性任一为 False，或其它组合 | 停止 | 需人工分析 |

J1 内部的文件形态只记录、不判定（无论是否吻合，第4阶段都只能 `execution_unknown`）。参考形态：pending=current `b3f5…`+staged `c84f…`；
booting=current `c84f…`+previous `b3f5…`；succeeded=current `c84f…`、无 previous；rolled_back=current `b3f5…`。
若 J1 的 current 为 `c84f…`，结合 V2 说明候选可能已在 2026-09-17 自主换位。

观察字段到 0103 参数的映射（全部由 `$RecTemplate` 在 SQL 内从原始 JSON 取值，人工不转写）：

| 观察 JSON | record 参数 | 观察表列 |
|---|---|---|
| 常量 | `p_org_id/p_job_id/p_agent_id/p_actor_id`、`p_claim_epoch=2` | `org_id/job_id/agent_id/recorded_by/claim_epoch` |
| `outcome`、`state_schema`、`state_status` | 同名 | 同名 |
| `state_job_id`、`state_claim_epoch`、`state_release_sha256`、`state_from_version`（缺省为 NULL） | 同名 | 同名 |
| 常量 `c84f…` | `p_release_sha256` | `release_sha256` |
| F3 冻结的 `$KnownGood` | `p_known_good_sha256` | `known_good_sha256` |
| `current/staged/previous/updater/unit/public_key` 对象原样 | 六个 `*_fact` JSONB | 六个 `*_fact` |
| `evidence_sha256`、`captured_at` | 同名 | 同名 |

---

## 五、停止条件总则

- 任一实际输出与期望不逐字一致就立即停止，不自动重试、不换命令、不调参数、不改源码；F4 之后的停止仍执行 F6 与 F9。
- 出现以下任何情况都立即停止：Ubuntu 变为非 Stopped；原盘长度、最后写入时间或哈希变化；运行栈任一容器ID、StartedAt 或 RestartCount 变化；
  出现任何 `execution_unknown`；F5 的任一 `GATE=` 不是 `clean`；需要管理员权限、`wsl --mount` 或任何方法B–F才能继续。
- 从 F4 起计时，F6 必须在90分钟内完成；整体超过150分钟则在当前步停止，执行 F6/F9 后只做只读记录。
- 清单命令自身出错且尚未产生副作用时，同样先停下，请批准人决定。

## 六、回滚与收尾

| 失败位置 | 状态 | 默认动作 |
|---|---|---|
| F0–F3 | 原盘未读，数据库未写 | 终止；已建的取证目录、二进制、工具镜像保留 |
| F4 | 原盘只读过 | 保留副本与证据；不删除 |
| F5–F6 | 副本可能已转换 | 执行 F6（分离 loop、删除派生卷）与 F9 |
| F7 不可记录 | 数据库未写 | 跳过 F8，执行 F9；本地证据即本阶段成果 |
| F8 提交后核验失败 | 已写入不可变观察 | 不撤销、不重试；只读记录后停止 |

**副本删除（可选，不在本批准内）**：副本 `C:\Users\77986\sedr-m4519-forensics\copy\ext4.vhdx` 含整盘内容（包括 Agent 私钥），是唯一能复核
本次观察的原始证据。删除它是独立的破坏性步骤：至少应在第4阶段完成或明确放弃之后，另行明确批准“清除只读属性并删除该文件、复核目录中已无该文件、
原盘哈希仍为 `$Sha0`”。在此之前保持保留，不复制、不压缩、不上传。工具镜像、观察器二进制与证据文件同样保留，清理另行批准。

## 七、明确不做

- 不启动 Ubuntu 或任何 WSL 发行版；不执行 `wsl --mount/--unmount/--export/--import/--manage/--terminate/--shutdown/--set-default`，
  也不执行不带 `-d` 的 `wsl.exe` 或 `bash.exe`；不修改默认发行版。
- 不以任何方式附加原盘（不用 `Mount-VHD`、`Mount-DiskImage`、`wsl --mount`）；原盘只被读取哈希与复制。不对副本或派生 raw 做可写附加；
  不重放 ext4 journal；不运行 `e2fsck/fsck/tune2fs/debugfs -w`。
- 不读取七个固定路径与八个固定目录元数据之外的任何文件内容，尤其 `/opt/security-agent/certs` 下的证书与私钥、Agent 配置、`/etc/shadow`、
  日志与 journal。
- 不调用 finalize 或 mark；不改变 job 状态；不重发、不新建任何任务；不登记 release。
- 不启动、停止、重启、重建运行栈任何容器，不对其执行 `up`；只对 postgres 执行列出的 `docker exec psql`。不触碰 `loong-pg`、`discord-bot`、
  `findx_redis`、`findx_postgres`。
- 不重启、升级或部署任何 Agent；不修改 Agent 主机、密钥或证书。
- 不读取 `deploy/.env`、`release-signing.key`、`config-keys`、任何私钥或容器环境变量值。
- 不修改源码、迁移、compose、`.env`；执行期间不编辑仓库；执行后才更新 docs/03 与 AGENTS.md。
- 不上传、外发副本或证据，不交给 AI 或情报服务。
- 不删除副本、工具镜像、观察器二进制和证据（派生卷与两个临时容器除外）。
- 不设计、不实施 0103 的协议扩展（F1 类所需），也不实施方法B–F。

## 八、预计耗时

| 步骤 | 预计 |
|---|---|
| F0 冻结快照 | 5分钟 |
| F1 目录、脚本抽取、离线构建 | 3分钟 |
| F2 工具镜像（联网） | 3–10分钟 |
| F3 Center 只读核对 | 3分钟 |
| F4 原盘三次哈希与复制 | 5–10分钟 |
| F5 取证容器（容器内哈希、转换、比较） | 15–30分钟（上限45） |
| F6 复核与派生清理 | 5分钟 |
| F7 分类 | 2分钟 |
| F8 记录（仅 N1/J1） | 5分钟 |
| F9 收尾验收 | 5分钟 |
| **合计** | **约50–80分钟**；硬上限150分钟，其中 F4→F6 不超过90分钟 |

## 九、精确批准文本

> 批准 M4.519a 第3阶段，严格按 docs/21-stage3-offline-forensics-checklist.md（2026-10-14 第一版）依次执行 F0 至 F9。冻结条件：第一节表中18项文件 SHA-256 逐项一致；取证脚本抽取结果 SHA-256 为 734b2c1e7a694f3e706ca7bf2518a7e716ba0b9fe691ea84bf7111f39b069988；原盘 C:\Users\77986\AppData\Local\wsl\{4f758c85-c813-450d-a675-1986f44ec91f}\ext4.vhdx 长度为 6940524544、最后写入时间为 2026-09-17T08:02:51.957Z；Ubuntu 全程保持 Stopped；job 11220ff8-f7da-4a30-912e-e18b767324bd 必须为 reconcile_required 且 claim_epoch 为 2。
> 允许以下操作：
> 一、在 C:\Users\77986\sedr-m4519-forensics 建立取证目录，从本文件抽取取证脚本，以 golang:1.22.12-bookworm 在无网络、GOPROXY=off、源码与 modcache 只读的一次性容器中构建 upgrade-observer。
> 二、以本地 alpine:3.24 运行一次联网的 apk add，安装 qemu-img、e2fsprogs、e2fsprogs-extra、util-linux、coreutils，提交为 sedr-m4519-forensics-tools:local 后删除该临时容器。
> 三、对运行中的 postgres 容器 6f17e73de0c6 以 owner 只读事务执行 F3 的全部核对。
> 四、只以读方式对原盘计算 SHA-256 并逐字节复制一份到取证目录，复制前后原盘哈希、长度与最后写入时间必须不变，副本哈希必须相同；把副本设为 Windows 只读属性。
> 五、创建 Docker 卷 sedr-m4519-raw，以 privileged、无网络、根文件系统只读的一次性容器运行冻结的取证脚本：副本只读挂载，qemu-img 以共享只读方式转为稀疏 raw，losetup 以只读方式附加且 blockdev --getro 必须为 1，超级块必须为 clean 且没有 needs_recovery，ext4 以 ro,noload,nosuid,nodev,noexec 挂载，在 tmpfs 上层的 overlay 中 chroot 运行 upgrade-observer，并对七个固定路径做 stat 与 sha256 交叉核对；结束后分离 loop 并删除卷 sedr-m4519-raw。
> 六、仅当 F7 分类为 N1 或 J1 时，在 postgres 容器内经本地 socket 以 sentineledr-api-a 登录、以 actor db0e8665-4fe8-4c06-9f0a-f452f12553d5 调用 sentineledr_record_agent_upgrade_observation，参数只能由观察器输出与 F3 冻结的 known-good 摘要按本文件模板生成：先做 BEGIN 与 ROLLBACK 预演，再提交一次并精确重放一次，结果必须为观察恰好1条、observation_recorded 审计恰好1条、job 仍为 reconcile_required 且 claim_epoch 为 2。分类为其它任何类别时不写数据库。
> 时限：整体不超过150分钟，从第一次读取原盘到派生卷删除不超过90分钟。
> 任一期望不符就立即停止，不重试、不调参、不改源码或配置，不改用 wsl --mount、Mount-VHD、Mount-DiskImage 或任何其它附加方法；清单命令自身出错且尚未产生副作用时，也先停下询问。函数返回空时不得修改参数重试；已提交的观察不撤销。
> 以下不在本批准内：启动 Ubuntu 或任何 WSL 发行版，或执行任何可能启动它的命令；以任何方式附加或写入原盘；对副本或派生 raw 做可写附加或重放 journal；读取固定路径之外的任何文件内容；调用 finalize 或 mark，或改变 job 状态；重发或新建任务、登记 release；启停、重启或重建运行栈任何容器，或触碰 loong-pg、discord-bot、findx_redis、findx_postgres；重启、升级或部署任何 Agent；读取 .env、私钥或容器环境变量值；修改源码、迁移、compose 或 .env；上传或外发副本与证据；删除副本、工具镜像、观察器二进制或证据文件；设计或实施 0103 协议扩展；第4阶段的任何动作。
