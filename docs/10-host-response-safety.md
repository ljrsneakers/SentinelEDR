# 文件隔离、恢复与进程终止安全设计（M4.375a–M4.404a）

## 1. 状态与范围

本文件冻结 SentinelEDR 第四项高权限主机响应的安全边界。当前已交付共享请求契约、失败关闭
校验、文件隔离与进程终止的 Linux 本地执行器、加密隔离库、分离的持久幂等账本、Center 独立
状态机、最小数据库权限、双端心跳 wire、生产 Agent 默认关闭的文件/进程协调器，以及
full-session admin/owner 的管理 API、Web 两步确认和独立状态页。`HOST_RESPONSE_CHANNEL_ENABLED`
默认仍为`0`，Agent 两类本机动作开关也默认关闭；Web/Center 入口存在不代表任何主机已获授权。
M4.383a 已把 Linux 本地文件恢复执行器接入Center独立任务来源、full-session管理API与Web两步确认；
恢复本机开关及Center通道仍默认关闭，管理面存在不等于任何真实Agent已取得恢复权限。
M4.384a 仅新增隔离对象保留资格的无副作用纯契约：没有清理执行器、配置装配、Center/API/Web入口，
也没有删除任何隔离对象。资格成立本身不授予删除权限。
M4.385a 已实现仍未接线的 Linux 本机清理执行器与独立墓碑账本，并只在受限一次性容器的临时目录
删除专用测试密文对象；没有配置、调度、Center/API/Web/CLI入口，不能操作生产隔离库。
M4.386a 已完成纯本机、默认关闭的Agent启动装配与有界维护循环；仓库默认配置仍为关闭，且该开关
不能从Center、ManagedConfig、API或Web打开。没有在任何业务主机启用或执行清理。
M4.387a 新增安装后的纯本机证据保全工具和聚合状态快照；运行中不热改保全权限，且没有新增任何
Center/API/Web远程入口。仓库默认清理开关仍为关闭。
M4.388a 已把该工具部署到本机隔离installer-renderer，并以真实Unix socket签发、解包、校验和安装器
自验闭合交付链；没有签发数据库任务、连接真实Agent或打开任何retention开关。
M4.389a 只冻结隔离主密钥双钥轮换的无副作用身份与选钥契约；没有增加第二密钥配置、改变隔离格式、
重写既有对象或接入Agent启动。现有无key identity的v1/v2事实在双钥期固定拒绝，不会逐把试解。
M4.390a 已让新隔离事实写入带identity的v3账本、v3元数据和`SEDQV2`对象；旧v2/`SEDQV1`仍可在
当前单钥装配中恢复和清理。Agent仍只加载一把active密钥，没有previous配置或在线切换。
M4.391a 只新增停止Agent后的v2→v3迁移规划和双钥准入纯契约；没有迁移执行器、CLI、文件写入或删除。
M4.392a 已实现仍未接线的 Linux 单对象迁移执行器与永久迁移墓碑，只在`testing.TempDir`中重写
真实旧格式夹具；没有CLI、YAML、Agent启动装配、全库扫描、previous密钥、Center/API/Web或部署入口。
M4.393a 已在现有独占`FileExecutor`内增加真实bbolt/vault全库只读预检，把本机事实收敛为无身份聚合
准入结果；没有批量执行、CLI、密钥读取变化或生产接线。
M4.394a 已新增源码级停止Agent只读预检CLI和不创建文件/bucket的只读检查器；工具尚未进入安装包或部署。
M4.395a 已把该只读CLI纳入amd64/arm64安装资产、Renderer归档白名单、校验清单和首次安装脚本；本轮
只验证临时镜像和安装包，没有滚动当前Renderer，也没有给现有Agent补装工具。
M4.396a 已增加停止Agent后的有界本机v2→v3批量迁移模式，并让证据hold/release与迁移共享bbolt独占
锁；真实迁移仍只发生在受限容器的测试临时目录，当前Renderer、现有Agent和业务主机均未变更。
M4.397a 已增加默认空的本机previous密钥文件和首次双钥启动门禁；只有同一bbolt writer生命周期内以
active单钥完整重证全库ready后，previous才进入执行器内存。没有active切换、回退、退役或部署。
M4.398a 已增加停止Agent后的本机active双槽原子切换和切换后启动验收；交换后完成不明保留两槽及
持久marker且绝不自动回滚。真实切换只发生在受限容器临时目录，没有修改业务主机密钥或滚动部署。
M4.399a 已增加停止Agent后的显式active回退和回退后启动验收；回退只允许绑定一个已activated切换，
并以独立marker单向收敛。真实回退仍只发生在受限容器临时目录，没有自动回退或部署。
独立 Linux 夹具已在禁网、只读根文件系统、私有 cgroup namespace 的一次性容器中完成正向验收：
只真实隔离测试临时目录中的专用文件，并只向独立精确 cgroup 中的受控子进程发送一次 SIGTERM。
错误 cgroup 与终态重放均未发送额外信号；未触碰真实业务文件、运行中的生产 Agent、系统服务或
业务进程。

现有 `quarantinectl` 只回放 Redis 中“未知 Agent 事件隔离队列”，与恶意文件隔离无关。
`response_type_t` 中历史预留的枚举值也不代表功能已实现。现有 `agent_commands` 只承载
`block_ip|unblock_ip`，不得扩字段或复用 `target_ip/reason/ttl` 偷渡文件路径、PID或任意参数。

## 2. 总体铁律

1. 高权限主机响应默认关闭，只能由 Agent 本机配置显式启用；Center 或数据库值不得远程开启。
2. 第一版只允许人工动作，不允许 Finding、AI、规则或严重度自动触发。
3. Center 不发送绝对路径、shell、程序名、signal 数字、命令行、环境、凭据或自由文本原因。
4. 每次动作绑定单个来源 Event、单个 Agent、单个短期请求和采集时冻结的对象身份；重放只返回
   同一动作账本结果，不重新选择目标。
5. 文件和进程动作使用独立的 `host_response_jobs` 状态机与心跳联合，不复用 IP 命令的“重发即安全”
   假设。文件移动和进程信号都不是天然幂等操作。
6. 所有扩展点、系统调用、持久化与审计失败均返回固定类别；路径、进程命令行、文件正文、密钥、
   底层错误和 panic 值不得进入日志、ACK或管理 API。
7. Linux-only。其它平台固定报告 unsupported，不提供字符串路径或 CLI 回退。

## 3. 文件隔离授权身份

请求只包含：

- 规范 UUID `request_id` 与 `source_event_id`；
- Agent 本机配置中已存在的 `root_id`，而不是 Center 指定的根路径；
- 规范 Linux 相对路径：UTF-8、最多 4096 字节、无反斜杠、控制字符、空段、`.`或`..`；
- 采集时冻结的 `device + inode + size + lowercase SHA-256`；
- 固定动作 `quarantine_file`。

Agent 必须持有启动时逐段 `openat(O_NOFOLLOW)` 固定的受管根 FD。执行前从根 FD 逐段打开，末段
使用 `O_NOFOLLOW|O_NONBLOCK`，并重新证明普通文件、`nlink=1`、大小预算、device/inode与完整
SHA-256全等。任何路径换位、硬链接、FIFO、设备、socket、目录、过大文件、身份漂移或读不完整均
收敛为 `stale_or_unsafe`，不得移动或删除任何对象。

隔离库必须位于全部受管根之外，并由 Agent 本机固定。对象名只由请求 UUID 与内容摘要派生，禁止
使用源 basename。内容先写同目录 `0600` 临时对象，完整加密、flush、复核大小/摘要并提交元数据后，
才允许处理源文件。跨文件系统采用“已验证副本先提交，再次复核源身份，最后 `unlinkat`”协议；崩溃
最多留下可核对的重复副本，不能形成未持久化证据却已删除源文件。当前实现统一使用分块
AES-256-GCM复制协议：64 KiB分块、随机nonce前缀、请求指纹与分块序号AAD；对象完整解密并复核
摘要后才写`copied`账本，再次复核源身份后`unlinkat`并fsync源目录，最后写`succeeded`。禁止
`chattr`、shell或外部文件操作 CLI。

隔离库与账本目录必须是本机预建、当前有效UID所有且无group/other权限的`0700`目录，并位于全部
受管根之外；密钥只接受本机`0600`的32字节文件。执行器会固定受管根和隔离库目录FD，并在动作
前后重新证明配置路径仍指向同一device/inode。账本以request UUID为键，碰撞请求拒绝；终态重放
只返回冻结结果。账本已提交`copied`而进程崩溃时，重启先验证密文对象，再继续删除同一源身份。

恢复是独立动作。请求只接受新的规范
`request_id`、原隔离请求/对象 UUID、本机 `root_id`和固定动作`restore_file`；两个 UUID 必须不同。
Center不得提交目标相对路径、文件名、摘要、mode、owner、xattr、capability或任意自由文本，本机
`file_restore_enabled`策略默认关闭，且恢复根必须已在本机允许集合中。

当前 v1 隔离账本只保存请求指纹、状态和密文对象名，密文对象只保存内容分块，未保存可验证的目标
相对路径。因此全部既有 v1 对象固定为**不可自动恢复**：不得从Event、API、对象名、人工输入或
数据库正文猜测目标，也不得把路径重新发给Agent。M4.381a起新隔离成功事实升级为v2：原`root_id`、
规范相对路径、大小、SHA-256、隔离请求指纹和对象名以主密钥HMAC派生的独立元数据密钥执行
AES-256-GCM封装，并与隔离request UUID AAD绑定后存入本地bbolt；路径不得以明文出现在对象名、
Center、API、Web、日志或ACK。缺失、版本未知、
认证失败、字段畸形、对象不匹配或请求`root_id`与本地元数据不一致一律`stale_or_unsafe`，不得恢复。

Linux恢复执行器从固定根FD逐段拒绝软链，要求父目录身份稳定且目标目录项不存在；先在同一目标目录
以`0600`创建`O_CREAT|O_EXCL|O_NOFOLLOW`临时普通文件，完整解密并验证AEAD、大小和SHA-256，fsync
后只用`renameat2(RENAME_NOREPLACE)`原子**无覆盖**提交并fsync父目录；内核不支持时失败关闭，不提供
覆盖式rename、link/unlink或字符串路径回退。任何已存在目标（包括内容完全相同的普通文件、软链、
目录或FIFO）
均失败关闭，绝不覆盖、合并、截断或删除。恢复默认剥离setuid/setgid、file capabilities与安全敏感
xattr，不恢复owner，也不自动恢复任何可执行位；首版只产生安全普通文件。恢复使用与隔离账本分离的
有界幂等bucket；同一恢复request UUID碰撞拒绝，终态只重放固定结果。只有已持久`prepared`后发生
完成不明时，重放才可通过目标为当前UID单链接0600普通文件且大小/SHA-256全等来收敛；目标缺失可
重新执行无覆盖提交，任何不等目标固定stale。首版成功
恢复后仍保留隔离密文对象；删除对象、retention、旧对象迁移和密钥轮换继续属于独立后续能力。

## 4. 进程终止授权身份

请求只包含：

- 规范 UUID `request_id` 与 `source_event_id`；
- 当前 boot ID；
- `pid > 1`、`/proc/<pid>/stat` 的非零 start ticks；
- `/proc/<pid>/exe` 打开句柄的 device + inode；
- 采集时 UID；
- 固定动作 `terminate_process`。

PID 本身不是身份。Agent 执行时必须先校验 boot ID，再以固定 `/proc` 根打开 PID 目录，完整重读
start ticks、UID和exe身份；随后优先 `pidfd_open` 冻结目标，并在发送信号前再次复核。只允许通过
`pidfd_send_signal(SIGTERM)`，等待本机固定的短宽限期；是否升级 `SIGKILL` 只能由本机静态策略和
请求中独立的人工批准位共同允许，Center不能传任意signal。不得调用 `kill(2)` 的进程组/负PID语义，
不得调用 shell、`pkill`、`killall` 或按名称匹配。

以下目标默认拒绝：PID 1、Agent自身、Agent父/子监督链、无可验证exe的内核线程、受保护systemd
unit/cgroup、配置的关键服务，以及 UID 0 进程（除非本机独立 `allow_root_process_termination` 明确
开启）。系统重启、PID复用、exec换位或身份字段变化统一为 stale，不得把“目标已不存在”冒充已终止；
只有同一请求的持久终态重放可返回原结果。

当前本地执行器把固定`/proc`挂载点和预建`0700`状态目录逐段nofollow固定，并只允许终止本机验收
工具的直接或间接子进程。发送任何signal前先把请求指纹写为`committed`；若此后进程崩溃或完成
落盘不明，重启后固定返回`execution_unknown`且绝不自动重发。明确终态和失败终态也持久重放，
同一request UUID携带不同身份或升级位时固定拒绝。该“仅后代”约束是本地验收隔离带，不是未来
Center授权的替代品。

生产模式不复用后代关系。Agent只接受启动YAML中最多128个**精确**cgroup v2绝对路径，不接受
父前缀、通配符或根cgroup；另可配置同样有界的精确保护列表，允许与保护列表必须互斥。PID当前
统一cgroup身份从固定`/proc/<pid>/cgroup`读取，Agent自身cgroup及init、journald、logind、dbus、
SSH、网络、Docker/containerd和Agent服务等内置关键unit固定拒绝。执行器固定并验证cgroup2挂载，
在pidfd获取前后、`committed`落盘后发SIGTERM前以及可选SIGKILL前都要求同一cgroup身份，任何
迁移或身份变化均零错误目标signal并收敛stale/unknown。只有本机静态策略允许且人工请求携带独立
`escalate=true`时才允许SIGKILL；UID 0仍默认拒绝。

## 5. Center 状态机与授权

后续迁移须新建独立表，状态固定为：

`prepared -> approved -> delivered -> executing -> succeeded|failed|stale|expired|execution_unknown`

- `prepared`只能从同组织、同Agent、仍存在的安全 Event 投影生成，快照身份来自受限View而不是
  浏览器正文。
- 只有 full-session admin/owner 能批准；页面必须展示目标hostname、动作、不可逆影响和采集时间，
  并要求输入完整hostname确认。批准有效期最多10分钟。
- 第一版每个 Agent 同时最多一个已批准/执行中的主机响应，每次心跳最多投递一个；队列满载失败关闭。
- delivered 不是执行成功。只有 Agent 本地动作账本与结构化 ACK 才能进入终态；完成不明保持
  executing/stale，绝不自动重发一个新的动作。
- 请求、批准、投递与终态各写固定审计。审计只投影动作、稳定ID、hostname和固定结果类别，不展示
  源路径、PID、命令行、摘要或诊断正文。

## 6. 实现顺序与门禁

1. **M4.375a（已完成）**：冻结本文；加入 Agent 共享纯契约与对抗校验测试，不触发系统副作用。
2. **M4.376a（已完成）**：进程事件加入 boot ID/start ticks/exe device+inode；FIM/WebShell事件
   加入 root ID/device+inode/nlink/size/hash。0093/0094安全View只投影完整合格身份，旧、部分、
   换位、硬链接或超限事件不得获得动作资格。本阶段仍没有主机副作用。
3. **M4.377a（本地执行器阶段已完成）**：文件执行器、AES-256-GCM隔离库、进程pidfd执行器、
   分离的bbolt持久账本和本机`hostactionctl`/`hostprocessctl`已落地。工具默认`dry-run`；`execute`
   必须同时给出本机批准开关与完整request UUID确认，SIGKILL还要求本机策略与独立批准双门槛。
   两个工具均未装配进生产Agent，也未接Center。
4. **M4.378a（状态机/wire与生产文件/进程协调器已完成静态门禁）**：0095–0097已新建
   `host_response_jobs`、分离API准备/批准与Ingest领取/ACK权限、稳定wire source UUID及投递/过期
   审计；Center/Agent心跳类型、边界校验和明确消费者入口已完成。运行开关默认关闭，旧Agent收到
   主机响应会失败而不是静默丢弃。生产Agent现可由纯本地`host_response`配置打开文件隔离：独立
   `allowed_roots`必须是FIM根子集，32字节私钥经无软链可信目录链和0600检查，动作须先让Center
   提交`executing` ACK并精确重投同一身份后才执行，终态ACK持续重试到成功；默认仍关闭。进程
   生产进程模式使用本机精确cgroup v2允许/保护列表，不接受任意PID或前缀授权；pidfd前后及每次
   signal前冻结同一cgroup。既有“只允许验收工具后代”仍保留为本机工具验收模式，生产配置不能
   选择它。Center与Agent双开关仍默认关闭，独立主机正向破坏性验收留到M4.379a。
5. **M4.379a（已完成）**：Web 已加入 prepare/approve/独立进度页；API 只向 full-session
   admin/owner 暴露无路径/PID/摘要的候选与状态投影，批准事务要求逐字匹配锁内 hostname。
   独立 Linux 破坏性夹具只作用于专用临时文件与受控子进程，禁止触碰业务文件或系统服务。
6. **M4.380a（纯契约阶段已完成）**：冻结文件恢复威胁模型与Agent纯准入契约。恢复只接受新的
   request UUID、原隔离UUID和本地root ID；默认关闭，旧v1对象及缺少认证目标元数据的对象固定
   拒绝。本阶段没有执行器、Center状态机/wire、API或Web入口，也未创建、覆盖或恢复任何文件。
7. **M4.381a（Linux本地恢复执行器已完成）**：新隔离记录写入v2认证元数据，恢复使用固定根FD、
   同目录0600临时文件、完整AEAD/摘要验证、`RENAME_NOREPLACE`与独立有界账本。旧v1、篡改、换位、
   软链及任何既有目标失败关闭。仍未接配置装配、Center/wire、API或Web。
8. **M4.382a（Agent生产装配与独立夹具已完成）**：启动YAML新增独立默认关闭的恢复开关，严格wire
   只携带新request UUID、原隔离UUID和本地root ID，并复用executing ACK成功提交后的精确重投协议。
   独立禁网Linux夹具真实完成临时文件隔离→恢复与终态重放。Center任务来源/API/Web仍未实现。

每一阶段都必须通过 Linux race、静态分析、PG16完整角色矩阵、重放/崩溃/换位/PID复用对抗测试，
并在开发计划中诚实标注是否发生过真实文件移动或信号发送。前一阶段未证明时不得跳阶段开放UI。

### M4.377a 本机工具边界

`agent/cmd/hostactionctl`只接受一个严格JSON请求、本机root ID到绝对路径的单项映射、本机隔离库、
本机32字节密钥和文件大小上限。未知JSON字段、尾随文档、软链输入、非普通/超限文件、权限不合格
密钥或隔离库均失败关闭。输出只有固定`status`与`replayed=0|1`，不打印路径、摘要、inode、密钥或
底层错误。`execute`除`-approve-file-quarantine`外还必须用`-confirm-request-id`逐字确认请求UUID。

`agent/cmd/hostprocessctl`只接受一个严格JSON进程请求、固定procfs、本机预建私有状态目录和不超过
30秒的本机宽限期。默认`dry-run`；`execute`必须同时给出`-approve-process-termination`与逐字相等
的request UUID。请求要求升级时还必须同时设置本机`-allow-kill-escalation`策略和独立
`-approve-kill-escalation`批准。输出同样只有固定状态，不打印PID、exe身份、请求身份或底层错误。
当前工具强制`RequireDescendant`，只能作用于工具自身监督链下的专用夹具。

这些只是独立Linux验收入口，不是面向用户的生产功能：不支持恢复、删除/retention、密钥轮换、
批量动作、Center下发、Web批准或生产Agent装配。任何人工验收只能使用专用临时夹具。

### M4.379a 管理面与独立夹具边界

管理 API 只在 JWT 模式挂载候选读取、准备、批准和状态四个路由，并统一经过完整会话与
admin/owner 门禁。浏览器只能提交 Event ID、固定动作、升级布尔值、短批准时限和精确 hostname；
路径、PID、摘要、boot/exe身份与任意诊断都留在数据库安全函数和 Agent wire 内。第一步只写
`prepared`，第二步在单事务锁定任务与 Server 后逐字比较当前 hostname；`delivered`只表示领取，
`execution_unknown`明确表示动作可能发生且永不自动重发。

可重复夹具位于`deploy/host-response-fixture/`。缺少固定环境确认词时只会SKIP；获准运行时还必须
使用一次性容器、私有 cgroup namespace、禁网、只读根文件系统与独立`/tmp`。测试先证明错误精确
cgroup零signal，再验证正确精确cgroup的生产模式SIGTERM与持久终态重放；文件侧验证密文不含明文、
源临时文件被移除和终态重放。夹具通过不会修改Compose、Center或Agent开关，也不能替代目标主机
逐台配置、运维审批与业务窗口。

### M4.380a 文件恢复纯契约边界

Agent `hostaction.RestoreFileRequest`只表达新的动作UUID、原隔离UUID、固定`restore_file`和本地
`root_id`。`ValidateRestoreFileRequest`是纯函数，只验证默认关闭策略、规范且互异的UUID、固定动作
与本地允许根；它不打开账本、不解密对象、不解析Event，也不创建目标。契约刻意没有路径、摘要、
mode、owner或任意文本字段，避免Center取得恢复落点或文件权限的选择权。

现有v1隔离对象缺少认证目标元数据，所以本里程碑不提供兼容恢复。下一执行阶段若开始，必须先以
新版本本地元数据和独立恢复账本完成旧对象拒绝、对象/元数据换位、父目录换位、软链、目标已存在、
AEAD/摘要失败、崩溃重放和完成不明等对抗测试；在这些门禁完成前不得接Center、心跳、API或Web。

### M4.381a Linux 本地恢复执行器边界

每次新文件隔离在密文对象完整验证后、删除源身份前，把有界目标元数据以独立派生密钥加密认证并
写入v2隔离记录。v1记录仍可按既有协议完成隔离崩溃恢复，但`Restore`固定拒绝；不存在在线迁移、
人工补路径或降级读取。元数据解密后还须逐字段验证版本、UUID、root、规范相对路径、128 MiB硬上限、
lowercase SHA-256、隔离指纹与对象名，并完整验证原密文对象，任一失败零目标写入。

`RestoreDryRun`只验证v2元数据、密文对象、固定root/父目录和目标不存在，不写账本或临时文件。
`Restore`先把独立request指纹持久化为`prepared`，再在目标父目录创建随机0600临时普通文件；完整
解密、fsync与重证后以`RENAME_NOREPLACE`提交。首次调用即使发现完全相同目标也拒绝；只有已存在
`prepared`的重放才允许以普通文件、当前UID、单链接、精确0600、大小和摘要全等收敛成功。终态重放
不再读写目标，request UUID携带不同隔离身份固定拒绝。正常和恢复完成不明路径都不删除隔离密文。

本阶段只有包内Linux执行器和Docker临时测试夹具：没有CLI双确认入口、Agent YAML装配、心跳动作、
Center状态机、API或Web。测试真实恢复的仅是`testing.TempDir`中的专用文件；没有触碰业务文件、
生产Agent或系统服务。配置/生产协调器和独立破坏性夹具须作为下一阶段单独授权，不得因本地测试
通过而自动开放现有主机响应通道。

### M4.382a Agent 生产装配、两拍恢复与独立夹具边界

启动配置新增`host_response.file_restore_enabled`，默认`false`且不进入Center签名托管配置。恢复与
隔离开关互相独立；两者任一打开都必须启用FIM、提供非空唯一且为FIM根精确子集的`allowed_roots`，
并通过同一私有隔离库、0600精确32字节主密钥和1–128 MiB文件上限校验。显式开启而本机权限、目录、
密钥或根映射装配失败时Agent拒绝启动，不能降级为“开关开启但执行器缺失”。恢复单独开启时仍只
取得恢复权限，不会隐式开启隔离；Center托管配置不能修改任一主机响应字段。

心跳`restore_file`命令只允许规范且互异的`request_id + quarantine_request_id`与本地FIM root ID；
`source_event_id`、相对/绝对路径、摘要、device/inode/size、boot/PID/exe/UID、升级位和任意文本必须
全部为空。隔离与进程命令反向禁止携带`quarantine_request_id`。首次投递仍只冻结完整结构并回传
`executing`；只有该ACK被成功心跳提交且Center逐字段精确重投同一命令后才调用`FileExecutor.Restore`。
隔离UUID变化、空重投、混合其它新下行、transport失败或执行panic均不得触发错误文件写入；终态ACK
保留到成功提交，panic只收敛`execution_unknown`且不回显值。

`deploy/host-response-fixture`确认词已升级为M4.382a。一次性容器继续禁网、只读根文件系统、私有
cgroup namespace与独立tmpfs：文件侧真实验证专用临时文件隔离、密文非明文、恢复内容和0600权限、
隔离对象保留以及跨重开终态零重写；进程侧继续证明错误cgroup零signal、精确cgroup一次SIGTERM和
终态重放零重发。夹具不会读取配置、连接Center或打开生产开关。当前Center只镜像解析新wire字段，
数据库任务模型、管理API和Web仍没有恢复任务创建来源；因此M4.382a不代表浏览器可用的恢复功能。

### M4.383a Center 恢复任务来源、管理 API 与 Web 边界

恢复任务只能由当前组织中终态为`succeeded`的`quarantine_file`任务派生。数据库在安全定义函数内
锁定原隔离任务并重证同组织active admin/owner、Agent与Server仍有效；新任务复制原事件谱系、Agent、
Server和本机`root_id`，但路径、摘要、device/inode/size及任何本机v2元数据均保持空。每个隔离UUID
终身至多创建一个恢复任务；新request UUID必须与原隔离UUID互异，碰撞或重复来源固定冲突。

`POST /api/v1/host-responses/{quarantine_request_id}/restore`只接受新request UUID和1–600秒批准时限，
继续要求JWT full-session admin/owner。第一步只写`prepared`，不会让Agent领取；第二步复用现有批准
端点，在同一事务锁定任务与Server并逐字比较当前hostname。状态API只增加可选的source/restore
任务UUID链接，不返回路径、摘要、密文、nonce、对象名、元数据版本或底层诊断。

Center向Agent转换`restore_file`任务时只写新request UUID、原隔离UUID、固定动作和root ID；
`source_event_id`及所有文件/进程身份字段为空。Web只在成功隔离账本显示恢复入口；已创建时改为进入
同一恢复账本，不能创建第二条。恢复账本继续复用hostname二次确认、五段状态时间线和完成不明提示。
Center通道与Agent `file_restore_enabled`均继续默认关闭；本阶段没有启动业务容器、打开生产开关、
触碰真实业务文件或删除隔离对象，也不包含retention、旧v1迁移、密钥轮换、批量或自动恢复。

### M4.384a 隔离对象保留资格纯契约（零删除）

`EvaluateQuarantineRetention`只接受未来本机维护器从认证账本和固定隔离库投影出的无路径事实，返回
`eligible`或固定拒绝类别。策略与现有主机响应开关分离且默认禁用，期限最短30天、最长10年；只有
v2隔离记录与其规范UUID关联的独立恢复请求都已`succeeded`、恢复后已满期限、元数据和密文对象均已
在本机认证、没有证据保全且时钟没有回退时，才可得到资格。旧v1、未恢复、stale/unknown、认证失败、
证据保全、时间异常和未到期一律无限保留。认证结果和证据保全不得由Center、API或托管配置直接声明。

M4.384a没有文件系统调用、unlink、账本写入、后台循环、YAML、wire或管理入口，资格成立不等于授权删除。

### M4.385a Linux 本机清理执行器与崩溃安全墓碑（未接生产）

`RetentionDryRun`和`PurgeQuarantine`与隔离、恢复共用同一`FileExecutor`互斥锁，只接受原隔离UUID、成功
恢复UUID和本机证据保全事实；时间由执行器本机读取。每次执行重新打开v2隔离认证元数据，验证恢复账本
的固定请求指纹与`succeeded`状态，再从固定vault目录FD以`O_NOFOLLOW|O_NONBLOCK`打开密文对象，要求
当前UID所有、精确0600、普通文件且单链接，并完整验证AEAD帧、明文大小及SHA-256。对象身份在prepared
前后以持有FD和目录项的device/inode再次对照，密文也在unlink前再次认证；换位、软链、硬链接、篡改或
身份漂移均不得删除任何目录项。

独立`file_retention_requests_v1` bucket最多16,384项，以隔离UUID为永久键，记录只含版本、固定长度
指纹、`prepared|succeeded|stale_or_unsafe`和时间。首次合格清理必须先持久化prepared，再对固定vault
FD执行精确`unlinkat`，随后fsync目录并写succeeded；任一身份碰撞固定拒绝。fresh请求遇到对象缺失不能
建立成功事实；只有已有prepared墓碑时，对象缺失才可在再次fsync目录并确认仍缺失后收敛成功。unlink
后目录fsync或墓碑提交失败返回`execution_unknown`并保留prepared供重放。成功、失败和重放都绝不删除
隔离、恢复或清理账本，恢复后的目标文件也不属于清理范围。

真实删除验收只运行预编译race测试二进制，环境为禁网、只读根文件系统、私有cgroup namespace、非root
用户以及唯一可写且`nosuid,nodev,noexec`的`/tmp`；删除对象只来自`testing.TempDir`专用夹具。当前没有
YAML、后台调度、Agent启动装配、wire、Center/API/Web或CLI入口，生产隔离库仍不可被该执行器触达。

### M4.386a 纯本机默认关闭装配、冻结证据保全与有界维护循环

启动YAML新增独立`quarantine_retention_enabled`，默认`false`；期限只接受30–3660天，扫描周期只接受
1–24小时，每拍只扫描1–128条恢复账本键。retention-only会打开固定vault/密钥/根映射供维护器认证，
但不会打开`file_restore_enabled`、不会创建主机响应心跳协调器，也不会取得隔离、恢复或进程动作权限。
显式启用而本机vault、密钥、根映射或维护器装配失败时，Agent拒绝启动；关闭时不创建维护器、不启动
ticker且不访问隔离库。维护循环启动后先等待完整周期，不在进程启动瞬间删除对象。

`retention_evidence_hold_ids`是本机YAML中的规范隔离UUID集合，最多16,384项。启动时验证、去重并深拷贝
为不可变map；配置Watcher只记录“下次重启生效”，Center与热更新都不能增删保全。清理请求在同一维护
器中从该冻结map派生`EvidenceHold`，因此不会在运行中的资格检查与unlink之间切换授权。运维若要新增或
解除保全，必须先修改本机文件再重启Agent；保全集合中的对象每次只返回retained，绝不建立prepared墓碑。

新产生的恢复账本升级为v2，在原固定指纹、状态和时间之外只保存隔离UUID与本机root ID；不保存路径、
摘要、对象名或明文元数据。维护器只自动枚举v2且`succeeded`的记录；历史v1即使成功也不会自动清理，
继续无限保留。扫描使用内存游标按Bolt键分页，终态retention墓碑不再进入候选；账本畸形、重复候选或
读取失败时当前页整体失败关闭，不跳过坏记录触碰后续对象。每拍结果只向主循环返回有界聚合计数，日志
只写固定成功/失败类别，不记录UUID、路径、对象名或错误正文。停机取消ticker并等待当前同步清理结束后，
才关闭FileExecutor及固定FD。

本阶段没有新增wire、Center数据库/API/Web或CLI，也没有打开仓库默认开关。独立验收仍只在禁网、只读
根、私有cgroup、非root及唯一可写noexec `/tmp`的一次性容器删除专用测试对象；业务容器与真实Agent未启动。

### M4.387a 本地证据保全工具与聚合清理状态

Agent安装包新增`/opt/security-agent/bin/security-agent-retentionctl`，它只操作本机固定隔离库，不包含
Center地址、证书、token或任何网络调用。证据保全注册表固定为隔离库内当前UID所有、精确`0600`的
`.retention-evidence-holds.json`；文件最多1 MiB、最多16,384个规范小写隔离UUID，拒绝未知JSON字段、
重复或畸形身份、软链、硬链接、错误权限和非私有vault。更新先在固定vault FD下创建随机名`O_EXCL|
O_NOFOLLOW`临时文件，完整写入并fsync，再原子rename和fsync目录；任何失败只返回固定类别。

本地注册表与YAML中的`retention_evidence_hold_ids`在Agent启动时取并集、深拷贝后冻结。工具的hold/release
都要求`-approve-evidence-hold-change`、`-confirm-agent-stopped`和逐字相等的`-confirm-request-id`；运维必须
先停止Agent，完成修改后再启动。这样新增保全不会与在途unlink竞态，解除保全也不会在未重启时改变权限。
运行中的Agent从不热读注册表，Center、ManagedConfig、API和Web仍不能增删证据保全。

每轮维护结束会在同一固定vault FD下原子发布`.retention-status.json`。快照只含版本、更新时间以及本轮
scanned/purged/retained/failed计数；不含UUID、路径、对象名、摘要、密钥、墓碑内容或错误正文。状态写入
失败不改变已经完成的清理结果，也不触发重投。`retentionctl -mode status`可在Agent运行时只读该有界快照
与保全总数；快照尚未产生时诚实返回`snapshot=unavailable`，不会旁读Agent独占的Bolt账本或伪造状态。

示例（默认隔离库路径；UUID仅为占位，必须替换为真实隔离请求UUID）：

```bash
systemctl stop security-agent.service
/opt/security-agent/bin/security-agent-retentionctl \
  -mode hold \
  -vault-dir /opt/security-agent/quarantine \
  -request-id 00000000-0000-4000-8000-000000000000 \
  -approve-evidence-hold-change \
  -confirm-agent-stopped \
  -confirm-request-id 00000000-0000-4000-8000-000000000000
systemctl start security-agent.service
/opt/security-agent/bin/security-agent-retentionctl \
  -mode status -vault-dir /opt/security-agent/quarantine
```

release使用相同三重门控，只把`-mode hold`改为`-mode release`。本能力不提供对象列表、路径/内容读取、
手动立即清理、单对象purge、Center/API/Web远程控制、v1迁移、主密钥轮换或批量自动恢复。

### M4.388a 安装器真实资产门禁与本机部署闭环

部署验收首次通过真实Unix socket调用renderer时返回固定500。根因不是新工具缺失，而是Builder用原始
子串计数归档标记：启动脚本中的awk匹配表达式和末尾独占标记都会包含同一字符串，导致真实脚本固定被
误判为两个标记；原单测使用只有末尾标记的简化夹具，未覆盖生产资产。修复后只统计内容逐字等于
`__SENTINELEDR_ARCHIVE_BELOW__`的独占整行，脚本内安全的查找表达式不再被误计，两个真实独占标记仍拒绝。

`internal/agentinstaller`新增环境门控的真实资产集成测试：逐个验证launcher、install、agent配置、CA、
两把签名公钥、systemd unit及AMD64 Agent/updater/retentionctl的文件类型、大小和执行位，再用同一Builder
完整生成有界安装包。普通单测无运行资产目录时明确skip，不降低原有纯夹具门禁；部署验收则从最终镜像
与实际只读挂载组合出精确资产根，因此能捕获“源码单测通过但镜像无法签发”的漂移。

本机只用`docker compose ... up -d --no-deps installer-renderer`滚动该服务。最终renderer保持`network_mode:
none`、只读根、drop ALL capability、`no-new-privileges`并健康；PostgreSQL、Redis、Ingest、API、Worker、
Web和PDF Renderer容器身份均未改变。验收客户端同样禁网、只读、drop ALL，只经共享Unix socket提交
固定测试hostname、AMD64和无生产权限的占位token；返回`.run`解包后证明retentionctl存在于checksum
manifest并通过`install.sh --verify-only`。测试包和临时卷随后删除，未安装到宿主机、未注册Server或Agent。

### M4.389a 隔离主密钥身份与双钥选钥纯契约

每把精确32字节主密钥以HMAC-SHA-256和固定域`sentineledr-quarantine-master-key-identity-v1`派生稳定的
64字节小写十六进制identity。identity只用于本地持久格式选槽，不是解密密钥，也不证明对象已认证。
key set必须恰有一把active，可选至多一把previous；previous必须也是精确32字节且与active不同。新写
identity-bearing对象只能取得active identity，previous永远只是未来有界轮换窗口中的只读槽。

读取选择只接受持久记录的版本与key identity。未来v3记录必须携带规范identity，并逐字精确命中active
或previous后才能选择唯一槽；缺失、畸形、未知identity及未知版本全部失败关闭。选槽结果只含固定
`active|previous`和固定原因类别，不携带密钥字节、输入identity或诊断正文。选择完成也不代替对象AEAD、
元数据、摘要和账本身份的既有完整认证。

现有v1/v2记录没有可在解密前认证的key identity。它们只允许在单钥模式继续使用当前active；一旦存在
previous，读取固定返回`legacy_rotation_ambiguous`并保留对象，禁止“先试active、失败再试previous”或
依赖解密成功猜密钥。实际轮换接线前必须另行设计并验收identity-bearing v3持久格式与单钥期迁移协议，
使既有对象在仍只有原密钥时获得认证identity；未完成迁移不得进入双钥期。

本阶段只有纯Go身份派生、key set校验和选槽函数及对抗单测，没有读取密钥文件、文件系统/账本操作、
YAML、ManagedConfig、Center/wire/API/Web、后台维护器或容器部署，也没有修改当前`SEDQV1`密文对象和v2
元数据。主密钥在线轮换仍不可用；active/previous配置、v3写入/读取、迁移工具、回退/退役门禁及独立
Linux验收都必须后续逐阶段授权。

### M4.390a identity-bearing v3 隔离持久格式

新隔离写入把账本升级为v3并持久保存active key identity；对象名改用`.sqv2`，内容头使用固定60字节
`SEDQV2`格式：magic、64 KiB块大小、明文总长、32字节identity和8字节随机nonce前缀。每个AES-GCM
分块的AAD由隔离请求指纹、同一identity和单调32位块号共同组成。对象头identity必须与账本identity
精确一致，再由后者只选择一把本机密钥；任一篡改都会在解密或摘要验证前后失败关闭。

恢复元数据同时升级为v3：主密钥使用独立`metadata-key-v3`域派生AES-256-GCM密钥，AAD绑定固定v3域、
隔离request UUID与账本identity，密文内再次保存相同identity、请求指纹、root、相对路径、大小、摘要
和`.sqv2`对象名。账本、元数据明文、元数据AAD、对象头或对象帧AAD任一identity不一致都不能恢复、
清理或被当作认证成功。identity仍不是秘密或真实性证明；真实性最终来自唯一选中密钥的AEAD和完整摘要。

兼容读取保留旧v2账本、v2元数据、`.sqv1`与`SEDQV1`帧，且只在当前单钥key set下选择active。旧v1
仍不可恢复，旧v2不会在普通运行时自动重写，未知未来版本也不会被retention接受。retention资格现仅
接受完整认证的v2或v3，继续要求成功恢复、到期、无证据保全和既有崩溃安全墓碑协议。

本阶段`FileExecutor`仍只从既有`master_key_file`加载一把active密钥；没有previous文件字段、双钥内存、
启动阶段、迁移扫描、active切换、回退或previous退役。测试在一次性Linux临时目录真实完成v3隔离/恢复/
retention、旧v2恢复，以及账本identity和对象头identity篡改拒绝；没有触碰真实隔离库、业务文件、
Center/API/Web或运行容器。在线轮换仍须后续独立装配和迁移门禁。

### M4.391a 停止Agent迁移规划与双钥准入纯契约

迁移规划只能在本机显式启用、Agent已停止且未来执行器证明独占vault/账本、仍为单钥模式时工作。候选
必须是终态`succeeded`的v2账本，v2元数据和`SEDQV1`对象都已用当前active完整认证，且没有证据保全、
retention prepared/stale或其它冲突。`copied|stale`隔离、旧v1、认证失败、来源对象无墓碑缺失、孤立v3
目标和未知版本全部固定保留。证据保全中的v2不能通过重加密改变证据字节，因此会阻止首次双钥窗口；
只有永久retention succeeded且两代对象均不存在的历史事实可作为`retired_without_object`跳过。

每个对象的迁移墓碑状态固定为`prepared|object_committed|ledger_committed|succeeded|stale_or_unsafe`。
顺序只能是：持久prepare → 写入并认证新v3对象 → 提交object_committed → 原子切换主隔离账本到v3 →
提交ledger_committed → 重新认证旧v2对象并删除 → fsync目录 → 提交永久succeeded。崩溃重放可以从
object_committed再次切账本，或在账本已切换后继续删除旧对象；任何状态都不得在主账本仍引用v2时选择
`delete_v2_object`。删除失败只会保留双份密文并阻止双钥准入，不能回退账本去猜测旧对象。

双钥准入汇总最多16,384条，并要求八个互斥类别精确加总到总记录数。只有`active_v3`和已有永久清理
证明的`retired_without_object`可以存在；live v1、普通v2、证据保全v2、进行中迁移、迁移冲突或未知v3
identity任一非零都拒绝。准入检查本身也必须在独占单钥状态运行，不能在previous已装载后补做迁移。

当前实现只有路径/身份无关的纯决策与聚合计数，没有遍历Bolt、打开对象、创建迁移bucket、写v3副本、
切换主账本、unlink、CLI/YAML/ManagedConfig或Center/API/Web。真实迁移执行器必须继续使用固定vault FD、
无覆盖创建、AEAD/摘要复核、每阶段fsync和永久墓碑，并在独立Linux临时夹具中证明所有崩溃窗口。

### M4.392a Linux 单对象v2→v3迁移执行器与永久墓碑

执行器只接受规范隔离UUID和启动时冻结的本机证据保全事实，并要求调用方显式证明已启用迁移、Agent
停止、独占访问和single-key。它与隔离、恢复和retention共用`FileExecutor`互斥锁、固定私有vault目录FD
及bbolt独占锁；主账本不是成功v2、retention在途、证据保全、目标已存在、元数据/对象认证失败或任一
身份漂移都失败关闭。DryRun会完整认证候选但不创建迁移记录或对象。

`file_key_migrations_v1`是最多16,384项的永久墓碑bucket，保存来源/目标对象名、稳定迁移指纹、active
key identity、原始主账本时间、来源及目标device/inode/密文大小和固定阶段。执行顺序只能是：持久
`prepared`；以固定FD流式解密`SEDQV1`并重加密到随机0600临时文件，全程不落明文；`linkat`无覆盖提交
`.sqv2`并fsync目录；完整认证目标后提交`object_committed`；在同一个bbolt事务中以原始字节CAS把主账本
切为v3并把墓碑推进到`ledger_committed`；再次认证精确旧对象及目录项后`unlinkat`；fsync并确认旧名称
缺失后提交永久`succeeded`。主账本的原`UpdatedUnix`保持不变，避免迁移伪造新的保留期限起点。

崩溃在目标已链接但墓碑仍prepared时会认证并收养精确目标；在`object_committed`时重证双对象后原子切账本；
在`ledger_committed`时以v3为权威并继续清理旧副本；旧对象已删但终态未写时只在目录fsync和缺失证明后
收敛成功。源/目标替换、主账本变化、孤立目标、密文篡改或墓碑冲突会永久转入`stale_or_unsafe`，不猜测
或覆盖；主账本切换前绝不删除v2。当前没有停止Agent本地CLI、全库有界枚举与准入编排、previous密钥读取、
active切换/回退、previous退役或独立生产Linux主机演练，因此在线轮换和操作者可用迁移仍不可用。

### M4.393a 全库有界只读迁移预检与双钥准入实证

预检只能在显式enabled、Agent停止、独占且single-key的现有`FileExecutor`内运行，并与其它文件动作共用
互斥锁、固定私有vault FD和bbolt独占锁。本机YAML传入的证据保全UUID与固定vault注册表取并集，分别
验证规范性、唯一性和16,384项总上限；Center、ManagedConfig、API或网络输入不得成为保全权威。扫描方法
自身不写主账本、迁移/retention墓碑、证据保全文件或对象。

同一个bbolt只读事务完整枚举主隔离、迁移和retention三个bucket；每桶最多16,384项，每个key必须是规范
UUID，每个值先验证字节预算再严格反序列化并复验状态闭集。孤立迁移/retention墓碑单独计为未跟踪账本
事实并阻止准入。对每条主记录，预检按当前active identity认证元数据和存在的`.sqv1/.sqv2`对象，结合永久
迁移阶段、retention状态与本机保全事实，互斥归类为active v3、已清理无对象、legacy v1、普通v2、保全v2、
迁移中、冲突或未知v3 identity；八类必须精确加总主账本总数。

固定vault目录使用新的锚定目录描述符最多枚举32,776项，只允许账本、两个retention控制文件以及由认证
主记录/迁移墓碑推导出的精确对象名。无账本`.sqv1/.sqv2`、崩溃残留`.tmp-*`、未知文件/目录或超预算
全部以聚合`untracked`计数阻止准入；不返回UUID、文件名、路径、摘要、identity或诊断正文。只有主账本八类
中全部为active v3/已清理无对象，且未跟踪账本与vault条目都为零时才返回`ready`。该结果是停止Agent时的
点时只读证明，不是后续写操作的授权；任何未来批量迁移、active切换或previous退役仍须在每次副作用前重新
认证。当前没有操作者CLI、全库迁移循环、previous密钥装载或独立生产Linux验收，在线轮换仍不可用。

### M4.394a 停止Agent只读预检CLI与真实只读账本锁

`OpenMigrationPreflightInspector`与普通`OpenFileExecutor`严格分离：它只以固定私有vault目录FD打开已经存在的
`.hostaction-ledger.db`，不带`O_CREAT`，也不创建缺失bucket。账本必须是当前UID所有、精确0600、普通单硬
链接且大小为1字节至1 GiB；bbolt固定`ReadOnly=true`并只等待1秒取得共享锁。运行中的Agent持有写锁时打开
必然失败，操作者的“已停止”确认不能替代内核锁证明。只读检查器关闭时独立关闭bbolt、账本锚点和vault FD，
并清零内部active key副本；调用方传入的密钥字节不被修改。

新增源码命令`cmd/quarantinekeyctl`只支持`preflight`。它必须同时收到`-approve-read-only-preflight`和
`-confirm-agent-stopped`，且只接受Agent配置路径；禁止命令行覆盖vault、主密钥文件或证据保全集合。配置
由现有严格加载器读取，主密钥继续通过逐段可信目录、nofollow、当前UID、0600、精确32字节的本地读取器装载，
调用结束始终清零。工具调用全库预检后再次验证计数预算、八类汇总与固定decision一致性，关闭检查器成功后
才输出单行聚合状态；ready退出0、blocked退出4、配置/批准错误退出2、锁/状态/读取失败固定退出5。任何输出
都不含配置路径、vault、UUID、对象名、摘要、identity、密钥或底层错误。

截至M4.394a，命令可从源码构建为`security-agent-quarantinekeyctl`，但尚未加入installer-renderer资产、安装
脚本、升级交付或现有主机，因此当时不能声称已安装可用。它没有迁移/apply模式、previous密钥输入、对象
写入、账本更新、Center/API/Web或网络能力；下一阶段若交付安装包，仍只可交付此只读模式。批量迁移和密钥
切换须另行门禁。

### M4.395a 只读预检CLI双架构安装包交付

`agent-installer-renderer.Dockerfile`现在为amd64和arm64分别构建`security-agent-quarantinekeyctl`；Renderer只从
请求架构的固定资产名读取最多16 MiB且带执行位的普通文件，把它以0700加入归档和`checksums.sha256`。安装器
在任何主机写入前要求该资产存在、非符号链接且整包校验通过，首次安装时固定写入
`/opt/sentineledr/bin/security-agent-quarantinekeyctl`并保持0700。CLI本身仍只有双确认的`preflight`，安装
交付没有增加apply、previous key、UUID/vault覆盖、网络或远程控制入口。

真实Docker构建同时生成Linux amd64/arm64产物并核验内嵌GOARCH。临时Renderer保持network none、只读根、
非root、drop ALL和no-new-privileges，经私有Unix socket分别生成两种架构的`.run`：amd64包完成解包、完整
checksum和`--verify-only`执行，arm64包在amd64宿主完成完整字节校验而不越权执行。测试容器、卷和镜像在
验收后清理。本轮未部署或重启当前installer-renderer及其它业务容器；已安装Agent不会自动获得新工具，须
未来显式滚动Renderer后新签发安装包或经独立升级机制交付。在线迁移、双钥切换、回退与previous退役仍不可用。

### M4.396a 停止Agent有界批量v2→v3迁移与共享维护锁

新增`OpenQuarantineMigrationExecutor`只从固定私有vault FD以nofollow读写打开已经存在、当前UID、精确0600、
普通单硬链接且1字节至1 GiB的账本；不带`O_CREAT`，也不在打开阶段创建bucket。bbolt写模式固定等待1秒取得
独占锁，因此运行Agent、另一个迁移进程或证据保全变更工具任一持锁时都会失败。`SetRetentionEvidenceHold`
现在也必须取得同一既有账本写锁后才能原子更新注册表，操作者的停机确认不再能绕过内核锁证明。

`MigrateQuarantineV2Batch`每次最多128项。它先在同一writer生命周期内完整认证主隔离、迁移、retention、
vault条目及本机YAML/注册表hold并生成按UUID排序但不外发的候选。只有全部非终态事实都属于可迁移普通v2或
可恢复在途墓碑时才允许开始；legacy v1、证据hold、认证/阶段冲突、未知v3 identity、孤立账本或vault条目
任一存在即整批拒绝，且不会创建迁移bucket。真正存在候选后才初始化必要bucket；每个候选仍调用单对象执行器
重新认证精确源、目标、账本和目录项，按先并存v3、原子切账本、再认证删除v2的既有墓碑协议完成。批次到限
只返回可安全重跑的部分完成，任何失败保留已完成永久事实和未完成旧对象，不猜测或回滚到旧账本。

`quarantinekeyctl -mode migrate-v2`必须同时提供`-approve-v2-to-v3-migration`、
`-confirm-agent-stopped`、`-confirm-single-active-key`、精确确认短语
`-confirm-operation MIGRATE-QUARANTINE-V2-TO-V3`及1至128的`-batch-size`。命令先用独立只读检查器完成全库
扫描并关闭，再取得writer锁后二次扫描；输出只有scanned/eligible/attempted/succeeded/replayed/remaining和
complete聚合，不含UUID、路径、对象名、摘要、identity、密钥或底层错误。完整退出0、批次到限退出6、
策略阻断退出4、状态不明退出5。

Linux定向普通/race/vet和目标lint 0、全Agent race/vet、amd64/arm64及Windows构建均通过。独立验收在禁网、
只读根、非root、drop ALL、no-new-privileges容器中只把`testing.TempDir`内两个专用旧密文分两批迁移，并
证明Agent/迁移器持锁时hold变更失败、hold阻断时旧对象/账本和缺失migration bucket均不变；临时卷清理为零。
当前八个业务容器未重启，运行Renderer仍是旧镜像，现有Agent没有获得该模式。仍未实现previous密钥加载、
active切换、切换后验收、回退或previous退役，因此在线密钥轮换继续不可用。

### M4.397a 首次双钥启动门禁与previous本机装载

`host_response.previous_master_key_file`是纯本机、默认空的可选字段，不属于ManagedConfig、Center、API或
Web。非空时必须是与active路径不同的规范受保护绝对文件；Agent复用逐段可信目录、nofollow、当前UID、
精确0600、普通单链接和精确32字节的读取器装载，两把密钥相同或任一读取失败都拒绝启动。Agent调用栈和
`FileExecutor`分别持有自己的副本，并在所有返回路径及`Close`时清零active与previous；配置、日志和结果
均不回显路径、identity或密钥字节。

首次双钥启动不复用会`O_CREAT`账本的普通单钥路径。执行器先只安装active key set，再以既有账本的严格
writer打开路径取得同一bbolt独占锁；账本缺失、权限/链接/大小异常、另一个Agent/迁移器持锁均失败。随后
在该writer生命周期内合并本机YAML与固定vault hold，完整重证主隔离、迁移、retention和vault清册。只有
结果精确为`ready`、候选为空且事实只含active v3或永久清理无对象时，才补齐运行期必要bucket、复制previous
原始密钥并发布双钥key set。legacy v1/v2、hold阻断、迁移冲突、未知identity、孤立账本或vault条目任一
存在都会在previous进入执行器前关闭全部FD和active副本；阻断路径不改账本字节或vault目录项。

双钥运行期的新隔离仍只用active identity和active原始密钥。v3读取只按持久identity精确选择active或
previous一个槽，随后仍须通过既有元数据AEAD、对象帧AEAD、大小、SHA-256和账本联合认证；未知identity以及
双钥期无identity的v1/v2固定拒绝，禁止active失败后试previous。Linux测试真实证明previous v3可恢复、
双钥新写仍为active、重复密钥/缺失账本/运行writer/legacy v2/未知identity/孤立条目全部失败关闭且阻断零
变更。定向普通/race/vet和目标lint 0、全Agent race/vet、Linux amd64/arm64与Windows构建通过；另在禁网、
只读根、非root、drop ALL、no-new-privileges、唯一可写noexec tmpfs的一次性容器通过上述双钥测试并清理临时
卷。当前业务容器未重启、Renderer未滚动，默认previous仍为空；active切换、切换后回退、previous退役、
Center/API/Web和远程轮换仍未实现，因此在线密钥轮换继续不可用。

### M4.398a 本机active双槽原子切换与启动验收

源码工具新增`quarantinekeyctl -mode switch-active`，但没有新增路径或密钥参数。它只读取本机Agent配置，
同时要求active切换批准、Agent停机确认、双槽确认和精确`SWITCH-QUARANTINE-ACTIVE-KEY`操作短语；现有
bbolt writer独占锁才是最终停机证明。两把密钥必须来自不同配置路径，加载器和交换器都要求逐段可信目录、
当前UID、精确0600、普通单链接和精确32字节，并在CLI与执行器关闭路径清零。任何输出都只有固定状态和
聚合计数，不含路径、identity、UUID、摘要、密钥或底层错误。

首次执行先以当前active单钥在同一writer生命周期完整重证主隔离、迁移、retention、vault和hold；两条
密钥路径也必须在写marker前通过identity及文件身份预验。准入成功后账本才写入唯一、带指纹的`prepared`
记录，冻结old-active与new-active identity。实际切换只允许Linux`renameat2(RENAME_EXCHANGE)`原子交换
两个配置路径的目录项，交换后复核路径方向并fsync一个或两个父目录；不复制覆盖、不改YAML、不引入第三把
密钥，也没有非Linux字符串文件操作回退。

交换后执行器把新密钥作为active、旧密钥作为只读previous，再次完整认证全库。只有旧记录全部精确归
previous、零记录仍归新active且无legacy、冲突、未知identity或孤立事实时，才以CAS把marker推进为
`activated`。`prepared`重放根据文件中实际identity区分“尚未交换”与“已交换”：前者才执行一次交换，
后者只继续验收并提交，绝不把文件交换回去。`activated`只接受新active/旧previous方向并可幂等重放。
一旦交换可能已发生，目录fsync、清册认证或账本提交的任何失败都返回固定`execution_unknown`，保留两个
密钥文件与marker供人工判断，禁止静默自动回滚。

Agent启动同样核对该marker。已交换的`prepared`会在双钥完整验收后收敛为`activated`；已激活清册允许
旧previous对象与切换后新active对象并存。marker存在时不得删除previous配置退回单钥启动，空bucket、
额外记录、坏指纹或槽方向不符都失败关闭。Linux测试和受限容器真实证明旧对象按previous恢复、新写只用
新active、中断恢复不反向交换，且交换前阻断零marker/零文件变更、交换后篡改返回完成不明且不回滚。
本轮未部署、未重启业务容器或滚动Renderer；回退、previous退役、第三钥与Center/API/Web远程控制仍未
实现，因此完整在线轮换生命周期尚未闭合。

### M4.399a 停止Agent显式active回退与回退后启动验收

源码工具新增独立`quarantinekeyctl -mode rollback-active`。它必须收到active回退批准、Agent停机确认、
双槽确认和精确`ROLLBACK-QUARANTINE-ACTIVE-KEY`操作短语；只读取本机配置中的vault及当前active/previous
路径，不接受路径、key、identity或UUID参数。现有bbolt writer独占锁继续实证Agent已停。两把密钥在所有
返回路径清零，输出只含固定outcome/reason/state与无身份清册计数。

回退不改写原active切换marker，而在独立严格bucket中保存唯一记录。只有原marker完整认证且已处于
`activated`，当前槽精确为new-active/old-active时才有资格。回退记录绑定原切换fingerprint并冻结
from=new-active、to=old-active；写入`rollback_prepared`前，在同一writer生命周期完整认证当前双钥混合
清册和两个严格0600单链接密钥文件。legacy、冲突、未知identity、孤立账本/vault事实或文件方向不符任一
存在即零marker、零交换。

prepared重放严格看当前文件identity：仍为new/old时才执行一次`renameat2(RENAME_EXCHANGE)`并fsync目录；
已为old/new时只继续验收，绝不再次交换。交换后旧钥恢复active，新钥降为只读previous；原旧钥对象与切换
后新钥对象必须全部按持久identity精确选槽并通过完整认证，之后才CAS为`rolled_back`。交换后任何复核、
fsync、清册或CAS失败都固定为`execution_unknown`，保留两槽和两个marker供人工判断，不自动交换或猜测状态。

Agent启动交叉验证switch与rollback marker。未交换prepared只允许new/old方向继续运行；已交换prepared会在
old/new方向完整验收并收敛终态；rolled_back只接受old-active/new-previous并支持幂等重放。回退后新写只用
恢复的旧active，切换期新钥对象由previous继续读取。rollback marker存在时，active单钥启动和再次forward
switch均失败关闭；畸形/空/额外记录、坏指纹或不匹配方向同样拒绝。受限容器已真实覆盖上述路径；本轮未
部署或修改真实主机密钥。自动回退、previous退役/删除、第三钥与Center/API/Web远程控制仍未实现。

### M4.400a previous密钥退役证明与active单钥启动门禁

退役是停止Agent后的本机证明，不是删除动作。`quarantinekeyctl -mode retire-previous`要求
`-approve-previous-key-retirement`、`-confirm-agent-stopped`、`-confirm-dual-key-slots`、
`-confirm-no-key-file-deletion`和精确短语`RETIRE-QUARANTINE-PREVIOUS-KEY`。路径只能来自本机配置；
CLI不接受key/vault覆盖参数，只输出固定状态、聚合清册及`key_files_deleted=0`。

执行器取得既有账本writer锁后，先严格复验当前两条密钥文件及identity，再要求一个完整`activated`切换终态；
若存在回退，则只能是与该切换fingerprint匹配的`rolled_back`终态。prepared、rollback_prepared、方向不符、
畸形或额外marker全部失败关闭。随后同锁完整认证主账本、迁移、retention、vault、配置hold和每个v3对象；
只有`previous_v3=0`且legacy、冲突、未知identity、孤立vault/账本事实全为0时，才在独立
`file_key_retirement_v1` bucket提交绑定终态fingerprint、active/previous identity与时间的严格`retired`记录。

提交后再次双钥启动、forward switch、rollback和v2迁移均失败关闭，迫使运维先从配置清空previous。
active单钥启动不能只相信历史汇总：它必须在同一writer锁内重新认证retired记录、完整switch/rollback链、
当前active identity和全库active-only清册。任何旧previous对象或证据异常都会继续阻断。工具不会编辑YAML，
也不会unlink、rename、覆盖或擦除任何密钥文件；文件的带外保管或销毁必须另立明确授权，SSD/备份介质也不能
由本工具伪称安全擦除。

目标与全Agent普通/race/vet、golangci-lint v2.12.2零问题、Linux arm64/Windows构建通过。禁网、只读根、
drop ALL、no-new-privileges临时容器真实覆盖切换终态和已回退终态退役、active-only重启、previous依赖阻断、
prepared阻断、marker篡改与两条密钥内容不变。测试只使用临时目录；未修改真实主机密钥，未滚动Renderer或
业务容器。本阶段不含物理密钥销毁、第三钥、自动/远程轮换、Center/API/Web控制或生产部署。

### M4.401a 最新密钥维护CLI双架构安装包交付验收

M4.395a把只读preflight版本的`security-agent-quarantinekeyctl`加入Renderer，但M4.396a–M4.400a新增的
迁移、切换、回退与退役模式只完成了源码和隔离执行验收。源码完成不能证明当前运行Renderer、旧签发包或
已安装Agent已经获得这些模式。本阶段只重建临时`sentineledr-m4401-installer-renderer`镜像，不滚动现有服务。

镜像内固定amd64/arm64资产均为对应ELF架构且带执行位；amd64实体逐一运行`migrate-v2`、`switch-active`、
`rollback-active`、`retire-previous`，缺少各自批准时都只返回`status=approval_required`和退出码2。随后
Renderer以非root用户、禁网、只读根、drop ALL、no-new-privileges运行，只经0600私有Unix socket签发
10,797,265字节amd64包和10,028,594字节arm64包；客户端复算SHA-256分别为
`93906552b78a23c39e633c3e40b76e70e4a45d39e117ec3189afbc1ff37a43b5`与
`8a29dd8450abbae653e386cb2b365a8f0c05cd1d1aadc66dc576acb6fd7af83f`，与响应头一致。

两包解档后均完成全manifest摘要验证，`security-agent-quarantinekeyctl`只出现一次、归档权限固定0700，
安装脚本保持固定安装路径。amd64完成整包`install.sh --verify-only`并再次实跑四种缺批准拒绝；arm64在
amd64宿主只验证ELF machine 183、摘要、权限与安装引用，没有越权执行。Center installer/Renderer定向普通、
race、vet、golangci-lint v2.12.2零问题及安装脚本回归通过。

验收后临时Renderer容器、socket卷、含一次性token的输出包卷和临时镜像全部删除；当前八个SentinelEDR业务
容器ID与验收前相同。现有Renderer没有滚动，旧安装包不会被追溯修改，已安装Agent也没有升级。本阶段不修改
主机密钥、不提供物理删钥、第三钥、自动/远程轮换、Center/API/Web控制或生产部署。

### M4.402a installer-renderer单服务滚动与运行态签发验收

滚动前记录八个SentinelEDR容器ID，并把运行Renderer镜像
`sha256:356e02b213c352feaa7fb3c312f4ae8e0c110ce956a4fe1c0e2631c9b1b9d843`固定为
`sentineledr-m4306-installer-renderer:pre-m4402-20260830`。Compose新镜像
`sha256:8f61c47661fda79f33a6eb43ad939e43f9b99e5934fd9a8f5dd34fd88093db2f`先在未运行状态
证明amd64/arm64 ELF架构和四个密钥维护模式，再以
`docker compose -p sentineledr-m4306 up -d --no-deps installer-renderer`只替换Renderer。

新容器`a9c66acd89cb…`保持`USER app`、`network none`、只读根、健康、restart=0和0600私有socket。
运行态amd64工具再次证明`migrate-v2`、`switch-active`、`rollback-active`、`retire-previous`缺批准固定
拒绝。经Compose现用socket签发10,797,265字节临时amd64包，客户端复算SHA-256
`32ac7de548c62151b37e1982110a3b1bfb980413d8e6bcefc4ef6a33a14e0293`与响应一致，整包
`install.sh --verify-only`通过；随后删除含一次性token的临时输出卷。

API、Ingest、PDF Renderer、PostgreSQL、Redis、Web和Worker七个非目标容器ID逐一与滚动前一致。旧镜像
回滚标签继续保留；回滚时可把该标签重新标为`latest`后用同一`--no-deps --force-recreate`只替换Renderer。
本轮没有升级任何已安装Agent、修改主机密钥、重签持久下载包或授权物理删钥、第三钥和远程轮换。

### M4.403a 固定维护CLI签名升级与显式回滚基线

运行Renderer提供的新安装包不等于旧主机上的维护CLI已经更新；既有M4.328a远程升级又只允许替换
`security-agent`主程序。为避免用首次安装器覆盖既有安装，本阶段新增独立维护制品签名域，并把可更新
对象硬编码为`security-agent-quarantinekeyctl`。签名消息绑定release、version、工具身份、架构、摘要和
大小；候选最多128 MiB，必须完整验证Ed25519、SHA-256与ELF64架构。任何目标路径、工具名、URL、命令、
脚本或制品正文都不属于未来wire权限。

本机事务目录固定为`/opt/security-agent/tool-update/quarantinekeyctl`，目标固定为
`/opt/security-agent/bin/security-agent-quarantinekeyctl`。prepare在移动可执行文件前先持久
`switching`，仅保留一个known-good；崩溃发生在移动前或移动后都只允许恢复旧工具并收敛为
`rolled_back`。换位完整后状态为`activated`，不会借Agent daemon的systemd READY自动commit，因为该
READY不能证明独立CLI可运行。只有独立验证后的`commit-maintenance`可以删除known-good；验证失败可用
`rollback-maintenance`恢复。稳定updater本身不参加同一事务。

隔离Linux容器已在禁网、只读根、drop ALL和no-new-privileges下覆盖签名换位、显式提交/回退、换位前后
崩溃恢复、篡改与错误工具身份拒绝。当前只完成Agent包、离线签名工具和固定updater入口；Center任务、
摘要下载、ACK状态机、API/Web按钮、独立CLI健康证明、Renderer再次滚动和WSL真实升级均尚未接线。本阶段
没有启动WSL、改写任何已安装Agent、修改真实密钥或重建业务容器，不能冒充远程升级已上线。

### M4.404a 固定维护CLI单Agent三拍远程协调

维护CLI使用独立于daemon升级的Center事实表和状态机：`pending`、`delivered`、`staged`、
`activated`、`succeeded`、`failed`、`rolled_back`、`execution_unknown`。daemon、配置和维护三张任务表
以同一Agent advisory锁及insert trigger互斥，避免滚动期间旧API绕过新应用检查。Ingest只能调用窄
SECURITY DEFINER claim/ACK函数，不能直接UPDATE任务；API capability只保留未来管理入口所需的
release/job SELECT与INSERT。`execution_unknown`继续占用活动唯一槽，不能由后续任务或重复领取覆盖。

心跳wire不携带工具名、路径、URL、shell、argv或自由文本。Agent固定补入`quarantinekeyctl`身份，
第一拍从同一mTLS Center按摘要下载并完成大小、SHA-256、Ed25519与ELF架构验证，只ACK `staged`；
第二拍执行既有原子换位并只ACK `activated`；第三拍以清洗环境、5秒期限和独立进程组执行精确
`security-agent-quarantinekeyctl -self-test`。该模式只返回固定`status=ok`，不加载Agent配置、主密钥、
隔离账本或任何业务依赖。通过后才commit并ACK `succeeded`；失败恢复known-good并ACK `rolled_back`，
回退无法证明则ACK `execution_unknown`且禁止自动续作。

独立PostgreSQL 16空库已完成101/101迁移、严格状态跳转、跨轨道冲突、摘要授权和完整角色矩阵；
受限Linux容器在禁网、只读根、非root、drop ALL、no-new-privileges及普通临时区noexec条件下，使用
专用可执行tmpfs真实完成staged→activated→CLI自检→succeeded。当前仍没有JWT管理API或Web按钮，
也未迁移运行数据库、滚动Ingest/API/Renderer、启动WSL或升级任何真实Agent；批量、多工具、外部URL、
SSH分发和updater自更新均不属于本阶段。

### M4.405a 固定维护CLI管理入口

维护升级管理面使用独立Owner full-session路由，不复用普通daemon升级按钮。发行登记只接收
`release-tool sign-maintenance`生成的固定`quarantinekeyctl`manifest；Center从固定只读目录重新验证
普通非软链ELF、大小、摘要、架构与签名。任务创建只接收单个`agent_id/release_id`，Actor来自JWT，
Store仍在事务中证明同组织active Owner及目标资产并执行daemon/config/maintenance三轨互斥。

浏览器只获得release/job身份、固定工具、版本、架构、大小、状态和时间，不获得摘要、签名、路径、
制品、CLI输出或依赖错误。`activated`只表示换位完成、仍待独立CLI自检；`execution_unknown`表示无法
证明主机结果并永久占用控制槽，页面只要求人工现场核查，不提供重试、强制成功或解除阻断。本阶段
没有部署管理面、迁移运行数据库、登记真实发行或向真实Agent下发任务。

### M4.406a 固定维护CLI管理面本地部署

本地`sentineledr-m4306`上线遵循“先可恢复证明、再前向迁移、最后窄滚服务”的边界。运行库迁移前已生成
PostgreSQL 16 custom-format备份、SHA-256 manifest，并在隔离临时库证明98/98恢复、101/101前向迁移和
完整角色矩阵；运行库随后只应用99–101，最终迁移账本为`min=1,max=101,count=101`。

部署只替换API、Ingest、Web并保留三项独立回滚镜像。PostgreSQL、Redis、Worker、PDF Renderer和
installer-renderer容器身份未改变。匿名管理GET均为401；full-session Owner只读页面显示0个发行、0个任务，
固定工具与三阶段证明文案可见，缺少发行时提交按钮保持禁用，浏览器无warning/error。数据库最终两张维护表
仍为`0|0`，因此本次上线没有制造控制任务或Agent副作用。

Ubuntu WSL保持Stopped；没有登记真实release、创建job、触发下载/换位/自检或修改任何主机密钥。
若应用层需要回退，只回退API、Ingest、Web镜像并保留schema 101诊断；恢复运行数据库必须另行明确授权。

### M4.407a 固定维护CLI单机Canary只读门禁

真实canary之前必须运行`deploy/Test-MaintenanceCanaryReadiness.ps1`。该脚本只读取容器身份/健康、固定挂载、
WSL列表、本机健康与匿名鉴权端点，并在PostgreSQL `BEGIN READ ONLY`事务内核对schema、维护空账本、
daemon/config/maintenance三轨活动状态和`execution_unknown`。它固定输出`CANARY_ACTIONS_EXECUTED=0`，
不启动WSL、不生成或登记release、不创建job、不重启服务或调用Agent。

实际执行必须另行批准精确的WSL发行版、Agent UUID、父Server/组织、当前/目标版本、release ID、架构、
阶段超时和制品保留策略。笼统“请继续”不得越过此门禁。`activated`仍只表示换位完成；任何
`execution_unknown`必须永久停止自动续作，禁止清除、重发、直接改库或伪造成功。完整执行与停止/回滚清单见
`docs/11-maintenance-canary-runbook.md`。
