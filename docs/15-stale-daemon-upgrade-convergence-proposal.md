# stale-delivered daemon升级只读取证与收敛方案

状态：**M4.413b第1阶段“源码与迁移门禁”已在隔离环境完成；未部署、未迁移运行库，运行态仍未收敛，job仍为`delivered`**。本文件只记录
`11220ff8-f7da-4a30-912e-e18b767324bd`的已证事实、未知边界和后续协议设计，不授权启动Ubuntu、修改运行数据库、
重发或创建任务、清理制品、部署代码或写入Agent主机。

## 一、固定对象与本次只读证据

| 项目 | 只读事实 |
|---|---|
| Ubuntu发行版 | `Ubuntu`，本次检查仍为`Stopped` |
| Agent / Server / Org | `55a0f403-6b03-481d-a7d1-67d0c3f828be` / `5829c6b8-a83e-4e93-aed6-90cfee0bff77` / `00000000-0000-0000-0000-000000000001` |
| 当前Center投影 | Agent `offline`，版本`wsl-success-20260827a`，最后心跳`2026-08-31 07:11:45.723603 UTC` |
| daemon job | `11220ff8-f7da-4a30-912e-e18b767324bd`，`delivered` |
| job时间 | created `2026-08-31 07:11:19.931871 UTC`；delivered `2026-08-31 07:11:45.833072 UTC`；staged/completed均为NULL |
| release | `agent-m4412a-maintenance-capability1-linux-amd64` → `m4.412a-maintenance-capability1` |
| release证据 | amd64，8,773,784字节，SHA-256 `c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342` |
| Windows catalog | `.bin`仍存在；只读复算大小和SHA-256与数据库及manifest一致 |
| 审计 | 只有`agent_upgrade.requested`；没有该job的staged或任何终态审计 |
| 三轨活动数 | daemon/config/maintenance=`1/0/0`；当前daemon job继续占活动槽 |
| 业务容器 | 八个既有容器均running，`RestartCount=0`；本次未重建或重启 |

数据库证据均在`BEGIN READ ONLY`事务取得。Ingest在目标时间窗的持久日志中没有命中该Agent、job、upgrade或heartbeat
的可用记录；“没有日志”不是未执行证明。最后心跳先于`delivered_at`约109毫秒，符合Center在同一请求中先更新心跳、
再领取下行任务的代码顺序，但仍不能证明Agent客户端完整收到HTTP响应。

同一Agent的历史对照证明既有轨道曾正常收敛：`bc532364-58e9-424f-8a97-e3331d507191`为`succeeded`，
`f9a9e259-b89c-430d-a4bf-b49a0d3e30eb`为`rolled_back`；当前job与二者不同，缺少后续心跳和ACK事实。

## 二、代码可证明的状态窗口

1. Center的claim函数先在数据库把`pending`改为`delivered`，再把任务放入心跳响应。因此`delivered`只证明Center完成
   领取事务，不证明响应字节已被Agent接收。
2. Agent只有完整下载固定摘要制品，并通过大小、SHA-256、Ed25519、ELF和架构验证后，才在
   `/opt/security-agent/update`写`staged`与`state.json(status=pending)`。
3. Agent把`staged` ACK留到下一拍心跳；只有该心跳调用返回成功后，才取消自身并让systemd执行
   `ExecStartPre=security-agent-updater prepare`。本地prepare才依次持久化`switching`、替换daemon并写`booting`。
4. `Type=notify`服务发出READY后，`ExecStartPost=... commit`才把本地状态写为`succeeded`并删除`previous`；
   `switching/booting`在下一次prepare由稳定updater恢复known-good并写`rolled_back`。
5. 当前Center对daemon/config ACK仍是best-effort：ACK存储失败只记合成日志，心跳仍可能返回200。于是Agent可能清除
   `staged` ACK并开始重启，而数据库继续停在`delivered`。maintenance与host-response ACK已是503失败关闭，daemon轨道
   尚未取得同等完成语义。
6. daemon数据库枚举只有`pending/delivered/staged/succeeded/failed/rolled_back`，没有`reconcile_required`、
   `execution_unknown`、cancel/expiry或claim epoch。活动唯一索引包含`pending/delivered/staged`。

因此当前Center事实至少兼容以下情形，不能任选其一冒充结论：响应未到Agent；下载/验证失败；本地已持久Stage但ACK未送达；
ACK已发送但Center未提交；已经进入switch/boot/commit或known-good回滚但下一次心跳未发生。Ubuntu未启动时，本次授权无法
读取本地`state.json/staged/previous/current daemon`，也没有执行任何替代性VHD挂载。

## 三、协议缺口与设计不变量

收敛不能等价为“把超时行改成failed”。后续实现至少必须满足：

- **先围栏、后观察、最后终结。** 超时只进入活动的`reconcile_required`，继续阻断daemon/config/maintenance；不得先释放
  唯一槽再读取主机。
- **ACK失败关闭。** daemon/config ACK任一存储失败必须使心跳返回503，Agent保留同一ACK和restart意图；ACK已提交但响应
  丢失须可幂等重放。携带升级ACK的心跳不得同时领取新的高权限任务。
- **双向代际围栏。** claim响应和ACK携带不可复用的`claim_epoch`/attempt token及release摘要；Center推进围栏后拒绝旧代际
  ACK。Agent本地状态同样绑定job、epoch、release摘要和from-version，不能只凭job UUID继续换位。
- **未知是显式状态。** 新增活动阻断态`reconcile_required`和`execution_unknown`；只有证据矩阵允许的结果才进入
  `cancelled_before_switch`、既有`succeeded`或`rolled_back`。现有`failed`只接受Agent在换位前的真实失败ACK，不用于超时猜测。
- **窄函数与原子审计。** Ingest/API仍不得直接UPDATE。mark-fence、record-observation和finalize必须是独立
  `SECURITY DEFINER`函数，在同一Agent advisory lock中校验org/Server/Agent、job仍为预期状态、delivered时间、release
  ID+摘要、from/target版本和epoch，并与追加审计同事务提交。
- **证据有界且不泄密。** 观察只保存固定枚举、job/epoch、release摘要、current/staged/previous摘要、文件类型/owner/mode/
  link-count、updater/unit/public-key指纹及采集时间；不保存证书私钥、配置正文、绝对任意路径、底层错误或自由文本。
- **所有中断可重放。** 围栏、观察和终结分别幂等；响应不明时保持活动阻断，不得用直接SQL补状态。

建议迁移增加job的`claim_epoch`、`reconcile_required_at`及新状态，并增加不可变的
`agent_upgrade_reconciliation_observations`。旧job的epoch必须由一次窄CAS初始化，不能由管理端任意填写。Web只显示
“待取证/执行未知/换位前取消/已按证明收敛”，不提供重发、强制完成、清理或自由状态选择。

## 四、精确job的后续分阶段收敛

下面是设计顺序，不是本次授权：

1. **源码与迁移门禁。** 仅实现schema、窄函数、fail-closed ACK、epoch wire、本地状态兼容、只读观察器及测试；在隔离
   PostgreSQL和容器中验证，不部署、不启动Ubuntu、不修改运行库/job。
2. **Center部署与活动围栏。** 可恢复备份和隔离恢复通过后部署Center协议；用窄CAS只把本job从精确`delivered`推进
   `reconcile_required`并写审计，不写终态、不释放活动槽、不启动Ubuntu。
3. **不启动发行版的离线只读取证。** 另行批准后，只读附加精确Ubuntu VHD快照；不得启动Ubuntu或自动挂载读写。观察器
   锚定`/opt/security-agent/update`及固定daemon/updater/unit路径，严格读取`state.json`并复算current/staged/previous摘要。
   如果平台不能证明只读附加，则停止，不退化为普通WSL启动。
4. **按证据类别另行批准单向动作。** 任何本机或数据库写入都需要看到第3步结果后重新批准：

| 离线事实 | 允许设计的后续结论/动作 |
|---|---|
| 无state，current精确known-good，且staged/previous均不存在 | 只能记`no_durable_state`观察；围栏生效后可提案终结为`cancelled_before_switch`，不得声称任务从未执行 |
| `pending`，current=known-good、staged=candidate、previous不存在 | 已完成Stage但未开始换位；先由新helper接受精确epoch执行cancel-before-switch，再提案`cancelled_before_switch` |
| `switching`或`booting` | 记录`execution_unknown/recovery_required`；只允许稳定helper按既有known-good路径单向恢复，禁止Center猜终态 |
| `succeeded`且current=candidate | 仍需围栏代际下的健康READY、版本、身份和新心跳证明后，才可原子收敛`succeeded` |
| `rolled_back`且current=known-good | 仍需摘要、事务状态和健康心跳一致后，才可原子收敛`rolled_back` |
| 任一schema、身份、摘要、文件类型/权限或谱系不一致 | 保持`execution_unknown`活动阻断，停止自动动作 |

第4步结束后，制品、观察、审计和原job仍保留；清理必须是另一个独立批准。maintenance CLI bootstrap也必须重新从
readiness开始，不能继承daemon job或本收敛授权。

### 第1阶段执行记录（M4.413b）

第1步现已按第三、四节限定范围完成源码、迁移与测试门禁：

- daemon/config升级命令与ACK增加正整数`claim_epoch`和固定小写SHA-256，Center ACK存储失败或panic时心跳固定503；携带
  任一升级ACK的心跳不再同时领取新的升级、配置或维护任务。Agent本地daemon/config状态升级为v2并绑定job、epoch、
  release摘要和from-version；旧v1状态只观察、不继承执行权，也不生成ACK。
- PostgreSQL迁移增加活动阻断态`reconcile_required`、`execution_unknown`和证明后终态`cancelled_before_switch`，以及
  `claim_epoch`、`reconcile_required_at`、不可变观察表和三个窄`SECURITY DEFINER`入口。mark、record、finalize均绑定
  Agent谱系、epoch、release摘要与原状态，精确重放幂等；API/Ingest仍无直接UPDATE权限，Worker无这些执行权限。
- 新增固定路径、只读、无参数的`upgrade-observer`。Linux实现以逐段`openat(O_NOFOLLOW)`锚定读取，限制文件大小、类型、
  owner/mode/link-count与前后`fstat`一致性；输出只有有界状态、摘要和固定元数据，不输出正文、任意路径或底层错误。
- 隔离PostgreSQL 16从零应用103/103迁移并验证重复运行0 pending；角色矩阵、错误epoch/摘要拒绝、精确重放、原子审计、
  observation冲突拒绝和三种finalize证据矩阵均通过。Agent/Center全量test、vet、build及改动包race通过；两模块
  golangci-lint v2.12.2均为0 issues；Web 57文件523项测试、类型检查、ESLint和生产构建通过。

本阶段没有部署Center/Agent/Web，没有迁移或写入运行数据库，没有启动或挂载Ubuntu，没有读取或改写该job、重发/创建
任务、清理运行制品或伪造终态。第2步“Center部署与活动围栏”仍未获批准，不能由本记录自动进入。

## 五、本次停止点与后续批准边界

本次只读检查结束时：Ubuntu仍Stopped；job仍为`delivered`；数据库、任务、release与本地制品均未修改；未重发、未创建
任务、未挂载Ubuntu VHD、未清理、未伪造终态。当前安全动作仍是保持停止和活动槽阻断。

若要进入第1步，只能单独批准“按本文件第三、四节实现源码/迁移/测试”，且必须明确不部署、不迁移运行数据库、不启动
Ubuntu、不修改或重发当前job。第2、3、4步各自必须在上一阶段证据完成后另行精确批准；任何笼统“请继续”均不跨越这些门禁。
