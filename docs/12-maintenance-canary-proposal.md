# 固定维护CLI单Agent Canary执行提案

状态：**已获精确批准，但在宿主known-good预检失败后停止**。本提案曾作为M4.408a只读候选盘点结果；
M4.409a按批准仅启动了指定Ubuntu WSL并执行只读宿主预检，未越过制品构建/签名、release登记或job创建门禁。

## 建议的唯一候选

| 字段 | 冻结建议 |
|---|---|
| WSL发行版 | `Ubuntu`（当前必须保持`Stopped`直到独立批准） |
| Agent UUID | `55a0f403-6b03-481d-a7d1-67d0c3f828be` |
| 父Server UUID | `5829c6b8-a83e-4e93-aed6-90cfee0bff77` |
| 组织UUID | `00000000-0000-0000-0000-000000000001` |
| 数据库hostname | `localhost` |
| 当前Agent状态 | `offline` |
| 当前Agent版本 | `wsl-success-20260827a` |
| 已证明架构 | `amd64`（来自该Agent最近成功daemon release） |
| 最近心跳UTC | `2026-08-27 16:22:36` |
| 当前维护CLI版本 | `unknown`（没有历史maintenance succeeded账本，不得从Agent版本推断） |

这条身份是唯一同时匹配历史WSL成功版本、`localhost`和已证明`amd64`的候选，因此优先于两个无版本、
无心跳、架构未知的测试占位身份。它现在仍是离线历史候选；在没有启动WSL前，数据库事实不能证明发行版内部
当前证书、CLI文件、systemd或事务目录仍与历史一致。批准后第一步必须只做启动后的身份复核，任何漂移立即停止。

## 建议的发行与时限

| 字段 | 建议值 |
|---|---|
| 工具 | 固定`quarantinekeyctl` |
| release ID | `quarantinekeyctl-m4408a-canary1-linux-amd64` |
| target version | `m4.408a-canary1` |
| architecture | `amd64` |
| binary/manifest | 尚未构建、签名或放入运行catalog |
| pending→delivered | 最长2分钟 |
| delivered→staged | 最长3分钟 |
| staged→activated→succeeded | 最长3分钟 |
| 总时限 | 10分钟；任一阶段超时立即停止新动作 |
| 制品策略 | 成功或失败后均先保留签名ELF/manifest与数据库审计，清理须另行批准 |

实际制品必须从当前源码重新构建Linux amd64 `security-agent-quarantinekeyctl`，在隔离环境先执行固定
`-self-test`，再使用既有本机release私钥离线签名。私钥只以文件路径交给`release-tool sign-maintenance`，
不得输出、复制或进入容器镜像。签名后API仍须从固定运行catalog重新验证普通非软链ELF、大小、SHA-256、
架构和Ed25519；本提案中的名称和版本本身不构成制品证明。

## 精确批准文本

若接受上述目标与策略，请逐字明确批准以下范围：

> 批准启动WSL发行版`Ubuntu`隔离测试机；目标仅为Agent
> `55a0f403-6b03-481d-a7d1-67d0c3f828be`、父Server
> `5829c6b8-a83e-4e93-aed6-90cfee0bff77`、组织
> `00000000-0000-0000-0000-000000000001`。批准从当前源码构建并用既有本机release私钥签名
> `quarantinekeyctl-m4408a-canary1-linux-amd64`，目标版本`m4.408a-canary1`、架构`amd64`；
> 批准登记这一个maintenance release并创建一个单Agent maintenance job，允许按
> `staged -> activated -> self-test -> succeeded`执行。总时限10分钟，任一阶段超时或身份漂移立即停止；
> 失败只按既有事务回滚，`execution_unknown`立即永久停止。保留签名制品与数据库审计，禁止触碰其它Agent、
> 生产主机、其它工具、其它控制任务和其它容器。

笼统“请继续”“开始测试”或“可以了”不等同于上述批准。批准后仍先重跑readiness；若状态不再满足，批准不越过
失败门禁，也不允许自动修复、重试或改库。

## M4.409a实际执行结果

用户已按上述冻结范围批准单Agent Canary。执行前readiness仍为schema `101|101`、三轨活动数`0|0|0`、
`execution_unknown=0`，维护release/job为`0|0`，八个业务容器均running、restart=0。随后仅启动WSL发行版
`Ubuntu`，在root下运行`deploy/maintenance-canary-host-preflight.sh`；目标systemd Agent处于active，但固定路径
`/opt/security-agent/bin/security-agent-quarantinekeyctl`不存在，因此无法证明当前维护CLI、唯一known-good和事务回滚基线。

该结果命中运行手册的身份/文件状态硬停止条件。执行已在构建、受限`-self-test`、私钥使用、签名、catalog写入、
API登记和job创建之前停止；没有产生maintenance制品，数据库维护release/job仍为`0|0`，没有任务状态跳转或
`execution_unknown`。短暂启动中的既有Agent正常发送过心跳，最后心跳更新为`2026-08-30 07:40:34 UTC`；
终止发行版后目标重新为offline。八个容器ID、镜像和restart计数复核无漂移，最后已把`Ubuntu`恢复为`Stopped`。
由于预检在CLI存在性处提前失败，本次没有继续读取并声称证书CN、daemon维护能力或事务根已经通过；
禁止以补装CLI、升级daemon、手工制造known-good、重试或改库越过该失败。若要继续，必须先另行设计并批准
“在该隔离Agent上建立维护CLI初始可信基线”的bootstrap步骤，然后重新运行全套readiness与宿主预检。
