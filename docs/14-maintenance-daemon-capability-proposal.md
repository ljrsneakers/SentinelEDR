# 隔离Agent maintenance daemon capability升级提案

状态：**M4.412d已完成最小lint修复与发行门禁，真实daemon job在delivered超时处硬停止；未升级成功、未重发**。M4.411a只读宿主预检证明目标旧daemon
`wsl-success-20260827a`不能声明`maintenance-cli-upgrade-v1`，因此bootstrap已按硬门禁停止。本提案只设计
已有签名daemon升级轨道的单Agent使用方式，不授权构建、签名、登记release、创建job、启动WSL或重启Agent。

## 一、固定目标与建议发行

| 字段 | 冻结建议 |
|---|---|
| WSL发行版 | `Ubuntu` |
| Agent UUID | `55a0f403-6b03-481d-a7d1-67d0c3f828be` |
| 父Server UUID | `5829c6b8-a83e-4e93-aed6-90cfee0bff77` |
| 组织UUID | `00000000-0000-0000-0000-000000000001` |
| 当前版本 | `wsl-success-20260827a` |
| 架构 | `amd64` |
| 建议daemon release ID | `agent-m4412a-maintenance-capability1-linux-amd64` |
| 建议目标版本 | `m4.412a-maintenance-capability1` |
| 成功后固定证明 | `security-agent -maintenance-cli-capability`精确输出`maintenance-cli-upgrade-v1` |
| 总时限 | 10分钟；任一阶段超时或身份漂移立即停止 |
| 制品策略 | Windows签名ELF/manifest与数据库审计保留；清理另行批准 |

该升级会替换完整Agent daemon，不是只修改一个字符串或安装CLI。候选必须来自当前受门禁源码，经过Agent全量
test/race/vet/lint、amd64构建、受限容器`--version`和固定capability验证。私钥只由Windows离线release-tool按
文件读取；Center/API和目标Agent都只接触公钥、签名manifest及ELF。

## 二、执行顺序与停止条件

1. 重跑M4.407 readiness、候选合同和bootstrap宿主只读预检；只允许预期的`daemon-capability`阻断，其余身份、
   公钥、架构、目标缺失、空事务与staging缺失必须全部通过；
2. 冻结八容器、schema `101|101`、三轨全零、`execution_unknown=0`和maintenance/daemon账本；
3. 从当前源码构建amd64 Agent，完成全量门禁和固定capability验证后才离线签名；
4. API从固定catalog重新验证普通非软链ELF、大小、摘要、架构和Ed25519，登记唯一daemon release并为唯一Agent
   创建一个daemon upgrade job；不得创建maintenance/config job；
5. 只允许既有`pending -> delivered -> staged -> systemd restart -> succeeded`状态链。启动/READY失败由稳定
   updater恢复`wsl-success-20260827a`并收敛`rolled_back`；任何`execution_unknown`立即永久停止；
6. 成功后只读证明新版本、精确daemon capability、同一证书身份、健康heartbeat和八容器无漂移，然后终止Ubuntu
   恢复Stopped。不得在同一授权内执行maintenance CLI bootstrap。

任何目标/谱系/版本/架构/证书/公钥漂移、其它控制任务出现、容器重启、签名或ELF验证失败、阶段超时均立即停止；
禁止自动改选Agent、重发、强制成功、改库、替换稳定updater或顺带安装CLI。

## 三、所需独立批准

若接受上述边界，请明确回复：

> 批准按docs/14固定范围，仅为Ubuntu WSL中的Agent
> `55a0f403-6b03-481d-a7d1-67d0c3f828be`执行一次签名daemon capability升级；父Server
> `5829c6b8-a83e-4e93-aed6-90cfee0bff77`、组织`00000000-0000-0000-0000-000000000001`、
> 当前版本`wsl-success-20260827a`、amd64，release ID
> `agent-m4412a-maintenance-capability1-linux-amd64`、目标版本`m4.412a-maintenance-capability1`。
> 批准从当前源码构建、全量验证并用既有Windows release私钥离线签名，登记这一个daemon release并创建一个
> 单Agent daemon job；总时限10分钟，失败只允许既有known-good回滚，`execution_unknown`立即停止。
> 成功后只验证固定maintenance capability并恢复Ubuntu Stopped；禁止安装maintenance CLI、执行bootstrap、
> 替换updater、触碰其它Agent/容器/生产主机或清理制品/账本。

“请继续”或笼统“授权”不替代上述完整目标、release、私钥、回滚和禁止项。

## 四、M4.412b真实执行结果

授权后重新完成readiness、候选合同、八容器冻结和宿主只读预检。schema仍为`101|101`，三轨为`0|0|0`，
`execution_unknown=0`；唯一目标、谱系、版本、amd64、证书、公钥、CLI缺失、空事务和staging缺失均未漂移，
宿主只返回预期的`daemon-capability`阻断并已恢复Ubuntu Stopped。

第3步全量源码门禁的首次运行器调用失败：`golang:1.22.12-bookworm`经登录shell执行时未找到`go`，同时只挂载
`agent/`导致固定golangci-lint v2.12.2看到该目录中的空`.golangci.yml`，而没有读取仓库根的v2配置。这是门禁
运行器失败，不是源码测试失败；但按本提案“任一阶段失败立即停止”，本次没有自动修正命令或重跑。

停止发生在候选构建和私钥读取之前：没有生成M4.412制品，没有读取Windows release私钥，没有登记daemon release、
创建job或再次启动Ubuntu。最终readiness仍为schema `101|101`、三轨与`execution_unknown`全零，八容器ID、镜像和
restart=0无漂移。后续若重试，必须显式批准修正门禁运行器并从第1步重新执行；不得继承本次10分钟窗口直接跳到签名。

## 五、M4.412c门禁修正重试结果

收到“修正门禁运行器、保持第三节全部边界并从第1步重试”的精确批准后，新增固定
`deploy/Test-AgentDaemonReleaseGate.ps1`。它只读挂载仓库根到`/src`、固定模块工作目录`/src/agent`、使用
`/usr/local/go/bin/go`与非登录shell，并强制golangci-lint v2.12.2读取`/src/.golangci.yml`；独立命名卷仅保存
Go模块、编译、race和lint缓存。

readiness、候选合同、八容器冻结与宿主预检再次通过，宿主仍只返回预期`daemon-capability`并已恢复Ubuntu
Stopped。修正版门禁随后证明全量`go test ./...`、`go vet ./...`及`go test -race ./...`成功，但全仓lint精确
报告`agent/internal/collector/process/procfs.go:285`的一条既有`QF1001`，因此运行器按设计退出1。该告警位于进程
采集器UUID字符判断，不属于本授权的daemon capability变更；本次没有自动豁免或顺手修改源码。

停止仍发生在candidate构建和私钥读取之前：M4.412制品为0，没有签名、release登记、job或Agent替换。最终schema
`101|101`、三轨与`execution_unknown`全零，Ubuntu Stopped，八容器ID、镜像和restart=0无漂移。继续前必须另行
明确批准只修复该QF1001，并保持docs/14第三节边界从第1步再次执行。

## 六、M4.412d最小源码修复与真实job结果

收到逐字批准后，只把`agent/internal/collector/process/procfs.go:285`的UUID小写十六进制判断改写为严格等价的
De Morgan形式；没有接受大写、改配置、加lint排除或修改其它源码。重新从第1步完成readiness、候选冻结、宿主
预检和全量门禁：`go test ./...`、`go vet ./...`、`go test -race ./...`全部通过，golangci-lint v2.12.2为
`0 issues`。

Windows离线release-tool随后生成并签名唯一release
`agent-m4412a-maintenance-capability1-linux-amd64`，目标版本`m4.412a-maintenance-capability1`，制品摘要
`c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342`。摘要、大小及受限容器中的
`--version`和`-maintenance-cli-capability`均通过，API重新验证后登记release并创建唯一job
`11220ff8-f7da-4a30-912e-e18b767324bd`。

真实Agent心跳把job从pending领取为delivered：创建时间`2026-08-31 07:11:19 UTC`，delivered时间
`2026-08-31 07:11:45 UTC`。此后没有`staged_at`或`completed_at`，在权威检查时已超过10分钟总时限且仍为
delivered。按第三节硬边界立即终止精确Ubuntu并恢复Stopped；没有重发、重启Agent、改库、伪造staged/成功、
清理release或账本。八容器ID、镜像和restart=0无漂移，`execution_unknown=0`，但daemon/config/maintenance
三轨现为`1|0|0`，该delivered job按活动唯一槽继续阻断后续控制任务。

delivered只证明领取，不能证明目标未开始本地换位，也不能证明已完成。现有daemon轨道没有安全取消/过期或fencing
协议，因此下一步不能再次启动Ubuntu或创建新job；必须另行设计并批准只读取证与stale-delivered收敛协议，禁止
直接UPDATE/DELETE、强制终态或复用本次job。

## 七、M4.413a只读取证与设计交接

精确job的Center只读账本、Windows catalog哈希、代码完成语义与后续分阶段围栏方案已冻结在
`docs/15-stale-daemon-upgrade-convergence-proposal.md`。本轮没有启动或挂载Ubuntu、修改运行数据库、重发/创建任务、
部署协议、清理制品或伪造终态；job仍保持`delivered`并占用活动槽。后续不得再以本文件第三节的daemon发行授权继续
操作，必须按docs/15把源码实现、Center非终态围栏、不开机离线只读取证和证据驱动终结分别批准。
