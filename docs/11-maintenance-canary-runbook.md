# 固定维护CLI单机Canary运行手册

本手册只覆盖`quarantinekeyctl`维护CLI的单个隔离测试Agent。它不是批量升级、生产变更授权或远程shell入口。
M4.407a只完成只读readiness和批准门控；执行本手册的写步骤仍需用户另行给出精确授权。

## 一、授权前只读检查

在Windows PowerShell中运行：

```powershell
cd C:\Users\77986\Desktop\杀毒\deploy
.\Test-MaintenanceCanaryReadinessContract.ps1 -Live -ProjectName sentineledr-m4306
```

成功必须同时看到：

- `RUNTIME_READINESS=ready`；
- `CANARY_ACTIONS_EXECUTED=0`；
- schema为`101|101`；
- daemon/config/maintenance三条控制轨道活动数均为0；
- `EXECUTION_UNKNOWN=0`；
- Ubuntu保持`Stopped`；
- 下一门禁为`explicit-single-agent-canary-approval`。

脚本只执行Docker/WSL状态读取、只读PostgreSQL事务和本机HTTP GET。它不会启动WSL、登记release、创建job、
重启服务、调用Agent或改写数据库。维护候选清单数量只作信息展示；真正登记时API仍会重新验证固定目录ELF、
大小、SHA-256、架构和Ed25519签名。

## 二、执行前必须冻结的精确事实

实际canary之前必须逐项记录并人工复核：

1. WSL发行版精确名称，只允许一个隔离测试发行版；
2. 目标Agent规范小写UUID、父Server及组织，且不得是其它主机或生产Agent；
3. 当前`quarantinekeyctl`版本、目标版本、架构及release ID；
4. 签名manifest与固定目录ELF已离线生成，release私钥只从本机既有文件读取且不输出；
5. 当前工具、事务目录和known-good的本机备份/恢复证据；
6. 期望状态链：`pending -> delivered -> staged -> activated -> succeeded`；
7. 每阶段最长等待时间、停止条件和现场检查人；
8. 失败只允许既有事务收敛为`failed`或`rolled_back`；`execution_unknown`立即永久停止自动续作；
9. 成功后是保留release/job审计事实还是另行授权清理未登记制品；数据库账本不得删除或伪造终态。

## 三、所需独立批准

只有收到包含全部目标事实的明确文字批准后，才允许跨越只读门禁。建议批准文本：

> 批准仅启动指定Ubuntu WSL隔离测试机；仅为已核对的目标Agent UUID登记一个已签名
> `quarantinekeyctl`维护release并创建一个单Agent maintenance job；允许该Agent按
> `staged -> activated -> self-test -> succeeded`执行。失败只按既有事务回滚；
> `execution_unknown`立即停止。禁止触碰其它Agent、生产主机、其它工具和其它控制任务。

批准文本还必须附带发行版名、Agent UUID、当前/目标版本、release ID、架构、超时和制品保留策略。
“请继续”“开始测试”或“可以了”不足以授权这些高权限动作。

本机当前只读候选、建议release参数和可直接审核的精确批准文本见
`docs/12-maintenance-canary-proposal.md`。该提案仍是建议，不会替代操作者批准。

## 四、执行时的硬停止条件

出现任一情况立即停止，不登记新任务、不重试、不强制完成：

- readiness不再通过或三轨任一已有活动任务；
- 目标Agent、父Server、组织、版本或架构与冻结事实不一致；
- manifest/ELF/公钥复核失败，或固定目录出现软链、非普通文件、大小/摘要漂移；
- 任一状态跳转越级、重复身份变化或超过冻结超时；
- 进入`execution_unknown`；
- API/Ingest/Agent健康异常、容器重启或数据库角色矩阵异常。

`activated`只证明工具已换位，不能冒充成功。只有独立固定`-self-test`通过、事务commit并由Center账本显示
`succeeded`才是成功。`execution_unknown`不得清除、重发、人工改库或伪造为成功，必须转现场只读核查。

## 五、证据与回滚

执行前保存readiness输出、目标身份、旧/新版本、manifest的非秘密字段和当前容器ID。执行中只记录固定状态与时间，
不记录私钥、签名原文、制品字节、路径或底层错误。失败时由Agent既有known-good事务完成回滚并要求Center显示
`rolled_back`；若无法证明回滚则保持`execution_unknown`。API/Ingest/Web应用镜像回滚与Agent工具事务回滚是两件事，
不得相互替代；数据库schema 101默认保留诊断，恢复运行库必须另行授权。
