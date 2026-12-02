# SentinelEDR

轻量化商业级 Linux 服务器安全防护平台 —— HIDS + EDR + Web/PHP 专项 + 威胁情报 + 自动响应 + 攻击溯源。

对标 Wazuh / OSSEC / CrowdStrike Falcon / Imunify360 / Fail2ban / ClamAV 的组合能力。

## 组成
- `agent/` — 常驻 Go Agent（systemd），采集 + 本地检测 + 本地响应。
- `center/` — 安全中心（Go：ingest/api/worker），存储 + 分析 + 溯源 + AI + 告警。
- `web/` — Vue3 + TypeScript 管理控制台（Phase 4，见 M4.1a），对接 Center 管理 REST。
- `deploy/` — docker-compose、PostgreSQL schema、systemd unit。
- `docs/` — 架构 / 数据库 ER / 开发计划 / 目录结构。

## 文档
1. [技术架构](docs/01-architecture.md)
2. [数据库 ER](docs/02-database-er.md)
3. [开发计划](docs/03-development-plan.md)
4. [Phase 1 目录结构](docs/04-phase1-structure.md)
5. [CMS 数据库只读审计](docs/07-cms-db-audit.md)
6. [Linux 实时 FIM](docs/08-realtime-fim.md)
7. [Agent 可疑进程元数据录像](docs/09-agent-recording.md)
8. [文件隔离与进程终止安全设计](docs/10-host-response-safety.md)
9. [Center API 规范（OpenAPI 3.1）](docs/openapi.yaml) — `/healthz` + `/api/v1/*` 全端点契约（鉴权 / 分页 / 统一错误信封 / 401·403·404·405 语义），字段可空性严格对齐 Go json tag，经 Redocly `lint` 通过

## 快速开始（开发）
Windows 首次使用推荐直接双击仓库根目录的 [`一键安装.cmd`](一键安装.cmd)，或在
PowerShell 执行：

```powershell
.\Install-SentinelEDR.ps1
```

脚本会补齐本地缺失的随机数据库/Redis/JWT/HMAC/AI 加密密钥，构建并启动全栈，
安全提示输入管理员密码，随后引导账户并打开浏览器。它不会显示生成的密钥；已有
`.env` 值不会被覆盖。只生成配置、不启动容器可执行
`.\Install-SentinelEDR.ps1 -NoStart`。

未显式传入`-AgentInstallerEndpoint`时，安装脚本会从唯一默认路由自动选择非loopback IPv4，
把`https://<地址>:8443`写入Web安装向导端点，并同步补入Ingest证书SAN；多网卡或反向代理环境
应显式传入目标Linux实际可访问的HTTPS Origin。已有配置不会被静默覆盖。

需要本机 Prometheus 查看 SentinelEDR 运维 textfile 指标时，必须显式启用默认关闭的监控 profile：

```powershell
.\Install-SentinelEDR.ps1 -WithMonitoring
```

Windows用户也可以主动双击 [`一键安装含监控.cmd`](一键安装含监控.cmd)。该文件只是固定转交
同一个`-WithMonitoring`开关，普通[`一键安装.cmd`](一键安装.cmd)仍只选择核心栈；两个入口都继续
透传`-NoStart`、`-NoBrowser`和管理员参数，不在CMD里处理或显示口令与secret。

在真正启用前，建议先双击[`一键监控启用前检查.cmd`](一键监控启用前检查.cmd)，或执行：

```powershell
.\Test-SentinelEDRMonitoringActivationReadiness.ps1
```

它只读验证Docker/Compose、默认与monitoring服务集合、现有profile容器态、loopback端口瞬时占用和
两个固定镜像的本地缓存，输出`ready`、`already-running`、`blocked`或`unknown`。缺镜像会明确返回
`blocked / pull-required`，不会自动pull；也不输出项目名、路径、实际端口、PID、镜像/容器ID或底层错误。

Windows日常操作推荐直接双击[`一键管理监控.cmd`](一键管理监控.cmd)。统一菜单每次只执行一项后退出：
`1`查看整体状态、`2`执行启用前检查、`3`进入启用流程、`4`进入停用并保留数据流程、`0`退出。
菜单只是四个既有脚本的固定同目录导航，不调用Docker/HTTP、不读取配置，也不接收或透传任意参数。
选择`3`或`4`不构成批准，启用/停用子脚本仍会在自己的当次进程要求对应精确批准短语。

确认预检结果后，可双击[`一键启用监控.cmd`](一键启用监控.cmd)，或执行：

```powershell
.\Enable-SentinelEDRMonitoring.ps1
```

交互入口只有在逐字输入`APPROVE SENTINELEDR MONITORING PULL AND START`后才会下载缺失镜像并启动；
无人值守调用必须单独显式传`-ApproveMonitoringActivation`，普通“继续”或预检成功都不会自动转换为批准。
启用器只允许对`node-exporter,prometheus`执行固定pull/up，启动后要求两个容器均running且Prometheus
loopback `/-/ready`返回HTTP 200；它禁用代理和重定向且不读取响应正文。部分启动或就绪失败只停止并
移除这两个监控容器，不执行`docker compose down`或删除镜像、卷、网络，因此会明确提示缓存制品可能保留。
成功也只证明容器运行和Prometheus自身ready，不证明textfile已生成、抓取成功、规则加载/评估或告警投递。

需要停止本机监控但保留数据时，可双击[`一键停用监控.cmd`](一键停用监控.cmd)，或执行：

```powershell
.\Disable-SentinelEDRMonitoring.ps1
```

已有监控容器时须逐字输入`APPROVE SENTINELEDR MONITORING STOP AND REMOVE CONTAINERS`；自动化调用
必须显式传`-ApproveMonitoringDeactivation`。停用器只对`prometheus,node-exporter`执行固定stop和
`rm -f -s`，不会执行`down`或删除镜像、`prometheusdata`命名卷、monitoring网络、配置及textfile；
因此这是可重新启用的“停用并移除容器”，不是卸载或清除数据。已经disabled时会零修改幂等返回。

该模式固定使用 Prometheus `v3.5.5` LTS 与 node_exporter `v1.12.1`，Prometheus 只绑定
`127.0.0.1:9090`；node_exporter 禁用全部默认 collector，只读取
`deploy/monitoring/textfile`中的显式`.prom`文件。基础配置不加载告警规则，也不开放 HTTP reload；
规则仍须经过离线验真、备份、明确人工批准、配置合并与部署后验证。普通安装不包含该 profile，
`-WithMonitoring -NoStart`也只补缺失配置，不启动任何容器。

安装后可直接双击 [`一键状态检查.cmd`](一键状态检查.cmd)，或执行
`.\Get-SentinelEDRStatus.ps1`。检查器自动识别本仓库正在运行的 Compose 项目，
只读汇总八项服务、最新备份及恢复演练证明、备份卷空间、PostgreSQL 迁移账本与
Redis 内存/AOF 状态；人类输出还会把可选监控profile合成为`disabled`、`running`、
`abnormal`或`unavailable`，但不把默认关闭的监控计入核心八服务或overall。这里的`running`
只表示两个容器均处于运行态，不证明Prometheus可达、成功抓取、规则已评估或告警已投递。
恢复证明读取同时兼容旧版精确字段和带`validation_migration_*`/`forward_migrated`的前向迁移
证明；新版证明必须满足验证账本完整、版本不倒退且声明与版本关系一致，未知字段仍失败关闭。
`WARNING`需要运维关注，但脚本不会自动删除、恢复、上传、重启或启动监控。

需要评估备份保留空间时，双击 [`一键备份保留规划.cmd`](一键备份保留规划.cmd)并明确输入
“至少保留几份”和“早于多少天”。规划器只接受摘要与恢复演练证明均完整的备份，输出保留项、
候选项和预计可回收字节；它与状态检查器共用相同的旧版/前向迁移证明判定边界。它是只读计划，
不会删除或调度任何文件。自动清理仍须单独审批。

外部监控可把只读状态转换成固定退出码：

```powershell
pwsh -NoProfile -File .\Test-SentinelEDROperationalReadiness.ps1
# 0=healthy, 1=warning, 2=critical, 3=unknown/invalid
```

探针只输出一行有界、非敏感摘要，不发送通知、不保存告警状态，也不读取 Telegram/Webhook
凭据。检查周期、连续失败阈值、恢复通知与投递确认语义须由后续独立设计冻结。

需要在外部发送器之前建立连续判定和响应丢失安全的本地 outbox 时，先显式初始化专用目录，
再由每次外部调度执行一拍：

```powershell
pwsh -File .\Update-SentinelEDROperationalAlertState.ps1 `
  -StateDirectory C:\ProgramData\SentinelEDR\operations -FailureThreshold 3 -RecoveryThreshold 2 `
  -InitializeStateDirectory

pwsh -File .\Update-SentinelEDROperationalAlertState.ps1 `
  -StateDirectory C:\ProgramData\SentinelEDR\operations -FailureThreshold 3 -RecoveryThreshold 2 -Json
```

产生的 pending 信封必须由外部发送器成功投递后，以同脚本的`-AcknowledgeEnvelope <id>`确认；
未确认时每拍原样重放同一 ID。脚本本身不设置调度、不联网发送，也不读取通知凭据。

需要交给 Prometheus node_exporter textfile collector 时，可先在标准输出预览，再显式写入
一个绝对路径的`.prom`文件：

```powershell
pwsh -NoProfile -File .\Export-SentinelEDROperationalMetrics.ps1
pwsh -NoProfile -File .\Export-SentinelEDROperationalMetrics.ps1 `
  -OutputFile C:\ProgramData\node_exporter\textfile\sentineledr_operational.prom
```

导出器只生成无动态标签的Gauge，并继承探针的0/1/2/3退出码。探针未知或输入无效时，
已由本工具管理的旧文件会被原子替换为`probe_success=0/status_code=3`的最小快照，不保留
看似健康的旧组件值。它不安装或配置node_exporter/Prometheus/Grafana，不注册任务、不开端口、
不发送通知，也不读取告警凭据；文件路径和检查周期必须由运维显式提供。

已有textfile文件是否仍新鲜，可由只读探针复核；最大允许年龄必须显式给出：

```powershell
pwsh -NoProfile -File .\Test-SentinelEDROperationalMetricsFreshness.ps1 `
  -MetricsFile C:\ProgramData\node_exporter\textfile\sentineledr_operational.prom `
  -MaxAgeSeconds 300
# 0=healthy, 1=warning, 2=critical, 3=unknown/invalid/stale
```

该探针以文件内`probe_timestamp_seconds`为权威时间，刷新文件mtime不能掩盖旧快照；它只输出
一行固定摘要，不修改`.prom`、不生成监控规则，也不注册任务或联网。

需要准备Prometheus告警规则时，可显式给出全部策略参数并先在stdout预览；只有提供绝对
`.rules.yml/.rules.yaml`时才写受管文件：

```powershell
pwsh -NoProfile -File .\New-SentinelEDROperationalPrometheusRules.ps1 `
  -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
  -UnknownForSeconds 180 -StaleForSeconds 120 `
  -UnknownSeverity warning -StaleSeverity critical
```

生成器固定输出warning/critical/unknown/stale四类规则，但不会把文件加入Prometheus
`rule_files`、reload服务或连接Alertmanager。规则完全缺失/目标down需要显式scrape inventory，
本模板不会用全局`absent()`冒充逐实例证明。部署前应在实际Prometheus版本中执行
`promtool check rules <file>`。

已生成的受管规则文件可在部署前按同一组显式策略逐字节验真：

```powershell
pwsh -NoProfile -File .\Test-SentinelEDROperationalPrometheusRules.ps1 `
  -RulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.rules.yml `
  -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
  -UnknownForSeconds 180 -StaleForSeconds 120 `
  -UnknownSeverity warning -StaleSeverity critical
```

验真器只读且不回显路径或规则正文；它证明文件仍与SentinelEDR受管模板及预期策略完全一致，
但不能替代目标Prometheus版本的`promtool`/PromQL语义检查。

可在部署前生成与上述规则及策略绑定的`promtool test rules`测试夹具；输出文件必须和规则文件
位于同一普通目录，也可省略`OutputFile`先在stdout预览：

```powershell
pwsh -NoProfile -File .\New-SentinelEDROperationalPrometheusRulesTest.ps1 `
  -RulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.rules.yml `
  -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
  -UnknownForSeconds 180 -StaleForSeconds 120 `
  -UnknownSeverity warning -StaleSeverity critical `
  -EvaluationIntervalSeconds 60 `
  -OutputFile C:\ProgramData\SentinelEDR\sentineledr-operational.test.yml
```

生成器先调用受管规则验真器，并固定生成四类告警在`for`之前不触发、达到持续时间后触发、
恢复后不触发的用例。每条输入序列最多4096个样本，超限须提高evaluation interval。
它只生成fixture，不运行/下载`promtool`，也不部署或reload；上线前仍须由运维在目标Prometheus
版本中显式执行`promtool test rules <test-file>`。

已落盘的受管fixture可按同一规则、策略和evaluation interval逐字节只读验真：

```powershell
pwsh -NoProfile -File .\Test-SentinelEDROperationalPrometheusRulesTest.ps1 `
  -RulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.rules.yml `
  -TestFile C:\ProgramData\SentinelEDR\sentineledr-operational.test.yml `
  -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
  -UnknownForSeconds 180 -StaleForSeconds 120 `
  -UnknownSeverity warning -StaleSeverity critical `
  -EvaluationIntervalSeconds 60
```

验真器先验证rules，再用同版本生成器重建唯一fixture字节；任一测试时点、series、expected alert、
label、annotation或YAML结构漂移都整体返回UNKNOWN且不修改文件。它仍不执行PromQL，不能替代
目标版本的`promtool test rules`。

在设计逐实例缺失检测前，可先生成确定性的预期抓取目标inventory；数组参数应在当前PowerShell
会话中直接调用脚本：

```powershell
$instances = @('node-a.example.com:9100', '10.0.0.5:9100', '[2001:db8::5]:9100')
& .\New-SentinelEDROperationalPrometheusInventory.ps1 `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -OutputFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml
```

生成器规范化并排序DNS/IP与端口，拒绝重复、IPv6 zone、未指定/广播/组播地址，固定
`metrics_path=/metrics`，且不接受认证、TLS文件、headers、URL参数、relabel或动态labels。
inventory只声明未来预期身份，不联网探测、不生成`prometheus.yml/scrape_configs/up/absent`，
也不证明目标存在、可达或已被Prometheus加载。

已生成的受管inventory可用同一组显式期望逐字节只读验真：

```powershell
& .\Test-SentinelEDROperationalPrometheusInventory.ps1 `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10
```

验真器用仓库固定生成器重建唯一规范字节；参数、实例、顺序或任何YAML字段漂移都会固定返回
UNKNOWN且不修改文件。成功摘要只含job、scheme、周期和实例数，不回显实例或路径。该能力仍不
解析DNS、不联网、不证明可达或加载，也不生成missing规则或Prometheus配置。

inventory验真通过后，也可生成与其逐字节绑定的候选抓取配置：

```powershell
& .\New-SentinelEDROperationalPrometheusScrapeConfig.ps1 `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -OutputFile C:\ProgramData\SentinelEDR\sentineledr-operational.scrape.yml
```

生成器先后复验inventory，固定`honor_labels=false`、`metrics_path=/metrics`，仅输出一个job及一组
规范有序`static_configs.targets`；注释绑定稳定inventory SHA-256。它不接受认证、TLS文件、headers、
URL参数、labels或relabel。生成物只是候选配置，尚未合并或加载；工具不会修改`prometheus.yml`、
执行promtool、reload、联网探测、安装或调度任何组件。

落盘后的抓取候选配置可与inventory及全部显式策略逐字节只读验真：

```powershell
& .\Test-SentinelEDROperationalPrometheusScrapeConfig.ps1 `
  -ScrapeConfigFile C:\ProgramData\SentinelEDR\sentineledr-operational.scrape.yml `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10
```

验真器先后复核inventory，中间调用仓库固定M4.347生成器重建唯一配置字节；inventory SHA、单job、
`honor_labels`、scheme、path、周期、static config、target集合或顺序以及任何YAML/编码漂移都会固定
返回UNKNOWN，且两文件均不修改。它不解析或加载Prometheus配置，也不替代promtool。

inventory验真通过后，可为每个预期实例生成一条精确missing规则：

```powershell
& .\New-SentinelEDROperationalPrometheusMissingRules.ps1 `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -MissingForSeconds 120 -MissingSeverity critical `
  -OutputFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.rules.yml
```

每条规则只使用精确`absent(up{job="…",instance="…"})`，不会用全局`absent`、正则或OR合并目标，
也不把`up==0`混同为missing。输出绑定inventory SHA-256；若完整规则超过64 KiB会整份失败，绝不
截断遗漏实例。生成物尚未加入`rule_files`，未执行promtool、reload或发送告警。

落盘后的逐实例missing规则可与inventory及生成策略逐字节只读验真：

```powershell
& .\Test-SentinelEDROperationalPrometheusMissingRules.ps1 `
  -MissingRulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.rules.yml `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -MissingForSeconds 120 -MissingSeverity critical
```

验真器先后复核inventory，中间由仓库固定生成器重建唯一规则字节；inventory、策略、实例、规则
顺序、表达式、label、annotation或编码任一漂移都会固定返回UNKNOWN，且两份文件均不修改。
它只证明受管字节一致，不解析或执行PromQL、不替代promtool，也不证明规则已加载、评估或发送。

可继续生成与上述inventory、missing规则及策略绑定的`promtool test rules`夹具：

```powershell
& .\New-SentinelEDROperationalPrometheusMissingRulesTest.ps1 `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -MissingRulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.rules.yml `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -MissingForSeconds 120 -MissingSeverity critical `
  -EvaluationIntervalSeconds 60 `
  -OutputFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.test.yml
```

夹具使用`_`表示缺失采样，同时测试所有精确目标在`for`前不触发、达到持续时间后逐实例触发、
所有目标重新出现后恢复；预期alert精确包含job、instance、severity和两项受管identity label。
生成前后都会复验missing规则，超出样本或64 KiB预算整份失败。该工具不下载或执行promtool；
上线前仍须由运维在目标Prometheus版本中运行`promtool test rules <fixture>`。

已落盘的missing测试夹具可再与inventory、rules及全部策略逐字节只读验真：

```powershell
& .\Test-SentinelEDROperationalPrometheusMissingRulesTest.ps1 `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -MissingRulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.rules.yml `
  -TestFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.test.yml `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -MissingForSeconds 120 -MissingSeverity critical `
  -EvaluationIntervalSeconds 60
```

验真器先后复核missing规则，中间用M4.345生成器重建唯一fixture字节；rules basename、series、
缺失/恢复样本、时点、逐实例预期告警、labels、annotations、顺序或编码任一漂移都会固定返回
UNKNOWN，且inventory/rules/test均不修改。它仍不执行PromQL，不能替代目标版本promtool。

上述六项静态受管制品全部生成并验真后，可创建不含运行时动作的离线部署候选manifest：

```powershell
& .\New-SentinelEDROperationalPrometheusDeploymentManifest.ps1 `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -ScrapeConfigFile C:\ProgramData\SentinelEDR\sentineledr-operational.scrape.yml `
  -RulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.rules.yml `
  -RulesTestFile C:\ProgramData\SentinelEDR\sentineledr-operational.test.yml `
  -MissingRulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.rules.yml `
  -MissingRulesTestFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.test.yml `
  -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
  -UnknownForSeconds 180 -StaleForSeconds 120 `
  -UnknownSeverity warning -StaleSeverity critical -RulesEvaluationIntervalSeconds 60 `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -MissingForSeconds 120 -MissingSeverity critical -MissingEvaluationIntervalSeconds 60 `
  -OutputFile C:\ProgramData\SentinelEDR\sentineledr-operational.deployment.manifest.yml
```

生成器先后复验通用rules测试、逐实例missing测试与scrape config三条最高层链路，只写六个安全
basename、固定角色/用途、字节数、SHA-256及策略摘要。动态`.prom`、绝对路径、target明细、凭据、
时间戳和执行命令均不进入manifest；`deployment_authorized`与`runtime_applied`固定为false。该文件
只是离线交接候选，不会合并配置、执行promtool、reload、安装或调度Prometheus。

已落盘的六制品部署候选manifest可再与全部源制品及策略逐字节只读验真：

```powershell
& .\Test-SentinelEDROperationalPrometheusDeploymentManifest.ps1 `
  -ManifestFile C:\ProgramData\SentinelEDR\sentineledr-operational.deployment.manifest.yml `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -ScrapeConfigFile C:\ProgramData\SentinelEDR\sentineledr-operational.scrape.yml `
  -RulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.rules.yml `
  -RulesTestFile C:\ProgramData\SentinelEDR\sentineledr-operational.test.yml `
  -MissingRulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.rules.yml `
  -MissingRulesTestFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.test.yml `
  -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
  -UnknownForSeconds 180 -StaleForSeconds 120 `
  -UnknownSeverity warning -StaleSeverity critical -RulesEvaluationIntervalSeconds 60 `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -MissingForSeconds 120 -MissingSeverity critical -MissingEvaluationIntervalSeconds 60
```

验真器稳定读取同目录七个普通文件，以M4.349生成器stdout重建唯一清单字节并精确比较，随后复核
七文件的长度、mtime、SHA-256与内容均未漂移。schema、两个false授权标志、全部策略、六角色顺序、
用途、basename、bytes或hash任一变化都固定返回UNKNOWN；成功/失败均不回显路径、target、摘要或差异。
它完全只读，仍不执行promtool、部署、reload、联网或通知。

manifest通过上述验真后，可生成一份仍不携带部署权的离线人工交接计划：

```powershell
& .\New-SentinelEDROperationalPrometheusDeploymentPlan.ps1 `
  -ManifestFile C:\ProgramData\SentinelEDR\sentineledr-operational.deployment.manifest.yml `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -ScrapeConfigFile C:\ProgramData\SentinelEDR\sentineledr-operational.scrape.yml `
  -RulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.rules.yml `
  -RulesTestFile C:\ProgramData\SentinelEDR\sentineledr-operational.test.yml `
  -MissingRulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.rules.yml `
  -MissingRulesTestFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.test.yml `
  -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
  -UnknownForSeconds 180 -StaleForSeconds 120 `
  -UnknownSeverity warning -StaleSeverity critical -RulesEvaluationIntervalSeconds 60 `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -MissingForSeconds 120 -MissingSeverity critical -MissingEvaluationIntervalSeconds 60 `
  -OutputFile C:\ProgramData\SentinelEDR\sentineledr-operational.deployment.plan.yml
```

计划只绑定来源manifest的安全basename、字节数与SHA-256；固定为`pre-deployment`、`human-only`，
且`deployment_authorized`、`runtime_applied`、`approval_record_present`全部为false。九个门禁从manifest
复验、可信promtool验证、离线规则检查、备份回滚准备、显式人工批准，到人工合并/reload、部署后
验证和必要回滚，状态全部为`not-performed`。它不接受操作者、时间戳、签名、主配置路径、服务名、
endpoint、凭据或命令，因此只是待人工完成的交接清单，不是批准记录或执行证明。

已落盘的人工交接计划可再与manifest、六制品及全部策略逐字节只读验真：

```powershell
& .\Test-SentinelEDROperationalPrometheusDeploymentPlan.ps1 `
  -PlanFile C:\ProgramData\SentinelEDR\sentineledr-operational.deployment.plan.yml `
  -ManifestFile C:\ProgramData\SentinelEDR\sentineledr-operational.deployment.manifest.yml `
  -InventoryFile C:\ProgramData\SentinelEDR\sentineledr-operational.inventory.yml `
  -ScrapeConfigFile C:\ProgramData\SentinelEDR\sentineledr-operational.scrape.yml `
  -RulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.rules.yml `
  -RulesTestFile C:\ProgramData\SentinelEDR\sentineledr-operational.test.yml `
  -MissingRulesFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.rules.yml `
  -MissingRulesTestFile C:\ProgramData\SentinelEDR\sentineledr-operational.missing.test.yml `
  -StaleAfterSeconds 300 -WarningForSeconds 120 -CriticalForSeconds 60 `
  -UnknownForSeconds 180 -StaleForSeconds 120 `
  -UnknownSeverity warning -StaleSeverity critical -RulesEvaluationIntervalSeconds 60 `
  -JobName sentineledr-operational -ExpectedInstance $instances `
  -Scheme http -ScrapeIntervalSeconds 60 -ScrapeTimeoutSeconds 10 `
  -MissingForSeconds 120 -MissingSeverity critical -MissingEvaluationIntervalSeconds 60
```

validator冻结同目录八文件的长度、mtime、SHA-256和完整字节，以M4.351 stdout重建唯一计划并精确
比较，再复核八文件均未漂移。三个false状态、human-only、pre-deployment、来源manifest摘要、九个
固定有序且全部`not-performed`的gate任一变化都固定返回UNKNOWN/3；它不修改文件，也不证明任何
人工门禁已经完成。

```bash
# Center + 管理控制台（需要 Docker）——一键起栈
cd deploy && docker compose up -d --build
#   本机控制台: http://127.0.0.1:8081 （默认仅 loopback；无需宿主机 npm）
#   /api 由控制台内层 nginx 反代到 center(=api):8080
#   生产 TLS 边缘（443，需 ./edge-certs/server.{crt,key}）: docker compose --profile tls up -d
#   仅当明确接受远程明文口令/JWT 风险时: WEB_HTTP_BIND_HOST=0.0.0.0 docker compose up -d

# 仅旧版 bootstrap-owner 数据卷升级：先做可恢复备份并确认该数据库无其它应用对象，
# 再显式接管一拍；成功后普通 up 必须恢复默认 0。新装不要设置此变量。
POSTGRES_ADOPT_EXISTING_OWNER=1 docker compose run --rm dbroles
docker compose up -d --build

# Agent（Linux；需要 Go 1.22+）
cd agent && go build -o bin/security-agent ./cmd/agent
sudo ./bin/security-agent --config configs/agent.yaml

# 管理控制台前端本地开发（需要 Node 20+；起 Vite 热更新，不走 Docker）
cd web && npm install
npm run dev          # http://localhost:5173，/api 代理到 VITE_API_TARGET（默认 :8080）
```

## 当前进度
- [x] 设计基线（架构 / ER / 计划 / 结构）
- [x] Agent 核心骨架（config / logging / supervisor / Collector 接口 / Event 模型）；M4.47a 起 Supervisor 对 Module Name/Run error/panic 与日志 Handler panic 全部合成隔离，模块身份只读取一次并限制为 64 字节 ASCII，异常模块仍按退避持续重启
- [x] **Agent 配置热更新边界（M4.48a）**：fsnotify 初始化/目录监听/通道关闭、配置 Load、onChange 与日志 panic/error 全部合成；失败不回显路径或解析正文，活跃期异常退出按固定 30 秒退避重建 Watcher，context 取消正常退出。当前仍只提示“受影响采集器下次重启生效”，不扩大为运行时重装配。
- [x] **Agent 结构化日志边界（M4.49a）**：日志目录与实际 `agent.log` 在启动时探测可写，失败只返回固定类别；文件+控制台 fan-out 对每个 sink 独立恢复 error/panic/短写，文件轮转端故障仍向健康控制台输出完整 JSON，全部 sink 失败也不回显底层正文（lumberjack 轮转保持不变）。
- [x] **Agent systemd readiness/watchdog 边界（M4.50a）**：`READY=1`/`WATCHDOG=1` 仅允许固定状态，Unix datagram dial/write/close 的 error/panic/短写全部合成且不回显 `NOTIFY_SOCKET`；Watchdog 单拍失败写固定诊断并继续，context 取消正常退出，未配置 socket 保持 no-op（含真实 Linux unixgram 往返测试）。
- [x] **Agent 安全日志 Tailer 边界（M4.51a）**：SSH/Web 日志逐行读取默认限 256 KiB、硬上限 1 MiB，超长未换行输入整行丢弃后继续，避免攻击者放大常驻内存；单行 parser/emitter panic 局部隔离，不再令采集器重启并跳过后续日志。除 inode/size 外以固定 64 字节尾部指纹识别 `copytruncate` 在轮询间快速重长，打开新文件失败时保留旧句柄继续读取。
- [x] **Agent mTLS Transport 响应与错误边界（M4.52a/M4.107a）**：HTTP 200 只有在请求序号均位于 `1..9223372036854775807`、`acked_seq` 覆盖本批最大序号且 `accepted` 合理时才算成功，部分 ACK、畸形/超 1 MiB/多 JSON 响应均保留整批重投；网络/TLS、Center 响应正文与本地信任材料路径不进入日志或返回错误。新签发/缓存客户端证书均复核本地私钥、配置 CA 链、ClientAuth 用途、有效期和规范 UUID CN，保持一次性令牌防自砖顺序。
- [x] **CMS 核心清单生成供应链边界（M4.53a）**：`coremanifest` 要求绝对可信发行根，以同一运行时 scope 和锚定安全打开方式哈希；目录项最多 80,000、文件最多 20,000、单文件 32 MiB，格式化清单必须 ≤8 MiB。输出先在同目录 `0600` 临时文件完整 Write/Sync/Close，再以 hard-link 原子无覆盖提交，任何失败不留下半清单；CLI 错误和成功状态均不回显输入/输出绝对路径。
- [x] **周期 FIM 基线与事件提交边界（M4.54a）**：配置 bbolt 基线时 open/load/corrupt/panic 失败关闭并交由 Supervisor 重试，不再退为空基线静默接受当前攻击状态；Load 成功值限制规范绝对路径、字段与最多 200,000 文件。每次扫描最多 400,000 个条目，任何遍历/stat/hash/预算不完整均保留上一完整快照。变更按“事件送达→持久 Save/Delete→内存提交”执行，emit/store panic/error 不会吞掉后续应重报事实，底层路径与错误正文不写日志。
- [x] **周期 FIM 锚定读取与可选分析隔离（M4.55a）**：监控根必须为规范绝对路径；Linux 从 `/` 逐段 `openat(O_DIRECTORY|O_NOFOLLOW)` 固定根，并逐段拒绝中间/末段软链，最终文件以 `O_NONBLOCK|O_NOFOLLOW` 打开后 fstat 普通文件。哈希和 Webshell 内容读取共用该锚定入口，FIFO/设备不阻塞、路径替换不逃逸；根目录被替换使整次扫描失败并保留旧基线。可选 Webshell 判定 panic 被局部隔离，基础 FIM 事件仍送达，失败日志不含路径/错误正文。
- [x] **Linux 实时 FIM 唤醒层（M4.236a）**：获批后新增默认关闭的 inotify 递归目录 watch；watch 经已固定根逐段 `openat(O_NOFOLLOW)` 后按 FD 身份注册，事件本身不作证据，只唤醒既有完整扫描。500 ms 合并、每5秒最多一拍、默认16,384/硬上限65,536目录约束事件风暴；溢出、目录变化或watch失效会重建并做安装后复扫，失败仍保留30秒周期权威路径与旧基线。非Linux仅保留周期扫描。（见 `docs/08-realtime-fim.md`）
- [x] **Agent 可疑进程元数据录像（M4.237a）**：获批后在既有 process 规则命中事件中新增默认关闭的 `recording_v1` 单帧；仅记录规范会话类别、`uid:<n>`、`proc:<pid>`、时间与合成动作摘要，绝不采集 argv/env、PTY 输入输出、进程内存、可执行路径、文件正文或 Evidence。Worker 先落原始 Event，再以其 ID 幂等写入 `session_recordings`；畸形元数据跳过录像但保留事件，数据库失败保留 PEL 重试。（见 `docs/09-agent-recording.md`）
- [x] **Event→录像来源谱系（M4.238a）**：metadata-only 录像首写前在同一事务证明来源 Event ID 在全部分区中恰好一行，且组织/Server 与录像一致；幂等冲突只有旧录像谱系相同才返回原 UUID。缺失、跨租户、跨 Server、分区重复 ID 或历史错绑固定失败并保留 PEL，不自动改写证据；Worker 仅新增读取录像 `org_id/server_id`，仍不能读取 timeline/Event data 或更新录像。
- [x] **蜜罐只读发现、持久事实与部署锚定边界（M4.56a）**：Linux 发现器以根目录 FD 递归，64 名批次枚举，诱饵对象只用 `O_PATH|O_NOFOLLOW + fstat` 获取元数据，绝不打开正文、推进 atime 或跟随软链；最多 256 文件/4096 项，根内任一点失败冻结该根旧事实，总预算超限整次拒绝。持久 JSON 限 2 MiB 且损坏/尾随/未知字段/软链/FIFO/open/load panic 失败关闭；告警按“全部送达→原子持久化→内存提交”，失败可重报但不吞事实。显式 Deploy 先验证持久基线，再从 `/` 逐段 `openat(O_NOFOLLOW)` 建目录并以 `O_EXCL|O_NOFOLLOW` 创建模板，绝不覆盖/删除或写出配置根。
- [x] **蜜罐基线父目录身份与 FD 原子替换（M4.57a）**：持久 store 从 `/` 逐段拒绝父目录软链并固定目录 FD；Load 用 `openat(O_NONBLOCK|O_NOFOLLOW)`，Save 用同一 FD 下随机 `O_EXCL` 临时文件、fsync、`renameat` 和目录 fsync。每次读写前后都复核配置路径仍指向同一目录，父目录 rename/replace 后失败关闭，不会把状态写入新目录或不可见旧目录；末段恶意软链只被原子替换，其外部目标字节不变。
- [x] SSH 采集器：日志解析（含单测）+ 爆破滑窗检测
- [x] **Agent 本地响应执行器（M4.45a 加固）**：iptables/nftables 自动封禁 + 白名单 + TTL 自动解封 + Before/After 审计；Firewall Name/List/Block/Unblock 与审计回调 panic/error 均在 supervisor 外协程内合成隔离，失败不泄漏后端正文，显式/TTL 解封失败保留租约供重试（含单测）
- [x] **Center AI 扫描分析**：LLM provider 抽象（Anthropic Claude 云端 / 本地 OpenAI 兼容离线）+ 发送前敏感数据脱敏（含单测）
- [x] **Agent ↔ Center 传输层（M1.2）**：mTLS 一次性令牌注册 + bbolt 持久离线缓冲 + 至少一次有序投递 + 中心侧幂等去重（含端到端单测）
- [x] **事件管线（M1.6/M4.29a/M4.30a/M4.109a 传输层）**：ingest→Redis Stream→worker 消费组（至少一次 + XAUTOCLAIM 重抢 + 毒丸丢弃）；Agent、HTTP、Redis cursor/信封和 PostgreSQL 幂等键统一只接受 BIGINT 正数范围内的序号，越界不得经 `uint64→int64` 转换成为永久 PEL；生产 batch/heartbeat 在正文与副作用前核对 Agent/Server 吊销状态及证书 DER 指纹，拒绝身份固定失败且 Redis 模式必须有 PostgreSQL 授权库；新组从 `0-0` 处理已有 backlog，Producer 不做无确认裁剪，容量失败由 Agent 保留重投；Redis 数据集与容器分别设置硬内存预算，`noeviction` 压力下拒绝新事实而不驱逐既有事实；AOF 固定逐写 `fsync`，rewrite 期间不跳过，截断 AOF 必须拒绝启动；Redis URL/TLS/连接池与超时在建连前有界，明文连接须显式允许；独立可轮换 HMAC 证明队列信封来自 ingest并覆盖 stream/Agent/原始 Event/时间；生产 ingest 以单个 Lua 线性化点提交 Stream 与持久 per-Agent cursor，跨副本同批重放只发布一次；活跃 Handler 原子续租，所有权丢失时取消并废弃迟到结果，ACK 前再次核对 owner；合法但未知的 Agent 先等待建档，超过宽限期且完成重投后原子转入不裁剪 quarantine；只有一次性 `quarantinectl` 能在当前证书重新授权、人工确认旧证书不可追溯并复验旧 HMAC 后逐条重签回放，原证据保留且 marker 幂等；只有一次性 `retirecursorctl` 能在 Agent 自身 revoked tombstone、证书指纹、永久退役与 ingest 静默四项证明成立后逐个幂等回收 cursor；Worker 仅在单个原子操作证明所有现存组 ACK 水位且超过 24h retention 后有界裁剪，并只清理当前 managed group 中原子证明零 PEL 的陈旧 consumer；Redis admin/ingest/worker/replay/retire 使用最小 ACL 身份并支持 active+previous 双钥轮换；通用 Handler panic 在消费边界恢复，panic/error 原始值均不回显，普通错误保持 pending、同批健康事件继续处理；AI 升级门控（可配置类型/分数阈值）→ `Analyzer.Analyze` → Telegram 告警（含 miniredis / Redis 7 / gate / processor 单测）
- [x] **Center 事件落库（PostgreSQL）+ 查询 API（M4.110a–M4.118a 边界）**：pgx v5 多租户 schema（`org_id` 全表 + `events`/`web_access_logs` 按 `created_at` RANGE 分区）；worker 落库先于 AI、落库失败才回退重试（AI/告警仍尽力而为）；`ResolveAgent` 只读 + `sync.Map` 缓存，只接受 enroll/认证 heartbeat 已建立资产；enroll 时尽力预置资产。所有 storage/migrate/常驻服务/带外工具共用同一 PostgreSQL 建连入口：只接受 2 KiB 内单 TCP URL 与显式端口，默认 `verify-full` + TLS≥1.2，明文须显式允许，固定连接资源且初始化错误只保留合成类别。运行期 Store 在构造点集中获得 45s 客户端池/结果集/整事务期限与独立 5s Rollback 清理窗；管理 API Store/service error 与 panic 均在具体调用点映射为稳定通用 500，HTTP server 另固定读/写/header/keep-alive 预算并以 10s `Shutdown` 收口 SIGTERM。默认 Web Nginx 与可选 TLS edge 统一限制 5s header、15s body、32 KiB 正文并缓冲请求，API 90s write、内层 95s read、外层 100s read 按严格次序保留合法报告响应。数据库 bootstrap owner 不进入业务容器；七个 NOLOGIN capability 按精确表动作隔离并固定持有对象，十四个 A/B LOGIN 槽只认证并自动切换到唯一 capability，支持 active+previous 重叠轮换。六个运行/工具职责另有 30s statement、5s lock、30s idle-transaction 服务端兜底，migrator 使用有界宽档并以 try-lock 轮询串行，完成不明会话绝不归还池。NotFound/Conflict 语义不变。
- [x] **公网 TLS edge 与 Agent CA 密钥域隔离（M4.119a）**：`deploy/certs` 只供 ingest 自举和 Agent 客户端证书签发；公网 `server.crt/server.key` 改放 `deploy/edge-certs`，Compose 只把两个精确 file secret 挂给 Nginx，edge 不再看到 Agent CA 私钥，ingest 也不引用公网 edge secret。旧部署须显式移动并删除 CA 目录中的 `server.*` 副本；standalone Compose secret 仍依赖宿主文件，不等于加密 secret manager 或 HSM。
- [x] **Web/Nginx 安全响应头边界（M4.120a）**：Web 根页、API、SPA fallback 与指纹化 `/assets/*` 共用 CSP/nosniff/防嵌入/Referrer/禁索引头，asset 自定义 immutable 缓存不再打断 Nginx 1.27 的头继承。脚本与网络资源限同源且不开放 inline/eval，仅为现有 Vue 动态布局和沙箱 HTML 报告保留内联样式；两层隐藏 Nginx 版本，只有可选 443 edge 下发一年 HSTS，不承诺子域/preload 或明文 `:8081` 已被强制 HTTPS。
- [x] **默认明文 Web 宿主端口收口（M4.121a）**：Compose 的 `8081→web:80` 默认改为只绑定 `127.0.0.1`，远程客户端不能再绕过可选 TLS edge 直接提交登录口令或 Bearer JWT；本机 bring-up 与 edge 经 core 网络访问保持不变。远程明文只允许运维显式设置 `WEB_HTTP_BIND_HOST=0.0.0.0`，该 opt-in 不提供加密或 HSTS 保护。
- [x] **Nginx 访问日志最小化与轮换（M4.122a）**：Web 与 TLS edge 共用固定 JSON 格式，只记录规范 socket 对端 IP、固定 method/route 类别、状态、字节数和耗时；原始 URI/query、Referer、User-Agent、Authorization、正文、Host 与 X-Forwarded-For 均不进入 access log。Compose 为两层固定 `local` driver、每文件 10 MiB、最多 5 文件；TLS 请求有意保留 edge+web 两条有界记录。stock Nginx error log 仍可能在错误诊断中带 URI，本条不虚称全部日志脱敏。
- [x] **公开登录 Argon2 工作量准入（M4.123a）**：登录在账户查询与口令 KDF 前共用进程级 2 槽位非阻塞门，饱和时立即返回固定 429/`Retry-After: 1`，不排队、不查账户、不执行 Argon2，也不记录身份或来源输入。未知用户、错口令与成功登录共享预算；按当前 64 MiB 参数把每实例并行 Argon2 工作集约束为约 128 MiB，但不宣称整进程 RSS、跨副本或按来源防爆破已经解决。
- [x] **Argon2 PHC 成功值资源预算（M4.124a）**：账户 SQL 在 PostgreSQL 侧把超过 512 字节的摘要折叠为空凭据，认证层再严格验证规范 PHC、固定 64 MiB memory、至多 4 passes/8 threads 及 16–64 字节 salt/hash，所有畸形值均在 `argon2.IDKey` 前统一拒绝为 401。由此数据库损坏、错误迁移或高权限误写不能用自描述参数绕过 M4.123a 的双槽内存边界；本条不修复损坏行、持续登录速率或数据库完整性。
- [x] **公开登录持续工作量预算（M4.125a）**：合法登录请求先取得 M4.123a 的 2 槽非阻塞 admission，再消费每个 API 进程共享的 burst=4、refill=1/s token bucket；满槽不扣 token，速率耗尽固定 429 + `Retry-After: 1` 且不触达 Store/Argon2，已获准请求无论身份结果、依赖失败、panic 或取消都不退款。该边界不读取代理来源，也不冒充按 IP/账户防爆破或跨副本全局限速；持续攻击下合法用户仍可能收到 429。
- [x] **报告正文成功值预算（M4.126a）**：HTML/Markdown 正文统一限制为 1 MiB 有效 UTF-8；模板边写边限界，SaveReport 在 SQL 前拒绝，GetReport 用 `octet_length + CASE + 有效位` 阻止旧超限 TEXT 进入 Go。生成/详情 JSON 在写头前完整编码进 8 MiB 有界缓冲，raw 只接受精确 html/markdown 并最多直出 1 MiB；异常统一 500，不截断、不返回空 200、不记录正文。既有坏行需带外处置，本条不限制窗口事实读取、报告生成速率或表/磁盘总量。
- [x] **手工报告生成授权与资源预算（M4.127a）**：`POST /api/v1/reports` 从 viewer 只读面拆出并要求 analyst 以上角色，前端对 viewer 同步隐藏生成卡；列表、详情与 raw 仍允许 viewer。每个 API 进程只允许 1 个在途生成，持续桶固定 burst=2、每 60s 补 1 个；满载或耗尽固定 429 + `Retry-After: 60` 且零 Generate，开始后的成功、失败、panic 或取消都不退款。该全局小预算不承诺租户公平、跨副本限流或 Worker 定时报告保护。
- [x] **报告窗口最小事实与成功值预算（M4.128a）**：Findings/Chains 窗口查询改为只读取聚合实际使用的字段，description、AI summary 与完整 entities JSON 不再进入报告生成路径；动态 title/source IP/stage 在 PostgreSQL 物化前以长度 CASE + 有效位隔离。Store 逐行、Generator 整批共同验证行数、UTF-8、枚举、规范 IP、非负计数及每类 8 MiB 累计预算，异常在 Aggregate/AI/渲染/保存前固定失败且不把截断数据伪装成完整报告。
- [x] **报告元数据与列表 JSON 成功值预算（M4.129a）**：报告 ID/可选 ServerID 固定为规范小写 UUID，kind 冻结为 `security_summary`，format 只允 html/markdown，period 必须成对有序；Save/List/Get、Generator 与 API 分层复核，PostgreSQL 以 CASE + 有效位阻止旧坏 kind/format TEXT 进入 Go。列表同时受生效页数、64 KiB 元数据累计成本与 256 KiB 完整 JSON 缓冲约束，编码成功后才发送 200；坏行整页固定 500，不截断、不丢行、不产生部分成功。
- [x] **Worker 定时报告频率边界（M4.130a）**：`REPORT_SCHEDULE` 默认留空关闭，启用后固定为 1h–30d；`REPORT_WINDOW` 默认 24h且只允许 1h–90d。超过 64 字节、畸形、非正或越界值均在读 Store、初始化 AI 或创建 ticker 前固定禁用，日志不回显原值。调度循环保持单 goroutine 同步、不重叠和单次 2 分钟期限；跨 Worker 副本唯一性仍需独立租约。
- [x] **Worker 定时报告跨副本 cadence lease（M4.131a）**：定时路径在已认证的 Worker Redis 客户端上，以 `EVENTS_STREAM` SHA-256 派生的精确 ACL 键竞争 `SET NX PX`；TTL 至少覆盖完整 schedule，获得后不 release/续租，成功、失败、panic、完成不明与崩溃都等自然过期。因此错峰启动的多 Worker 在同一 cadence 最多启动一份报告；Redis 失败/畸形/永久 lease 宁可缺拍也不无锁生成。这不是 exactly-once：获锁者崩溃可缺报，Redis 丢 key 或超长 Generate 仍可重复。
- [x] **Findings 列表成功值与原子 JSON 预算（M4.132a）**：`GET /api/v1/findings` 的 title/description/entities/AI summary 在 PostgreSQL 物化前经 `octet_length + CASE + valid-bit` 隔离，Store/API 再复核 UUID、枚举、数值、时间、UTF-8、实体和 2 MiB 页成本。完整分页 JSON 先在 16 MiB 缓冲编码成功后才发送 200；坏第二行、超量 fake 或编码异常整页固定 500，不截断、不丢行、不留下部分成功。该边界只保护列表读取，不改变 Worker Finding 写入与 PEL 语义。
- [x] **攻击链读取成功值与原子 JSON 预算（M4.133a）**：链头与最多 4,096 步时间线在 PostgreSQL 物化前按 TEXT/JSONB 文本成本隔离；Store/API 重验规范身份/IP、枚举、时间、递增 seq、实体与 2 MiB 累计预算，列表/详情完整编码进 16 MiB 缓冲后才提交 200。超限历史链整条固定失败，不截断，也不要求两个查询快照的 EventCount 精确等于 Timeline 长度。
- [x] **漏洞列表成功值与原子 JSON 预算（M4.134a）**：漏洞动态 TEXT 与 detail JSONB 在 PostgreSQL 物化前经 `octet_length + CASE + valid-bit` 隔离，detail 只接受有界 summary/aliases；Store/API 再验证 UUID、枚举、UTF-8、时间与 4 MiB 页成本并深拷贝。完整分页 JSON 先在 32 MiB 缓冲编码成功后才发送 200，坏第二行、超量 fake 或编码异常整页固定 500；读侧预算不改变 Worker Replace 写入与 PEL 语义。
- [x] **录像读取成功值与原子 JSON 预算（M4.135a）**：列表动态 TEXT 与详情 timeline JSONB 在 PostgreSQL 物化前经 `octet_length + CASE + jsonb_typeof + valid-bit` 隔离，时间线最多 10,000 项并按 `jsonb::text` 限 64 MiB。Store/API 再验证规范 UUID/IP、枚举、时间、UTF-8、EventCount 一致性与累计成本并深拷贝；列表、详情和 replay 均在有界缓冲完整编码后才提交 200，坏后项整页/整条固定 500。M4.237a 后该读面可回放 Agent 上送的 metadata-only 可疑进程帧；原始 PTY/ptrace/eBPF 内容仍不采集。
- [x] **资产读取成功值与原子 JSON 预算（M4.136a）**：Servers 列表/详情与 Agents 列表的动态 TEXT 在 PostgreSQL 物化前经 `octet_length + CASE + valid-bit` 隔离；Store/API 再验证 UUID/IP、状态、时间、UTF-8、当前 1:1 AgentCount 与 256 KiB 页成本并深拷贝时间指针。完整列表或详情先在 2 MiB 缓冲编码成功后才提交 200，坏第二行、超量 fake 或编码异常固定 500；M4.165a 已补跑真实 PG16、Go 1.25 race、lint、Web 与镜像权威门禁，读侧加固仍不改变入册、心跳、自愈和离线扫描。
- [x] **命令历史读取成功值与原子 JSON 预算（M4.137a）**：`GET /api/v1/commands` 的 reason/detail 在 PostgreSQL 物化前经 `octet_length + CASE + valid-bit` 隔离；Store/API 再验证规范 UUID/IP、动作、状态、TTL、时间顺序与 1 MiB 页成本，并深拷贝时间指针。完整分页响应先在 8 MiB 缓冲编码成功后才提交 200，坏第二行、201 行 fake 或编码异常整页固定 500；M4.165a 已补跑真实 PG16、Go 1.25 race、lint 与镜像门禁。本轮只加固历史读取，不改变 Enqueue/Pending/Ack、自动响应或心跳完成语义。
- [x] **Security Rules 分页读取成功值与原子 JSON 预算（M4.138a）**：管理 GET 改为 50/200 offset 分页，Worker 只取 1,025 条作为“超过 1,024”的整批失败探针；name/category/conditions 在 PostgreSQL 物化前按 320 B/64 B/16 KiB 隔离，Store/API 严格复验 event-v1、规范集合、UUID/时间并深拷贝。list/create/update 在 16 MiB 缓冲完整编码后才提交 2xx，Web 每页 25 条且保存后回首页重载；其跨副本事务准入已由 M4.139a 闭合，M4.165a 又补跑完整 Go 1.25 race、真实 PG16、前端、lint 与镜像门禁。
- [x] **Security Rules 跨副本启用容量事务准入（M4.139a）**：创建启用规则和 disabled→enabled 更新在同一 PostgreSQL 事务中按组织竞争 advisory transaction lock，再用第 1,024 条 EXISTS 探针关闭并发超卖；容量满固定 409，Web 明确提示先停用规则。enabled→enabled 编辑及停用路径保留为历史超限恢复通道。两个独立连接争抢最后名额的真实 PG16 用例连续通过，并完成 Go 1.25 race、lint、目标 Vitest、API/Web 镜像与 Compose 门禁。
- [x] **ThreatIntel 持久化 GET 成功值与原子响应边界（M4.140a）**：categories/sources/country 在 PostgreSQL 物化前按 64 项×64 B、32 项/4 KiB JSON、2 B 隔离；Storage/API 再验证查询 IP、分数、规范 token、国家码和时间并深拷贝。完整响应在 64 KiB 缓冲成功编码后才提交 200，坏旧行固定 500；真实 PG16 已覆盖单项/数量与高度可压缩 JSONB，且 Go 1.25 race、lint、API 镜像和 Compose 门禁通过。本轮不改变 Provider、Worker 写穿或 finding/PEL 语义。
- [x] **Alert Channels 管理策略成功值与原子响应边界（M4.141a）**：每组织只接受唯一的 telegram/webhook 两条控制台策略，SQL 用 `LIMIT 3` 探测额外行，并在 pgx 物化前以 `octet_length + CASE + fields_ok` 限制 name/kind；name 同时固定 1–80 rune、最多 320 UTF-8 字节且无控制字符。list/upsert 的 Store/API 成功值均验证规范 UUID、枚举、时间顺序和输入绑定，完整 JSON 在 64 KiB 缓冲后才提交 200；config/凭据列始终不读、不返回。真实 PG16 已覆盖 320/321 字节、第三条异常策略和 config 密钥哨兵，且 Go 1.25 race、lint、API 镜像、OpenAPI 与 Compose 门禁通过。
- [x] **特权命令写请求与成功完成边界（M4.142a）**：`POST /api/v1/commands` 只接受 4 KiB 内单一、完整、有效 UTF-8且无未知字段的 JSON；Agent UUID/IP 先规范化，reason 拒绝 NUL/CR/LF并限4 KiB，TTL 固定在 PostgreSQL INT 范围。Store 非空 ID 必须为规范小写 UUID且验证前不进日志；queued/duplicate 响应在 4 KiB 缓冲完整编码后才提交，审计 logger panic 不改变已入队事实。Go 1.25 定向/全量 race、vet、双平台 build、lint、API 镜像、OpenAPI 与 Compose 门禁均通过。
- [x] **站点替换清册完整性与 SiteStore 成功值边界（M4.143a）**：Agent/Center 共同把每次清册冻结为最多 128 条、2 MiB 的全有或全无 replacement snapshot；任何坏项在预分配/事务前使整批零 Upsert，禁止跳项后误软删既有站点。PostgreSQL 用 `octet_length + CASE + fields_ok + LIMIT 129` 隔离坏/超量历史行，Worker 对替代 Store 成功值深拷贝并复验，失败时保留旧 resolver 且下拍重试。真实 PG16.14、两模块 Go 1.25 race/vet/双平台 build、lint、Worker 镜像与 Compose 门禁均通过；站点富化仍为 best-effort，不改变已落库事件 ACK。
- [x] **公开登录请求、账户成功值与 JWT 完成边界（M4.144a）**：4 KiB 登录正文在 admission/Store/KDF 前严格拒绝非法 UTF-8、null、未知/重复字段与尾随文档；org 冻结为规范 UUID，账户成功值须绑定请求 org 且 UUID/role/username 有界。PostgreSQL 以 `octet_length + CASE + fields_ok` 阻止超限 username 进入 pgx；issuer/TTL/token 具备可表示预算，完整成功 JSON 在 8 KiB 缓冲编码后才提交 200。真实 PG16.14、Go 1.25 race/vet/双平台 build、lint、API 镜像与 Compose 门禁均通过；不冒充用户名跨 collation 规范键、JWT 撤销或跨副本防爆破。
- [x] **管理员引导账户写入与显式复活边界（M4.145a）**：`adminctl` 只从 `ADMIN_PASSWORD` 读取口令，拒绝 `-password`、坏参数与超过 4 KiB 的未来登录信封，依赖错误/panic 仅返回固定类别且日志不含用户名/口令。`UserWriter` 在事务前验证 org/username/PHC/role，数据库返回 ID 必须为规范 UUID后才提交；inactive 账户默认保持停用，只有显式 `--reactivate` 才允许恢复。真实 PG16.14 连跑 5 轮及 Go 1.25 race/vet/双平台 build、lint、adminctl 镜像和 Compose 门禁均通过。
- [x] **管理 API UUID selector 输入边界（M4.146a）**：Findings、漏洞、Agents、攻击链、录像和命令历史的 `server_id/agent_id`，以及 Server/Chain/Recording/Report 的详情、raw、replay 路径均在 Store 前冻结标准 UUID；畸形值固定 400且零依赖调用，标准大写兼容并规范为小写，合法未知/跨租户仍为空页或404。Go 1.25 race/vet/双平台 build、lint、API 镜像、OpenAPI 与 Compose 门禁均通过。
- [x] **手工报告可选 JSON 请求边界（M4.147a）**：`POST /api/v1/reports` 的零字节正文继续兼容 query-only/default；任何非空正文必须为不超过 8 KiB 的有效 UTF-8、单一非 null 对象，只含六个唯一 string 字段且无尾随文档。畸形、超限、纯空白、未知/重复字段在 admission、速率桶、DB/AI 与落库前固定 400、零 Generate；query 优先语义保持不变。Go 1.25 race/vet/双平台 build、lint、API 镜像、OpenAPI 与 Compose 门禁均通过。
- [x] **录像列表文本 selector 输入边界（M4.148a）**：`GET /api/v1/recordings` 的可选 `trace_key` 保持大小写/Unicode但限 1 KiB 有效 UTF-8且拒绝 NUL/CR/LF，`session_kind` 只接受四个精确枚举；坏值在 Store 前固定 400、零数据库调用且不回显。未知类别不得借写侧归一化静默变成 `other`；本轮未触碰 Agent 特权录像采集/摄取门控。
- [x] **JWT 输入与 Claims 失败关闭边界（M4.149a）**：每个 Bearer token 在解析前限 4 KiB；验签后 uid/org 必须为规范小写 UUID、role 为四态词表且 sub==uid，否则统一 401、零 Handler/Store且不回显 parser/claims。只有完全无 Claims 的 dev-open 模式才回落默认组织，签名空 org 不再被解释成默认租户。
- [x] **手工报告单值 query 基数边界（M4.150a）**：`POST /api/v1/reports` 的 from/to/format/lang/kind/server_id 每个最多出现一次；重复键即使值相同也在正文、生成准入、速率 token、DB/AI 与落库前固定 400。单个空值仍可回落正文/default，未知 query 仍按既有兼容忽略；其它列表端点明确支持的重复多值筛选不受影响。
- [x] **Authorization 重复头失败关闭边界（M4.151a）**：JWT 认证中间件在 Bearer/JWT 解析前要求 Authorization 恰好一个值；相同 token 重复、valid+invalid、invalid+valid、空值+valid 及逗号拼接均统一401、零后继 Handler且不回显凭据。单一合法 Bearer 与 M4.149a 的4KiB/Claims语义保持不变。
- [x] **管理列表 singleton query 基数边界（M4.152a）**：Findings、漏洞、Servers/Agents、Commands、Rules、Chains、Reports 与 Recordings 的标量分页/selector 参数均以端点显式白名单要求至多出现一次，重复键在解析与 Store 前固定400。severity/status/action 等合法重复 any-of、未知 query 及 `/servers` 忽略 server_id 的兼容语义保持不变。
- [x] **公开登录 JSON 媒体类型与跨源简单请求边界（M4.153a）**：`POST /api/v1/auth/login` 在正文、准入、速率、Store 与 Argon2 前要求恰好一个 `Content-Type: application/json`，仅兼容唯一 `charset=utf-8` 参数；缺失、重复、逗号合并、`text/plain`、form、vendor JSON 与其它参数/字符集固定415。Web 客户端已按该契约发送 JSON；当前无 CORS 放行，跨源浏览器因非 simple media type 必须预检且不能获准。本条不等于完整 CORS/CSRF、Origin/Host 策略或直接 HTTP 防爆破。
- [x] **Security Rules 重复 JSON 键与原始 UTF-8 边界（M4.154a）**：规则 POST/PUT 先完整读取至多16 KiB正文并验证原始 UTF-8，再以显式容器栈拒绝任意对象层级的重复解码键（含转义同名、conditions、data_equals 与数组内对象），随后才执行既有强类型、未知字段、语义和 Store/容量事务。失败固定400、零 Store且不回显键值；M4.139a 跨副本启用容量语义保持不变。
- [x] **特权命令重复 JSON 键边界（M4.155a）**：`POST /api/v1/commands` 在防火墙动作规范化、Store 与审计前拒绝任意对象层级的重复解码键；同值、异值及 `\u` 转义同名的 agent_id/action/ip/ttl_sec/reason 均固定400、零 Store/审计且不回显。M4.142a 的4KiB、UTF-8、幂等响应和命令投递/ACK语义保持不变。
- [x] **告警策略严格 JSON 启停边界（M4.156a）**：`PUT /api/v1/alert-channels/{kind}` 在 Store 前要求至多4KiB的有效 UTF-8 唯一对象，拒绝重复解码键、非法原始 UTF-8、非对象与尾随文档；`enabled` 省略或 null 固定400，只有显式 boolean 才能改变通道状态。名称/严重度规范、M4.141a 成功值与 Worker 投递语义不变。
- [x] **特权命令 JSON 媒体类型边界（M4.157a）**：`POST /api/v1/commands` 在正文、Store 与审计前要求唯一 `Content-Type: application/json`，仅兼容唯一 `charset=utf-8`；缺失、重复、逗号合并、text/plain、form、vendor JSON 及其它参数/字符集固定415且正文零读取。登录复用同一解析器；本条不等于 CORS/CSRF、Origin/Host 或请求速率策略。
- [x] **告警策略 JSON 媒体类型边界（M4.158a）**：`PUT /api/v1/alert-channels/{kind}` 在正文与 Store 前复用唯一 `application/json` 规则；非法 kind 仍优先400，合法 kind 的缺失、重复、逗号合并、text/plain、form、vendor JSON 及其它参数/字符集固定415且正文零读取。显式 `enabled:false` 与 M4.156a 严格信封保持兼容。
- [x] **Security Rules JSON 媒体类型边界（M4.159a）**：规则 POST/PUT 在正文、Store 与启用容量事务前要求唯一 `application/json`，仅兼容唯一 `charset=utf-8`；PUT 的非法 UUID 仍优先400，合法入口的缺失、重复、逗号合并、text/plain、form、vendor JSON 及其它参数/字符集固定415且正文零读取。M4.154a 严格信封与 M4.139a 原子容量不变。
- [x] **手工报告可选 JSON 媒体类型边界（M4.160a）**：`POST /api/v1/reports` 保留真正零字节、无 Content-Type 的 query/default 兼容；任何非空正文必须唯一声明 `application/json`，仅兼容唯一 `charset=utf-8`。显式坏类型在正文前415，缺失类型在8 KiB有界读取确认存在字节后415；正确 JSON 类型下的畸形正文仍400，全部发生在生成准入、AI与落库之前。
- [x] **管理 JSON 写请求 Content-Encoding 边界（M4.161a）**：登录、命令、告警策略、Security Rules 与手工报告五类写入口均要求 `Content-Encoding` 完全缺失；空值、`identity`、gzip/br/deflate、大小写变体、逗号合并及重复行在正文、登录/报告资源预算与业务依赖前固定415。报告零字节 query/default 仅在同样未声明编码时保持兼容；本条不新增请求解压，也不改变外层 JWT/RBAC。
- [x] **Findings 同时间戳复合游标边界（M4.162a）**：列表排序冻结为 `(created_at DESC,id DESC)`，满页同时返回 `next_before/next_before_id`，Web 成对回传；SQL 用时间+UUID继续同一时间戳桶，避免一页以上同拍告警永久漏项。Store/API 还会拒绝乱序或重复成功页。旧时间单游标继续兼容但保留旧限制；本条不迁移其它 OFFSET 列表，也不声称数据库快照或新增复合索引。
- [x] **Finding 人工处置与审计闭环（M4.246a，静态门禁完成）**：analyst 及以上可在告警详情把状态切换为待处理/研判中/已遏制/已处置/误报。每条 Finding 返回 JavaScript 安全整数范围内的单调 `version`，PATCH 必须携带 `expected_version`，并发覆盖固定409；真实状态变更与 append-only `audit_logs` 在同一事务提交，审计失败即回滚。同状态重试幂等返回当前版本且不重复审计，viewer 保持只读。API 仅获 Finding 三列 UPDATE 与审计 INSERT/sequence 权限；因 SentinelEDR 容器按用户要求保持停止，0020真实迁移、ACL矩阵与浏览器验收仍待获准启动后完成。
- [x] **Finding 处置历史时间线（M4.247a，静态门禁完成）**：已认证 viewer 及以上可在告警详情查看按 audit identity 倒序分页的状态变化、版本、操作者当前显示名与持久用户ID。API只返回固定`finding.status_changed`投影，不暴露通用detail或请求IP；SQL先限界动态字段，Store/API再验证页内状态/version连续链，跨页多取一行证明边界连续，BIGINT游标始终以字符串往返。无JWT开发直通不挂该路由；评论、批量处置与工单/SLA仍为独立后续。容器继续停止，0021真实ACL与浏览器验收待下次获准启动。
- [x] **Finding 同组织负责人分配（M4.248a，静态门禁完成）**：viewer 及以上可查看当前负责人，analyst 及以上可读取最多200名同组织 active 用户并分配或取消分配。负责人使用独立的 JavaScript 安全整数 `assignee_version` 做CAS，不扰动状态处置 `version` 与M4.247历史连续链；真实变化、版本递增和固定`finding.assignee_changed`审计在同一事务提交，响应丢失后对相同目标的重试幂等收敛且不重复审计。API仅获Finding负责人两列UPDATE，用户目录不返回密码哈希；无JWT开发直通不挂负责人路由。容器继续停止，0022真实迁移、PostgreSQL ACL矩阵和浏览器E2E待下次获准启动。
- [x] **Finding 追加式协作评论（M4.249a，静态门禁完成）**：viewer 及以上可读取单Finding评论，analyst 及以上可追加最多4KiB的UTF-8多行评论；不存在编辑或删除接口。客户端UUID在组织内唯一，同一作者/Finding/正文的响应丢失重试返回原记录，不重复追加，复用UUID表达不同事实固定409。数据库BIGINT评论identity始终以字符串游标分页，SQL先限界正文/用户名，Store/API再整页验证并完整编码后提交200。API只获专用`finding_comments`表SELECT/INSERT与sequence权限，无JWT开发直通不挂评论路由。容器继续停止，0023真实迁移、PostgreSQL ACL/并发矩阵及浏览器E2E待下次获准启动。
- [x] **Finding 批量状态处置（M4.250a，静态门禁完成）**：analyst 以上可在列表勾选最多100条告警并应用同一目标状态。每条携带当前version，Store按UUID固定顺序锁行；任一目标缺失、跨组织、版本冲突或审计失败会回滚整批，禁止部分成功。每个真实变化仍与独立`finding.status_changed`审计同事务提交；已处于目标状态的响应丢失重试不重复加版本或审计。无JWT开发直通不挂批量写路由，批量负责人、通知和工单/SLA继续独立。
- [x] **Finding 列表负责人和批量分派（M4.251a，静态门禁完成）**：列表直接返回负责人ID、当前用户名、active标志和独立assignment version；analyst以上可对最多100条告警原子分配同一负责人或解除分配。Store按UUID固定锁序，任一目标、版本、负责人资格或审计失败整批回滚；真实变化继续逐条写`finding.assignee_changed`，同目标重放不增版、不重复审计。控制台成功后原地采用权威负责人版本，404/409刷新并要求重选；无JWT开发直通无批量路由，负责人历史、通知和工单/SLA仍未扩入。
- [x] **Finding 负责人变更历史（M4.252a，静态门禁完成）**：viewer以上可在详情查看负责人从谁转交给谁、操作者、独立版本链与提交时间；BIGINT字符串游标、SQL物化前限界、Store/API连续链双验及8 MiB原子JSON阻止坏审计前缀成功。用户名/active是当前显示事实，稳定UUID才是历史身份；无JWT开发直通不开放，真实迁移/ACL与浏览器E2E待获准启动后补验。
- [x] **Finding 负责人队列筛选（M4.253a，静态门禁完成）**：列表可按“我的告警”、未分配或指定负责人筛选；`me`只能由服务端从已验证JWT用户身份冻结，无Claims模式不能伪造当前用户。负责人条件与severity/status/server及复合游标组合，坏UUID、重复参数和互斥Store条件在数据库前失败。viewer可使用个人/未分配视图，analyst以上还能选择同组织active用户；本轮无schema/ACL变化，通知、工单/SLA仍未引入。
- [x] **Dashboard 个人告警窗口（M4.254a，静态门禁完成）**：概览独立展示最多8条分配给当前JWT用户且尚未终结的近期告警，失败只降级本卡片，不影响全局KPI。查看全部使用`assignee=me`深链；Findings页面会从URL恢复单值筛选，浏览器前进/后退同步恢复并清空旧选择和复合游标。该窗口不是总量、未读或SLA计数，不引入通知表、推送、工单或新权限。
- [x] **Dashboard 告警详情焦点深链（M4.255a，静态门禁完成）**：个人与最新告警预览行改为键盘可达路由链接，并携带当前状态与规范Finding焦点。Findings只在当前筛选首屏精确命中时自动展开既有详情；浏览器历史、列表行点击和关闭按钮会同步焦点。目标缺失时保留列表并显示固定提示，不自动翻遍历史，也不新增详情API、通知、未读或工单状态机。
- [x] **Finding 稳定详情地址（M4.256a，静态门禁完成）**：新增viewer可读的`GET /api/v1/findings/{id}`与Web `/findings/:id`。精确读取始终带调用方组织作用域，跨组织和不存在统一404，并复用列表的SQL物化前预算、Store/API成功值验证及原子响应；Dashboard与列表行现可直接打开并刷新单条详情，旧`?finding=`链接缺页时只做一次精确回退。本轮不新增schema、ACL、通知/未读、工单/SLA或不可删除归档，容器继续保持停止。
- [x] **Dashboard 近期未分配告警（M4.257a，静态门禁完成）**：概览独立展示最多8条尚未终结且没有负责人的近期告警，失败只降级本卡片，不影响全局KPI或“我的告警”。每行进入稳定`/findings/:id`详情，“查看全部”进入`/findings?assignee=unassigned`。该窗口不是总量、未读或SLA，不新增Center、schema、ACL、通知表、铃铛或推送，容器继续保持停止。
- [x] **Finding 详情安全来源返回（M4.258a，静态门禁完成）**：Dashboard 的个人、未分配和最新告警详情链接携带闭集`return_to=dashboard`，关闭详情可准确返回概览；其它详情继续返回保留筛选的Finding列表。重复、未知、路径或绝对URL形式在API请求前失败，不使用`router.back()`或开放重定向。本轮纯Web，无Center/schema/ACL变化，容器继续保持停止。
- [x] **Dashboard Finding 精确工作量（M4.259a，静态门禁完成）**：JWT viewer新增`GET /api/v1/findings/workload`，用单条PostgreSQL语句精确返回当前用户与未分配的未终结Finding总量；用户身份只取已验证claims，计数限制在JavaScript安全整数范围内。Dashboard继续保留两张最多8条的近期预览，统计独立失败时显示总数不可用，绝不以页长冒充总量。本轮不新增schema/ACL/通知/未读/工单，容器继续保持停止。
- [x] **Finding 负责人分配持久通知（M4.260a，静态门禁完成）**：负责人真实变更为新的非空用户时，负责人CAS、固定审计与本人`assigned`通知同事务提交；重放/no-op/解除分配不通知。JWT本人可读取BIGINT游标收件箱并幂等标记首次已读，控制台提供通知中心和稳定Finding入口；通知不复制标题或证据。迁移0025、真实ACL/事务与浏览器验收待下次获准启动容器后完成。
- [x] **本人精确未读与侧栏徽标（M4.261a，静态门禁完成）**：JWT本人可通过独立精确统计读取全部未读通知，侧栏0隐藏、1–99原值、100+显示`99+`且辅助文本保留真实值；通知页已读成功后重新读取数据库权威计数，失败不乐观扣减。迁移0026用未读部分索引隔离已读历史成本；本轮不含轮询/SSE、邮件/push或全部已读，真实迁移/ACL/执行计划与浏览器验收待获准启动容器后完成。
- [x] **本人未读通知有界前台轮询（M4.360a，Web 门禁完成）**：已登录控制台仅在页面可见时于外壳挂载立即读取一次本人精确未读数，此后最多每60秒读取一次同一count端点；隐藏页停止轮询，重新可见时立即刷新并恢复周期，单飞保护禁止慢请求重叠。失败保留最后可信计数，首次失败仍为未知；账号重置代次阻止旧会话响应覆盖新账号，退出或卸载会清理定时器、监听器和快照。该能力不读取通知列表或正文、不标记已读，也不是实时推送：不含SSE、WebSocket、Service Worker、浏览器通知、声音、邮件或push。完整Web门禁53文件495项测试、类型检查、ESLint、Prettier与生产构建通过；本轮无Center/schema/API/OpenAPI/Compose变化，未发真实HTTP请求、未启动或修改容器。
- [x] **已保存 AI 配置安全连接测试（M4.361a，完整静态与镜像门禁完成）**：admin/owner 可在设置页手动测试数据库中已保存、已启用且与当前表单完全一致的版本；请求只含`expected_version`，不接受或回显API Key、Endpoint、Model、Prompt或模型正文。Center以固定短提示和随机nonce调用既有`ai.CompleteProvider`不可信边界，限制15秒、16 tokens、128字节回复，并在成功后复读完整设置快照；并发变化固定409。单API进程最多4个测试、同组织单飞且每次尝试后冷却60秒，429发生在Provider前。该测试只证明一次点状连通，不证明持续健康、模型质量、隐私、费用上限或exactly-once；响应丢失重试可能产生第二次计费，跨副本/重启没有持久配额。Center全量test/vet与API/Worker构建、Web 53文件499项测试及全部门禁、OpenAPI YAML解析、Go1.25 API和Web镜像构建通过；所有测试使用假Provider，未访问真实模型、未启动或重启容器。
- [x] **本人通知按稳定水位全部已读（M4.362a，完整静态与镜像门禁完成）**：通知页把权威首屏最高BIGINT ID冻结为`through_id`，只标记本人该水位及之前的未读通知；请求或响应丢失时始终以同一水位安全重试，之后到达的新通知不受影响。Center先证明水位属于当前JWT组织与用户，外来/缺失统一404；通知写入与read-through共享收件人事务锁，避免PostgreSQL序列先分配后提交导致未见低ID被误标。响应仅返回十进制字符串水位与新增标记数，Web成功后重读列表和精确未读总数，绝不乐观清零。Center全量test/vet与API/Worker构建、Web 53文件501项测试及全部门禁、OpenAPI 88条路径解析和Go1.25 API/Web镜像构建通过。未新增schema/ACL、通用审计、SSE/push或通知偏好；真实PG16并发与浏览器容器验收尚未执行，现有七个运行容器未重启。
- [x] **当前负责人状态变更持久通知（M4.363a，PG16与完整门禁完成）**：Finding状态真实变化时，若当前负责人非空且不是操作者，单条/批量状态CAS会把固定`status_changed`通知与既有`finding.status_changed`审计、状态版本放在同一事务提交；no-op重放、未分配和本人操作不通知，任一通知失败整笔回滚。批量收件人锁按UUID排序去重并复用read-through锁域；通知仍只暴露固定kind、Finding UUID和时间，Web只显示固定文案，不复制状态、操作者、标题、证据、评论或审计详情。迁移0080仅扩展kind约束，不增加ACL。Center全量test/vet/build、改动包Go1.25 race与全Center lint零问题，Web 53文件502项及全部门禁、OpenAPI 88条路径、API/Web镜像构建通过；隔离PG16完成80/80迁移、完整角色门禁和真实并发同源通知测试后已清理。新镜像尚未部署、既有容器未重启、浏览器容器验收未执行；未引入评论通知、偏好、retention或push。
- [x] **当前负责人新评论持久通知（M4.364a，PG16与完整门禁完成）**：评论首次提交时在Finding共享行锁下冻结当前负责人；仅异于作者的非空负责人收到固定`comment_added`通知。评论与通知同事务，失败整笔回滚；不可变评论identity直接作为唯一`source_comment_id`，不伪造额外审计。并发同request_id只有一条评论和通知，负责人后来变化后的精确重放不重新投递。通知API和Web不暴露评论identity、作者、正文或来源，只显示固定文案。Center全量test/vet/build、Go1.25 race与lint零问题，Web 53文件503项及全部门禁、OpenAPI 88条路径、Compose静态配置、API/Web镜像通过；隔离PG16完成81/81迁移、精确ACL、完整角色门禁和双并发实测后已清理。新镜像未部署、既有七容器未重启；未引入mentions/watchers、偏好、push、附件或编辑删除。
- [x] **本人未来通知偏好（M4.365a，PG16与完整门禁完成）**：完整JWT用户可在通知中心管理本人未来的状态变化和新评论通知；负责人分配始终强制开启且请求不能提交该字段。无行默认两项开启，版本CAS使同目标响应丢失重放不增版本；偏好与通知生成共享收件人事务锁，关闭后状态/评论事实仍正常提交但不建通知，重新开启不补历史。迁移0082只授予API精确列级SELECT/INSERT/UPDATE，无DELETE。Center全量test/vet/build、Go1.25 race与lint零问题，Web 53文件506项及全部门禁、OpenAPI 89路径/103操作、Compose静态配置通过；隔离PG16完成82/82迁移、完整角色门禁和真实多连接顺序实测。新镜像未部署、既有七容器未重启；未引入retention、mentions/watchers、SSE/WebSocket、邮件/push或outbox。
- [x] **告警通道异步一次性连接测试（M4.366a）**：admin/owner可在已保存Telegram/Webhook策略上发送固定测试消息。API只排队`request_id+expected_version`且永不接触Worker环境凭据；Worker先提交单次认领再外发，双Worker只有一方发送，失败/超时/崩溃完成不明统一unknown且不自动重试，版本变化stale零发送，未配置为unavailable。精确重放不二发，API/Worker按列最小授权，响应无策略名、地址、正文、Provider响应或错误。隔离PG16已完成83/83迁移、完整角色门禁及真实多连接状态机验收，所有外发测试只用fake sender；生产投递历史、失败重试/确认、凭据控制台化与新通道仍延期。新镜像未部署，既有七容器未重启。
- [x] **生产告警投递历史（M4.367a，PG16与完整门禁完成）**：Worker在真实Finding通过策略与dedup准入后、外发前尽力写running，明确成功写succeeded，sender error/panic/timeout或完成不明写unknown；历史依赖故障不阻断发送、不改变dedup、不触发Redis重投。viewer以上可在告警设置页按通道读取稳定keyset历史并进入Finding，API/DB仅含尝试ID、Finding、kind、固定状态和时间，绝不保存正文、标题、dedup、地址、凭据、Provider响应或错误。隔离PG16完成84/84迁移、完整列级角色门禁与真实API/双Worker状态机；Center全量test/vet/build/race和lint零问题，Web 53文件509项及全部门禁、OpenAPI 92路径/106操作、Compose配置与API/Worker/Migrate/Web镜像构建通过。过期running只投影unknown且不会重发；失败重试/确认、通用outbox、retention、实时推送、凭据控制台化与新通道仍延期。隔离数据库卷已清理，新镜像未部署，既有七容器未重启。
- [x] **Email 告警通道（M4.371a，已部署验收）**：告警策略、异步连接测试与生产投递历史的kind闭集扩为`telegram|webhook|email`。Email完整凭据组为SMTP server/username/password/from/recipients，沿M4.370a只写不读AES-256-GCM租户凭据边界保存；内置sender强制STARTTLS与TLS 1.2以上、最多50个收件人、10秒总时限，并合成全部SMTP失败。0088已在本地同卷迁移到88/88，API/Worker/Web滚动在线，未重启PostgreSQL/Redis/Ingest/PDF Renderer。控制台提供第三通道与五个永不预填的password输入；本机验收策略留为停用且没有保存真实SMTP凭据或发送邮件。本轮不含自动重试、outbox、送达/已读回执、飞书或其它新通道。
- [x] **加密告警outbox与显式人工重试（M4.372a，已部署验收）**：首次生产外发前仅由Worker用独立`ALERT_OUTBOX_MASTER_KEY`保存七日AES-256-GCM短期密文；API无主密钥与密文列权限。只有full-session admin/owner对`unknown`记录二次确认重复风险后才能建立一个新attempt，精确request UUID重放不重复审计或排队；Worker一次领取、一次调用，崩溃/error/panic/timeout都不自动重发。控制台不读取正文，只按`retry_available`显示入口和固定状态。运行同卷已迁移89/89；88版备份在隔离PG16中恢复并前向迁移89/89、完整角色矩阵通过；真实Owner浏览器验收确认二次风险、单请求审计、一次领取与不可用收敛，测试数据已清零且未调用真实外部通道。本能力不声称送达、已读或exactly-once，不提供自动重试、payload下载、飞书或主密钥在线轮换。
- [x] **告警outbox主密钥双钥轮换（M4.373a，已部署验收）**：`ALERT_OUTBOX_MASTER_KEY`与可选`ALERT_OUTBOX_PREVIOUS_MASTER_KEY`只注入Worker；新密文只用active，每行保存域分离的32字节密钥身份，旧密文严格按该身份选择active/previous，未知身份或认证失败固定不可用且绝不盲试。0090以`active→prepared→activated→active`数据库状态机阻止跳阶段，activate后数据库立即拒绝旧Worker继续写旧active载荷；finalize只有在旧identity未过期payload精确为0时才能清除previous。`Rotate-SentinelEDRAlertOutboxKey.ps1`提供可重复的Status/Prepare/Activate/Finalize，配置原子替换、单实例文件锁、阶段中断恢复和固定合成输出，不回显密钥。本机同卷已迁移90/90并完成真实Prepare→Activate→Finalize，只有Worker滚动；89/89备份已在隔离PG16恢复并前向迁移90/90。该轮换不重写正文、不触发发送，也不新增自动重试、送达/已读回执、飞书、新通道、payload/密文API或exactly-once声明。
- [x] **Owner Agent安装向导（M4.374a，已部署验收）**：full-session Owner可在“资产→安装新探针”输入目标主机名、架构和有效期，API只在当前POST响应返回一次`.run`；一次性token原文只存在于当前API/隔离Renderer进程和交付包，数据库仅保存SHA-256摘要与无秘密进度账本。Renderer无网络、只读根文件系统、无Linux capability且不持有数据库/应用secret；Web不提供重下载。运行栈已迁移92/92并扩为八项核心服务，Center/Web全量门禁、PostgreSQL角色矩阵、镜像构建和真实Owner页面验收通过。为避免制造孤立资产，本轮未在真实运行库签发测试包；也不包含SSH接管、批量安装、卸载、文件隔离或进程终止。
- [x] **文件隔离/进程终止第一阶段（M4.375a，安全设计与纯契约完成）**：确认历史枚举和Redis事件`quarantinectl`均不是主机文件隔离。独立设计冻结本地root ID+相对路径+文件身份，以及boot ID+PID start ticks+exe身份；默认关闭、首版人工、禁止绝对路径/shell/任意signal。Agent新增纯标准库`hostaction`失败关闭校验与对抗测试，尚未读取/移动文件或发送signal，也未接Center、心跳、API和Web；当前不能宣称两项动作可用。
- [x] **主机响应对象身份与只读资格面（M4.376a，已部署数据库验收）**：process事件只有boot/start ticks/exe device+inode+UID完整才带身份；FIM added/modified仅对固定根内、单硬链接、128 MiB内且有完整SHA-256的普通文件生成root ID+相对路径身份。WebShell重新打开文件后复核同一描述符并重新计算全文件摘要，换位或漂移只保留检测告警、不带动作身份。0093/0094将合格process/FIM/WebShell事件投影到只读security-barrier View，旧/部分/硬链接事件均无资格；本地运行库已到94/94，完整角色矩阵和真实事务样本通过。仍未实现执行器、隔离库、动作账本、状态机、心跳、API或Web，也未移动文件或发送signal。
- [x] **Linux本地文件隔离子阶段（M4.377a，独立夹具验收完成）**：本机固定root ID映射、逐段nofollow受管根、私有隔离库与32字节密钥构成唯一授权面；源身份全量复核后以分块AES-256-GCM先提交密文，再经持久bbolt账本记录copied，最后重新复核并unlink源文件。`hostactionctl`默认dry-run，execute要求批准开关与完整request UUID双确认，且未接生产Agent。Linux race与Agent全量test/vet覆盖崩溃恢复、持久重放、换位、硬/软链接、FIFO、超限、目录替换和摘要漂移。只删除过Docker临时fixture；恢复、retention与密钥轮换仍未实现。
- [x] **Linux本地pidfd进程终止子阶段（M4.377a，本地执行器阶段完成）**：固定procfs和私有状态目录，按boot ID+PID start ticks+exe device/inode+UID重证，只允许本机验收工具的后代夹具并只通过pidfd发送signal。`hostprocessctl`默认dry-run，SIGTERM执行需本机批准+完整UUID确认，SIGKILL还需本机策略和独立批准。signal前持久提交请求；完成不明固定`execution_unknown`且重启不重发。Linux race与专用子进程测试覆盖身份漂移、exec换位、退出竞态、保护/root拒绝、持久重放和崩溃未知窗。实际signal只发给Docker内测试程序派生的专用子进程；Center/心跳/API/Web和生产Agent装配仍未实现，因此产品功能仍不可用，下一步是M4.378a。
- [x] **主机响应状态机与心跳协议子阶段（M4.378a，Schema 97/97）**：0095–0097建立独立`host_response_jobs`和`prepared→approved→delivered→executing→终态`账本，API只能准备/批准，Ingest只能领取/ACK，三类业务角色均无表级权限；最多10分钟批准窗、每Agent单活动任务、稳定`wire_source_id`及准备/批准/投递/过期/终态固定审计均已锁定。Center与Agent心跳只传冻结对象身份和固定状态，禁止绝对路径、命令行、shell、任意signal、环境、自由原因或诊断；旧Agent不能静默丢弃新字段，新下行也不与防火墙/升级/配置同拍交付。真实PG16迁移、角色矩阵、事务内投递审计、双模块全量test/vet/race通过。`HOST_RESPONSE_CHANNEL_ENABLED`仍默认0；管理API/Web及真实独立Linux主机验收尚未完成，产品动作仍不可用。
- [x] **生产Agent文件/进程协调器子阶段（M4.378a，默认关闭）**：新增不进入Center托管配置的本机`host_response`权限段；文件`allowed_roots`必须是FIM根非空唯一子集，隔离库/32字节0600密钥经Linux无软链可信链验证。进程只接受最多128项精确cgroup v2允许列表及独立保护列表，根/Agent/关键服务cgroup拒绝；pidfd前后和每次signal前复核同一cgroup，root与SIGKILL策略默认关闭。两类请求都先提交`executing`并等Center精确重投才执行，终态ACK持续重试，panic收敛`execution_unknown`，停机等待在途账本事实。双开关默认关闭，本轮没有用生产模式发送signal；API/Web和独立Linux端到端验收仍待，因此产品功能尚未对用户开放。
- [x] **Owner 账号目录与纯创建（M4.262a，静态门禁完成）**：owner可在控制台查看同组织无凭据账户目录并创建四态角色账号；服务端在事务中重新证明actor仍为active owner，使用纯INSERT拒绝覆盖/复活同名账户，并把`user.created`审计与新用户原子提交。迁移0027只增加API列级INSERT和目录复合索引；改角色、停用、跨用户重置及JWT即时撤销仍待session/auth version与最后owner保护落地后开放。
- [x] **授权版本即时撤销与 Owner 生命周期（M4.263a，静态门禁完成）**：JWT携带用户`auth_version`，所有受保护请求在RBAC前回查当前active/role/version，改密、角色、停启或删除会使旧令牌立即401。owner可用版本CAS修改同组织账号角色与active状态，事务拒绝移除最后一个active owner并原子写固定审计；跨用户密码重置、MFA和设备会话仍未开放，0028真实迁移与浏览器E2E待获准启动容器后验收。
- [x] **Owner 临时口令重置与首次登录强制改密（M4.264a，静态门禁完成）**：owner可用版本CAS为同组织其它账号设置不回显的临时密码；目标角色/启停不变，旧令牌立即失效。Web创建账号和重置均设置`must_change_password`，首次登录只获得最多15分钟且仅可访问自助改密端点的隔离令牌，设置正式密码后旧临时令牌失效并要求重新登录。0029真实迁移、ACL和浏览器E2E待获准启动容器后验收。
- [x] **Owner 版本化账号软删除（M4.265a，静态门禁完成）**：owner可用`auth_version` CAS软删除同组织其它账号；自删除及最后一个active owner删除固定拒绝，停用、`deleted_at`、授权版本和固定审计同事务提交，旧JWT立即失效。控制台要求输入完整用户名确认；历史负责人、评论、通知和审计继续按旧用户UUID保留。0030真实ACL、并发与浏览器E2E待获准启动容器后验收。
- [x] **Owner 分阶段账号恢复（M4.266a，静态门禁完成）**：owner可从有界已删除身份目录恢复原UUID并设置新临时密码；同名新UUID已存在时固定冲突，恢复后仍保持停用且必须首次改密，只有后续独立启用操作才能恢复登录。历史负责人、评论、通知和审计不重写；0031真实索引、并发与浏览器E2E待获准启动容器后验收。
- [x] **账号级撤销全部JWT会话（M4.267a，静态门禁完成）**：当前用户可再次验证口令后让本人全部既有JWT失效，owner可用版本CAS撤销其它未删除账号的全部JWT；数据库拥有的会话代次只推进授权版本，不改变口令、角色、启停、删除或首次改密事实，操作与固定审计原子提交。控制台在自助完成或完成未知时均清除本地令牌；0032真实迁移/ACL、并发和浏览器E2E待获准启动容器后验收。
- [x] **本人口令证明持续速率预算（M4.268a，静态门禁完成）**：本人改密与撤销全部会话共用独立于公开登录的进程级burst 4/每秒1次token bucket，并继续先经过2槽Argon2准入；槽满不扣token，获准后无论口令结果、依赖失败或取消都不退款，耗尽固定429且不触达Store/KDF。该边界不按IP/账号建状态，也不冒充跨副本防爆破、账户锁定、设备会话或MFA。
- [x] **TOTP MFA 与一次性恢复码（M4.269a，静态门禁完成）**：本人可在再次验密后生成TOTP密钥、用6位验证码确认并获得只显示一次的8个恢复码；确认counter与后续登录counter均由数据库原子推进，恢复码摘要原子单次消费。secret使用独立`MFA_MASTER_KEY`派生AES-256-GCM并绑定组织/用户身份，启用或停用都会推进授权版本使旧JWT立即失效。一键安装自动补缺主密钥；0033真实迁移/ACL与浏览器E2E仍待获准启动容器后验收。本轮不含WebAuthn、设备会话、登录历史或主密钥在线轮换。
- [x] **本人成功登录历史（M4.270a，静态门禁完成）**：成功口令/TOTP/恢复码登录在token响应前提交本人有界历史，记录失败则固定503且不返回token；每用户只保留最近100次，并以字符串generation游标有界读取。设置页只显示时间、验证方式和完整/临时改密会话。当前代理链不能证明真实客户端来源，因此刻意不保存IP、转发头、UA、Host、username、token、MFA code或失败尝试；0034真实迁移/ACL、并发环覆盖与浏览器E2E待获准启动容器后验收。
- [x] **访问会话账本与单会话撤销（M4.271a，静态门禁完成）**：access JWT携带服务端`sid`，每个受保护请求同时复核账号授权事实和对应会话仍未撤销/未过期。登录以同一事务提交16槽会话环与成功历史；设置页可列出本人活跃访问会话并逐项撤销，当前项完成未知时保守清除本地JWT。会话不采集设备名、IP、UA或转发头；0035真实迁移/ACL、并发与浏览器E2E待启动容器后验收，refresh token/Cookie轮换另行设计。
- [x] **浏览器Refresh Family（M4.272a，静态门禁完成）**：full session使用绑定sid的HttpOnly、SameSite=Strict refresh Cookie，数据库只存域分离摘要；30秒响应丢失窗口重放同一后继，窗口外有效旧token复用撤销整个sid。Web的access JWT只驻内存，启动时由Cookie+CSRF恢复；一键安装自动生成独立主密钥并把明文Cookie限制在loopback开发Origin。0036真实PG并发/ACL、镜像和浏览器E2E仍待容器获准启动后验收。
- [x] **Owner MFA恢复（M4.273a，静态门禁完成）**：当用户同时丢失TOTP设备与恢复码时，owner可在账号管理中对其它账号执行版本化MFA重置；TOTP密文、重放计数与全部恢复码在同一事务清除，并与固定审计一起推进授权版本，使旧access/refresh会话立即失效。目录仅新增`mfa_enabled`布尔状态，不返回任何MFA秘密；自重置仍须走本人验密加第二因子的既有流程。真实PG事务/ACL与浏览器E2E待容器获准启动后验收。
- [x] **adminctl Owner MFA灾难恢复（M4.274a，静态门禁完成）**：唯一active Owner同时遗失TOTP设备和全部恢复码时，数据库运维可用`-reset-mfa -approve-mfa-reset -username <name>`执行带外恢复。受限`SECURITY DEFINER`函数只清除第二因子材料、推进授权版本并写固定审计；密码、角色、启停、删除与首次改密事实保持不变，普通引导模式也不会读取该路径。迁移0037真实函数ACL、PG16并发/重放与adminctl镜像待容器获准启动后验收。
- [x] **当前访问会话显示名称（M4.275a，静态门禁完成）**：本人可为当前full session设置或清除最多64字节的显示备注，列表只把它作为用户文本展示，不采集或推断IP、UA、XFF、指纹、地理位置或可信设备。只允许JWT当前sid修改自身；16槽被新登录覆盖时名称强制清空。0038真实迁移/列ACL、槽覆盖与浏览器E2E待容器获准启动后验收。
- [x] **浏览器本地TOTP二维码（M4.276a，静态门禁完成）**：MFA设置页在严格复核服务端Base32 secret与固定`otpauth://`契约后，使用随Web发布的SVG组件本地生成二维码；含secret的URI不会发送给外部二维码服务，也不进入二维码节点属性、日志、遥测或`v-html`。既有手工密钥和显式TOTP链接（其`href`必然携带URI）继续作为无扫描回退，取消或离开页面会清除当前响应状态；真实手机验证器扫描与Web镜像待容器获准启动后验收。
- [x] **服务端取消待确认TOTP设置（M4.277a，静态门禁完成）**：设置页的“取消”现在会等待full-session本人API清除数据库里尚未启用的TOTP密文/nonce，而不再只清Vue状态。重试幂等收敛204，已启用MFA固定409并绝不被禁用；确认/取消并发仅一方可提交。响应丢失时前端仍清除本地secret并显示固定完成未知提示；本轮无迁移，真实PG16竞态/ACL与浏览器E2E待容器获准启动后验收。
- [x] **本人恢复码重生成（M4.278a，静态门禁完成）**：已启用MFA的full session本人只有再次证明当前口令和6位实时TOTP后，才能原子替换全部8枚恢复码；恢复码本身明确不能换取新码。同一事务消费TOTP counter、整组替换摘要、推进授权版本并写固定审计，旧恢复码和旧access/refresh会话立即失效。新码只在no-store响应显示一次；完成未知时固定退出，须用TOTP重新登录后再生成。本轮无迁移，真实PG16并发/ACL与浏览器E2E待容器获准启动后验收。
- [x] **Refresh主密钥双钥轮换（M4.279a，静态门禁完成）**：API最多同时识别一个active与一个previous主密钥；新family只用active，旧family的MAC、数据库摘要、确定性后继和CSRF证明始终沿用原钥，切钥不会破坏30秒响应丢失重放。部署须先让全部副本识别old+new，再交换active/previous，并从旧钥最后签发时刻等待完整30天后才清previous；本轮保持`sr1`和现有数据库结构，不提供即时密钥撤销、任意长度keyring或WebAuthn。
- [x] **本人恢复码剩余计数（M4.280a，静态门禁完成）**：full-session本人资料只返回`0..8`的未用恢复码数量；SQL只计算数组cardinality，绝不物化或返回摘要，也不把该值加入Owner账户目录。设置页在耗尽时明确TOTP仍可使用，并引导用实时TOTP重新生成。本轮不新增写接口、迁移、审计或会话变化；真实PostgreSQL列权限与浏览器E2E待容器获准启动后验收。
- [x] **保留当前浏览器的一键撤销其它会话（M4.281a，静态门禁完成）**：full-session本人可让服务端从当前org/user/sid原子推导并撤销其它最多15个会话；当前sid硬排除，`auth_version`与账号代次不推进。零目标和完成未知重试幂等，Web失败时重读权威清单而不误登出当前浏览器。无迁移、设备/IP/UA/指纹或审计扩面；真实PG16、镜像与浏览器E2E待容器获准启动后验收。
- [x] **一次性恢复码显式本地复制（M4.282a，静态门禁完成）**：MFA确认或重生成后的8枚恢复码可由用户点击一次按行复制；页面不会自动复制、下载、持久化、联网或把秘密写入日志/遥测/URL。剪贴板缺失或拒绝时恢复码继续留在页面并显示固定手工保存提示；成功也只提示操作系统可能保留剪贴板历史，不虚构自动清理。真实浏览器剪贴板权限E2E待容器获准启动后验收。
- [x] **待确认TOTP设置十分钟有效期（M4.283a，静态门禁完成）**：0039把pending secret的到期事实交给PostgreSQL时钟；过期或被新setup覆盖的密钥不能再确认，读取侧也不会把过期密文送入解密/TOTP边界。无法证明年龄的迁移前pending secret会直接清除，Web提示十分钟内完成并在409后清除页面secret、要求重新开始。真实0039迁移/CHECK/ACL、PG16竞态与浏览器E2E待容器获准启动后验收；本轮不含后台物理清理。
- [x] **过期待确认TOTP密文有界物理清扫（M4.284a，静态门禁完成）**：Worker启动时及每分钟调用一次0040受限函数，每拍最多按`(expires_at,id)`清除256条已过期pending ciphertext/nonce/deadline；当前状态和旧deadline会在同一锁定语句中重检，并发重新设置的新secret不会被旧快照清除。Worker只获函数EXECUTE，不获`users`或MFA列通用读写权；真实0040迁移/函数owner与ACL、PG16并发及执行计划待容器获准启动后验收。
- [x] **MFA主密钥数据库身份启动预检（M4.285a，静态门禁完成）**：API从`MFA_MASTER_KEY`域分离出不可用于加解密的32字节身份，并在监听前通过0041受限函数原子compare-or-bind；不同但格式合法的密钥副本会固定启动失败。已有MFA材料的legacy库只有先成功认证一条现存AEAD密文才能首次绑定，空库则由首个副本绑定。本轮不记录身份/密文，也不提供active/previous在线轮换、恢复摘要迁移或旧钥退役；0041真实迁移、ACL与多副本竞态待容器获准启动后验收。
- [x] **MFA主密钥双钥切换状态机（M4.292a，隔离PG16验收完成）**：0044为TOTP密文和非空恢复摘要集合持久化稳定密钥身份，并以数据库`active/next/previous`身份状态机完成prepare与activate；设置、确认和恢复码重生成在同一事务锁域核对当前active，激活后旧副本不能再写入旧依赖。登录只按行身份精确选择两钥，不试解猜测；previous只有在旧TOTP依赖和旧非空恢复摘要依赖同时归零后才能原子退役。当前阶段不自动重封装旧TOTP，也不能从不可逆HMAC批量迁移旧恢复码；旧TOTP重封装工具与进度面板属于下一阶段。
- [x] **旧TOTP密文有界换封与轮换进度（M4.293a，隔离PG16验收完成）**：API在显式默认关闭的运维门控开启后，每10秒最多换封64条旧identity TOTP密文；旧钥认证、新随机nonce、相同org/user AAD和旧cipher/nonce/identity CAS缺一不可，prepare或错相位不能写。管理员设置页显示当前组织的旧TOTP及旧非空恢复码集合剩余量，不暴露密钥身份/用户/密文，也不伪造全局百分比；不可逆恢复码HMAC只统计，仍须消费、重生成、停用或重置归零后才能退役旧钥。
- [x] **MFA旧主密钥全局退役就绪检查（M4.294a，隔离PG16验收完成）**：带外`adminctl -mfa-key-status`只通过admin capability的固定`SECURITY DEFINER`函数读取数据库全局阶段、旧TOTP数和旧非空恢复码集合数，并输出稳定JSON；不读取`ADMIN_PASSWORD`，不返回key identity、组织、用户、密文或摘要。只有`active_previous`且两类依赖都为0才给出`retirement_ready=true`；未绑定、异常身份或畸形成功值失败关闭。API/Worker/PUBLIC无函数权限，admin仍无users与keyring直接读取权。
- [x] **JWT签名密钥有界滚动轮换（M4.295a，隔离全栈滚动验收完成）**：API最多同时装配active与previous两把不同且不少于32字节的HS256密钥；新JWT只用active并携带域分离、不可反推秘密的稳定`kid`，验签按`kid`精确选钥，历史无`kid`令牌只在同一两钥上有界兼容。部署固定prepare=`old/new`、activate=`new/old`，从最后一个old-active副本停止签发起等待完整配置JWT TTL后才清previous；无数据库或Web协议变化，不提供泄漏后的即时撤销、任意keyring或自动轮换。
- [x] **Refresh主密钥稳定身份与权威退役就绪（M4.296a，隔离PG16验收完成）**：0047为每个refresh family保存域分离的非秘密主密钥身份，并以PostgreSQL `active/next/previous`状态机约束prepare、activate和finalize；新family只允许当前active，旧family只有原始token MAC与数据库摘要同时成功后才补绑，禁止批量猜测legacy归属。带外`adminctl -refresh-key-status`只返回存活previous/unknown family聚合数；任一非零都阻止退役，API/Worker/PUBLIC不能调用该读面，admin不能直接读取keyring、会话或摘要。
- [x] **PostgreSQL权威TOTP验证时刻（M4.286a，静态门禁完成）**：登录、确认启用、停用MFA与恢复码重生成不再使用各API副本的本机时钟，而是在验证码计算前冻结一次`statement_timestamp()`；恢复码证明不查时钟。时刻读取失败、panic或畸形成功值会在任何counter消费/状态写前固定失败，既有数据库counter CAS继续决定唯一赢家。本轮不迁移数据、不把secret送入SQL；真实PG16、多副本漂移竞态、race、镜像与浏览器E2E待后续运行验收。
- [x] **登录证明方式绑定可撤销访问会话（M4.287a，静态门禁完成）**：新access/refresh会话在16槽账本中原子保存建立时使用的密码、TOTP或恢复码证明，本人会话列表可据此定位并沿既有单项撤销终止对应sid。迁移前会话固定显示`unknown`且绝不按登录历史猜配；该信息不是设备身份或风控结论，也不采集IP、UA、XFF或指纹。0042真实迁移/ACL、PG16槽覆盖、镜像与浏览器E2E待容器获准启动后验收。
- [x] **Refresh轮换PostgreSQL权威时刻（M4.288a，隔离运行主路径已验收）**：既有refresh family轮换先锁定sid，再由数据库冻结时刻统一判定family到期、30秒同后继重放、旧令牌复用撤销和新access expiry；JWT签发与Cookie寿命复用同一结果，不再读取API副本时钟。隔离PG16已验证真实轮换、Cookie变化、本人会话与撤销主路径；该里程碑当时保留的首次登录初始access/family时钟已由M4.290a闭合，JWT验证时钟、真实轮换行锁等待和多副本漂移仍留待后续。
- [x] **一键管理员引导与登录会话真实数据库完成边界（M4.289a）**：adminctl改由固定`SECURITY DEFINER`函数完成冲突读写，admin capability不再获得用户表通用读写权；真实PG16还修复并锁定了登录查询SQL、PostgreSQL时间语义比较与JWT整秒精度。隔离环境已通过43个迁移、完整角色矩阵、真实adminctl幂等引导、登录/refresh/会话撤销、设置页浏览器E2E及API/Web镜像；测试栈验收后删除，不代表生产部署。
- [x] **首次登录PostgreSQL权威时刻（M4.290a，隔离PG16运行验收完成）**：普通full与临时改密两类首次access都只把TTL交给Store；Store先取得用户行锁并推进会话/历史代次，再由下一条`statement_timestamp()`冻结整秒权威时刻，原子计算access、full refresh family、会话和历史时间。API在提交后按返回事实签JWT并设置Cookie，不再使用`time.Now()`创建初始凭据。全新隔离库已执行43迁移并以真实API LOGIN角色验证完整提交与持锁后取时；HTTP登录/refresh和浏览器E2E仍待后续，JWT verifier时钟及数据库提交到HTTP响应的完成未知继续保留。
- [x] **命令历史稳定复合游标边界（M4.163a）**：高权限处置记录统一按 `(created_at DESC,id DESC)` 排序，满页成对返回并由 Web 回传 `next_before/next_before_id`；同拍命令不会跨页漏失，第一页后新入队命令也不会令旧尾页发生 offset 漂移。旧 offset 调用继续兼容，但不能与游标混用且仍保留并发漂移；本轮不改命令入队、心跳投递或 ACK，也不声称数据库快照或新增历史复合索引。
- [x] **报告列表稳定复合游标边界（M4.164a）**：持续追加的报告元数据按 `(created_at DESC,id DESC)` 形成不可变全序，满页成对返回 `next_before/next_before_id`，Web 以“加载更多”累积并在刷新或过滤时同时清空双游标。旧 offset 继续兼容但不得与游标混用；Storage/Generator/API 整页拒绝乱序或重复成功值。本轮不改报告生成、调度租约、正文或落库，也不声称跨请求快照或新增复合索引。
- [x] **Servers/Agents 资产列表稳定复合游标边界（M4.165a）**：两条资产列表统一按 `(created_at DESC,id DESC)` 全序，满页成对返回并由 Web 回传 `next_before/next_before_id`；同拍资产与第一页后的新入册前插不再令旧尾页重复或漏项。旧 offset 继续兼容但不得与游标混用；Store/API 整页拒绝乱序或重复成功值。本轮不改入册、心跳、离线扫描、吊销或软删除，也不声称跨请求快照或新增复合索引。
- [x] **Owner永久吊销Agent（M4.299a）**：Agents控制台要求输入完整Agent UUID，并以`lifecycle_version` CAS提交不可恢复墓碑；当前Owner与同组织父Server谱系在同事务重证，真实变化和`agent.revoked`审计原子提交，同actor精确重放可收敛响应丢失。操作只阻断后续接入、心跳和命令，保留Agent UUID、父Server、证书指纹、历史命令、事件及证据；Redis cursor退休仍须独立运行`retirecursorctl`。
- [x] **Agent详情只读闭环（M4.300a）**：单Agent API复用组织、未删除父Server谱系及有界成功值验证，且不返回证书指纹；独立身份档案展示生命周期与父Server，并按`agent_id`分页读取命令历史。Agents和Server详情均可进入档案，Owner吊销继续要求完整UUID与版本CAS；不包含重新注册、升级、卸载、批量动作或清理能力。
- [x] **Sites资产目录与详情（M4.301a）**：viewer可按组织读取活跃站点目录与单站点档案，并从Server筛选进入；Site、父Server与组织谱系必须同时成立，异常历史行整批失败，未知/跨租户/软删父级统一404。API只获站点固定列级SELECT，`labels`与全部写能力保持不可达；Web以Server→Site→Runtime拓扑展示清册事实，不把当前加载窗口冒充组织总量。
- [x] **原始事件安全索引与血缘详情（M4.302a）**：viewer可按Server/Site/类型/时间窗口读取统一事件索引，并以`(created_at,id)`复合游标稳定翻页；详情必须携带分区完整身份`id+at`。API只查询安全屏障View，返回标题、严重度、评分、类型、时间与历史Server/Site血缘；`events`基础表、`data/detail`、message/entities、`trace_key`、`agent_seq`及下载能力均保持不可达，分类证据须在后续独立白名单契约中开放。
- [x] **SSH专项事件证据白名单（M4.303a）**：SSH详情通过独立安全屏障View读取严格联合；成功登录只开放规范来源IP、认证方法和来源端口，爆破聚合只开放阈值钳制计数、窗口、触发样本标记和固定处置建议。当前采集器未持久化username，因此控制台不推断补齐；原始auth.log/message、通用JSON、trace、Agent序号、自动情报查询与封禁动作均保持不可达。
- [x] **进程专项事件证据白名单（M4.304a）**：进程详情通过独立安全屏障View验证七条collector规则的固定映射，只开放进程/父进程身份、PID/PPID/UID、规范可执行路径、采集时state/has_cmdline/删除标志及可选RSS；固定evidence由服务端按已验证rule派生。Cmdline/argv、环境、原始Evidence、recording_v1、通用JSON、trace、Agent序号、文件读取/下载与kill/quarantine入口均保持不可达；控制台明确这是周期快照而非实时进程清单。
- [x] **网络专项事件证据白名单（M4.305a）**：网络详情只接受collector当前五条规则的固定映射，并以严格联合区分外联与监听；外联开放本地/远端规范端点，监听只开放绑定端点，不把`0.0.0.0:0`或`[::]:0`占位符伪装成远端。协议、状态、UID及可选PID/进程/纯文本路径均为30秒轮询命中时元数据，不是实时连接、完整socket清单、NetFlow或PCAP。Packet/payload、计数器、DNS/SNI、cmdline、原始Evidence、通用JSON及情报外发、封禁、断连、kill/quarantine入口保持不可达。
- [x] **录像列表稳定复合游标边界（M4.166a）**：Center 已有录像元数据读取统一按 `(created_at DESC,id DESC)` 全序，满页成对返回并由 Web 以“加载更多”回传 `next_before/next_before_id`；同拍录像与第一页后的新入库前插不再令旧尾页重复或漏项。旧 offset 继续兼容但不得与游标混用；Store/API 整页拒绝乱序或重复成功值。本轮只加固既有只读面，未触碰需确认的 Agent pty/ptrace/eBPF 特权采集或新摄取协议。
- [x] **漏洞 OFFSET 列表稳定总序边界（M4.167a）**：漏洞事实保持活动/严重度/最近命中优先的产品排序，并以 `id DESC` 冻结同状态、同严重度、同时间戳桶；Store/API 对页内 UUID 唯一和完整四元组顺序二次验证，静态集合跨 OFFSET 页不再因未定义同值顺序而重复或漏项。本条不改 Replace/PEL、Web 或响应参数，也不把可变事实的并发分页冒充数据库快照、keyset 或深页性能优化。
- [x] **攻击链 OFFSET 列表稳定总序边界（M4.168a）**：攻击链保持最近活动优先，并以 `id DESC` 冻结相同 `COALESCE(last_at,created_at)` 时间桶；Store/API 对页内 UUID 唯一及完整二元组顺序二次验证，静态集合跨 OFFSET 页不再依赖数据库未定义顺序。本条不改 Create/Append/Merge/Rollup、PEL、Web 或响应参数；并发 Rollup 仍可令记录跨页移动，因此不冒充快照、keyset 或深页性能优化。
- [x] **报告窗口 top-N 稳定选集边界（M4.169a）**：报告专用 Findings/Chains 查询分别按 `(created_at,id)` 与 `(COALESCE(last_at,created_at),id)` 严格倒序；Storage 与 Generator 共同拒绝重复 ID 或乱序成功值，静态同拍事实命中 scan cap 时不再随机换项。本条只加固报告生成前的最小事实窗口，不改变聚合、AI、渲染、落库、API 或 Web；并发新 finding/链 Rollup 仍可改变合法选集，因此不冒充数据库快照或内容完全确定性。
- [x] **心跳待发命令稳定批次顺序（M4.170a）**：先证明不能依赖 `UPDATE ... RETURNING` 行序，并以 `(created_at,id)` 建立历史稳定顺序；M4.171a 已将当前权威键升级为 `enqueue_seq`，旧键只用于迁移回填。Agent 仍按响应顺序执行；并发心跳与未 ACK 重投继续保持至少一次语义，不冒充 exactly-once。
- [x] **命令数据库入队序号边界（M4.171a）**：迁移 `0012` 为历史命令按每 Agent 的旧 `(created_at,id)` 顺序确定回填正数 `enqueue_seq`，新命令由 PostgreSQL sequence 分配；`PendingCommands` 与 Center 成功值复验均以该序号严格升序，不再用时钟精度或随机 UUID 猜测同 IP block/unblock 的先后。序号不出 wire、允许回滚/去重空洞；并发事务只定义数据库分配顺序，并发 heartbeat 与未 ACK 重发仍是至少一次而非 exactly-once。
- [x] **Security Rules 身份唯一与规范排序边界（M4.172a）**：管理页固定 `enabled/severity/score/name COLLATE "C"/id` 全序，Worker PostgreSQL 只按实际执行优先级 `severity/score/id` 排序；Storage 对两类成功值复验严格顺序与规则 ID 唯一。替代 Reader 的混合大小写 UUID 会先冻结为小写再去重，重复身份整批拒绝且不缓存，避免输入顺序或数据库默认 collation 改变 `bestMatch`。
- [x] **Agent 心跳命令/ACK UUID 规范身份去重边界（M4.173a）**：下行命令与待发 ACK 均在形状验证后按小写 UUID 身份去重，大小写别名整批失败，避免同一高权限命令执行两次后又形成 Center 永久拒绝的 ACK 批次。单个合法大写 UUID 仍保留原 wire 拼写；本条不改变并发 heartbeat、重投或 exactly-once 语义。
- [x] **Agent Executor 命令 UUID 纵深边界（M4.174a）**：Executor 自身不再把任意短文本当命令身份；空、短、错 hex/连字符、控制或超长 ID 均在 Firewaller 前固定失败且 ACK 身份为空。合法大小写 UUID 继续原样兼容；M4.173a 仍负责整批别名去重，本条不改变 wire 或并发心跳协议。
- [x] **Center 命令 ACK 终态失败关闭边界（M4.175a）**：PostgreSQL `AckCommand` 在任何 SQL 前只接受标准 UUID、精确 `acked|failed` 与至多256字节的无控制字符 detail；空、pending、delivered 或未知状态不再经默认分支被误记为 acked。未知/跨 Agent/重复终态仍保持安全幂等；本条不改变 heartbeat wire、重投、租约或 exactly-once 语义。
- [x] **Center 命令入队可下发性与 responder 完成边界（M4.176a）**：协作入队在 SQL 前统一冻结 UUID、action、规范 IP、TTL 与无 Unicode 控制字符的4 KiB reason，API 和自动响应不能再写入心跳必拒的毒命令。responder 改用固定合成 reason、验证 Store 返回 UUID，并隔离全部诊断 panic/敏感自由文本；本条不改变 heartbeat wire、租约、fencing 或 exactly-once 语义。
- [x] **PendingCommands 请求与成功批次边界（M4.177a）**：待发读取只接受规范 Agent UUID 与1–32条预算；PostgreSQL 以 CASE/fields_ok 阻止历史超长 reason 进入 Go，Storage/ingest 双验整批字段、身份唯一和 enqueue_seq 顺序。坏行固定失败且不返回前缀，也不被静默跳过或误终结；本条不等于历史毒行处置、heartbeat fencing 或 exactly-once。
- [x] **并发 ACK 终态不复活边界（M4.178a）**：`PendingCommands` 在取得目标行锁后重新要求状态仍为 pending/delivered；旧快照中已选中的命令若被并发 ACK 为 acked/failed，将返回空且终态保持不变，不再被覆盖回 delivered 后重复下发。本条不阻止两个并发心跳重复交付尚未终结的同一命令，也不等于 attempt fencing 或 exactly-once。
- [x] **命令首次交付时间证据边界（M4.179a）**：`delivered_at` 仅在命令首次从未交付状态领取时写入；标准重试或并发重复领取不再用当前时间覆盖首次下发证据。若未来需要最近一次重试时间或次数，必须新增独立事实，不能复用该字段冒充交付租约。
- [x] **Center 命令 ACK Agent 身份纵深边界（M4.180a）**：`AckCommand` 在任何 SQL 前同时冻结规范小写证书 Agent UUID 与 ACK 正文；空、短文本、大写别名、坏 hex/连字符身份固定失败且零数据库调用。命令 ID 继续兼容 wire 的大小写 UUID，合法跨 Agent/未知/重复终态仍保持数据库0行幂等；本条不改变标准 mTLS 路径、投递租约或 exactly-once 语义。
- [x] **Center 命令来源 Finding 同租户绑定（M4.181a）**：`EnqueueCommand` 在同一目标 CTE 中要求非空 `source_finding` 必须属于目标 Agent 的组织；缺失或跨租户来源统一按 not found 失败且不写命令，空来源、同租户自动响应与既有去重语义不变。该纵深不修复历史引用，也不替代 RLS、交付 fencing 或 exactly-once。
- [x] **Center 命令入队当前资产授权状态（M4.182a）**：`EnqueueCommand` 现与待发/ACK 通道一致，拒绝已吊销 Agent、已吊销或软删除父 Server，并统一返回 not found；可恢复的 offline/enrolling/degraded 状态、同租户来源与去重保持不变。该边界不清理历史命令，也不把语句快照冒充并发吊销线性化或 exactly-once。
- [x] **Center 命令来源 Finding 同 Server 绑定（M4.183a）**：非空 `source_finding` 现除同组织外还必须与目标 Agent 的当前 Server 一致；同租户跨 Server 来源统一 not found 且零写入，同 Server、空来源与去重不变。该约束只证明同 Server，不冒充历史原始 Agent 绑定或多来源追溯。
- [x] **Center 命令通道父 Server 同组织 lineage（M4.184a）**：入队、待发与 ACK 三条数据库路径现都要求 Agent 的父 Server 与 Agent 同组织；异常/legacy 绑定不能再写入新命令，也不能领取或终结 owner 直写的历史命令。历史异常行原样保留，本条不冒充复合外键、RLS 或全局资产修复。
- [x] **Center Ingest 授权与心跳父 Server 同组织 lineage（M4.185a）**：已存在但跨组织错绑的 Agent 现统一视为 unauthorized，不能被误判 missing 后进入 heartbeat 自愈；授权、心跳及既有身份 Provision 复用均失败关闭且不刷新外组织 Server。既有 Redis backlog/Worker 映射保持原完成语义，留待独立审计。
- [x] **Center 资产只读 Agent/父 Server 同组织 lineage（M4.186a）**：Agents 列表不再把外组织父 Server hostname 带入响应，Servers 列表/详情也不会把跨组织 Agent 计入后伪装成正常资产；异常绑定在 SQL 物化前遮蔽动态文本并让整个结果固定失败。历史错绑须带外修复，本条不改变 Redis backlog、PEL 或 Worker 映射。
- [x] **Center 离线扫描 Agent/父 Server 同组织 lineage（M4.187a）**：Worker 只熄灭父 Server 同组织的 stale Agent，并在 Server 状态推导前否决任何跨组织 Agent 绑定；异常双方冻结等待带外修复，不能用另一组织的 Agent 维持或熄灭 Server。正常 stale/fresh、事务回滚与幂等计数保持不变。
- [x] **Center Worker 冷缓存 Agent/父 Server 同组织 lineage（M4.188a）**：`ResolveAgent` 现区分真正未入册与已知异常谱系；父 Server 缺失/跨组织会作为普通 Handler 失败保留 PEL且不进 unknown quarantine，修复后 reclaim 可正常 ACK。吊销前已接受 backlog 与单进程成功映射缓存语义保持不变。
- [x] **Center Agent 事件最终写入 lineage（M4.189a）**：带 Agent 身份的 Event 在事务内锁定 Agent/父 Server并证明 org/server 精确一致后才认领幂等键和写事实；热缓存旧映射、跨组织父行、缺失身份及谱系不一致的重放均固定失败并保留 PEL，修复后仍可按原 seq 补偿。
- [x] **Center Finding→Event 最终谱系与补偿权限（M4.190a）**：非零 EventID 的 Finding 只有在源 Event 唯一且 org/server/site 完全一致后才认领幂等键，重放还会复核既有 Finding，错谱系固定失败并保留 PEL。迁移仅开放 Worker 读取 Event 的 id/org/server/site 四列，修复 Event 已提交而 Finding 失败后的正常重放权限，事件正文和序号继续拒绝。
- [x] **Center Event 重放冻结站点事实（M4.191a）**：Event 首写与幂等重放现在都返回数据库实际持久化的可空 site；即使 Finding 失败期间 resolver 发生 S→T、S→空或空→S 变化，补偿仍继承首次 Event 事实并可正常完成。分区下重复 Event ID 与畸形替代 Store 成功值固定失败，不进入派生副作用。
- [x] **Center SiteStore 父 Server/组织 lineage（M4.192a）**：非空清册替换与活跃 roots 读取都在事务中锁定并证明父 Server 属于声明组织，再检查该 Server 的全部活跃 Site；跨组织行整批失败且零更新/软删除，不能靠 org 过滤隐藏。加载失败保留 last-known-good resolver并继续重试，已提交 inventory Event 不回 PEL，历史冻结 site 不因软删除失效。
- [x] **Center Event 首写 Site 谱系与 best-effort 降级（M4.193a）**：首次非空 Site 只有在 Event 事务中锁定并证明当前活跃、同组织且同 Server 后才可冻结；陈旧、缺失或错绑 Site 以固定类别回滚首拍，Processor 仅对该类别清除列值和 JSONB `site_id` 后重试一次，使原始 Event/Finding 以 NULL Site 完成。历史 Event 重放继续返回首次冻结 Site，不按当前清册改写事实。
- [x] **Center Site 失效后的 Resolver dirty/revalidation（M4.194a）**：只有最终 Event 写侧已证明缓存 Site 失效且 NULL 降级成功后，才把对应 Server 标记为待重验；下一事件复用既有有界 SiteStore 加载，成功后发布空表或新 roots并恢复单次写入，失败则保留 last-known-good、保持 dirty继续重试。普通 Store错误、失败补偿和历史 Event重放不会误触发缓存状态变化。
- [x] **Center Event 首写 Site 匹配依据重验（M4.195a）**：resolver 会把路径命中的 `doc_root`、域名命中的规范 domain或显式 Site UUID 类型作为非持久证明带到 Event 首写事务；同一 Site 身份仍活跃但 owner 已改写 root/domain 时，旧缓存也会固定失败并走 NULL降级+dirty重验。历史重放继续返回首次冻结 Site，显式 UUID不受普通 metadata变化影响。
- [x] **Center CMS 漏洞 Site proof 与完整快照降级（M4.196a）**：CMS fact 会携带 resolver 实际命中的非持久 `doc_root` 证明；Store 在关闭旧事实前锁定并重验活跃、同组织/Server且 root 未变的 Site。过期归属只对相应 fact 写入 NULL，漏洞仍重开且完整快照仍关闭缺失旧项；只有事务成功后才把 resolver 标记 dirty，普通数据库故障继续保留 PEL。
- [x] **Center 漏洞 Matcher 成功文本 UTF-8 完整性（M4.197a）**：Package/CMS 共用的成功值边界现对所有动态字段及 aliases 严格验证 UTF-8；任一畸形 match 整批保留旧事实并 ACK 已持久清单，禁止让 PostgreSQL 编码错误永久占住 PEL或由 JSON 静默写入替换字符。普通 Store/数据库错误仍保持回滚与 PEL 重试。
- [x] **Center OSV 摘要 UTF-8 安全截断（M4.198a）**：本地 feed 的超长 summary 现于1024字节预算内回退到完整 rune 边界；合法中文/emoji 不再被裸字节切片制造成坏 Matcher 成功值，能够继续刷新漏洞事实。预算不扩张、不插入替换字符，真正畸形扩展输出仍由 M4.197a 整批失败关闭。
- [x] **Center 漏洞 Matcher 整批成本预算（M4.199a）**：Package/CMS 共用成功值边界现以32 MiB限制全部动态字符串与 aliases，并计入每条固定结构成本；第一遍全批验证通过后才分配结果和深拷贝，坏末项或超限批次不会写入合法前缀。确定性超限保留旧事实并 ACK，普通数据库错误继续留 PEL。
- [x] **Center 漏洞事实 Store 预事务冻结（M4.200a）**：`ReplaceVulnerabilities` 的直接/替代入口现独立限制20,000条、32 MiB总成本与16 KiB编码后 detail，并在完整首遍验证后才冻结事实和深拷贝 aliases。Processor 先用同一无副作用边界把确定性坏事实映射为保留旧快照+ACK；替代 Store错误及普通数据库失败仍回滚留 PEL，过期 Site proof继续逐事实降级而不破坏完整快照。
- [x] **Center 漏洞快照父 Server/组织谱系（M4.201a）**：`ReplaceVulnerabilities` 在事务第一拍锁定并证明父 Server 当前属于声明组织，之后才可检查可选 Site、关闭旧事实或 upsert；跨组织/缺失父行固定回滚并保留 PEL，同组织 revoked/soft-deleted backlog仍可完成。行锁覆盖提交窗口，但不冒充永久复合外键或 RLS。
- [x] **Center 漏洞完整快照稳定身份唯一性（M4.202a）**：共享事实 validator 在完整字段/32 MiB成本首遍后，以有界结构体键拒绝同批重复 `(advisory_id,component,instance_key)`；禁止 ON CONFLICT 的 first/last-wins。Package/CMS重复批保留旧事实并ACK且Store零调用，直接Store在Begin前失败，普通数据库错误继续留PEL。
- [x] **Center 漏洞完整快照覆盖授权来源（M4.203a）**：只有精确内置 `*vuln.Directory` 在同一次 `Match` 中依据已校验 manifest 给出的覆盖声明，才能与 Agent complete共同授权关闭旧事实；fake、包装器或未来适配器即使返回covered=true也只能只增不减，空结果保留旧事实。热刷新不做二次coverage读取，避免拼接两代索引。
- [x] **Center 权威漏洞 feed affected 身份完整性（M4.204a）**：带 manifest 的 Directory 不再静默跳过空或超出既有预算的 public ecosystem/package；任一坏 affected 整次加载/刷新失败且保留最后成功索引，错误不回显情报正文。无 manifest目录继续保持只增不减兼容，不能借其它正常记录取得不完整索引的关闭权。
- [x] **Center 权威漏洞 feed applicability 完整性（M4.205a）**：带 manifest 的 public affected 现只能使用规范 exact version，或在已支持 Debian/RPM 生态中使用严格 `ECOSYSTEM` introduced/关闭事件序列；空声明、未知/不支持 range、畸形事件及坏UTF-8整次加载失败，合法前缀不能掩盖遗漏。无manifest仍只增不减，失败热刷新继续保留最后成功索引。
- [x] **Center 权威漏洞 feed 区间非空与有序性（M4.206a）**：`ECOSYSTEM` range 现在复用 Matcher 的 Debian/RPM comparator证明每段非空；fixed/limit必须严格晚于introduced，last_affected允许相等单点，多段不得倒序、重叠或再次从0开始。坏range即使伴随合法exact也拒绝整次权威刷新，无manifest兼容与最后成功索引不变。
- [x] **Center 权威漏洞 feed 重复 JSON 键边界（M4.207a）**：带manifest的manifest/record现于正式反序列化前递归证明每个对象的解码键唯一；同值、异值和转义同名键不能再以last-key-wins覆盖affected/package/events后取得covered。失败刷新保留最后成功索引，未知标准OSV字段和无manifest只增不减兼容保持不变。
- [x] **Center 权威漏洞 feed 强类型键大小写边界（M4.208a）**：带manifest的已知manifest/record/affected/package/range/event/severity键必须使用与json tag精确一致的规范小写拼写；`Affected`/`Events`等会被`encoding/json`折叠到同一struct字段的别名不能再以last-key-wins取得covered。未知OSV扩展对象和database/ecosystem-specific键仍保持兼容，失败Reload保留最后成功索引。
- [x] **Center 权威漏洞 feed 预解码结构预算（M4.209a）**：权威manifest/record现在以一次token扫描同时完成重复键、规范键、64层深度和统一动态成本证明；容器、成员、数组元素、标量及解码字符串均计费，单文件限32 MiB、record目录累计限512 MiB，并在`json.Unmarshal`前失败。超深、密集空对象或坏末项不能再先放大切片/map；失败Reload仍保留最后成功索引，无manifest只增不减兼容不变。
- [x] **Center 漏洞 Directory Matcher 运行期工作预算（M4.210a）**：索引加载时冻结每个包candidate的versions/ranges/events/aliases/severity/map最坏工作权重，Match在分配结果前以64 MiB工作单位预算证明整份快照；同名不同版本会重复计入fanout，内置输出另限20,000条。任一超限整批返回`nil,false`，不留下additive前缀或covered关闭权，Processor保留旧事实并ACK。
- [x] **Center 权威漏洞 feed Advisory 身份唯一性（M4.211a）**：带manifest目录现于新索引发布前证明规范化record ID全目录唯一；同文件、跨文件、内容冲突或边缘空白别名重复均整次失败，禁止Matcher依文件顺序first-wins，失败Reload保留last-known-good。无manifest只增不减兼容及单record多affected联集不变。
- [x] **Center 权威漏洞 feed Matcher 扩展语义键身份唯一性（M4.212a）**：带manifest的record现在按Matcher实际消费位置证明`severity/priority/urgency/fixed_version`大小写等价身份在每个扩展map内唯一，不能再让`severity/Severity`等双键依Go map遍历随机决定严重度、排序或修复版本。单legacy拼写、未知扩展键、跨map既有优先级和无manifest additive兼容保持不变，失败Reload继续保留last-known-good。
- [x] **Center 漏洞 Matcher 跨 range 安全修复版本（M4.213a）**：FixedVersion现在只能取自实际覆盖当前版本的range；多个候选按生态比较器取最晚并冻结等价原文，输出前还须证明候选不在任何exact或range影响联集中。重叠、相接、开放或inclusive端点无法证明安全时保守留空，affected命中、coverage和ACK/PEL语义不变，新增复验工作同步纳入既有64 MiB预授权。
- [x] **Center 漏洞 Matcher 同 record/package affected 联集聚合（M4.214a）**：同一record内描述同一package的多条affected现在共同决定唯一事实，不再由数组第一项决定severity或FixedVersion。只从实际命中项取最高affected级severity和修复候选，候选还须退出所有兄弟affected的exact/range联集；未知比较器候选冲突时保守留空，coverage、ACK/PEL与既有工作预授权保持不变。
- [x] **Center 漏洞 Matcher severity 数组确定性（M4.215a）**：record与affected的severity数组现在完整扫描所有现有支持的numeric/CVSS v3分数并取最高规范等级，`[low,critical]`反序不再改变持久事实。扩展map与affected/record的既有优先级、coverage、FixedVersion和ACK/PEL不变，扫描成本继续由M4.210a既有工作预授权覆盖。
- [x] **Center 漏洞 Matcher aliases 稳定选择（M4.216a）**：超过32项的aliases不再先取输入前缀再排序，而是全量扫描并以固定32项内存保留字节序最小的唯一合法值；正反输入得到相同Aliases/CVE。既有Trim、256字节、大小写敏感去重及record-ID-CVE优先级不变，新增比较成本已同步收紧M4.210a预授权。
- [x] **Center 漏洞 Matcher 同包多安装版本聚合（M4.217a）**：同一advisory/component/instance的多个受影响安装版本现聚合为现有schema的一条稳定事实；severity取最高，代表版本按生态比较器稳定选择，FixedVersion必须晚于全部受影响安装版本且无法证明时留空。无manifest重复record兼容及64 MiB全有或全无工作预算不变。
- [x] **Center 权威漏洞 feed public package 身份安全边界（M4.218a）**：manifest完整生态与public affected生态/包名现在都必须是既有字节预算内的有效UTF-8安全文本；`open\u0000ssl`等合法JSON控制字符不能再借正常生态取得`covered=true`后错误关闭真实`openssl`旧事实。权威坏刷新整次失败并保留last-good，additive目录仍只跳过坏项且无关闭权。
- [x] **Center 权威漏洞 feed public package 不可见字符边界（M4.219a）**：public package name现在逐rune拒绝全部Unicode空白、控制、格式与零宽字符；`open<TAB>ssl`、NBSP、U+200B或双向控制符不能再进入正常生态索引后取得空匹配关闭权。ecosystem内部合法空格、可见标点/Unicode包名及additive只增不减语义保持不变，坏Reload继续保留last-good。
- [x] **Center 权威漏洞 feed 版本身份不可见字符边界（M4.220a）**：权威public exact/range边界与私有CMS exact版本现在逐rune拒绝Unicode空白、控制、格式与零宽字符；不可见版本不能再借完整生态取得`covered=true`后以空匹配关闭旧事实。Debian/RPM/CMS可见版本标点、public additive只增不减及失败Reload last-good语义保持不变。
- [x] **Center Agent 完整漏洞快照身份不可见字符边界（M4.221a）**：系统package name/version与CMS version现在于Matcher前复用feed侧可见身份契约；TAB、NBSP、零宽和双向字符不能再借正常生态coverage形成空匹配关闭旧事实。坏快照ACK已持久原始Event但零Matcher/漏洞Store，可见版本与边缘裁剪兼容保持不变。
- [x] **Center 权威漏洞 feed ecosystem 不可见字符边界（M4.222a）**：manifest完整生态与public affected生态现在共享“仅普通ASCII空格或其它可见非空白rune”的身份契约；不可见生态别名不能再藏掉旧漏洞记录后借正常生态coverage错误关闭。带manifest整次失败并保留last-good，无manifest继续只增不减；`Rocky Linux:9`等可见生态保持兼容。
- [x] **Center Directory record 安全输出契约（M4.223a）**：必填Advisory ID在加载期满足Processor安全文本边界，坏值令权威/增量目录固定失败并保留last-good；坏Summary清空、坏Alias逐项过滤，稳定top-32不变。primary CVE另限制128字节，超长ID会继续寻找短安全Alias；有效applicability不再因可选展示元数据被Processor整批拒绝。
- [x] **Center additive range 修复版本成功值边界（M4.224a）**：无manifest兼容feed的坏`range.fixed`不再毒化整批Matcher成功值；超512字节、边缘空白或NUL/CR/LF候选只会清空可选`FixedVersion`，正向漏洞事实继续落库且`covered=false`。权威feed整次版本校验、range applicability及M4.210a运行预算保持不变。
- [x] **Center CMS 实例根不可见字符边界（M4.225a）**：完整CMS快照的`InstanceKey/SiteRoot`现在除绝对clean路径与1024字节预算外，还只接受普通ASCII空格或其它可见非空白字符；不可见root不能再伪造实例后借正常coverage关闭旧事实。坏后项整批ACK并保留旧事实，Matcher/漏洞Store零调用。
- [x] **Center 系统包 ecosystem 可见身份边界（M4.226a）**：完整系统包快照的`ecosystem`现在复用权威feed的可见身份契约；内部TAB、NBSP、零宽或双向格式字符及超128字节值在Matcher前固定失败。原始Event仍持久化并ACK，旧漏洞事实保留，Matcher/漏洞Store零调用，后继健康快照可正常刷新。
- [x] **Agent DPKG 已安装段完整性边界（M4.227a）**：`Status: install ok installed`段若无法形成非空源码包名与版本，或显式`Source`为空、括号不闭合/空版本/带尾随文本，不再被静默遗漏后仍上报`complete=true`。健康包继续作为正向事实上送，但整份清册降为不完整，Center不得据此关闭缺失包旧漏洞；非installed段及合法未知字段/continuation保持兼容。
- [x] **Agent DPKG Status 三词语义边界（M4.228a）**：Status现按“期望动作/错误标志/当前状态”三个有界枚举解析，只有第三词决定是否实际已安装；`hold/deinstall/purge ... installed`不再从完整清册消失。缺失、词数错误、未知枚举或重复Status会保留健康包但撤销`complete`，合法非installed状态和Description/未知字段continuation保持兼容。
- [x] **Agent DPKG 重复身份字段边界（M4.229a）**：当前installed段内重复`Package`、`Version`或`Source`不再last-wins，即使两值相同也会跳过歧义段、保留健康正向事实并撤销整批`complete`；合法非installed段继续兼容忽略，缩进continuation中的同名字样不计字段重复，修复后可重新发出完整快照。
- [x] **Agent DPKG 字段名大小写边界（M4.230a）**：按Debian control语义对`Package/Status/Version/Source`做仅ASCII的大小写无关规范化，小写`source:`不再被当未知字段后错误回退二进制身份；跨大小写别名重复继续失败关闭，已知字段冒号前空白只撤销完整性而不被trim修复，字段值保持大小写敏感。
- [x] **Agent DPKG 物理行结构边界（M4.231a）**：非空、非continuation物理行缺冒号及status内注释不再被静默忽略；段首continuation或紧跟`Package/Status/Version/Source` simple字段的伪continuation会保留健康事实但撤销`complete`。`Description/Conffiles/未知字段`后的合法多行、CRLF、多分隔行与EOF继续兼容。
- [x] **Agent DPKG 字段名语法与 unknown-only 段边界（M4.232a）**：所有带冒号字段名现在必须符合Debian printable US-ASCII语法且不得以`#/-`开头；空名、空白/控制、非ASCII与Unicode伪Source都会撤销完整性。非空但只含合法未知字段的stanza也不再被当空段吞掉，合法扩展字段在正常包段内继续兼容。
- [x] **Debian/Ubuntu 包名语法与关闭权三层边界（M4.233a）**：Agent DPKG最终Package/显式Source、Center完整快照与权威feed现在共享Debian包名语法（2–256字节、首位小写字母/数字、全串仅`a-z0-9+.-`）。坏installed段保留健康事实但撤销`complete`；坏快照在Matcher前ACK保旧；带manifest坏feed整次失败并保留last-good，无manifest仅跳过且无关闭权。RPM/CMS与Debian Version语法保持原范围。
- [x] **Debian/Ubuntu Version语法与关闭权三层边界（M4.239a）**：Agent DPKG最终Version/Source括号版本、Center完整快照与本地feed共享最多512字节的`[epoch:]upstream[-revision]`语法；坏installed段保留健康事实但撤销`complete`，坏快照在Matcher前ACK保旧，权威feed保留last-good，additive只跳过可见语法坏项且继续无关闭权。RPM/CMS/未知生态与M4.224a坏可选fixed保正向事实语义不变。
- [x] **RPM EVR语法与关闭权三层边界（M4.240a）**：Agent固定RPM查询的binary及最终Source/fallback EVR、Center完整快照与受支持RPM生态feed共享最多512字节的`[epoch:]version[-release]`语法；version/release仅接受ASCII字母数字与`._+~^`且须含字母数字。坏RPM行保留健康事实但撤销`complete`，坏快照在Matcher前ACK保旧，权威feed保留last-good，additive只跳过可见语法坏项且继续无关闭权；M4.224a坏可选fixed仍保留正向事实。
- [x] **RPM包名语法与关闭权三层边界（M4.241a）**：Agent固定RPM查询的binary及最终Source/fallback包名、Center完整快照与受支持RPM生态feed共享1–256字节RPM包名语法：首位仅ASCII字母数字/`_`/`%`，后续仅ASCII字母数字与`.-_+%{}`，并拒绝`..`。坏RPM行保留健康事实但撤销`complete`，坏快照在Matcher前ACK保旧，权威feed保留last-good，additive只跳过坏项且继续无关闭权；`%{}`只作字面兼容，不展开宏。
- [x] **Debian/RPM exact版本语义等价与关闭权边界（M4.242a）**：`affected.versions`在Debian/Ubuntu与RPM家族分别使用现有发行版比较器判等，省略零epoch、数字前导零或RPM分隔符差异不再造成权威空匹配；同一语义也用于FixedVersion对完整applicability联集的安全复验。CMS/未知生态继续字节精确，私有RPM仍只支持exact且不开放range，installed/feed/落库字符串均不改写；新增比较成本已纳入M4.210a事前预算。
- [x] **PostgreSQL bootstrap ON CONFLICT最小列权限（M4.243a）**：0016迁移仅向ingest/admin capability授予`organizations.id`列级读取，以满足标准组织bootstrap的`ON CONFLICT (id) DO NOTHING`；组织name/plan/settings等正文、table级SELECT和其它职责权限继续拒绝。Compose健康检查同步绑定配置数据库，避免默认同名库FATAL噪声；真实A/B LOGIN角色矩阵、旧卷接管、16条迁移及本地运行时探针均已通过。
- [x] **Agent 单文件一键安装与注册材料收口（M4.244a）**：Center 端一条 PowerShell 命令生成Linux amd64/arm64自解压`.run`，自动冻结实际连接SAN、播种一次性token哈希并交叉编译；目标机一条`sudo bash`完成SHA-256校验、首次systemd安装、mTLS注册、明文token原子清除和重启验证。0017只补ingest对`api_tokens`冲突目标/原子消费所需列读权；不覆盖已有安装、不把token放入URL/argv/log，也不冒充SSH编排、软件仓库或自动升级。
- [x] **FIM 文件完整性监控（M1.3）**：可移植基线引擎（`WalkDir`+SHA-256+stat）+ bbolt 持久基线（重启保留）；周期 rehash diff 增/改/删；unix 属主/inode 提取（`//go:build` 分平台）；新增/篡改 PHP 家族即高危评分（供中心 AI 优先扫描）；冷启动只发一条基线汇总不刷屏（含 scanner/baseline 单测）
- [x] **Web 日志采集（M1.5）**：尾随 nginx/apache combined 日志（复用 tailer，抗 logrotate）；URL 双重解码对抗编码绕过；scan/sqli/xss/upload/lfi/rce 特征打标（高危优先取最严重）；仅上送安全相关子集（正常流量不刷管线，留证交磁盘）（含 parser/signature/集成单测）
- [x] **Center 管理 API 层（M1.6 收尾）**：自研**内嵌正向迁移器**（pgx + advisory lock，**非 golang-migrate**）+ argon2id 口令 / JWT(HS256) / RBAC 认证鉴权 + 资产只读 REST（`GET /servers`、`/servers/{id}`、`/agents`）+ **心跳端到端接线**（agent `heartbeatLoop` 定时 POST `/api/v1/heartbeat` → center `UpdateHeartbeat` 落库，遇 `ErrNotFound` 按证书指纹自愈补建）+ **离线扫描回收**（worker 后台循环 `SweepOffline`：判活时间取 `COALESCE(last_heartbeat, enrolled_at, created_at)`，超 `OFFLINE_AFTER`（默认 90s=3 拍）未心跳的 agent 单事务置 offline，其随之无在线 agent 的服务器一并熄灭；心跳回来自动复活）+ `adminctl` 引导首个管理员。JWT_SECRET 未设 = 开发直通模式（资源 API 开放、无登录），设置即启用登录与鉴权保护（含 migrate/auth/storage/api/liveness 单测，Docker vet/build/test 全绿）
- [x] **Worker 后台维护边界（M4.40a）**：离线状态与威胁信誉过期清扫的 Store 调用均在各自循环内恢复 panic；普通 error、panic 和不可能的负计数统一视为本拍失败，只写固定类别且下一拍重试。失败不会终止整个 Worker、不会回显数据库/扩展正文，也不会把负数伪装成成功统计；context 取消仍使循环正常退出。
- [x] **定时报告生成边界（M4.41a）**：可选报告调度器把 Generator/ReportStore 视为不可信派生输出边界；生成 panic/error 只令当前周期失败、记录固定类别并在下一周期重试，父 context 取消正常退出。成功日志也不采信 Store 回读的 ID/格式字段，只记录调度器自有时间窗，避免扩展元数据注入运维日志。
- [x] **漏洞情报热刷新边界（M4.42a）**：本地 OSV 目录刷新 panic/error 只令当前周期失败，固定日志不回显路径、文件系统或解析正文，继续使用最后一份原子发布的成功索引并在下一周期重试。成功统计须非负且满足完整生态≤生态≤affected 的结构关系，否则整拍拒绝，防止异常扩展数据污染运维观测。
- [x] **告警去重/抑制（M1.7/M4.17a–M4.23a/M4.33a）**：`internal/alerting/dedup.Suppressor` 在各投递通道前按固定长度 SHA-256 身份（通道 + agent + 攻击类型 + 事件/站点 + 主文件 + 全部有序实体）做滑动窗口去重：同攻击重复折叠，不同源 IP/用户/进程及新启用通道互不误抑制；窗口滚动后附带 `(+N similar suppressed)` 汇总。仅作用于投递侧，事件/finding 照常落库关联。跟踪表 8192 硬上限：先回收过期键，满载且全活跃时对新键 **fail-open 放行但不入表**，不以静默吞告警换内存安全。各通道并行但仍受当前批次生命周期约束；单个 sender panic 会被 route 边界恢复并回滚自己的票据，既不杀死 Worker、也不阻断健康通道。M4.33a 起 sender error 同样只写固定类别、绝不回显正文并回滚票据；租户策略读取 panic/error 回退环境策略，无效 severity 先有界清洗且不回显。Telegram/Webhook 内置客户端均有 10 秒总超时并绑定 context；含 bot token URL 的请求构造错误也只返回合成文本，绝不把凭据带入日志。告警格式化对风险、类型、文件、Agent、摘要和处置建议分别设 UTF-8 字节预算，最坏 Markdown 双倍转义后仍不超过 Telegram 4096 字节安全线。
- [x] **攻击链重建（M3.1a/M4.34a，提前落地；内部代号 M2）**：`internal/analysis/chain` **纯内存确定性**滑动窗口关联器把相关 finding 按「主机隔离 + 共享实体（`trace_key`/`src_ip` + `file`/`session`/`user`/`url` 令牌倒排）+ 事件时间窗口（默认 30min，`CHAIN_WINDOW` 可调）」缝成攻击链；新信号桥接多条链时按 **union-find** 合并、成员按事件时间重排重编 seq；汇总 `totalScore`（峰值 + 杀伤链广度加成、封顶 100 单调不减）与 ATT&CK `stage`（14 阶段只进不退）。存储 `MergeChains` **单事务**「先迁事件后删空壳链（规避 CASCADE）→ 按 `occurred_at` 重排 → 删除 → 点算」复用 0001 基线表（**无新增迁移**）。worker 在 finding **入库后**尽力而为地缝链（持 `chainMu` 串行化）；M4.34a 起 Create/Append/Merge/Rollup Store panic/error 都由局部边界恢复并只写固定类别，Append/Merge 失败仍继续刷新 Rollup，最外层兜底恢复确保不重投已完成事件且正常解锁。只读 `GET /api/v1/chains`、`/chains/{id}`（含时间线）。
- [x] **站点归属辅助边界（M3.7b/M4.36a）**：Worker 以 SiteStore 清册把 event/finding 文件路径映射到 `site_id`；归属是业务事实之外的 best-effort 元数据。M4.36a 起 `ListSiteRoots` / `UpsertCensus` panic/error 都在局部边界恢复并只写固定类别：加载失败时留空归属且后续事件继续重试，清册写入失败不重投已经持久化的 inventory 事件，任何底层正文均不进入日志。
- [x] **租户增量规则读取边界（M4.3a/M4.37a/M4.38a）**：Center event-v1 规则只能新增 finding 或抬升既有结论，按租户 TTL 缓存并以 singleflight 折叠并发加载。M4.37a 起 `SecurityRuleReader` panic/error 在唯一装载边界恢复并只写固定类别；失败不写缓存、回退 Agent/AI 内置检测，已落库事件不重投，底层数据库或扩展正文不进入日志。M4.38a 再把成功批次限制为最多 1024 条，Worker 逐条二次校验 event-v1/启用状态/UUID/字段集合预算并深拷贝所有可变集合；任一畸形或超量整批失败且不缓存，避免排序/逐事件匹配放大、返回顺序依赖和 Reader 后改写缓存。
- [x] **WebShell 规则引擎（M2.1）**：`agent/internal/detect/webshell` **纯标准库 + 零依赖 + 确定性 + 并发安全**的内容级 PHP webshell 静态分析器——读文件字节 → 0–100 恶意分 + 命中规则。**20 条**签名目录(source→sink 组合含**变量名精确 taint** 跟踪、危险函数、已知 kit 特征、结构混淆;RE2 线性时间无回溯);**多层去混淆**(base64/zlib/gzip/raw-deflate/rot13/urldecode,`≤3` 层可配,每层重扫,解压 8MiB 上限防炸弹)+ **混淆启发**(Shannon 熵 + 长 base64/hex + 低可打印率 + `chr()`/拼接密度,归一 [0,40]);打分「最强信号定基线 + 递减叠加 + 解码层 +15 隐藏码加成」。**与 FIM 组合**:敏感 PHP 增改 → 引擎研判同文件内容 → 发 `EventWebshell`(`attack_type=php_webshell`),与 FIM 事件**共享 `file` 实体/`TraceKey`** 被攻击链缝合、映射 ATT&CK **persistence**;有界读(默认 2MiB)、严格 best-effort 不拖慢完整性路径。（含 webshell 规则/去混淆 20 函数 + FIM 胶水 6 例单测,Docker vet/build/test agent 模块全绿）
- [x] **进程安全采集器（M2.2）**：`agent/internal/collector/process` **纯标准库 + 零依赖 + 可移植**的 procfs 进程威胁采集器——定时快照全进程 → 逐进程跑 **7 条规则目录** → 差分去重后每威胁发一条 `process` 事件。规则:**反弹 shell**(`bash -i`/`/dev/tcp`/`nc -e`/python-pty/socat exec,95)、**挖矿木马**(xmrig/kinsing/kdevtmpfsi 名单 + `--donate-level`/`stratum+tcp://`/矿池端口特征,92)、**Web 服务派生 shell**(父进程 php-fpm/nginx/apache 派生 sh/python/nc = webshell RCE 落点,85)、**内核线程伪装**(有 exe 却顶 `[kworker]`/kdevtmpfsi 名,80)、**下载即执行**(`curl|sh`/`wget|bash`,72)、**临时目录执行**(/tmp、/dev/shm、隐藏目录跑二进制,70)、**已删除二进制**(exe 指向 `(deleted)` 镜像 = 无文件落地内存马,68)。procfs 纯解析(stat/status/cmdline/exe,comm 含空格括号安全解析),**非 Linux 自动退化为空**(`os.ReadDir` 失败→空快照,无构建标签、全平台编译);weight→severity 单调映射;快照差分去重(`pid|comm|ruleID`,进程退出即回收键、pid 复用重新告警);`exe` 作 `TraceKey`+`file` 实体供攻击链缝合。与 M2.1 webshell + SSH 天然组合成「Web 入口→落地→执行」链。（含 rules/procfs/编排 4+10+4 例单测,Docker vet/build/test agent 模块全绿）
- [x] **网络监控采集器（M2.3）**：`agent/internal/collector/network` **纯标准库 + 零依赖 + 可移植**——定时快照 `/proc/net/{tcp,tcp6,udp,udp6}` → 按 socket inode 归属属主进程 → 逐连接跑 **5 条规则**(C2 端口/矿池端口/shell 持出站/Web 服务异常外连/shell 工具监听)→ 差分去重后每威胁发一条 `network` 事件。远端 IP 作 `ip` 实体、`exe` 作 `file`+`TraceKey`,把「Web 入口→落地→外连 C2」缝成整链;5 类 `attack_type` 中心已有 ATT&CK 映射,零改动。非 Linux 退化为空。（含 rules/编排/netfs 15+12+4 例 + config 2 例单测,Docker 全绿）
- [x] **安全基线/配置核查采集器（M2.4）**：`agent/internal/collector/vulnscan` **纯标准库 + 只读 + 可移植**——定时核查 SSH(`sshd_config` 8 条)/Redis·MySQL(`ds*` R1–R4+M1–M3)/敏感文件权限(`perm*` 6 条)→ 每弱点发一条 `vuln` 事件。刻意为**配置基线核查**而非 CVE 扫描器(无外部漏洞库/网络/特权)。Redis 无密码 + 暴露即报 critical;加固配置/正常权限不误报;非 Linux/缺文件退化为空。事件 `type=vuln` 中心枚举与白名单已含,零改动。（含编排 12 + 三 checker positive/negative/退化 + config 2 例单测,Docker 全绿）
- [x] **主机包 + CMS CVE 离线闭环（M3.40a/M3.41a/M4.6a/M4.7a/M4.8a）**：Agent `pkginventory` 只读 dpkg/RPM 源包事实，WordPress/EyouCMS 专项采集器复用同次站点发现上送核心版本；WordPress 按官方 8 KiB 文件头采集常规/must-use 插件及主题版本，EyouCMS 按官方 `weapp/<Code>/config.php` 契约词法提取字面量 code/version。Center 只读本地 OSV 格式目录，生产代码无漏洞服务网络客户端。系统包使用 Debian/RPM 版本比较；CMS 因 OSV 无官方 ecosystem，采用受限私有 ecosystem 且只接受 `affected.versions` 精确命中。`manifest.json` 完整生态声明 + Agent 完整快照构成关闭旧事实的双重门槛；迁移 0010 用 `instance_key` 区分同机多站点并解析既有 `site_id`。CMS 扩展事件只含规范包名/版本/kind/站点根，不外发展示名、正文、数据库或凭据。
- [x] **漏洞快照/Matcher 运行时边界（M4.39a）**：软件包/CMS 清单解析错误只记录固定类别，不回显 Agent 数据或自定义 JSON error；可注入 Matcher panic 在原始清单事件落库后局部恢复。成功匹配最多 20,000 条，逐条限制 advisory/CVE/组件/版本/摘要/aliases/kind/instance/site_root，并绑定到本次已验证快照中的完整组件身份、深拷贝 aliases。任何 panic、越界或外来组件均不调用事实 Store，保留旧漏洞事实且 ACK 清单事件；禁止截断后以 `complete=true` 误关活动漏洞。
- [x] **主机持久化/后门基线采集器（M2.5）**：`agent/internal/collector/persist` **纯标准库 + 只读 + 可移植**——定时巡检攻击者常用驻留点 → 每机制发一条 `integrity` 事件。四类检测:**账户**(`acct*`——UID0 后门/空密码账户,凭据脱敏绝不回显哈希)、**加载器 hook**(`pre*`——`etc/ld.so.preload`/`LD_PRELOAD`)、**计划任务**(`job*`——cron/systemd 下载即执行·反弹 shell)、**启动脚本**(`start*`——rc.local/profile.d)。共享 `suspiciousCommand` 保守词法启发式压误报。**永不写/执行、有界读**(1<<20)。事件 `type=integrity`(**零迁移零存储改动**),精确 `attack_type` 经中心 `tacticLookup` 7 键映射 ATT&CK **persistence** 推进链;非 Linux/缺文件退化为空。（含编排 + accounts/preload/jobs/startup 5+5+6+5 + config 2 例 + center chainglue 持久化映射单测,Docker agent+center 两模块全绿）
- [x] **自动封禁闭环 / center→agent 命令通道（M2.6/M3.38a/M4.35a/M4.43a）**：把「中心研判高危 finding」到「agent 落地 DROP 并回执」缝成一条**可审计、可回滚、幂等**的闭环。中心 `responder`(`WithResponder`,默认关,`AUTOBLOCK_ENABLED=1` opt-in)在 finding 携带有效 `ip` 实体且严重度 ≥ `AUTOBLOCK_MIN_SEVERITY`(默认 `high`)时入队 `block_ip` 指令；API 入队同时校验调用者 org 与目标 agent 归属。指令搭 mTLS 心跳下发，投递与 ACK 均以已验签证书 CN 绑定 agent，SQL 复核命令 org 与 agent 真实 org 一致。M4.35a 加固中心入队边界；M4.43a 再加固 Agent 心跳/执行边界：transport 与 firewall panic/error 均合成，待交 ACK 保留重试，每拍最多 32 条且 UUID/字段/TTL 有界，单命令 panic 不阻断同批后继，任何失败正文不进入日志或 ACK。默认关闭及白名单、保留 IP、幂等 DROP、审计、TTL 解封纪律不变。
- [x] **AI 安全报告 + 隔离 PDF 导出（M3.3a/M4.234a）**：`center/internal/analysis/report` 把窗口内 findings/攻击链聚合成结构化安全报告——**确定性内核**(`Aggregate` 纯函数出 severity/类型直方图、最受影响服务器、Top 攻击来源 IP、攻击链阶段分布/TopChains、关键事件时间线,时间外注入、字节级稳定;`Render` 纯函数双引擎:HTML 走 `html/template` 上下文感知防 XSS、Markdown 走 `text/template`,`zh/en` 仅切文案数据同源、渲染前先排序绝不 `range` map)+ **AI 叙述**(`Narrate` 生成执行摘要/关键风险/处置建议;`provider==nil` 或调用/解析出错即优雅降级为规则化叙述 `Source="deterministic"`,**永不 panic/报错**,AI 关闭时报告照常出)。`Generator` 编排窗口读→聚合→叙述→渲染→落库→回读，复用 0001 基线 `reports` 表。REST/Worker 双路生成与详情/raw 保持不变；HTML 报告另可由 viewer 鉴权的 `GET /reports/{id}/pdf` 经 Unix socket 交给 `network_mode:none`、非 root、只读根、无业务 secret 的 Chromium sidecar。API/前端完整缓冲并验证 16 MiB、PDF magic/EOF/MIME 后才下载，Markdown 明确不转换；不持久化 PDF、不使用 `storage_ref`。
- [x] **WordPress 专项检测采集器（M3.4a/M4.5a/M4.6a/M4.7a）**：`agent/internal/collector/wordpress` **纯标准库 + 只读 + 可移植**——在 FIM web 根下有界发现 WordPress 安装，既跑结构语义 checker，也用本地受信任版本清单精确核验核心文件；同次发现上送核心及插件/主题版本快照，由 Center 按受限私有 ecosystem 做本地 OSV 格式精确匹配并形成逐站漏洞事实。M4.7a 严格按 WordPress 官方边界仅读候选元数据文件前 8 KiB，常规插件、顶层 must-use 插件和主题分别有目录/文件/总组件硬界，拒绝符号链接与路径替换，事件只携 slug/版本/kind/站点根，不携展示名或正文。Agent **不访问公网**；核心 checksum 仍明确排除 `wp-config.php` 和 `wp-content`。DB 级管理员/`active_plugins` 已由默认关闭的 M4.235a 独立只读采集器补齐；文件采集器自身仍不接触凭据。drop-in 无统一包版本语义，不伪装成 CVE 组件，相对迁移的 `WP_CONTENT_DIR` 仍属后续。（见 `docs/05-core-checksum-manifests.md`、`docs/06-cms-vulnerability-feed.md`、`docs/07-cms-db-audit.md`）
- [x] **EyouCMS 专项检测采集器（M3.5a/M4.5a/M4.6a/M4.8a）**：`agent/internal/collector/eyoucms` **纯标准库 + 只读 + 可移植**——在 FIM web 根下有界发现 EyouCMS 安装，原有 ThinkPHP 结构语义检测之外，使用本地受信任版本清单精确核验 `core/`，并上送逐站 core/weapp metadata-only 版本快照。M4.8a 只读取官方 `weapp/<Code>/config.php`，用非正则有界 lexer 接受完整 `return array(...);` 顶层字面量 code/version，拒绝动态表达式、歧义、符号链接和路径替换；Center 以独立私有 ecosystem/source 精确匹配。Agent **不访问公网**；核心 scope 不能触及 `application/database.php`、`data`、`uploads`，扩展事件也不携展示名、描述、正文或其它配置字段。DB 级 `ey_admin` 已由默认关闭的 M4.235a 独立只读采集器补齐；文件采集器自身仍不接触凭据。`application/plugins`/`data/weapp` 继续不伪装成 CVE 包。（见 `docs/05-core-checksum-manifests.md`、`docs/06-cms-vulnerability-feed.md`、`docs/07-cms-db-audit.md`）
- [x] **蜜罐诱饵文件采集器（M3.6a）**：`agent/internal/collector/honeypot` **纯标准库 + 确定性 + 可移植**——在专用蜜罐目录布放"诱饵"(`.env` 凭据/`wp-config` 备份/`config.php`/SQL 导出),对它们的**任何访问按定义即可疑**,是一条**主动式高置信 tripwire**(与被动巡检互补)。**读盘纪律比其余采集器更严——只 `stat(2)`、绝不读诱饵内容**:既不把假凭据读进内存,也避免采集器自读推进 atime 造成幽灵 read 误报;篡改靠**不可伪造的 `ctime`** 兜底(原地改内容再回抹 mtime 仍被抓)。owner 契约(`honeypot.go`,发现/指纹/编排)+ 三不相交前缀 checker——`wat*` 纯函数差分(诱饵改=`hp_decoy_modified`/critical/`write`,**write 压制 read**;删=`hp_decoy_deleted`/critical/`delete`;冒出新文件=`hp_dir_intruder`/high/`new`;**仅 `watch_reads` 开启**时 atime 前进=`hp_decoy_read`/high/`read`)、`bas*` JSON 原子写基线(缺失/空/损坏优雅退空基线、绝不卡启动)、`dep*` **唯一写路径**布放(`deploy=true` 时 `O_EXCL` 幂等布放、`hpWithin` **绝不越界**、凭据全为 `.invalid` 非功能占位、正文不含 honeypot/decoy 字样以保可信,默认 **false** 严格只读)。事件 `type=honeypot`(中心枚举/白名单**已含** + 专表 `honeypot_files`/`honeypot_hits`,**零迁移**),`attack_type` 经中心新增 5 键 `tacticLookup`→ `read`=credential_access·`write`/`delete`=defense_evasion·`new`=persistence·兜底=discovery **推进 kill chain**;冷启动只发一条 `Info` 汇总不刷屏;`entities.file=目标` + `TraceKey=honeypot:<目标>` 与 FIM/webshell 同路径缝链。build-tag 隔离平台元数据(Windows 可编译/Linux 取真值),非 Linux 退化为空。（含 watch 差分 8 例 + baseline 往返/损坏/清理 + deploy 幂等/越界 + owner 冷启→篡改→入侵集成 + config 2 例 + center chainglue 蜜罐映射/推进单测,Docker vet/build/test agent+center 两模块全绿）
- [x] **多站点隔离基线核查采集器（M3.7a）**：`agent/internal/collector/siteguard` **纯标准库 + 只读 + 可移植**——宝塔一机常并存几十站点,若**共享 docroot/互相嵌套/目录 world-writable/共用系统用户/符号链接互穿**则任一站点被拿下即可横向读写其余租户。解析 nginx/apache vhost + 发现根目录 → 产出站点清册(`Info` `site_inventory` 汇总不刷屏)+ **6 项隔离审计**,每处发一条 `vuln` 事件:跨站共享 docroot(high)、嵌套 docroot(high)、world-writable docroot(high,`perm&0o002` 且非 sticky)、docroot root 属主(medium)、无用户隔离(medium)、跨站符号链接(high,有界 `WalkDir` 抓软链穿透)。owner 契约(`siteguard.go`,发现/编排)+ 三不相交前缀 checker——`vhp*` 纯字符串 vhost 解析(nginx server 级 `root`/`location` 忽略/`fastcgi_pass`、apache `DocumentRoot`/`SetHandler`)、`dis*` 发现合并(vhost→回退根→`Domain\x00DocRoot` 去重→补属主→`MaxSites` 封顶)、`aud*` 6 审计。**读盘纪律严格——只 `stat` + 有界读配置,绝不写/执行/改**:vhost 读经 `io.LimitReader` 有界(512KB)、docroot walk 有界(深度 4/2 万项、**不跟随符号链接**);**绝不回显任何 DB 口令/密钥字节**。事件 `type=vuln`(中心枚举/白名单**已含** + `sites` 表已存在,**零迁移**),`attack_type` 经中心 `tacticLookup`——`cross_site_symlink`/`nested_docroot`=lateral_movement·`world_writable_docroot`=privilege_escalation **推进 kill chain**,纯配置弱点(`shared_docroot`/`docroot_owner_drift`/`site_isolation`)与 `vuln` 本身**故意不映射**(慢变基线弱点不推进阶段,同 vulnscan misconfig);跨扫描 `seen`/`alive`-prune 去重(清除即遗忘、回归再报);`entities.file=docroot`+`entities.user=系统用户`+`TraceKey=site:<docroot>` 与 FIM/webshell 同 docroot 缝链。build-tag 隔离平台属主(uid→用户名),非 Linux/无站点退化为空。中心站点清册入库 + 各来源事件 `site_id` 盖章见下条 M3.7b。（含 vhostparse nginx/apache + discover + audit 单元 + owner 共享 docroot 去重/回归 + 跨站 symlink 集成 + config 2 例 + center chainglue 隔离映射/推进单测,Docker vet/build/test agent+center 两模块全绿）
- [x] **中心站点清册入库 + 事件 `site_id` 盖章（M3.7b，零迁移）**：承接 M3.7a,把 agent 侧发现的站点清册在**中心侧结构化入库**到 per-server `sites` 注册表,并给**任意**来源 event/finding(webscan/FIM/进程…)盖上站点归属,实现**跨采集器多租户关联**。**零迁移**——`sites` 表与 events/findings 上可空 `site_id UUID` 列在 `0001_baseline` 已就位、无外键、`vuln` 已在白名单。**agent 清册富化**(`siteguard.go/inventoryFinding`):在既有 `site_count`/`sites` 之外新增结构化 `site_records`(每条 `domain`/`doc_root`/`source`,已知才带 `system_user`/`php_version`),随 inventory 事件(`EventVuln`+`category=inventory`)抵达中心;**只搬 5 个非机密字段,绝不落 DB 口令/密钥/hash/token/uid**,未解析属主/未知 PHP 整键省略。**中心存储**(`storage.SiteStore`,opt-in):`UpsertCensus` 单事务 **census-replace**——load 现存 `doc_root→id`(first-wins)→UPDATE(命中**保原 id**故 `site_id` 引用不断裂)或 INSERT(空 domain 兜底 doc_root、空字段落 `NULL`)→缺席 + 折叠的重复 doc_root 一并软删;**空清册 no-op**,畸形 payload 永不整服清库;pgx uuid 强转 + `= ANY($1::uuid[])` + `"system_user"` 双引号避 PG16 保留字;`ListSiteRoots` 按 docroot 长度倒序恒非 nil。**盖章接线**(`processor.go/WithSites`):纯内存 `siteResolver`(RWMutex·最长 docroot 前缀·`srWithin` 边界感知不吞兄弟目录)按 server 懒加载;每条 event/finding 落库前 `siteIDFor`——**优先信任** agent 已带 `SiteID`,否则对 `entities.file` `Resolve`;inventory 到达即 `UpsertCensus` 并热重载 resolver;`SiteStore` 不并入 `Store` 联合接口,store 支持才**类型断言**自动启用(纯富化),未接 `WithSites` 则整体旁路、`site_id` 恒空。（含 storage `UpsertCensus` 6 例/`ListSiteRoots` 2 例 + scan `siteResolver`/`srWithin`/`parseSiteCensus`/`srRootsFromStorage` 14 例 + 盖章端到端 5 例 + agent siteguard 清册 shape/成形 2 例,Docker vet/build/test agent+center 两模块全绿）
- [x] **会话录像存储、回放与 Agent 元数据摄取（M3.8a/M4.237a）**：M3.8a 先落 `session_recordings` 的写/读契约及列表、详情、replay API；M4.237a 再让默认关闭的 Agent process collector 对既有可疑进程命中附加一条严格 `recording_v1` 元数据帧。Worker 以先落库的 Event ID 作幂等来源，重放不重复建录像；确定性坏帧不阻断原始 Event，存储失败仍留 PEL。录像只含合成身份、时间与动作摘要，绝不携 argv/env、PTY 正文、内存、路径、文件内容或凭据；不把该实现称为终端视频或完整 eBPF 行为流。（见 `docs/09-agent-recording.md`）
- [x] **提权面基线核查采集器（M3.9a）**：`agent/internal/collector/privesc` **纯标准库 + 只读 + 可移植**——一台主机上能抬升权限的程序集合(**setuid/setgid 二进制** + 携带 **Linux 文件能力**(`security.capability` xattr)的文件)既是入侵者滥用的提权面、也是其扩张的落脚点:一个带已知 GTFOBins 技巧的合法 setuid-root、`/tmp` 里攻击者植入的 setuid shell 副本、嫁接到 helper 上的一枚 `cap_setuid`/`cap_dac_override`。周期性(默认 **15 分钟**,提权面慢变)在一组 root 下枚举该面,每处弱点发一条 `type=vuln` 事件——白名单外的 setuid-root(high)、setuid/setgid 落在可写/临时/web/家/隐藏目录或 setuid 解释器/shell(critical,近乎确定的后门)、setgid 越权(medium/high)、危险文件能力(high/critical)。owner 契约(`privesc.go`,类型/`Run`/去重/事件成形)+ 三不相交前缀:`dis*` 有界只读 walk(深度 12/2 万项全 root 合计封顶、`WalkDir` **不跟随符号链接**、仅对可执行位文件读能力)、`su*` setuid/setgid 审计(**位置感知白名单** + 可疑路径/shell 分级,setuid 位优先于 setgid;白名单只在标准 bin 目录/版本化 helper 子树内静默,搬迁到非标准目录的白名单名如 `/opt/vendor/sudo` 照报,堵改名搬迁规避)、`cap*` 能力审计 + **纯字节** `decodeCaps`(解 `vfs_cap_data` rev1/2/3 blob、按危险/良性/**意外**能力表**三分类**——意外能力如 `cap_sys_chroot` 即便在标准路径也发 medium)。**读盘纪律严格——只 `stat`(取 mode 位)+ `lgetxattr`(取能力 blob,不跟随末段符号链接),绝不写/执行/改**;能力读取经 build-tag 隔离(`xattr_linux.go` 经 `SYS_LGETXATTR` 原始 syscall 发一次 `lgetxattr(2)`、`xattr_other.go` 退空),非 Linux 退化为纯 setuid/setgid 位(`fs.FileMode` 可移植)。事件 `type=vuln`(中心枚举/白名单**已含**,**零迁移**),四类 `attack_type`(`suid_unexpected`/`sgid_unexpected`/`suid_suspicious_path`/`capability_escalation`)经中心 `tacticLookup` 全部映射 **privilege_escalation 推进 kill chain**(它们都是本地立足后抬到 root 的真实途径),泛化兜底 `priv_baseline` **故意不映射**(慢变基线不推进阶段,同 vulnscan misconfig/siteguard 态势键);跨扫描 `seen`/`alive`-prune 去重(清除即遗忘、回归再报);`entities.file=二进制路径`+`TraceKey=vuln:<path>` 与 FIM/webshell 同路径缝链。（含 privesc/suid/caps 纯函数单元(能力解码 rev1/2/3/畸形、setuid 分级 8 夹具、可疑路径 segment-aware、能力三分类危险/良性/**意外**、**位置感知白名单**用例)+ discover 夹具树(发现/去重/预算 + **可注入 `capReader` 能力接线+exec 门、符号链接不跟随、深度上界 `SkipDir≠SkipAll`**)+ config 接线 + center chainglue 4 提权键映射/`priv_baseline` 不推进/端到端推进单测,Docker vet/build/test agent+center 两模块全绿;另经一轮**多智能体对抗式复核**修掉 4 处缺陷:能力三分类根因(`cap_setpcap` 入危险表 + `capBenign` 死代码接入)、`lgetxattr` 关闭符号链接 TOCTOU、白名单位置感知、测试补强)
- [x] **高级 sudo 授权检测（M4.9a/M4.10a）**：`privesc` 新增纯标准库、有界、只读的 sudoers 词法审计，不执行 `sudo/visudo`。只报告明确的“非 root 主体 + 以 root 运行 + `NOPASSWD` + `ALL`/命令目录/命令 glob/无限制 shell、解释器、编辑器、容器、服务、包管理或文件写入原语”；默认 `%sudo ALL=(ALL:ALL) ALL`、root-only、非 root RunAs、限制参数、否定项、混合 PASSWD/NOPASSWD 与无法安全解释的复杂语法全部静默。递归读取 `@include/#include/@includedir/#includedir`，解析续行及 User/Runas/Cmnd_Alias，Linux 逐段 `openat(O_NOFOLLOW)`，单文件 256KiB、总量 4MiB、128 文件、8 层 include。M4.10a 对抗审计后，策略出现自定义 `runas_default` 时省略 RunAs 的规则一律静默，User/Runas/Cmnd_Alias 或命令列表含否定项时 fail-closed，并区分转义 glob 与解释器前缀仿冒名。事件只含源文件、行号和合成 subject/command class，绝不回显用户名、原始规则或命令参数；`sudo_privilege_escalation` 经 Center 推进 privilege_escalation，零迁移/零 API 变化。
- [x] **CMS feed false-remediation 加固（M4.11a）**：Center 私有 CMS ecosystem 在获得 manifest 完整覆盖授权前，强制校验核心固定包名、插件/主题规范 slug 与至少一个规范显式版本；错误包名、路径式 slug、range-only、空白/控制字符版本会拒绝整次 reload 并保留上一份成功索引，绝不会退化成“完整但零命中”后关闭旧漏洞。回归同时锁定 Agent+feed 双重完整性和五个 CMS ecosystem 的独立数据库 source。
- [x] **漏洞 feed 文件系统加载加固（M4.12a）**：Linux 以 feed 根目录 FD 为锚逐段 `openat(O_NOFOLLOW)`，最终 manifest/record 使用 `O_NONBLOCK` 并核验普通文件，拒绝根/中间/最终符号链接、FIFO/设备与检查后路径替换；非 Linux 逐段 `Lstat` 保守退化。总量围栏改按实际读取字节累计，避免预检查尺寸被替换后低估。FIFO manifest 阻塞回归由 500ms 超时失败转为立即拒绝。
- [x] **AI 外发脱敏边界加固（M4.13a）**：事件 AI 分析不再只脱敏 `Snippet`，而是逐字段覆盖 `FilePath/Language/Snippet/RuleHits/Context`；AI 报告叙述也在 JSON 序列化前复制并脱敏全部会外发的服务器、来源和攻击链字符串。规则新增 Basic Auth、Cookie/Set-Cookie、独立 JWT、Redis `requirepass` 与 OpenSSH 公钥材料，保持攻击载荷可见；两条 provider 出口均有捕获式回归测试，且不修改调用方输入。
- [x] **AI provider 不可信响应边界加固（M4.14a）**：OpenAI 兼容客户端禁止重定向，避免 Bearer key 被 307/308 转发；端点拒绝 userinfo/query/fragment，回包严格限 1 MiB、读取错误 fail-closed，第三方错误正文不进入日志。结构化结果和报告叙述另设 256 KiB 上限，清除 NUL/控制字符并限制文本、数组数量；Telegram 只转义模型/Agent 动态 Markdown，固定模板格式保持不变。
- [x] **AI prompt 输入预算与结构加固（M4.15a）**：事件 AI 证据在脱敏后按 UTF-8 边界夹取（snippet 64 KiB、context 8 KiB、file 4 KiB、rule hits 32×512B），总 user prompt 硬限 256 KiB；原始字符串/代码围栏拼接改为单一 JSON 证据信封，`Language` 收敛为安全标识符，恶意引号/换行只能留在 JSON 值内。报告 prompt 同步限制 TopN、阶段数和字段长度，总限 96 KiB。
- [x] **AI 判定单调性与下游语义加固（M4.16a）**：AI 恶意判定只能抬升、不能降低 Agent/规则/情报已成立的 finding 严重度；告警与自动响应统一消费持久化 finding 的有效严重度，避免 `Agent=critical / AI=low` 被静默压到阈值下。AI 未判恶时，其矛盾的 attack type/summary 不再改写 finding 标题或 ATT&CK 攻击链。
- [x] **告警去重身份与容量边界加固（M4.17a）**：修复无文件事件只按 event type 去重导致不同源 IP 互相抑制，以及多通道共享窗口导致新启用通道收不到首报；键改为通道隔离、有序实体参与、长度前缀 SHA-256 固定长度。修复唯一键喷射可突破 `DefaultMaxKeys` 的无界增长，容量满载时安全 fail-open。
- [x] **告警投递失败与抑制提交语义加固（M4.18a/M4.19a）**：去重放行使用代次 ticket；M4.19a 将未决 reservation 与成功窗口彻底分离，只有 `Send` 成功后的 `Commit` 才建立抑制，失败 `Rollback`。同键并发请求在尚无成功送达时继续放行，迟到成功/失败不能覆盖新窗口；投递不明时选择可能重复而非静默漏报。单键未决票据上限 64，超限 fail-open。
- [x] **多告警通道队头阻塞隔离（M4.20a）**：同一告警的已允许 Telegram/Webhook 路由改为批次内有界并行投递，一个慢或失败通道不再阻塞健康通道；`dispatchAlert` 仍等待全部 route 完成并复用事件 context，不产生脱离 Handler 生命周期的后台 goroutine。每通道独立 Reserve/Commit/Rollback 不变。
- [x] **威胁情报富化 / 检测→情报→处置闭环（M2.7，零迁移）**：`center/internal/analysis/threatintel` **中心侧确定性 IP 信誉研判**在 finding 落库前把携带公网 IP 的边界告警**只抬不降**地富化一遍,恶意 IP 自动提分越过自动封禁阈值,直接喂给 M2.6 responder 缝成完整闭环。`Service.Score(ctx, ip)` 聚合**可注入提供方**(离线 CIDR 黑名单 + AbuseIPDB + OTX,均经 `Doer` 接口注入、缺 key 即禁用优雅降级)得 0–100 分(`score=MAX`、`categories=并集排序`、`sources=分值映射`、`country=首个非空,提供方报错只记日志跳过),命中写**内存 TTL 缓存**(默认 1h/容量 8192,同一 IP 一窗口只查一次)。**保留/内网短路**(`classifyReserved`:loopback/link-local/RFC1918/ULA/组播/广播 + CGNAT/文档段/基准段保留 CIDR)**直接判 0、`Reserved=true`,绝不触达网络提供方**——省调用且**杜绝误封服务器自身内网**。`enrichThreatIntel`(`processor.go`)读 `entities.ip`——未带/保留/分 < `THREATINTEL_MIN_SCORE` 时原样放过;否则按 `severityRank` **只抬升**严重度(`Severity(score,minScore)`:≥85→critical、否则 high,**绝不降级已有更高severity**)、抬高 `Score`,**浅拷贝 entities 后**写 `threat_score`/`threat_cats`/`threat_country` 标注(clone-before-write **不污染来源事件**)+ 追加中文情报叙述,抬升即被 M2.6 复用越阈值自动封禁。`WithThreatIntel(svc,minScore)` **opt-in、nil 安全**(仅 `svc!=nil && Providers()>0` 激活,同 `WithResponder`/`WithSites` 独立装配),**默认关**(`THREATINTEL_ENABLED=1` 启用);复用 `0001_baseline` 已存在 `threat_intel` 表(本轮**零迁移**,仅内存缓存)。**读盘/外发纪律**:保留地址恒不出网、恒不封;缺 API key 的提供方自动禁用;Docker gate 内只挂离线黑名单/伪提供方保持**确定性、离线**。（含 threatintel `Service` 聚合/缓存/短路 + `classifyReserved` 正反例(含 224.0.0.1/ff02::1 组播归类修正、RFC5737 文档段短路)+ Blocklist 解析 + AbuseIPDB/OTX 提供方 + scan 集成 3 例(high→critical 越阈喂 responder 真入队 / 无情报停阈下 / 保留 IP 短路不触达提供方)单测,另经一轮**多智能体对抗式复核**修掉 2 处缺陷:**①装配**——一条坏 CIDR 曾让整份可用黑名单作为唯一提供方时被丢弃、闭环静默熄火,改为 `bl!=nil` 即装配(部分坏行降级为 Warn);**②负缓存**——提供方报错的降级裁决曾被按完整 TTL 长缓存掩盖恶意 IP 达 1h,改为 `complete` 标记 + `DefaultNegativeTTL=30s` 短负缓存,提供方恢复即重查;两修均补回归单测;Docker vet/build/test 全 center 包全绿)
- [x] **管理控制台前端基础站（M4.1a，Phase 4）**：`web/` Vue3 + TypeScript(严格模式)单页控制台,对接 center REST——深色「安全运营台」风格、手写设计系统(CSS 变量,**无 Tailwind/Element 等重型 UI 库**)。**类型化 API 层**(`src/api`):`client.ts` 注入式 fetch 封装(`getToken`/`onUnauthorized` 钩子、数组查询参数序列化为重复键并丢空、非 2xx 抛 `ApiError` 携带服务端文案、401 走钩子登出);`types.ts` 是 `center/internal/storage` Go 结构体的手工镜像 + 全枚举;`resources.ts` 一一对应 `center/internal/api` 端点。报告 HTML 仍只在 `<iframe sandbox="">` 中预览，raw/PDF 均以 Bearer fetch 到有界内存 Blob 后下载；录像文本继续用插值而非 `v-html`。基础站后的人工封禁、规则、告警、分页、可视化与 PDF 等增量以各自 M4 里程碑为准；当前 Web 全量门禁见最新开发日志。
- [x] **PHP AST 污点分析（M3.39a）**：在 M2.1 兼容签名/去混淆链上新增纯标准库有界 PHP lexer + 表达式 AST，按函数作用域追踪多跳、数组、链式赋值、字符串拼接 callable、动态 callback 与 raw body 到 eval/命令/include sink；对象方法同名、安全重赋值、注释/HTML/nowdoc 不误报。所有 WebShell 证据统一为合成分类元数据，绝不复制源码字节；Linux Go1.22 全量 build/vet/race 通过。
> 详见 [开发计划](docs/03-development-plan.md)。

## 特性详解

### FIM 文件完整性监控（`agent/internal/collector/fim`）
对 web 根目录建基线并实时检测增/改/删，重点盯 webshell 落地。
- **基线引擎**：`filepath.WalkDir` 遍历 → 每个普通文件记 `Entry{size, mode, uid, gid, inode, mtime, sha256}`；流式 `io.Copy` 哈希；不跟随符号链接、不递归 symlink 目录；超 `max_file_size_mb` 的文件仅记元数据（`skipped_hash=true`）；遍历中定期检查 `ctx` 可取消。
- **持久基线**：`baseline_path` 指向 bbolt 库（单 bucket，path→JSON），重启后基线保留、冷启动用批量 `SaveAll` 避免逐文件 fsync；打开失败降级到内存并告警，不阻断启动。
- **差异事件**：新增/篡改敏感后缀（`.php/.php5/.phtml/.phar/.htaccess` 家族，大小写不敏感、支持点开头文件名）→ `high`/Score 70–80 并在 `data.sensitive=true` 供中心 AI 门控优先扫描；普通文件 → `low`；删除 → `low`。篡改事件带 `old_hash`。
- **不刷屏**：首次建立基线只发一条 `info` 汇总（`file_count`），不为每个既有文件发事件。
- **跨平台**：uid/gid/inode 经 `//go:build unix` / `!unix` 分文件提取（Linux 走 `syscall.Stat_t`，其它平台置零），Windows 开发与 Linux 部署同一套代码。
- **说明**：当前为轮询 + 定时 rehash（可配 `scan_interval_seconds`）；fanotify/inotify 近实时（拿写入 PID/属主）为后续增强，引擎已留差异比对接口。
- **联动 WebShell 引擎**：敏感 PHP 增改时,除完整性事件外还就地对**同一文件内容**跑 webshell 静态研判(见下),恶意即追发 `webshell` 事件——两条事件共享文件路径,中心攻击链把「完整性 + 内容」缝成一条。

### WebShell 静态分析引擎（`agent/internal/detect/webshell`）
对脚本文件内容做**静态** webshell 检测,返回 0–100 恶意分 + 命中规则。纯标准库、零依赖、完全确定性、并发安全(`Scanner` 只持不可变配置)。`rules.go`/`ast.go`/`deobfuscate.go`/`webshell.go` 分别承载兼容签名、语法数据流、去混淆和聚合打分。
- **签名目录（`rules.go`，20 条）**：包级 `regexp.MustCompile`、`(?i)` 大小写不敏感、RE2 保证线性时间无回溯,固定顺序输出确定。分四类——**source→sink 组合**(超全局 `$_GET/$_POST/$_REQUEST/$_COOKIE/...` 流入 eval/命令/动态调用,权重 88–92)、**危险函数存在**(eval/assert、system/exec/shell_exec/passthru/popen/proc_open、`create_function`、`preg_replace /e`、`base64_decode`→eval 编码载荷,55–78)、**已知 kit 特征**(c99/r57/b374k/WSO/weevely/China Chopper,70)、**结构混淆**(`\xNN`×4+/`chr().chr()` 拼函数名、`${$_...}`/`$$var(` 变量变量派发、drop `.php`、chmod 0777,20–55)。M3.39a 起证据统一为 `rule/layer` 合成元数据，**绝不复制 PHP 源码字节**。
- **PHP AST 污点分析（`ast.go`，M3.39a）**：容错 lexer 只解析 PHP 区域并跳过 HTML、注释、普通字符串；表达式 AST 支持变量/数组/成员/调用/拼接/heredoc/backtick，在单个函数作用域内跟踪超全局、`filter_input`、`php://input` 经多跳/链式/数组赋值流向 eval/assert、系统命令、include/require 和动态 callable。字符串拼接出的函数别名可还原，对象/静态方法同名不冒充 PHP 内建 sink，安全重赋值会清除局部污点。每个原始/解码层都执行，命中权重 90–96；证据仅含固定 `source/sink/hops` 标签。预算封顶 65,536 token、64 AST 层、512 变量；64KiB 普通 PHP 基准约 0.77ms/81MB/s（i7-12700）。
- **多层去混淆（`deobfuscate.go`）**：`decodeLayers` 固定顺序尝试 base64(最长 blob,标准/无填充回退)→ zlib/gzip/raw-deflate 充气 → str_rot13(仅当 ROT13 反而增 PHP token 时)→ urldecode(密集 `%xx` 才折),每轮剥一层、`≤maxLayers`(默认 3)、`recover` 兜底、充气经 `io.LimitReader` **封顶 8MiB 防解压炸弹**;每解出一层交 `scanContent` 重扫,**解码层命中额外记 +15 隐藏码加成**。
- **混淆启发（`obfuscationHeuristics`）**：自算 256 桶 Shannon 熵(≥5.2/5.8/6.5/7.5 分档给 5/9/12/15 分)+ 长 base64/hex 串(12)+ 含 `<?` 却低可打印率(8)+ `chr()`/`.` 拼接密度(≤8),归一 **[0,40]**;分析只看前 1MiB,`obfuscated = score≥15`。
- **聚合打分（`webshell.go/combine`）**：去重按 id 保最高权重(平手取最深层),权重降序;**最强信号定基线**,其余按 `Weight/2` 递减叠加,解码层 +15,混淆分并入,`clamp[0,100]`。阈值单一真源 `40 可疑 / 70 疑似 / 90 确认`,`SeverityLabel()` 直接对齐 `model.Severity`。
- **接入（FIM 侧,best-effort）**：`fim.Config.Webshell`(nil=禁用)+ `WebshellMaxBytes`(默认 2MiB,`io.LimitReader` 有界读,拒绝无界读内存);禁用/非敏感/读失败/非恶意一律零副作用,**永不打断或拖慢完整性路径**。

### 进程安全采集器（`agent/internal/collector/process`）
定时快照 procfs 全进程,逐进程跑规则目录,命中即发 `process` 事件。纯标准库、零依赖、可移植(非 Linux 自动退化为空,无需构建标签)。三文件把「检测 / procfs I/O / 编排」显式拆开。
- **规则目录（`rules.go`,7 条）**：固定顺序输出确定,匹配用 `strings.ToLower` 副本、证据留原文(≤120 runes)。**反弹 shell**(`bash -i`/`/dev/tcp`·`/dev/udp`/`nc -e`/`socat exec`/python·perl `socket`+`connect`+`dup2`·`pty.spawn`,95)、**挖矿木马**(xmrig/kinsing/kdevtmpfsi/sysrv… 名单 + `--donate-level`/`stratum+tcp://`/矿池端口 3333·5555·14444·45700,92)、**Web 服务派生 shell**(父 comm ∈ {php-fpm,nginx,apache2,httpd,lsphp…} 且子 comm ∈ shell/recon 集 = webshell RCE 执行落点,85)、**内核线程伪装**(有真实 exe 却顶 `[…]` 或 kdevtmpfsi 类名/带首尾空格,80;真内核线程 exe 为空不误报)、**下载即执行**(`curl`/`wget` 管道进 `sh`/`bash` 或 chmod+x 于世界可写目录,72)、**临时目录执行**(exe/首 token 落 `/tmp`·`/dev/shm`·`/var/tmp`·`/run` 或隐藏目录,70)、**已删除二进制**(`exe` 指向 `(deleted)` 镜像 = 无文件落地/内存马,68)。单进程可命中多条,按目录顺序各记一条。
- **procfs 读取器（`procfs.go`,可移植）**：`snapshot(procRoot)` 遍历数字 pid 目录,纯解析 `stat`(comm 取首 `(`↔末 `)` 之间,兼容名字含空格与括号;field N→token[N-3] 取 state/ppid/rss)、`status`(Uid 行取真实 uid)、`cmdline`(NUL→空格)、`exe`(readlink,`(deleted)` 标记剥离)。**`os.ReadDir` 失败即返回空快照 + nil**(Windows 开发机/受限环境退化为无操作),无构建标签、无 `syscall`/`x/sys` 依赖,纯解析函数可跨平台单测。
- **编排（`process.go`）**：`Collector` 单 goroutine ticker(默认 15s,`scan_interval_seconds` 可配),启动即先扫一遍(已在跑的矿机开机即抓)。快照差分去重键 `pid|comm|ruleID`:命中过不重发,进程退出即回收键(pid 复用后重新告警)。weight→severity 单调映射(≥90 critical / ≥70 high / ≥40 medium)、`Score=weight`;`exe`(非删除时)作 `TraceKey` 与 `file` 实体,父 comm 入 `data.ppid_comm`,供中心攻击链把进程事件与 webshell/完整性信号缝到一起。

### 网络监控采集器（`agent/internal/collector/network`）
定时快照内核 socket 表(`/proc/net/{tcp,tcp6,udp,udp6}`),把每条连接按 socket inode 归属到属主进程,逐连接跑规则目录,命中即发 `network` 事件。纯标准库、零依赖、可移植(非 Linux 自动退化为空,无需构建标签)。三文件把「检测 / /proc/net I/O / 编排」显式拆开,与进程采集器同构。
- **规则目录（`rules.go`,5 条）**：用「本地监听端口集」区分「入站到本地服务」与「真出站」,只对出站/监听研判以压误报。**C2 端口**(出站 established/SYN_SENT TCP 命中 4444·4445·1337·31337·6666·6667·12345·9001,88)、**矿池端口**(出站命中 3333·5555·7777·14444·45700·3032,与 C2 端口集互斥,90)、**shell 持出站连接**(bash/sh/nc/ncat/socat/python/perl/ruby/php… shell/解释器持 established 出站到可路由远端 = 反弹 shell,与进程采集器互证,85)、**Web 服务异常外连**(php-fpm/nginx/apache2/httpd/lsphp… 出站到非常规端口——排除 80·443·53·3306·5432·6379·11211·27017——= SSRF/RCE 外联,80)、**shell 工具监听**(nc/socat/bash… 处于 LISTEN = 经典 bind 后门,78)。单连接可命中多条。
- **/proc/net 读取器（`netfs.go`,可移植）**：`snapshot(procRoot)` 解析 tcp/tcp6/udp/udp6 行(hex 地址小端还原:IPv4 字节反序、IPv6 按 4 个 32-bit 字各自反序;`st` 码映射 11 种连接态;uid/inode 取列),再扫 `/proc/<pid>/fd` 的 `socket:[inode]` 软链建 inode→pid 归属(属主 comm/exe 每 pid 带缓存只读一次;inode 0 不归属)。**任一协议文件读失败即跳过、全失败返回空 + nil**(Windows 开发机/受限环境退化为无操作),无构建标签、无 `syscall`/`x/sys` 依赖。
- **编排（`network.go`）**：`Collector` 单 goroutine ticker(默认 30s,比进程 15s 更长因需扫 fd,`scan_interval_seconds` 可配),启动即先扫一遍。差分去重键——出站按 `proto|远端 ip:port|pid|ruleID` 折叠(beacon 换临时源口不重复告警)、监听按 `proto|listen|本地端口|pid|ruleID`——命中过不重发,连接消失即回收键。weight→severity 单调映射(≥90 critical / ≥70 high / ≥40 medium)、`Score=weight`;远端 IP 作 `ip` 实体(与 SSH/weblog 同源 IP 缝合)、`exe` 作 `file` 实体 + `TraceKey`(与进程采集器同二进制缝合),把「Web 入口→落地→外连 C2」缝成整链。发出的 5 类 `attack_type`(c2/cryptominer/reverse_shell/backdoor/web_rce)全部已在中心 `tacticLookup` 有 ATT&CK 映射,中心侧零改动。

### 安全基线采集器（`agent/internal/collector/vulnscan`）
定时**只读**核查服务配置与敏感文件权限,命中即发 `vuln` 事件。该包刻意只负责**配置基线核查**:每条检查都是一次确定性的本地配置读取或 `stat`,无外部漏洞库、无网络、无特权系统调用。CVE/版本比对由独立的 M3.40a `pkginventory` + Center 本地 OSV 链负责，避免把配置检查器和情报生命周期耦合。纯标准库、可移植(非 Linux/缺文件自动退化为空),永不写、永不执行、有界读——体检自身不得削弱宿主。四文件把「检测(三类) / 编排」显式拆开,与进程/网络采集器同构。
- **SSH 配置基线（`sshd.go`,`sshd*` 前缀,8 条）**：解析 `etc/ssh/sshd_config`(大小写不敏感、注释/空行跳过、**首现优先**同 sshd 语义、Match 块不解释),按固定序判 `PermitEmptyPasswords yes`(critical)、`PermitRootLogin yes`(high)、`Protocol 1` 遗留协议(high)、`PasswordAuthentication yes`(medium,建议改密钥)、`GatewayPorts yes` 隧道(medium)、`X11Forwarding yes`(low)、`PermitUserEnvironment yes` 可助持久化(low)、`MaxAuthTries>6` 弱化爆破抵抗(low)。只对**显式弱值**告警,不从未设项臆断以免误报发行版默认。
- **Redis/MySQL 配置基线（`datastore.go`,`ds*` 前缀,Redis R1–R4 + MySQL M1–M3）**：Redis 取首个可读 `etc/redis/redis.conf`|`etc/redis.conf`,首现优先解析 `requirepass`/`bind`/`protected-mode`——**无密码且网络可达(bind 含 0.0.0.0/::/*、bind 缺失=听全网卡、或 protected-mode no)= critical**(核心 DoD)、无密码但仅 loopback=medium、`protected-mode no`=high、`requirepass` 命中弱口令表(foobared/password/123456…)=high(**证据脱敏为 `requirepass ****`,绝不回显口令**)。MySQL 取首个可读 `my.cnf`/`mysqld.cnf`,ini 解析(段头/`#;`注释/`!include` 跳过、裸旗标识别):`skip-grant-tables` 关闭鉴权=critical、`bind-address=0.0.0.0`=medium、`local-infile` 开=medium。
- **敏感文件权限（`perms.go`,`perm*` 前缀,6 条)**：`os.Stat` 取权限位比对——`/etc/shadow`·`/etc/gshadow` 全局可读/写=critical、`/etc/passwd`·`/etc/group` 全局可写=critical(全局可读为正常不报)、`/etc/sudoers` 全局可读/写=high、`/etc/crontab` 与 `/etc/cron.d/*` 全局可写=high(持久化)、`/etc/ssh/ssh_host_*_key` 私钥全局可读/写或组可写=high(Debian 组读 0640 为设计不误报、`.pub` 忽略)、`root/.ssh` 与各 `home/*/.ssh/authorized_keys` 全局可写=high(可植入公钥持久化)。缺失路径跳过。
- **编排（`vulnscan.go`）**：`Collector` 单 goroutine ticker(默认 **15 分钟**,基线慢变故周期粗、`scan_interval_seconds` 可配),启动即先扫一遍。checker 自带 severity(暴露无密码数据库=critical、开 X11 转发=informational),`Score` 留 0 时按 severity 档回落(critical 92/high 75/medium 50/low 20);去重键 `category|id|target`——同弱点命中过不重发,弱点修复后回收键(回归再告警)。目标文件作 `file` 实体 + `TraceKey`(`vuln:<路径>`),`attack_type=misconfig`;事件 `type=vuln`(中心 `event_type_t` 枚举与存储白名单**已含 vuln**,high/critical 越过可行动阈值成 finding 行并入链,低危留原始事件——**中心侧零改动**)。

### 主机持久化/后门基线采集器（`agent/internal/collector/persist`）
定时**只读**巡检攻击者常用**驻留点**,每发现一处新机制发一条 `integrity` 事件。刻意定位为**持久化基线核查**:每条检查都是一次确定性的本地文件读取,无外部库、无网络、无特权系统调用,**永不写、永不执行、有界读**(io.LimitReader,1<<20)——猎后门本身绝不削弱宿主。纯标准库、可移植(非 Linux/缺文件自动退化为空)。五文件把「编排 / 四类检测」显式拆开,并行开发用不相交前缀(`acct*`/`pre*`/`job*`/`start*`)避免同包碰撞。
- **账户后门（`accounts.go`,`acct*` 前缀)**：解析 `etc/passwd` 判 **UID0 后门账户**(uid==0 且名非 root,critical,`attack_type=rogue_account`);解析 `etc/shadow` 判 **空密码账户**(仅口令字段为空,跳过 `*`/`!`/`!!`/哈希,critical,`empty_password_account`)。**凭据脱敏纪律**:证据合成 `name+": <empty password field>"`,**绝不回显哈希、绝不由字段索引 1 构造**。仅 root 为 UID0、锁定账户不误报。
- **加载器 hook（`preload.go`,`pre*` 前缀)**：`etc/ld.so.preload` 非注释库路径聚合成一条(high,`attack_type=ld_preload`,`Data["libraries"]`);`etc/environment` 锚定 `LD_PRELOAD=`(容忍 `export ` 前缀,high)。`LD_PRELOAD` 加载器注入是隐身后门经典驻留点。注释/空文件不误报。
- **计划任务（`jobs.go`,`job*` 前缀)**：Cron 扫 `etc/crontab`·`etc/cron.d/*`·`var/spool/cron/{crontabs/,}*`(去重排序、仅常规文件、跳过空行/`#`/环境赋值行),整行喂共享 `suspiciousCommand`,命中即 `cron_persistence`/critical。Systemd 查 `etc/systemd/system/*.service` 的 `ExecStart{,Pre,Post}`/`ExecReload`(剥离 `-@+!` 前缀),命中即 `systemd_persistence`/critical。`Target=path#L<行号>`。良性 cron 环境变量、正常服务不误报。
- **启动脚本（`startup.go`,`start*` 前缀)**：启动项 `etc/rc.local`·`etc/rc.d/rc.local` → `boot_persistence`/high;shell 初始化 `etc/profile`·`etc/bash.bashrc`·`etc/profile.d/*.sh`(排序) → `profile_persistence`/high。仅常规文件、保留物理行号、共享 `suspiciousCommand`(下载即执行/反弹 shell/编码执行的保守词法启发式)。发行版默认脚本不误报。
- **编排（`persist.go`）**：`Collector` 单 goroutine ticker(默认 **5 分钟**,持久化慢变故周期粗、`scan_interval_seconds` 可配),启动即先扫一遍。`Finding` 自带 severity,`Score` 留 0 时按档回落(critical 92/high 75/medium 50/low 20)。事件 `type=integrity`(中心枚举与白名单**已含 integrity**——**零迁移零存储改动**),真攻击语义在精确 `Data["attack_type"]`;目标作 `file` 实体 + `TraceKey`(`persist:<目标>`)。中心 `tacticLookup` 把 7 个 persist `attack_type` 映射到 ATT&CK **persistence** 战术推进攻击链。

### SSH authorized_keys + PAM 驻留基线采集器（`agent/internal/collector/sshkeys`）
定时**只读**巡检攻击者把 SSH/PAM 变成**免密、可长存**后门的两处驻留点,每发现一处新机制发一条 `integrity` 事件。与 persist 同款纪律:每条检查都是一次确定性本地文件读取,无外部库、无网络、无进程/内核检查、无特权系统调用,**永不写、永不执行、有界读**,缺文件/不可读即跳过(非 Linux/干净宿主退化为空)。三文件拆分:`sshkeys.go`(编排 + Run ticker + 差分去重 + 事件成形)、`authkeys.go`(`ak*` 前缀)、`pam.go`(`pam*` 前缀)。
- **authorized_keys 后门（`authkeys.go`,`ak*` 前缀,`T1098.004`)**：解析 `etc/passwd` 逐用户定位 key 文件(遵从 sshd_config 的 `AuthorizedKeysFile` 覆盖——**仅为定位,sshd 加固基线仍归 vulnscan**),判 **no-login 系统账户上植入的 key**(`ssh_authorized_keys`/high)、**伪装成 `command=` 的强制命令即 shell**(`ssh_forced_command`)、**authorized_keys 文件/目录权限被放宽以便他人追加**(`ssh_authorized_keys_tamper`)。**密钥脱敏纪律**:只暴露 key 类型 + OpenSSH SHA256 指纹 + 注释,**原始 base64 key blob 绝不外发/记日志**。
- **PAM 模块驻留（`pam.go`,`pam*` 前缀,`T1556.003`)**：巡检 `/etc/pam.d`,判 **`pam_exec.so` 外挂外部程序**、**可写/临时路径按绝对路径加载的 `.so`**、**非常规模块名**,均 `attack_type=pam_module_backdoor`。发行版默认 PAM 栈不误报。
- **编排（`sshkeys.go`）**:单 goroutine ticker(默认 **10 分钟**、`scan_interval_seconds` 可配),启动即先扫一遍;差分去重(机制清除后剪枝,以便重植再告警)。事件 `type=integrity`(**零迁移零存储改动**),`Data["attack_type"]`(兜底 `backdoor`)+ `Data["technique"]`;`TraceKey=sshkeys:<目标>`。中心 `tacticLookup` 把 4 个 sshkeys `attack_type` 映射到 ATT&CK **persistence** 推进攻击链(否则 integrity 事件会塌成空 tactic)。

### WordPress 专项检测采集器（`agent/internal/collector/wordpress`）
定时**只读**巡检 web 根下的每个 WordPress 安装,逐站点跑 4 类 checker,命中即发 `integrity` 事件。刻意定位为**专项完整性/攻击面核查**:每条检查都是一次确定性的本地文件读取或 `stat`,无外部库、无网络、无特权系统调用,**永不写、永不执行、有界读**(`io.LimitReader`,512 KiB/文件);单站扫描有 `maxFilesPerScan` 上限,猎后门本身绝不削弱宿主。纯标准库、可移植(非 WordPress/非 Linux/缺文件自动退化为空)。六文件把「发现 + 编排 + 共享工具(`wordpress.go`,无前缀独占核心名与 `suspiciousPHPHead`/`walkFiles`/`readFileLimited` 等) / 4 类检测」显式拆开,并行开发用不相交前缀(`core*`/`upl*`/`ext*`/`cfg*`)避免同包碰撞。
- **站点发现（`wordpress.go`）**：在 `roots`(默认 `/www/wwwroot`,与 FIM 同源)下 `WalkDir` 有界发现——深度上限 `maxWalkDepth=4`、访问上限 `maxDiscoveryVisits=100000`、站点上限 `MaxSites=64`;判据 `wp-includes/version.php` 存在**或** `wp-config.php`+`wp-includes/` 目录并存,**命中的根不再下钻**(避免把子目录当第二个站)。命中即用 `version.php` 正则抽版本号,交四个 checker。
- **核心完整性（`core.go` + `checksum.go` + 共享 `corecheck`）**：结构事实继续捕获 `wp-admin`/`wp-includes` 混淆注入、wp-vcd 已知恶名与根级植入 loader；M4.5a 另以 `<manifest_dir>/wordpress/<version>.json` 做精确逐版本 SHA-256 校验，覆盖两个核心目录和固定根级发行文件，报告 `missing`/`modified`/`unexpected`/`non_regular`。清单的产品/版本/路径/scope 均严格验证，`wp-config.php` 与 `wp-content` 从编译期范围上不可读取；缺清单时只记一次版本级 warning、不把“未知”误报为“失陷”。结构 finding 对同目标优先，避免重复告警。
- **上传目录（`content.go`,`upl*` 前缀,3 finding)**：`wp-content/uploads`(及遗留 `blogs.dir`)按设计只应存静态资源,故**按位置定性**——任何 PHP 家族脚本落此即 webshell(`uploads_php`/critical/`webshell`,读内容仅富化证据、**缺 marker 绝不降级**);`avatar.php.jpg` 类双扩展(PHP token 非末扩展、末扩展检查漏网)——`uploads_disguised`/high;`.htaccess` **重新启用** PHP 处理器(刻意只匹配"开启方向",对 `<Files *.php> deny`/`engine off` 加固不误报)——`uploads_htaccess_exec`/high。三检测每文件互斥。
- **插件/主题隐身持久化（`extensions.go`,`ext*` 前缀,4 finding)**：专打"运行攻击者代码却不出现在插件列表"的隐身位——**mu-plugins**(每请求自动加载、UI 不列)混淆代码=`muplugin_backdoor`/critical;**drop-in**(`object-cache.php`/`advanced-cache.php`/`db.php`/`sunrise.php`… 核心自动 include、UI 不列)携后门=`dropin_backdoor`/critical;主题 `functions.php` 注入(每次页面加载执行)=`theme_functions_injection`/high;以及横切四处的**程序化建/藏管理员账户**(`wp_insert_user`/`wp_create_user`+administrator、`set_role('administrator')`、`add_role`/`add_cap` 提权、`pre_user_query` 藏 `user_login`)=`hidden_admin_code`/critical/`rogue_account`。证据只描述**模式**,绝不含凭据值。
- **wp-config 泄露/注入/调试（`config.go`,`cfg*` 前缀,5 finding)**：wp-config 藏 DB 凭据与 8 个密钥,是全站皇冠珠宝——**凭据脱敏铁律**贯穿(读文件仅判 marker **名字**、证据由常量+名字合成、字节即弃,**任何口令/密钥值绝不进 Title/Detail/Evidence/Data**)。可读的凭据备份副本(`wp-config.php.bak`/`~`/`.save`/`.txt`… 15 名,由 `DB_PASSWORD`/`AUTH_KEY` 等 marker 确认是真配置,被 web 服务当纯文本吐出)=`config_backup_exposed`/high;活配置里注入代码=`config_injection`/critical/`backdoor`;`WP_DEBUG`+`WP_DEBUG_LOG` 开且 display 未禁=`config_debug_enabled`/medium;可 web 读取的 `wp-content/debug.log`(仅开 1 字节验可读即丢)=`debug_log_present`/medium;未 `define('DISALLOW_FILE_EDIT', true)`=`config_file_edit_allowed`/low。
- **编排与缝链（`wordpress.go`）**：`Collector` 单 goroutine ticker(默认 **10 分钟**,`scan_interval_seconds` 可配),启动即先扫一遍;去重键 `id|target`——同 finding 命中过不重发,目标消失即回收键(修复后回归再告警)。事件 `type=integrity`(**零迁移零存储改动**);攻击步骤复用中心已映射 `attack_type`(`backdoor`/`webshell`/`rogue_account` 经 `tacticLookup`→ ATT&CK **persistence** 推进链),配置类弱点用描述性未映射 `config_exposure`。`entities.file=目标` + `TraceKey=wordpress:<目标>`,与 FIM/webshell 同文件事件缝链。`checksum_enabled` 默认开，`checksum_manifest_dir` 默认 `/opt/security-agent/core-manifests`；DB 级审查与相对迁移的 `WP_CONTENT_DIR` 支持仍留后续。

### EyouCMS 专项检测采集器（`agent/internal/collector/eyoucms`）
定时**只读**巡检 web 根下的每个 EyouCMS(易优CMS,基于 ThinkPHP 5)安装,逐站点跑 4 类 checker,命中即发 `integrity` 事件。定位与 WordPress 采集器一致——在 FIM 通用内容扫描之上叠加 **EyouCMS/ThinkPHP 结构语义**:每条检查都是一次确定性的本地文件读取或 `stat`,无外部库、无网络、无特权系统调用,**永不写、永不执行、有界读**(`io.LimitReader`,512 KiB/文件);单站扫描有 `maxFilesPerScan=6000` 上限。纯标准库、可移植(非 EyouCMS/非 Linux/缺文件自动退化为空)。五文件把「发现 + 编排 + 共享工具(`eyoucms.go`,无前缀独占核心名与 `suspiciousPHPHead`/`walkFiles`/`readFileLimited` 等) / 4 类检测」显式拆开,并行开发用不相交前缀(`core*`/`upl*`/`ext*`/`cfg*`)避免同包碰撞。
- **站点发现（`eyoucms.go`）**：在 `roots`(默认 `/www/wwwroot`,与 FIM 同源)下 `WalkDir` 有界发现——深度上限 `maxWalkDepth=4`、访问上限 `maxDiscoveryVisits=100000`、站点上限 `MaxSites=64`;判据 `core/`+`application/` 目录并存(EyouCMS 把 ThinkPHP 框架目录改名为 `core/`)**且**至少一个 EyouCMS 独有标记——`data/conf/version.txt` 版本文件、根级 `weapp/` 插件目录、`template/pc` 主题目录、或 `application/database.php` 凭据文件——命中的根不再下钻(避免把子目录当第二个站),即读 `data/conf/version.txt` 首个非空行抽版本号,交四个 checker。
- **核心完整性（`core.go` + `checksum.go` + 共享 `corecheck`）**：结构事实继续捕获 `core/` 框架注入、根级植入 loader 与安装向导残留；M4.5a 另以 `<manifest_dir>/eyoucms/<version>.json` 做 `core/` 的精确逐版本 SHA-256 校验并报告四类偏差。编译期 scope 排除 `application/database.php`、`data` 与上传区；清单缺失代表未知而非失陷，结构 finding 对同目标优先。
- **weapp 版本清单（`weapp_inventory.go` + 平台安全打开器）**：M4.8a 只枚举官方根级 `weapp/<Code>/config.php`；每配置最多 64 KiB、4096 token，词法解析且绝不执行 PHP，只接受顶层字面量 code/version，code 必须与大驼峰 ASCII 目录逐字节一致。Linux 逐段 `openat(O_NOFOLLOW)` 并核验普通文件；每站 1024 项、生态 4096 组件。缺失/动态/冲突/不安全对象令 `complete=false`，已确认版本仍可正向命中但不能关闭旧事实。
- **上传/静态目录（`content.go`,`upl*` 前缀,3 finding)**：`uploads/` 与 `public/static`·`public/upload`·`public/uploads` 按设计只应存静态资源,故**按位置定性**——任何 PHP 家族脚本落此即 webshell(`ey_uploads_php`/critical/`webshell`,读内容仅富化证据、**缺 marker 绝不降级**);`x.php.jpg` 类双扩展(PHP token 作严格中间段、末扩展非 PHP,要求 ≥3 段)——`ey_uploads_disguised`/high;`.htaccess` **重新启用** PHP 处理器(刻意只匹配"开启方向",对 `deny`/`engine off` 加固不误报)——`ey_uploads_htaccess_exec`/high。三检测每文件互斥短路。
- **扩展面隐身持久化（`extensions.go`,`ext*` 前缀,4 finding)**：专打框架/上传目录之外的驻留点——`weapp/`·`data/weapp/`·`application/plugins/` 第三方插件/应用里的混淆或请求驱动 PHP 后门=`ey_weapp_backdoor`/critical/`backdoor`;`data/runtime` 自动生成的 ThinkPHP 缓存/日志目录被手植可执行 PHP(缓存/日志投毒)=`ey_runtime_backdoor`/critical/`backdoor`;自动加载的应用钩子(`application/common.php`·`tags.php`·`function.php`·`extend/function.php`,近乎每请求执行)被注入=`ey_app_hook_injection`/high/`webshell`;标签式 `.htm`/`.html` 模板内嵌 PHP(须**同时**含 PHP 开标签**且**触发 `suspiciousPHPHead`,正常标签模板不误报)=`ey_template_php`/high/`webshell`。每站点 target 去重兜底。
- **凭据文件泄露/注入/调试（`config.go`,`cfg*` 前缀,4 finding)**：`application/database.php` 藏 DB 凭据、`data/sqldata`·`data/backup` 藏含口令哈希的 SQL 备份,是全站皇冠珠宝——**凭据脱敏铁律**贯穿(读文件仅判 marker **名字**、证据由常量+名字合成、字节即弃,**任何口令/密钥/哈希值绝不进 Title/Detail/Evidence/Data**;单测断言哨兵口令绝不出现在任一 finding 字段)。可读的 `database.php`/`config.php` 备份副本(11 名,由 ≥2 个凭据键名 marker 确认是真配置,被 web 服务当纯文本吐出)=`ey_config_backup_exposed`/high/`config_exposure`;活配置(`database.php`/`config.php`,本应纯 return 数组)里注入代码 sink=`ey_config_injection`/critical/`backdoor`;web 根下可读的 SQL 转储/备份归档(`.sql`/`.gz`/`.zip`/`.tar`/`.bak`,**仅开 1 字节验可读即弃、绝不读转储体**)=`ey_sql_backup_exposed`/high/`config_exposure`;ThinkPHP `app_debug` 生产开启(泄露路径/SQL/栈,`app_trace` 仅作裸 bool 入 `Data`)=`ey_debug_enabled`/medium/`config_exposure`。
- **编排与缝链（`eyoucms.go`）**：`Collector` 单 goroutine ticker(默认 **10 分钟**,`scan_interval_seconds` 可配),启动即先扫一遍;去重键 `category|id|target`——同 finding 命中过不重发,目标消失即回收键。事件 `type=integrity`(**零迁移零存储改动**)，`entities.file=目标` + `TraceKey=eyoucms:<目标>` 与 FIM/webshell 同文件事件缝链。`checksum_enabled` 默认开，`checksum_manifest_dir` 默认 `/opt/security-agent/core-manifests`；DB 级 `ey_admin` 只读审查已由默认关闭的 M4.235a 独立采集器完成。

### 蜜罐诱饵文件采集器（`agent/internal/collector/honeypot`）
在专用蜜罐目录里布放"诱饵"文件——看似诱人的 `.env` 数据库凭据、`wp-config` 备份、`config.php`、SQL 导出——正常业务从不引用它们,故对它们的**任何访问按定义即可疑**,是一条**主动式高置信 tripwire**(与前面被动巡检的采集器互补:不猜恶意特征,只等攻击者上钩)。**读盘纪律比其余采集器更严——只 `stat(2)` 诱饵,绝不读取诱饵内容**:既不把假凭据读进进程内存(凭据安全),也避免采集器自己读诱饵反而推进其 atime 造成**幽灵 read 误报**;篡改检测靠**不可伪造的 `ctime`** 兜底(`utimes` 改不动 ctime,故攻击者原地改内容再回抹 mtime 仍会被抓)。纯标准库、确定性、可移植(非蜜罐/非 Linux/缺目录自动退化为空);平台元数据(atime/ctime/inode)隔离在 build-tag 后(`stat_linux.go`/`stat_other.go`,Windows 本地可编译、Linux 目标取真值)。owner 契约(`honeypot.go`)+ 三个不相交前缀的 checker(`wat*` 差分 / `bas*` 持久化 / `dep*` 布放)并行开发、集中集成。
- **诱饵发现与指纹（`honeypot.go`）**：在 `dirs`(默认 agent 自有目录 `/opt/security-agent/honeypot`)下 `WalkDir` 有界发现——深度上限 `hpMaxWalkDepth=4`、诱饵数上限 `MaxDecoys=256`、仅常规文件(跳符号链接/设备/套接字);每个诱饵只 `stat` 出 `Decoy` 指纹(size/mode/inode/mtime/ctime/atime,**从不 `open`**),按文件名启发式归类到中心 `honeypot_files.kind` 词汇(`credentials`/`backup`/`config`/`db_dump`)。
- **差分引擎（`watch.go`,`wat*` 前缀,纯函数)**：把基线快照与新快照按绝对路径 diff,每 tripwire 出一条 `Finding`,证据只含**合成元数据、绝不含诱饵内容**——诱饵被改(size/mtime/ctime/mode/inode 任一变)=`hp_decoy_modified`/critical/`write`(**write 压制 read**:改过的文件绝不再报读);诱饵消失=`hp_decoy_deleted`/critical/`delete`;蜜罐目录冒出非诱饵新文件(攻击者投放)=`hp_dir_intruder`/high/`new`;**仅当 `watch_reads` 开启**,诱饵仅 atime 前进而写字段不变=`hp_decoy_read`/high/`read`。结果按 `(Target, Category)` 全序排序,与 Go map 迭代序无关。
- **基线持久化（`baseline.go`,`bas*` 前缀)**：整份诱饵 map 走 `encoding/json` **原子写**(同目录 temp + `chmod 0600` + `rename`);优雅退化——文件缺失(首启)/空文件/损坏 JSON 一律回空基线、绝不 panic 或卡启动,损坏基线下一轮静默重建。`baseline_path` 留空则纯内存(重启静默重建基线,不产生陈旧诱饵误报)。
- **诱饵布放（`deploy.go`,`dep*` 前缀,唯一写路径)**：可选 `deploy=true` 时把 4 个内置诱饵模板**幂等**布放进 `dirs`——`O_EXCL` **永不覆盖**已存在文件、`hpWithin` 二次断言**绝不越界**到 `dirs` 之外、只创建常规文件从不删/改/truncate;每个模板凭据值**全为非功能占位**(主机指向不可路由的 `.invalid` TLD、密钥是显式占位串,失窃诱饵永远认证不了真服务),且**正文不含 "honeypot"/"decoy"/"fake" 字样**以对攻击者保持可信。`deploy` 默认 **false**(严格只读),运维也可手工往蜜罐目录放诱饵。
- **编排与缝链（`honeypot.go`）**：`Collector` 单 goroutine ticker(默认 **60s**,诱饵集小、代价可忽略),`Run` 先(可选)布放→载基线→**冷启动**(空基线)静默建基线并只发**一条** `Info` 汇总事件(而非逐诱饵刷屏)→随后每 tick 全量重扫、整集替换基线并持久化。事件 `type=honeypot`(中心枚举与白名单**已含 honeypot**、并有专表 `honeypot_files`/`honeypot_hits`——**零迁移**);`Data["attack_type"]` 走中心 `tacticLookup` 推进 kill chain——`honeypot_read`→**credential_access**、`honeypot_write`/`honeypot_delete`→**defense_evasion**、`honeypot_new`→**persistence**、兜底 `honeypot_tripwire`→**discovery**。`entities.file=目标` + `TraceKey=honeypot:<目标>`,与 FIM/webshell 同路径事件被攻击链缝成一条。**部署注意**:蜜罐目录应排除在备份/杀软扫描外,否则 read 信号会有噪音(故 `watch_reads` 默认关)。

### 多站点隔离基线核查采集器（`agent/internal/collector/siteguard`）
宝塔(BaoTa)服务器上一台机器常并存几十个站点,若它们**共享 docroot、互相嵌套、目录 world-writable、全跑同一系统用户、或用符号链接互相穿透**,任一站点被拿下就能横向读写其余租户——这正是"多站点隔离"要抓的越权面。`siteguard` 用**只读**方式把这层隔离基线核查出来:解析 vhost + 发现根目录 → 产出站点清册 + 6 项隔离审计 → `type=vuln` 事件(中心 `event_type_t` 枚举与白名单**已含 vuln**、`sites` 表已存在——**零迁移**)。读盘纪律严格——**只 `stat` + 有界读配置,绝不写/执行/改**;vhost 读经 `io.LimitReader` 有界(`sgMaxVhostBytes=512KB`)、docroot walk 有界(`sgMaxWalkDepth=4`/`sgMaxWalkEntries=20000`、`WalkDir` **不跟随符号链接**);**绝不回显任何 DB 口令/密钥字节**。owner 契约(`siteguard.go`)+ 三个不相交前缀的 checker(`vhp*` 解析 / `dis*` 发现 / `aud*` 审计)并行开发、集中集成;平台属主(uid→用户名)隔离在 build-tag 后(`owner_linux.go` 读 `syscall.Stat_t`/`owner_other.go` 退化),Windows 本地可编译、Linux 目标取真值。
- **vhost 解析（`vhostparse.go`,`vhp*` 前缀,纯字符串函数）**：`parseNginxVhost`/`parseApacheVhost` 把 nginx `server{}`(server 级 `root` 优先、`location` 内 `root` 忽略、累加 `server_name`、`listen` 变体、注释剥离、首个 `fastcgi_pass` 胜出)与 apache `<VirtualHost>`(`ServerName`+`ServerAlias`+`DocumentRoot`、引号路径、大小写不敏感、`SetHandler` 尽力取 PHP socket)解析成中间 `vhSite`。纯标准库、无副作用、可单测。
- **站点发现（`discover.go`,`dis*` 前缀）**：`discoverSites` 依次 nginx vhost 目录 → apache vhost 目录 → 回退根(`roots` 下一级子目录当 docroot)→ 按 `Domain\x00DocRoot` 去重合并 → 补属主(系统用户 = docroot owner)→ 排序 → `MaxSites` 封顶。读文件走 `dis` 有界读,`log` 可为 `nil` 安全。
- **隔离审计（`audit.go`,`aud*` 前缀）**：`auditIsolation` 跑 6 项——跨站共享 docroot(`shared_docroot`/high)、嵌套 docroot(`nested_docroot`/high)、world-writable docroot(`world_writable_docroot`/high,查 `perm&0o002` 且非 sticky)、docroot root 属主(`docroot_owner_root`/medium)、无用户隔离(`no_user_separation`/medium,多站点共用同一系统用户)、跨站符号链接(`cross_site_symlink`/high,有界 `WalkDir` 抓一个站点软链穿透到另一个 docroot)。属主类检查跳过 `SystemUser==""`,非 Linux 自动 no-op。
- **编排与缝链（`siteguard.go`）**：`Collector` 单 goroutine ticker(默认 **15 分钟**,基线弱点慢变、代价可忽略),`Run` 立即首扫 + 之后每 tick 全量重扫;`gather` 先发现站点(无站点→静默退空)→一条 `Info` `site_inventory` 汇总(稳定去重键,清册变动不刷屏)+ `auditIsolation`。`emitFindings` 用 `seen`/`alive`-prune 跨扫描去重:同一弱点只报一次、清除后 alive-prune 遗忘、回归时再报(单 goroutine,无锁)。事件 `type=vuln`,`Data{attack_type,category,rule,target,domain,system_user,...}`、`entities.file=docroot`+`entities.user=系统用户`、`TraceKey=site:<docroot>`。跨租户**真实**突破指标经中心 `tacticLookup` 推进 kill chain——`cross_site_symlink`/`nested_docroot`→**lateral_movement**、`world_writable_docroot`→**privilege_escalation**;纯配置弱点(`shared_docroot`/`docroot_owner_drift`/`site_isolation`)与 `vuln` 事件类型本身**故意不映射**(慢变基线弱点不该推进 kill chain 阶段,与 vulnscan 的 misconfig 同理)。

### 中心站点清册入库 + 事件 `site_id` 盖章（`center` M3.7b，零迁移）
M3.7a 只在 agent 侧核查隔离态势;M3.7b 把清册在中心侧**结构化入库**并给**任意**来源事件盖上站点归属,实现跨采集器的多租户关联。**零迁移**——`sites` 表与 events/findings 上可空 `site_id UUID` 列在 `0001_baseline` 已就位、无外键、`vuln` 已在白名单。
- **agent 清册富化（`siteguard.go/inventoryFinding`）**：在既有 `site_count`/`sites`(`[]string`,向后兼容)之外新增 `site_records`(每条 `domain`/`doc_root`/`source`,已知时才带 `system_user`/`php_version`),随 inventory 事件(`EventVuln` + `category=inventory`)抵达中心。**只搬 5 个非机密字段**——绝不落 DB 口令/密钥/hash/token/uid,未解析属主/未知 PHP 整键省略而非落空串。
- **中心存储（`storage.SiteStore`,opt-in）**：`UpsertCensus` 单事务先锁定并证明父 Server/组织，再检查该 Server 的全部活跃 Site，任何跨组织行整批失败；随后做 **census-replace**:load 现存 `doc_root→id`(first-wins)→逐条受 org/server 谓词保护的 UPDATE(命中保原 id,下游 `site_id` 引用不断裂)或 INSERT(空 domain 兜底为 doc_root、空字段落 `NULL`)→清册缺席的 + 折叠掉的重复 doc_root 一并软删(`deleted_at=now()`)并复核影响行数。**空清册是 no-op**,畸形 payload 永不能整服清库。`ListSiteRoots(org,server)` 同样证明父行并拒绝混租户清册，按 docroot 长度倒序、恒非 nil。pgx uuid 强转 + `= ANY($1::uuid[])` + `"system_user"` 双引号避 PG16 保留字。
- **盖章接线（`processor.go/WithSites`）**：纯内存 `siteResolver`(RWMutex·最长 docroot 前缀·边界感知 `srWithin` 不吞兄弟目录)按 server 懒加载;每条 event/finding 落库前 `siteIDFor`——**优先信任** agent 已带的 `SiteID`,否则对 `entities.file` 做 `Resolve`。inventory 事件到达即 `UpsertCensus` 并热重载 resolver。`SiteStore` 不并入 `Store` 联合接口,store 支持才**类型断言**自动启用(纯富化,与 chains 同风格);未接 `WithSites` 则整体旁路、`site_id` 恒空。

### 会话录像存储、回放与 Agent 元数据摄取（`center` M3.8a / M4.237a）
"黑客行为录像"要能回放,前提是录像先能**在中心侧安全落库并被读出来**。M3.8a 先把这一层——**存储契约 + 只读回放 API**——落地,复用 `0001_baseline` 已存在的 `session_recordings` 表。用户批准后，M4.237a 选择不引入 ptrace/eBPF/PTY 原文采集，而以既有 Event 管道摄取默认关闭的可疑进程元数据帧；迁移只增加 Event 来源幂等列与最小 Worker 权限。
- **拆读写的存储契约（`storage/recordings.go`,纯标准库）**：按消费者切成 `RecordingWriter`(写)/`RecordingReader`(读)/`RecordingStore`(并集)三接口——契约文件**不引 pgx**,故 api 层伪实现零 DB 依赖、测试全走内存。DTO:`RecordingInput`(写入面)、`RecordingMeta`(列表元信息,`omitempty` 折叠空字段)、`StoredRecording`(含 `Timeline []RecordingEvent` 的详情面)、`RecordingListQuery`(过滤/分页)。
- **脱敏纪律前置于存储层（`SanitizeTimeline`/`NormalizeSessionKind`/`validINET`）**：录像**只承载**谁(`actor_user`)/从何而来(`src_ip`)/何时(`ts`)/**一句脱敏动作摘要**(`detail`)——中心**绝不解析、绝不回显任何凭据/密文字节**,脱敏由 agent 侧在采集时完成,中心只做**长度/条数夹取与类别归一**、永不做内容处理。`SanitizeTimeline` 夹条数(≤`MaxRecordingTimeline`)+ 夹单条 `detail` 长度(≤`MaxRecordingDetail`,截断走 `utf8.RuneStart` 回退**绝不切断一个 rune**、仍是合法 UTF-8)+ 归一 `kind`(白名单 `exec`/`file`/`net`→否则 `other`),**返回全新切片不就地改入参**,空时间线返回 `nil`;`NormalizeSessionKind` 把未知会话类别收敛为 `other`(白名单 `ssh_pty`/`webshell`/`reverse_shell`/`other`);`validINET` 用 `net.ParseIP` 兜掉畸形/带端口/带主机名的 `src_ip`(落 `NULL`,防 `$N::inet` 转型让整行 INSERT 抛错)。
- **pgx 实现（`storage/recordings_postgres.go`,`var _ RecordingStore = (*Postgres)(nil)`）**：`SaveRecording` 收束时间线后 `json.Marshal` 整存 JSONB,空时间线兜 `"[]"`(与列 `DEFAULT '[]'` 同义、**绝不写 JSON `null`**)、可空文本列走 `nullStr`、起止时间走 `nullTime`、`org_id`/`server_id` 显式 `::uuid` 转型,`RETURNING id::text`。`ListRecordings` 用 `COALESCE(jsonb_array_length(timeline),0)` **在库内**算事件数(列表不把整条时间线拉进内存)、`host(src_ip)` 去 INET 掩码、`server_id`/`trace_key`/`session_kind` 非空才作精确过滤(与 `ListReports` 同款动态 `add()` 拼参、占位符一一对应绝不嵌串)、`created_at DESC` 分页、结果恒非 nil。`GetRecording` 按 `id=$2::uuid AND org_id=$1` **双条件**定位(租户隔离,`pgx.ErrNoRows` 一律映射 `ErrNotFound`→api 回 404 而非 500)、把 timeline JSONB 解码回 `[]RecordingEvent`、`EventCount` 由 `len(Timeline)` 回填。
- **只读回放 API（`api/recordings.go`,直接依赖 `storage.RecordingReader`）**：读-only 面无需生成器包装,handler 直接吃窄读接口。三路由——`GET /api/v1/recordings`(分页元信息,按 `(created_at,id)` 复合 keyset，旧 offset 兼容，nil items 强制 `[]`)、`/recordings/{id}`(整条 `StoredRecording`,`ErrNotFound`→404)、`/recordings/{id}/replay`(**直出**有序时间线 JSON 数组供前端播放器逐帧遍历,nil 时间线恒序列化为 `[]`)。三路均经 JWT claims/orgScope 执行租户隔离。
- **接线（`cmd/api/main.go/buildRecordingsHandler`）**：`RecordingReader` **不并入** `Store` 联合接口——`buildRecordingsHandler(st storage.Store, …)` 的形参是 `storage.Store` **接口**(不能对具体 `*Postgres` 断言),内部 `st.(storage.RecordingReader)` 断言成功才挂路由、否则告警跳过(诚实接线而非 panic);dev-mode(开放)与 JWT+RBAC 保护 mux **两处均已注册**。
- **Agent 摄取（M4.237a）**：process collector 只在既有可疑规则命中时附加一帧 `recording_v1`；Center 从 Agent 映射取得租户/Server，不信任正文身份，并以 `source_event_id` 幂等落库。原始终端、命令参数、环境、内存、路径和文件正文不采集；若未来需要这些高侵入能力，必须重新进行独立产品与安全设计，不能把当前批准外推为长期授权。

### 提权面基线核查采集器（`agent/internal/collector/privesc`）
一台主机上**能抬升权限的程序集合**——setuid/setgid 二进制,加上携带 **Linux 文件能力**(`security.capability` xattr)的文件——既是入侵者滥用的提权面,也是其入侵后扩张的落脚点:一个带已知 GTFOBins 技巧的合法 setuid-root、`/tmp` 里攻击者植入的一份 setuid `bash` 副本、嫁接到某 helper 上的一枚 `cap_setuid`/`cap_dac_override`。`privesc` 用**只读**方式把这层提权面核查成基线:在一组 root 下枚举该面 → setuid/setgid 审计 + 文件能力审计 → `type=vuln` 事件(中心 `event_type_t` 枚举与白名单**已含 vuln**——**零迁移**)。这是**态势基线**而非运行时 EDR 探针:每项检查都是对磁盘元数据的纯确定性读取(取 mode 位的 `lstat` + 取能力 blob 的 `getxattr`),无外部情报、无网络、无特权 syscall。owner 契约(`privesc.go`)+ 三个不相交前缀 checker(`dis*` 发现 / `su*` setuid/setgid 审计 / `cap*` 能力审计)并行开发、集中集成;能力读取隔离在 build-tag 后(`xattr_linux.go` 发一次 `syscall.Getxattr`/`xattr_other.go` 退空),Windows 本地可编译、Linux 目标取真值。
- **编排与缝链（`privesc.go`）**：`Collector` 单 goroutine ticker(默认 **15 分钟**,提权面慢变、代价可忽略),`Run` 立即首扫 + 之后每 tick 全量重扫;`gather` 先发现提权文件(无则静默退空)→ `suidAudit` + `capAudit`。`emitFindings` 用 `seen`/`alive`-prune 跨扫描去重:同一弱点只报一次、清除后 alive-prune 遗忘、回归时再报(单 goroutine,无锁)。事件 `type=vuln`,`Data{attack_type,category,rule,target,...}`、`entities.file=二进制路径`、`TraceKey=vuln:<path>`(与 vulnscan 同前缀,和 FIM/webshell 同路径的信号缝进一条链)。四类 `attack_type` 经中心 `tacticLookup` **全部映射 privilege_escalation 推进 kill chain**——`suid_unexpected`(白名单外 setuid-root)/`sgid_unexpected`(白名单外 setgid)/`suid_suspicious_path`(setuid/setgid 落在可写/临时/web/家/隐藏目录或 setuid 解释器/shell)/`capability_escalation`(危险文件能力);泛化兜底 `priv_baseline` **故意不映射**(慢变基线不该推进 kill chain 阶段,与 vulnscan 的 misconfig、siteguard 的态势键同理)。
- **发现（`dis*`,有界只读 walk）**：`discover` 逐 root 走 `WalkDir`,双重封顶——深度 `peMaxWalkDepth=12`(超限 `SkipDir`)+ 全 root 合计访问项 `MaxEntries`(默认 2 万,超限 `SkipAll`);跳过非常规文件(`d.Type()&fs.ModeType != 0`,**不跟随符号链接**),仅对**带可执行位**的文件读能力 xattr;凡 setuid||setgid||有能力即收进 `privFile`(纯快照:路径 + `fs.FileMode` + 解码后的能力名),按清洗后的路径去重(重叠 root 只收一次)。
- **setuid/setgid 审计（`su*`,白名单 + 分级）**：`suidAudit` 对每个文件**setuid 位优先于 setgid**判定(两位都带的文件只按 setuid 出一条)。setuid 分支:落在可疑路径(`/tmp`/`/var/tmp`/`/dev/shm`/家/root/web/`/mnt`/`/media`/隐藏段)→ critical `suid_suspicious_path`、是解释器/shell(`bash`/`sh`/`perl`/`python*`/`env`/`find`/`vi`… + `python` 前缀)→ critical `suid_shell`、白名单(`su`/`sudo`/`passwd`/`mount`/`pkexec`…)未命中 → high `suid_unexpected`、命中则静默。setgid 分支同构降一档(可疑路径 → high、白名单未命中 → medium)。`suSuspiciousPath` **OS 无关**(走 `path` 包 + 反斜杠归一、段感知前缀、隐藏段探测),故纯测试在 Windows 上确定可跑。
- **文件能力审计（`cap*`,纯字节解码 + 能力表）**：`decodeCaps` 是**纯函数**——解 `vfs_cap_data` blob:`magic_etc` 低 4 字节掩 `0xFF000000` 取 revision(rev1 12B / rev2 20B 交错双字 / rev3 24B 带 rootid),permitted 集 = `lo | (hi<<32)`,bit→名(0–40 已知,未知落 `cap_<n>`),`<4 字节`/截断/未知 rev 一律返回 nil。`capAudit` 按能力表分级:含危险能力(`cap_setuid`/`cap_setgid`/`cap_dac_override`/`cap_sys_admin`/`cap_sys_ptrace`/`cap_bpf`…)且落可疑路径 → critical、含危险能力(标准路径)→ high、仅良性能力(`cap_net_raw`/`cap_net_bind_service`…)且落可疑路径 → medium、仅良性且标准路径 → 静默;`Data.dangerous_caps` 只记危险子集。因 `decodeCaps`/`capAudit` 全纯,能力逻辑在任意 OS 上单测,只有 `getxattr` 走 build-tag。
- **sudo 授权审计（`sudoers.go` + `sudo_open_*`）**：M4.9a 只寻找明确的高风险免密 root 授权。解析官方 include、续行、标签继承及 User/Runas/Cmnd_Alias；为避免模拟不完整导致误报，主机范围不是字面量 ALL、混合 PASSWD/NOPASSWD、别名未知/循环、限制为非 root RunAs、固定安全命令或固定参数时均跳过。命令参数缺省按 sudoers 官方语义视为可传任意参数；显式 `""` 只对无参即能执行/写入的 shell、解释器和编辑器告警。Linux 打开链拒绝中间/最终符号链接；事件只携合成类别与源行号，不复制策略正文。
- **读盘纪律 + 可移植**：全程**只 `stat`(mode 位)+ `getxattr`(能力 blob),绝不写/执行/改**——核查提权面本身绝不能改动它;walk 有界且不跟随符号链接;非 Linux 构建 `readCaps` 退空,退化为纯 setuid/setgid 位审计(`fs.FileMode` 可移植),`discover` 的夹具树测试在 Windows 跳过(setuid 位不可表达),由 Docker Linux gate 作准。

### Web 日志采集（`agent/internal/collector/weblog`）
尾随 nginx/apache 访问日志，打攻击特征标，只上送安全相关子集。
- **尾随**：每个 access.log 一个 goroutine，复用 `util/tailer`（`FromEnd` 跳历史、抗 logrotate/copytruncate）；errgroup 风格，任一出错取消同组，`ctx` 取消干净退出。
- **解析**：`combined` 格式解析器，处理引号内空格/转义、`request` 拆 `method/path/query/proto`、`bytes -`→0、坏时间戳容错、畸形行安全丢弃。
- **特征打标**：对 **URL 双重解码**后的 path+query+UA 用预编译正则匹配 `scan / sqli / xss / upload / lfi / rce`，高危优先（`rce>lfi>sqli>upload>xss>scan`），`matched` 附全部命中；识别 `..%2f`/`%252e` 编码绕过与 sqlmap/nikto/nmap 等扫描器 UA。
- **控量**：正常流量**刻意不上送**（原始留证由磁盘 access.log 承担），仅攻击命中或 `401/403` 命中敏感路径才发 `weblog` 事件（带 `site_id`、`ip`、`url`、`attack_type`、`matched`）。

配置（`agent/configs/agent.yaml`）：
```yaml
collectors:
  fim:
    enabled: true
    paths: ["/www/wwwroot"]
    scan_interval_seconds: 30
    baseline_path: /opt/security-agent/data/fim-baseline.db
    max_file_size_mb: 16
    webshell:                            # 敏感文件增改时的内容级 webshell 静态研判
      enabled: true
      max_file_bytes: 2097152            # 单文件有界读上限（2 MiB）；0 = 用默认
  weblog:
    enabled: false                     # 按安装列出 access.log 后开启
    access_logs: ["/www/wwwlogs/example.com.log"]
    site_by_log: { "/www/wwwlogs/example.com.log": "example.com" }
  process:
    enabled: true
    scan_interval_seconds: 15          # procfs 快照周期；<=0 用默认 15s
  network:
    enabled: true
    scan_interval_seconds: 30          # /proc/net 快照周期；<=0 用默认 30s
  vulnscan:
    enabled: true
    scan_interval_seconds: 900         # 配置/权限基线核查周期；<=0 用默认 900s（15 分钟）
  persist:
    enabled: true
    scan_interval_seconds: 300         # 持久化/后门驻留点巡检周期；<=0 用默认 300s（5 分钟）
  sshkeys:
    enabled: true
    scan_interval_seconds: 600         # SSH authorized_keys + PAM 驻留基线巡检周期；<=0 用默认 600s（10 分钟）
    # 只读：绝不写/执行；authorized_keys 只暴露 key 类型+SHA256 指纹+注释，原始 key blob 绝不外发
  wordpress:
    enabled: true
    roots: ["/www/wwwroot"]            # 在这些根下发现 WordPress 安装（与 FIM 同源）
    scan_interval_seconds: 600         # WordPress 专项巡检周期；<=0 用默认 600s（10 分钟）
    max_sites: 64                      # 单次扫描站点数上限；<=0 用默认 64
    checksum_enabled: true             # 使用本地受信任逐版本清单核验核心文件；Agent 不访问公网
    checksum_manifest_dir: /opt/security-agent/core-manifests
    # 只读：绝不写/执行；读 wp-config 时绝不回显任何数据库凭据/密钥
  eyoucms:
    enabled: true
    roots: ["/www/wwwroot"]            # 在这些根下发现 EyouCMS（易优CMS/ThinkPHP5）安装（与 FIM 同源）
    scan_interval_seconds: 600         # EyouCMS 专项巡检周期；<=0 用默认 600s（10 分钟）
    max_sites: 64                      # 单次扫描站点数上限；<=0 用默认 64
    checksum_enabled: true             # 只核验编译期允许的 core/；绝不读取 application/data/uploads
    checksum_manifest_dir: /opt/security-agent/core-manifests
    # 只读：绝不写/执行；读 database.php 及 SQL 备份时绝不回显任何数据库凭据/口令哈希
  honeypot:
    enabled: true
    dirs: ["/opt/security-agent/honeypot"]  # 蜜罐目录；留空即用 agent 自有目录
    scan_interval_seconds: 60          # 诱饵重扫周期；<=0 用默认 60s
    baseline_path: /opt/security-agent/data/honeypot-baseline.json  # 留空=仅内存
    deploy: false                      # 唯一写路径：true 时把内置诱饵幂等布放进 dirs（O_EXCL 永不覆盖、绝不越界）
    watch_reads: false                 # 开启 atime 只读命中检测（默认关，避免 relatime/备份/杀软噪音）
    max_decoys: 256                    # 单次跟踪诱饵数上限；<=0 用默认 256
    # 只 stat 诱饵、绝不读内容（防假凭据入内存 + 防采集器自读推进 atime 误报）
  siteguard:
    enabled: true
    nginx_vhost_dirs: ["/www/server/panel/vhost/nginx"]   # 宝塔 nginx vhost 目录；留空用默认
    apache_vhost_dirs: ["/www/server/panel/vhost/apache"]  # 宝塔 apache vhost 目录；留空用默认
    roots: ["/www/wwwroot"]            # 回退根：其下一级子目录当 docroot 发现（与 FIM 同源）
    scan_interval_seconds: 900         # 多站点隔离核查周期；<=0 用默认 900s（15 分钟）
    max_sites: 128                     # 单次扫描站点数上限；<=0 用默认 128
    # 只 stat + 有界读 vhost（io.LimitReader 512KB）；绝不写/执行/改；绝不回显 DB 口令/密钥字节
  privesc:
    enabled: true
    roots: []                          # 枚举 setuid/setgid/能力文件的根；留空用采集器默认(/usr /bin /sbin /opt /etc /tmp /var/tmp /dev/shm /root /home + web 根)
    scan_interval_seconds: 900         # 提权面核查周期；<=0 用默认 900s（15 分钟）
    max_entries: 200000                # 单次扫描访问文件系统项上限（全 root 合计）；<=0 用默认 200000
    # 只 stat（mode 位）+ getxattr（能力 blob）；有界 walk 不跟随符号链接；绝不写/执行/改
```

### Agent 本地响应执行器（`agent/internal/response`）
自动封禁攻击源 IP，双后端可选、可回滚、全程审计。
- **后端**：`iptables`（`SENTINELEDR` 自定义链，IPv6 走 `ip6tables`）或 `nftables`（`inet sentineldr` 表 + `blocklist4/6` interval set）。经统一 `Backend` 接口抽象，命令 Runner 可注入以便单测。
- **安全**：封禁前 `net.ParseIP` 校验，杜绝命令注入；白名单（IP/CIDR，默认含 `127.0.0.1`、`::1`）永不封；同一 IP 锁内去重。
- **审计**：每次动作产出 `response` 事件，记录 `action / method / reason / rules_before / rules_after`（Before/After 快照，供回滚与合规）。
- **故障边界（M4.45a）**：Firewall 的 `Name/List/Block/Unblock` 及审计 `emit` 均按不可信依赖处理；error/panic 只产生固定类别，不回显 shell/后端正文。Block 失败释放预留供新事件重试；显式或 TTL Unblock 失败则保留 active/TTL 租约，避免规则仍存在但状态已丢失。方法名在装配时规范为最多 64 字节 ASCII 标识，异常回退 `unknown`。
- **TTL**：`block_ttl_seconds`（默认 86400，0 = 永久）到期由 `Sweep` 自动解封。
- **触发**：检测事件带 `recommend=block_ip` 且 `entities.ip` 时执行；否则忽略。
- **统一管线边界（M4.46a）**：关联器与响应器 panic 只淘汰当前分支并写固定类别，统一消费者继续处理后续事件；派生回调分别只接受 `correlation`/`response` 类型。只有精确 `recommend=block_ip` 才调度响应，最多 16 个并发动作，饱和时不阻塞持久上报。停机先等待在途响应完成，再同步排空其迟到审计事件，最后才由 Shipper 冲刷并关闭持久缓冲。

配置（`agent/configs/agent.yaml`）：
```yaml
response:
  auto_block: false             # 安全默认值；仅在完成白名单/回滚验证后显式开启
  block_method: iptables      # iptables | nftables
  block_ttl_seconds: 86400    # 0 = 永久
  whitelist: ["127.0.0.1", "::1"]
```

### 自动封禁闭环 / center→agent 命令通道（`center/internal/analysis/scan/responder.go` · `center/internal/ingest` · `agent/internal/command`）
把「中心研判高危 finding」到「agent 落地 DROP 并回执」缝成一条**可审计、可回滚、幂等**的闭环。指令**搭 agent 心跳的响应体下发**——agent 主动发起、天然穿透 NAT/防火墙、复用既有 mTLS 与 ~30s 心跳节律,无需中心反连 agent,零新增监听面,且在 Docker gate 内可端到端真跑。
- **决策入队（center `responder`）**：worker 在 finding 生成后按严重度阈值决策——finding 携带有效 `entities.ip` 且 `severityRank(severity) >= AUTOBLOCK_MIN_SEVERITY`(info<low<medium<high<critical)时,向 Postgres `agent_commands`(迁移 `0004`)入队一条 `block_ip` 指令。`WithResponder(store, minSeverity, ttlSec)` **opt-in、nil-receiver 安全**；M4.35a 起 `EnqueueCommand` panic/error 都由局部 `callEnqueueCommand` 围栏收敛为失败布尔值，日志不接触 error/recovered value，finding 后响应失败不会把事件送回 Redis pending。
- **命令存储（`storage.CommandStore`）**：`EnqueueCommand` 用 `(org_id,agent_id)` CTE 验证目标归属，不存在/跨租户统一 `ErrNotFound→404`；`PendingCommands(agentID,limit)` 以证书 CN 查待发命令并 JOIN `agents` 复核 org；`AckCommand(agentID,result)` 必须同时匹配命令 id、证书 agent 与租户一致性。迁移 `0006` 以复合外键约束新写入，历史异常未终结命令保留证据但隔离为 failed。
- **心跳搭载下发（center `ingest.handleHeartbeat`）**：`drainCommands` 先按序消费请求体里的 `acks`(逐条 `AckCommand`),再 `PendingCommands` 取一批未决指令塞进心跳响应。**`agentID` 恒取自客户端证书 CN(服务端已验签)**,故指令永远只能发给证书对应的那个 agent,无法为他人伪造。全 best-effort:存储错误只记日志、心跳退回纯存活确认,绝不因命令通道故障拖垮心跳;bring-up(nil store)下类型断言失败,命令通道自动禁用。
- **agent 幂等执行（`command.Executor` → `response.Manager`）**：`Run(ctx, cmds)` 逐条校验 UUID、受控 action/IP、UTF-8/控制字符/字节预算与非负安全 TTL 后分派 `block_ip`/`unblock_ip`。M4.43a 起每条 firewall panic 独立恢复，error/panic 都只产生合成 failed ACK 与固定日志，后续命令继续；非法 IP/action 也不回显原输入。落地继续复用本地响应执行器的白名单、保留 IP 拒绝、按 IP 加锁去重、Before/After 审计及 TTL 自动解封。
- **心跳载荷与重试（`agent/internal/core/transport`）**：`heartbeatLoop` 持 `pending` ACK；每拍调用由 M4.43a 同 goroutine 边界恢复 panic、合成 error，失败保留 `pending` 下一拍重试且不回显原值。成功返回仍二次限制最多 32 条并逐条校验规范 UUID，超量/畸形整批不执行；双侧幂等保证重复投递安全。
- **默认关闭**：自动封禁是有副作用的响应动作,须运维显式 opt-in(`AUTOBLOCK_ENABLED=1` + 已接库)。

worker 自动封禁环境变量：

| 变量 | 说明 |
|------|------|
| `AUTOBLOCK_ENABLED` | `1`/`true` 且已接库(`DATABASE_URL` 已配)才启用自动封禁决策,**默认关** |
| `AUTOBLOCK_MIN_SEVERITY` | 触发入队 `block_ip` 的最低 finding 严重度(`info`\|`low`\|`medium`\|`high`\|`critical`,默认 `high`) |
| `AUTOBLOCK_TTL` | 下发封禁的存活时长(Go duration,如 `24h`/`12h`,到期 agent 侧自动解封,默认 `24h`) |

中心 ingest 侧命令通道**随已接库自动启用**(bring-up nil store 退回纯存活心跳),无需额外开关;下发的指令与 agent 心跳身份共用同一客户端证书 CN。

### 威胁情报富化（`center/internal/analysis/threatintel` · `analysis/scan/processor.go`）
把「一条携带公网 IP 的 finding」在**落库前**用**中心侧 IP 信誉研判**富化一遍,恶意 IP 自动提分——让本处于自动封禁阈值之下的边界 finding 越过阈值,直接喂给上文 M2.6 的自动封禁闭环,缝成**检测 → 情报 → 处置**的完整闭环。全程**内存、离线、确定性**,可在 Docker gate 内真跑。
- **信誉内核（`threatintel.Service`）**：`Score(ctx, ip) (Verdict, bool)` 聚合一组**可注入提供方**得出 0–100 分——`score = MAX(各提供方)`、`categories = 各提供方并集(排序)`、`sources = 各提供方分值映射`、`country` 取首个非空。M4.31a 起 Provider 的 `Name/Lookup` 与可选 Store 的 `Get/Put` 均经同 goroutine 共享边界调用：panic/error 只产生固定降级日志，绝不回显原值，单个坏扩展不阻断健康 provider；Provider 名称先限制 256 字节扫描，再收敛为最多 64 字节的小写 ASCII 标识才进入 Sources/持久化。M4.32a 再把网络响应严格限制为 1 MiB（读取 `limit+1` 判超限，读取错误合成），Assessment/Store Verdict 在缓存前统一钳制分数、2 字母国家码、类别/来源数量与 64B ASCII 标签；Store IP 恒绑定查询键、不得伪造 Reserved，超限无序 Sources 失败关闭。降级裁决只走 30 秒短负缓存。命中即写 **内存 TTL 缓存**(默认 1h、容量 8192),同一 IP 一个窗口内只查一次外部。
- **保留/内网短路（`reserved.go/classifyReserved`）**：非路由地址(loopback/link-local/RFC1918/ULA/组播/广播 + CGNAT/文档段/基准段等保留 CIDR)**直接判 0 分、`Reserved=true`,绝不触达任何网络提供方**——既省调用,又**杜绝把服务器自身内网地址误判为外部威胁而误封**。
- **可注入提供方**：内置**离线 CIDR 黑名单**(`Blocklist`,从文件加载,纯本地零网络)+ **AbuseIPDB** + **OTX** + **GreyNoise**(Community 端点,`classification==malicious`→85、`riot`/`benign`→0 分入聚合、`noise+unknown`→40「scanner」、未收录 404 记无观点;均经 `Doer` 接口注入 HTTP 客户端,**缺 API key 即该提供方禁用**、优雅降级);Docker gate 里只挂离线黑名单/伪提供方,**确定性、离线**。
- **只抬不降的富化接线（`processor.go/enrichThreatIntel`）**：finding 落库前读 `entities.ip`——未带 IP / 保留地址 / 信誉分 < `THREATINTEL_MIN_SCORE` 时**原样放过**;否则按 `severityRank` **只抬升**严重度(`Severity(score,minScore)`:≥85→critical、否则 high,**绝不降级**已有更高严重度)、抬高 `Score`,并**浅拷贝 entities 后**写入 `threat_score`/`threat_cats`/`threat_country` 标注(clone-before-write,**不污染来源事件**其它引用者)+ 追加中文情报叙述。抬升后的严重度立刻被 M2.6 responder 复用,越阈值即自动封禁。
- **opt-in、nil 安全**：`WithThreatIntel(svc, minScore)` 仅在 `svc!=nil && Providers()>0` 时激活,与 `WithResponder`/`WithSites` 同为 nil-receiver 安全的独立装配方法,核心 `NewProcessor` 接线不变;**默认关**,须 `THREATINTEL_ENABLED=1` 显式启用。
- **持久化信誉层 + 只读查询 API（M2.8/M4.31a,零迁移）**：内存 TTL 缓存之上再挂一层**跨 worker / 跨重启共享**的信誉层——`Service.WithStore(store)`(opt-in、nil 安全)让 `Score` 走「保留地址短路 → 内存命中 → **读穿**(库命中即用剩余 TTL 回填内存)→ 查提供方 → 缓存 → **写穿**(仅当**完整且 `Score>0`**)」;**降级裁决(提供方报错被低估)与干净 0 分裁决都不落库**,前者不该带整 1h TTL 传遍全体、后者会在扫描洪流下把表撑爆。所有 Store panic/error 均由共享边界恢复/合成并继续 provider 回退或返回既有裁决，绝不因持久化故障中断富化、也不把底层正文写日志。`threatintel` 与 `storage` 两包**始终互不依赖**(前者不引 DB、后者不引 analysis),互转由 `cmd/worker` 的 `persistentIntelStore` 适配器完成(`ErrNotFound→found=false`,与 `scan.Alerter` 同一"端口在核心、适配在装配"打法)。复用 `0001_baseline` 已存在的全局(无 `org_id`)`threat_intel` 表;新增**只读**端点 `GET /api/v1/threat-intel/{ip}`(非法 IP→400 且不查库、未沉淀→404;**绝不触发对外查询、绝不写库**)。

worker 威胁情报环境变量：

| 变量 | 说明 |
|------|------|
| `THREATINTEL_ENABLED` | `1`/`true` 才启用 IP 信誉富化,**默认关** |
| `THREATINTEL_MIN_SCORE` | 触发富化/标注的最低信誉分(0–100,默认 `50`;低于此分不抬升不标注) |
| `THREATINTEL_CACHE_TTL` | 信誉结果内存缓存时长(Go duration,如 `1h`/`30m`,默认 `1h`) |
| `THREATINTEL_BLOCKLIST` | 可选:离线 CIDR 黑名单文件路径(纯本地、零网络,每行一个 CIDR/IP) |
| `ABUSEIPDB_API_KEY` | 可选:配置则启用 AbuseIPDB 提供方,留空则该提供方禁用 |
| `OTX_API_KEY` | 可选:配置则启用 AlienVault OTX 提供方,留空则该提供方禁用 |
| `GREYNOISE_API_KEY` | 可选:配置则启用 GreyNoise Community 提供方,留空则该提供方禁用 |
| `REPUTATION_SWEEP_INTERVAL` | 信誉过期后台清扫节拍(Go duration,如 `5m`/`1h`,默认 `5m`;仅已接库时启用) |

至少配置一个可用提供方(离线黑名单 / AbuseIPDB / OTX / GreyNoise)富化才生效;全无提供方时 `WithThreatIntel` 自动旁路,`finding` 不带情报标注。保留/内网 IP 恒不触达网络提供方、恒不被富化。**信誉过期清扫循环**(`internal/reputation`,随已接库自动启用)周期物理删除 `threat_intel` 表中已过期(`expires_at <= now()`)的信誉行,补齐 M2.8 读取侧惰性过滤(只隐藏不删除)的另一面,防过期数据无限堆积;`expires_at` 为 NULL 的「永不过期」行绝不误删。

### Center AI 扫描分析（`center/internal/analysis/{ai,aiconfig}`）
对 WebShell/FIM/weblog 命中的可疑代码片段做 LLM 研判，输出攻击类型/风险等级/置信度/修复建议。
- **Provider 抽象**：`deepseek`（**推荐默认**，托管 OpenAI 兼容 API，默认模型 `deepseek-chat`）——单价低，可把**更多候选**送去研判、做更精细的扫描；`anthropic`（官方 Go SDK，默认 `claude-opus-5`）用于追求最高研判质量的云端；`local`（OpenAI 兼容 `/chat/completions`，对接 vLLM/Ollama/LocalAI）用于**离线/私有化/数据主权**场景。三者结构化输出一致，下游评分/告警无感切换。
- **发送前脱敏**：`Redactor` 在任何外发前屏蔽密钥/口令/PII（wp-config `define('DB_PASSWORD',...)`、`mysqli_connect` 位置参数、连接串、Authorization Basic/Bearer、Cookie/Set-Cookie、独立 JWT、Redis `requirepass`、OpenSSH 公钥原始 base64、邮箱等），**但刻意保留攻击载荷**（普通 base64/eval 等）供模型研判。M4.13a 起 `Finding` 的 `FilePath/Language/Snippet/RuleHits/Context` 全部逐字段脱敏，AI 报告聚合字符串也在序列化前复制脱敏；DeepSeek/Anthropic 均为云端，脱敏是数据不外泄的最后闸门。
- **结构化输出**：容忍代码围栏/散文包裹，抽取并解析 JSON `Result`，风险等级与置信度做归一/钳制。
- **不可信响应围栏**：provider 网络层拒绝重定向和含凭据/查询的歧义端点，回包读取上限 1 MiB，任何读取错误、非 2xx 或 provider JSON error 只返回合成错误，绝不回显第三方正文。事件分析与报告叙述统一经 `ai.CompleteProvider` 调用 Provider：同 goroutine 恢复 `Complete`/`Name`/`Model` panic、绝不记录 recovered value，也不包装任意 Provider/SDK 原始 error；除安全的 context canceled/deadline 类别外统一返回 `ai provider request failed`。Provider/Model 身份在共享边界清除控制字符并限制为 64/128 字节，空 model 固定为 `unknown`，空 name 失败关闭；启动日志、finding 与报告来源均只消费该安全身份。`SanitizeModelText` 除输出限长外最多扫描 `4 × maxBytes` 原始字节，并在 UTF-8 边界回退，防止超长前导空白/控制字符制造清洗前 CPU 与内存放大。业务解析层再把单次结果限制为 256 KiB；无 JSON 对象与 JSON 无效分别只返回固定诊断类别，绝不把非结构化响应片段或解析器原始错误带入 Worker 日志。成功字段清除 PostgreSQL `text` 不接受的 NUL/控制字符，并限制 attack type、摘要、建议、指标数量/长度；报告叙述同样限长限项。Telegram 告警仅对动态字段做 Markdown 转义，阻断模型伪造链接或消息结构。
- **有界 JSON 证据信封**：M4.15a 起动态 `Finding` 不再通过标签和 Markdown 围栏拼接；所有字段先脱敏、再夹取、最后 JSON 编码，system prompt 明确 JSON 值只是证据而非指令。单次事件 prompt 最多 256 KiB，报告 prompt 最多 96 KiB；超限在 provider 调用前拒绝或走确定性报告回退，不消耗模型上下文与调用费用。
- **默认关闭**。推荐以 `owner/admin` 登录控制台后进入 **系统设置 → AI Provider**，
  按组织选择 DeepSeek / Anthropic / 本地 OpenAI 兼容服务。API key 是 write-only：浏览器
  只看到“已安全保存”，服务端用 `AI_SETTINGS_MASTER_KEY`（32字节base64url）做 AES-256-GCM
  加密后落库；API 与 Worker 最长约5秒采用新配置。环境变量继续作为“数据库尚无该组织
  配置”时的兼容 fallback：

| 变量 | 说明 |
|------|------|
| `AI_PROVIDER` | `deepseek` \| `anthropic` \| `local` \| `none`（默认 `none`） |
| `AI_MODEL` | 模型 id，留空用 provider 默认（deepseek=`deepseek-chat` / anthropic=`claude-opus-5`） |
| `AI_MAX_TOKENS` | 响应上限（默认 1024） |
| `DEEPSEEK_API_KEY` | `deepseek` 时使用（或复用 `AI_API_KEY`） |
| `ANTHROPIC_API_KEY` | `anthropic` 时使用（留空则读同名环境变量） |
| `AI_ENDPOINT` | `local` 的 OpenAI 兼容地址（如 `http://vllm:8000/v1`）；亦可覆盖 `deepseek` 端点（默认 `https://api.deepseek.com`） |
| `AI_API_KEY` | `local` 可选 Bearer；`deepseek` 亦可用它传 key |
| `AI_SELFTEST` | `1` = 启动时用一条样本做连通性自检 |
| `AI_SETTINGS_MASTER_KEY` | 管理界面保存 API key 的32字节base64url主密钥；一键安装自动生成，生产必须独立备份和轮换 |

### Center 攻击链关联（`center/internal/analysis/chain` · `analysis/scan/chainglue.go`）
worker 在 finding 入库后**尽力而为**地把相关 finding 缝成攻击链(设计见 [架构 §6.1](docs/01-architecture.md))。仅在已接库(`DATABASE_URL` 已配)时启用；Create/Append/Merge/Rollup 各自经 panic/error 合成边界调用，不回显 Store 原值，失败不触发事件重投；Append/Merge 失败仍尽量刷新链头。关联窗口由 worker 环境变量 `CHAIN_WINDOW`(Go duration，如 `30m`/`1h`,默认 `30m`)调节;`<=0`/非法值回落默认，绝不把窗口塌成 0(否则每条信号独立成链=等于关闭关联)。

### Agent ↔ Center 传输层（`agent/internal/core/{transport,buffer,shipper}` · `center/internal/{pki,ingest}`）
Agent 采集到的事件经**持久离线缓冲**可靠上送安全中心，网络中断不丢事件、恢复后有序补投、中心侧幂等去重。
- **线路**：mTLS 之上的 REST（`POST /api/v1/enroll`、`POST /api/v1/events:batch`）。架构文档明确将其列为 gRPC 的等价降级路径（同一套证书/端点）；纯 Go 标准库实现、可完整单测。gRPC 流式作为 P2 性能优化保留，`Transport` 接口对管线屏蔽实现差异。
- **注册（enroll）**：Agent 本地生成 ECDSA P-256 密钥，仅上送 CSR（**私钥永不出主机**）；中心用一次性令牌校验后由 CA 签发客户端证书并返回 `agent_id`（证书 CN）+ CA 证书；令牌一次性消费。CA 证书随安装**带外下发**到 Agent 用于校验中心（不使用 `InsecureSkipVerify`，无 TOFU）。
- **离线缓冲**：`bbolt` 持久队列，键为桶 `NextSequence`（**跨重启单调**，即中心去重键）；容量上限（默认 20 万条）到顶按最旧淘汰并计数；`Dequeue` 为 peek、投递确认后 `Ack` 删除。活跃计数走内存 O(1)，避免热点路径上 `Stats()` 全表遍历。
- **投递语义**：`Shipper` 冲刷循环 `Dequeue → Send → Ack`——**至少一次 + 有序**；仅中心确认（`acked_seq`）后才 `Ack`，故“发送后崩溃”只会重投一批、被中心按 seq 去重。M4.44a 起每个 Buffer/Transport 调用均在当前 goroutine 隔离 panic/error；成功 Dequeue 还必须满足批量上限及非零严格递增 seq，ACK 序号在调用 Transport 前冻结。M4.107a 起可持久/传输序号上限与 PostgreSQL `BIGINT` 对齐为 `9223372036854775807`：到达上限后旧队列仍可排空，但新 Enqueue 固定失败，禁止回绕。Dequeue/Send 失败绝不 ACK，Send 成功但 Ack 失败则保留整批重投，失败值不进入日志。中心不可达时缓冲增长直至恢复。
- **延迟注册**：Agent 启动不阻塞于中心可达性——首个 `Send` 才注册，其间事件持久堆积；令牌未下发/CA 缺失时降级为**独立模式**（本地检测+响应照常，仅不上送）。
- **健壮性**：`Send` 对瞬时错误（网络/5xx）做有界指数退避重试；关机时 `drain → 最终冲刷 → 关闭 buffer/transport`，把在途事件先落盘再补投。Transport 即使关闭失败或 panic，Buffer 关闭仍独立尝试，避免网络适配器故障阻断持久队列落盘释放。

配置（`agent/configs/agent.yaml`，留空 `center.endpoint` 即独立模式）：
```yaml
center:
  endpoint: "https://center.example.com:8443"
  enroll_token: "<one-time-token>"
  tls: { ca: /opt/security-agent/certs/ca.crt, cert: .../agent.crt, key: .../agent.key }
  buffer_path: /opt/security-agent/data/buffer.db
  buffer_max_entries: 200000
  batch_size: 256
  flush_interval_seconds: 2
```

本地 Compose 已运行时，推荐直接生成单文件一键安装包，不再手工复制 CA、编辑 YAML 或把
token 放进 shell 历史：

Owner也可在Web控制台进入“资产 → 安装新探针”，生成只返回一次的同类`.run`包并查看注册、在线、
Sites发现与升级阶段。浏览器刷新后不能重新下载旧包；遗失时应签发新的短期包，旧token到期后失效。

```powershell
cd deploy
pwsh -File .\New-AgentInstaller.ps1 -CenterAddress 192.168.50.234 -Architecture amd64
```

`CenterAddress` 必须是目标 Linux 实际访问 Center 的 IP 或 DNS；省略时仅在本机恰有一个
默认路由 IPv4 时自动选择。脚本会把地址加入 ingest 证书 SAN、生成并只播种一次性 token
哈希、交叉编译 Agent，输出 `deploy/artifacts/sentineledr-agent-linux-amd64.run`。把该敏感
文件经可信通道传到 Linux 后只需：

```bash
sudo bash ./sentineledr-agent-linux-amd64.run
```

安装器会校验包、拒绝覆盖已有安装、安装并启动 systemd、等待 mTLS 注册，随后原子清空
YAML 中的明文 token 并重启验证。注册成功后应删除 `.run` 文件；它在被消费前等同于凭据。
该流程不通过 SSH 自动控制目标机，也不把 token 放入 URL、命令行或日志。

中心 ingest 环境变量（见 [docker-compose](deploy/docker-compose.yml)）：`CA_CERT` / `CA_KEY`（CA 材料，缺失则自举生成）、`ENROLL_TOKENS`（逗号分隔的一次性注册令牌）、`INGEST_ADDR`、`INGEST_SERVER_DNS` / `INGEST_SERVER_IPS`（服务器证书 SAN）、`AGENT_CERT_TTL`；`REDIS_URL`（设置则事件发布到 Redis Stream，留空为仅日志的 bring-up 模式）；`REDIS_ALLOW_PLAINTEXT`（默认关闭，仅受控内网 `redis://` 可显式设为 `1`，跨主机/外部 Redis 应使用校验证书的 `rediss://`）；`EVENTS_HMAC_ACTIVE_KID` / `EVENTS_HMAC_KEYS`（Redis 启用时必填，并与 worker 保持同一 active+previous 独立 keyring）。Compose 另要求互异的 `REDIS_ADMIN_PASSWORD` / `REDIS_INGEST_PASSWORD` / `REDIS_WORKER_PASSWORD` / `REDIS_REPLAY_PASSWORD` / `REDIS_RETIRE_PASSWORD`：admin 只驻留 Redis 容器供健康/带外管理，ingest、worker、一次性 quarantine replay 与一次性退役 cursor 回收各使用自己的 ACL 用户；API 不取得 Redis URL 或凭据。五者仅接受 32–128 字节 base64url 安全字符，生产必须覆盖本地 bring-up 值。每个角色还可临时配置同规则的 `REDIS_ADMIN_PREVIOUS_PASSWORD` / `REDIS_INGEST_PREVIOUS_PASSWORD` / `REDIS_WORKER_PREVIOUS_PASSWORD` / `REDIS_REPLAY_PREVIOUS_PASSWORD` / `REDIS_RETIRE_PREVIOUS_PASSWORD`；全部十个 active/previous 槽位必须全局互异，应用与健康检查始终只使用 active。Redis 容器另接受规范十进制字节值 `REDIS_MAXMEMORY_BYTES`（数据集 256 MiB–1 TiB，默认 512 MiB）与 `REDIS_CONTAINER_MEMORY_BYTES`（容器硬限不超过 2 TiB，默认 1 GiB）；两者须 4 KiB 对齐，后者至少比前者多 50% 加 64 MiB，并必须与实际 cgroup 上限完全一致。

Redis ACL 凭据轮换必须按三阶段执行：① 把新值写入对应 active、旧值写入 previous，重建 Redis 使两者同时可认证；② 滚动 ingest/worker/replay/retire 工具配置与健康检查到新 active；③ 清空 previous 并再次重建 Redis，确认旧值返回 `WRONGPASS`。ACL 文件只存两把凭据各自的 SHA-256 哈希。该过程提供受控重叠窗口，但仍依赖 Redis 重建/重启与外部编排，不承诺零停机、自动轮换或立即撤销已泄露进程内凭据。

Redis AOF 固定使用 `appendfsync always`，每批写命令在向客户端返回前完成 `fsync`；rewrite 期间也不允许跳过。`aof-load-truncated no` 使尾部不完整时启动失败，运维须先备份 volume，再用 `redis-check-aof` 检查并显式决定恢复方式，禁止服务自动截掉可能已获 ACK 的最后事实。该策略以 I/O 延迟和吞吐换取更强持久性；宿主、虚拟化层或磁盘控制器虚假兑现 `fsync`、磁盘满与 rewrite 空间不足仍不在其保证内。

隔离回放只能逐条带外执行，且旧 quarantine 没有保存原 TLS 证书指纹；下面的确认只表示运维接受这一历史绑定缺口。工具会先用当前证书指纹重新执行 Agent/Server 授权，再复验旧 HMAC、用 active key 重签并保留原证据：

```bash
docker compose --profile tools run --rm quarantinectl \
  -id '1700000000000-1' \
  -agent 'aaaaaaaa-1111-4a11-8b11-111111111111' \
  -fingerprint '<当前客户端证书 DER 的 64 位小写 SHA-256>' \
  -approve-unbound-source
```

不得将它包装成自动扫描或后台重放。被吊销/删除/未建档/指纹错配的身份、错误 HMAC、退役 key、篡改字段或 Redis 容量不足都会固定失败，且不删除 quarantine、不写完成 marker。

永久退役 Agent 的 ingest cursor 也只能逐个带外回收。先吊销 Agent 并保留 tombstone，停止或隔离会代表该 Agent 接入的 ingest，等待在途请求结束，再执行：

```bash
docker compose --profile tools run --rm retirecursorctl \
  -agent 'aaaaaaaa-1111-4a11-8b11-111111111111' \
  -fingerprint '<退役客户端证书 DER 的 64 位小写 SHA-256>' \
  -approve-permanent-retirement \
  -approve-ingest-quiesced
```

工具只在 Agent 自身仍为 revoked、tombstone 与证书指纹匹配时删除单个摘要 cursor；父 Server 吊销/删除不构成永久退役证明。不得增加 TTL、自动扫描或顺带删除 raw/quarantine/marker。授权检查后已进入的 batch 仍可能重建 cursor，因此 ingest 未真正静默时必须修正后重跑。

### 事件管线（`center/internal/pipeline` · `center/internal/analysis/{triage,scan}`）
ingest 接收的事件经 **Redis Stream** 流转到分析 worker，至少一次交付、可水平扩展。

```
ingest ──XADD──▶ stream "events:raw" ──XREADGROUP──▶ worker 消费组 "analysis"
                                        │                     │
                                        └── XAUTOCLAIM ◀──────┘（重抢滞留条目）
```

- **生产者**（`pipeline.Producer`）：结构上同时满足 `ingest.Sink` 与 `ingest.AtomicBatchAcceptor`。M4.105a 起生产路由在读取正文/触碰 Redis 前，先以 PostgreSQL 核对证书 CN 对应 Agent、父 Server 未吊销/未删除且 SHA-256 DER 指纹精确匹配；吊销或指纹错配固定 403，授权库故障固定 503，未知 batch 保留在 Agent 本地等待认证 heartbeat 建档，Redis 配置也不再允许缺 PostgreSQL 启动。通过授权后，生产 Server 才整批验证、编码并以独立 HMAC-SHA256 active key签名固定 domain/version、stream、kid、Agent UUID、精确 Event JSON 与 Center 时间，再由单个 Lua 读取按 stream 摘要隔离的 per-Agent cursor，仅为 `seq>high` 的事件各写一条固定六字段流记录（`agent_id/event/ts/sig_v/kid/mac`），最后推进 cursor。序号按十进制字符串长度/字典序比较，不经过 Lua double；M4.107a 将脚本、Go 成功值与 HTTP 入口统一限制到 PostgreSQL `BIGINT` 正数上限，两个 ingest 副本并发同批或已提交响应丢失后重试只会新增一次。M4.108a 新增一次性退役工具：只有 Agent 自身 revoked tombstone、库内证书指纹、永久退役确认与 ingest 静默确认全部成立，才用独立 retire ACL 幂等删除单个 cursor；`ProvisionAgent` 同时拒绝冲突复活 revoked 行。M4.94a 起 XADD 不携带 `MAXLEN/MINID` 裁剪，Redis 使用 `noeviction`；M4.104a 起 Compose 同时设置显式数据集 `maxmemory` 与更高的容器 cgroup 硬限，容量失败上抛给 ingest（→ HTTP 503 → Agent 保留缓冲重投），禁止以驱逐事实换取假成功。Producer/Consumer 共用有界 URL/TLS/连接资源边界。M4.101a/M4.103a 下 ingest ACL 只开放精确原始流和固定 cursor 命名空间需要的 `PING/XADD/GET/SET/EVAL`，仍不能读取事件、删除、裁剪或管理消费组。Lua 运行时错误不回滚已执行命令，因此容量耗尽、Redis 进程/AOF 故障仍是完成不明窗口，由 Agent 重投与下游 `(agent,seq)` 幂等吸收；不宣称 exactly-once。
- **消费者**（`pipeline.Consumer`）：新消费组从 `0-0` 启动，因此 Worker 晚于 ingest 启动也不跳过 backlog；既有组遇 `BUSYGROUP` 只保留原游标。M4.98a 起 Consumer 在 JSON 解析、资产查询和 Handler 前用 active/previous 有界 keyring验签；无签名、错误 MAC、未知 kid、额外字段或被篡改信封固定诊断并 owner-aware ACK，正文与密钥材料不进日志。M4.107a 起即使 MAC 合法，超出 `9223372036854775807` 的事件序号仍在查库/Handler 前按 poison 固定处置，避免 PostgreSQL 永久失败占据 PEL。处理成功才 `XACK`；普通 handler error 留存 PEL 待重试；M4.29a 起 handler panic 同样在最外层调用边界恢复，panic 条目保持 pending 且同批后续事件继续处理。M4.30a 起 panic recovered value 与普通 Handler error 都被视为不可信扩展输出，日志只写固定类别及事件 ID/Agent/序号，绝不调用/回显任意 error 正文。M4.96a 起活跃 Handler 按 `MinIdle/3` 续租，Lua 在同一原子操作内核对 owner 后刷新 idle；续租失败、结果畸形或 owner 已转移都会取消旧 Handler并废弃迟到结果，最终 ACK 也只允许当前 owner 执行。M4.97a 起只有 `ResolveAgent` 确认不存在的固定类别进入有界隔离：默认等待 15 分钟且至少投递 2 次，随后 Lua 原子核对 owner/delivery、精确读取源信封、`XADD events:quarantine` 并 `XACK` 原 PEL；源 stream 不 `XDEL`，quarantine 不做 `MAXLEN/MINID` 裁剪且完整保留签名字段。M4.106a 起只有逐条带外工具能在当前证书重新授权、人工确认旧证书不可追溯、严格复验 12 字段和原 HMAC 后，以 active key 重签写回 raw；摘要 marker 让并发/响应丢失重试返回同一 ID，原 quarantine 始终保留。M4.99a 起后台 Lua 原子枚举全部现存组，以每组 `last-delivered-id` 与最早 PEL 的较小值计算全局水位，再叠加默认 24h retention；Redis 7 用有界的近似 `XTRIM MINID` 保守少删，异常则整拍零裁剪。M4.100a 起当前 managed group 每 10 分钟原子检查 consumer 元数据，只删除 idle≥24h、非当前实例且 `pending=0` 的陈旧条目；单拍最多 64 个、多 Worker 以 lease 节流，优雅退出也只有自身 PEL 为空才自删。有 pending 的旧 owner 必须保留给 `XAUTOCLAIM`，绝不销毁/重置/自动重建组。M4.101a 起 worker ACL 只开放当前管线/Lua 需要的 Stream 子命令及四个精确键，拒绝 `XGROUP DESTROY/SETID`、`DEL/FLUSH*`、`CONFIG/ACL` 和任意其它 key；M4.106a 的 replay ACL 另行最小化且不赋予 API/worker。worker 崩溃、panic 或其它 error 遗留的 pending 条目仍由周期 `XAUTOCLAIM` 被存活 worker 重抢；无法解码的「毒丸」条目 ACK 丢弃并告警，绝不 wedge 整个组。新组仅能读取裁剪后仍保留的历史，删除/重建消费组是破坏性操作；Quarantine 仍不裁剪，不自动恢复且不提供 exactly-once，容量须监控，业务副作用仍须幂等。
- **消费池并发**（`EVENTS_CONCURRENCY`，默认 4）：单个 Consumer 把条目扇出到有界 goroutine 池并行处理——AI 研判是 I/O 密集（秒级往返），并发化显著提吞吐。无缓冲派发通道使池满时**天然回压** `XREADGROUP`（在途条目 ≤ 并发数）；关机时关闭通道**排空在途** handler，已成功条目用「取消解绑」的 context `XACK`（不因关机白丢重投）。`EVENTS_CONCURRENCY=1` 退化为单线程顺序消费；多 worker（消费组水平扩展）与单 worker 池并发正交叠加。
- **AI 升级门控**（`triage.Gate`，**可配置**）：把「便宜→更精细扫描」落成实际闸门——仅当事件类型 ∈ `AI_SCAN_TYPES`（默认 `webshell,fim,weblog`）、分数 ≥ `AI_MIN_SCORE`（默认 `1`，低阈值=送更多候选）且带可研判代码片段时，才升级到 `Analyzer.Analyze`。
- **处理与告警**（`scan.Processor`）：先**落库原始事件**（`InsertEvent`）→ 命中候选则 AI 研判 → 生成 finding 落库（`InsertFinding`）；AI 判定 `malicious` 且 finding 的**有效严重度** ≥ `AI_ALERT_MIN_RISK`（默认 `high`）时经**去重抑制**（`dedup.Suppressor`,同威胁窗口内折叠为一条,默认 5min)后发 Telegram。有效严重度按 Agent、AI、租户规则与情报结论**只抬不降**合并，告警文本、租户阈值和自动响应均使用同一值。**差异化失败处理**保证至少一次正确性:落库失败（事件/finding）**上抛错误**（条目留存 PEL 重试),AI/告警失败为**尽力而为**(记录后继续),避免坏 key/供应商抖动导致毒丸重放。可落库的 finding = AI 判定 `malicious` **或** agent 自身 severity ∈ {high, critical}（未送 AI 的高危事件仍产出 finding）。agent 映射经只读 `ResolveAgent` + `sync.Map` 缓存，未知身份保留 pending 等待 enroll/认证 heartbeat 建档，Redis 不能触发自动资产创建；`DATABASE_URL` 留空则落库禁用(bring-up 空跑)。
- **告警去重/抑制**（`internal/alerting/dedup.Suppressor`,投递前闸门）：按每通道独立的固定长度 `v2:SHA-256` 身份做**滑动窗口**去重；状态机严格区分 pending reservation 与 committed window，`Send` 成功才 `Commit`、失败 `Rollback`。同一次告警的允许路由批次内并行发送并等待全部完成，慢 Telegram 不再阻塞健康 Webhook；并行度由已注册 route 数严格限制，生产当前最多 2，全部继承 Handler context。每个 route 最外层恢复 sender panic；panic/error 均回滚本 route 票据并仅记录合成类别（不回显原值），因此第三方实现缺陷不会杀死 Worker、污染日志或阻塞其它通道。租户策略适配器同样经 panic/error 边界读取，失败时 fail-open 回退环境策略；无效 severity 有界清洗后仅记录固定类别。Telegram/Webhook 的 `http.Client.Timeout` 均为 10 秒且请求绑定 Handler context；请求创建、传输与第三方正文错误全部合成化，特别是不得返回含 bot token URL 的标准库原始错误。`formatAlert` 对所有动态展示字段设独立 UTF-8 字节预算，最坏 Markdown 转义后完整正文仍 ≤4096 字节；不对最终字符串硬切，避免破坏 UTF-8 或 Markdown 结构。投递不明按 at-least-once 允许重复。全局 `DefaultMaxKeys=8192`、单键 pending=64 均为硬上限，满载 fail-open；事件/finding 仍照常落库关联。

worker 事件消费环境变量：`REDIS_URL`（留空则消费者禁用、worker 空转）、`REDIS_ALLOW_PLAINTEXT`（默认关闭；仅受控内网明文 Redis 显式开启）、`DATABASE_URL`（留空则落库禁用；配置但连不上则启动即 fatal）、`EVENTS_STREAM`（默认 `events:raw`）、`EVENTS_GROUP`（默认 `analysis`）、`EVENTS_CONCURRENCY`（消费池并发，默认 4）、`EVENTS_RETENTION`（所有现存组安全水位后的最短保留期，默认 `24h`，范围 1h–30d）、`EVENTS_TRIM_INTERVAL`（安全水位维护周期，默认 `1m`，范围 10s–24h）、`EVENTS_TRIM_BATCH`（单拍近似裁剪工作上限，默认 4096，范围 1–65536）、`EVENTS_CONSUMER_CLEANUP_IDLE`（零 PEL consumer 陈旧阈值，默认 `24h`，范围 5m–30d）、`EVENTS_CONSUMER_CLEANUP_INTERVAL`（当前组元数据清理周期，默认 `10m`，范围 1m–24h）、`EVENTS_CONSUMER_CLEANUP_BATCH`（单拍删除上限，默认 64，范围 1–256）、`EVENTS_HMAC_ACTIVE_KID` + `EVENTS_HMAC_KEYS`（必填的独立信封 keyring，格式 `kid:base64[,previous:base64]`；每 key 解码后 32–64 B，最多 2 把）、`AI_SCAN_TYPES` / `AI_MIN_SCORE` / `AI_ALERT_MIN_RISK`、`ALERT_SUPPRESS_WINDOW`（同威胁告警去重窗口，Go duration，默认 `5m`，空/非法/非正回落默认）。旧无签名 stream 上线前必须排空，或改用新的版本化 `EVENTS_STREAM` 后同时发布 ingest/worker；没有长期 unsigned 兼容开关。离线扫描：`OFFLINE_AFTER`（agent 沉默多久判离线，默认 `90s`）、`OFFLINE_SWEEP_INTERVAL`（扫描周期，默认 `30s`）——均接受 Go duration（如 `2m`、`90s`），空/非法/非正回落默认；`DATABASE_URL` 未配则整个扫描循环跳过。定时安全报告（M3.3a/M4.130a/M4.131a）：`REPORT_SCHEDULE`（生成周期，Go duration，**留空即关闭**，启用后只允 1h–30d）、`REPORT_WINDOW`（每份报告覆盖的滚动窗口，默认 `24h`，只允 1h–90d）、`REPORT_FORMAT`（`html`\|`markdown`，默认 `html`）、`REPORT_LANG`（`zh`\|`en`，默认 `zh`）——任一显式坏周期/窗口都固定禁用且不回显原值；仅在 PostgreSQL 与已认证 Worker Redis 都可用时启用，每拍先竞争覆盖完整 schedule 且不主动释放的全局 cadence lease，Redis 失败时宁可缺拍也不无锁生成；AI 关闭/失败时叙述走确定性回退。

### 管理 API 层（`center/internal/{migrate,auth}` · `center/cmd/{migrate,adminctl}`）
数据库迁移、认证鉴权与资产查询的一体化管理面，把「事件落库」升格为「可登录、可管控的安全中心」。

- **内嵌正向迁移器**（`internal/migrate`，**非 golang-migrate**）：`//go:embed sql/*.sql` 打包 `NNNN_name.up.sql`，在专用连接上 `pg_advisory_lock` 串行化（多副本并发执行安全），`schema_migrations(version,name,applied_at)` 记录已应用，每条迁移各自事务。加载时校验版本从 1 连续、无空洞/重复。**刻意不引 golang-migrate**——只用已有的 pgx,零新增依赖、规避 go 版本冲突;`cmd/migrate` 作独立入口供 init 容器/CI 先于业务进程跑。
- **口令哈希**（`auth.HashPassword`/`VerifyPassword`）：argon2id（OWASP 参数 m=64MiB/t=1/p=4，16 字节随机盐），PHC 串存储，常量时间比对。存储层只接收算好的摘要,**明文绝不进 SQL 参数/日志**。
- **JWT（HS256）**（`auth.Issuer`）：显式防 alg-confusion——校验要求精确 `SigningMethodHS256` 并叠加 `WithValidMethods(["HS256"])`，强制 `WithExpirationRequired` + `WithIssuer`；密钥 <32 B 拒绝启动。Bearer 输入解析前限4 KiB，uid/org须为规范小写UUID、role为四态词表、sub须等于uid；所有失败只返回固定类别。
- **RBAC**（`auth.RequireRole`）：`owner>admin>analyst>viewer` 分级,`AtLeast` **默认拒绝**未知阈值;中间件解析 Bearer→校验→注入 claims,链式 `Middleware→RequireRole` 组合守卫受保护子路由。
- **登录与资产 REST**：`POST /api/v1/auth/login`(反枚举:用户不存在也照跑一次哈希以抹平时延,统一回 401);`GET /api/v1/servers`、`GET /api/v1/servers/{id}`、`GET /api/v1/agents`(status 过滤 + limit/offset 分页,详情不存在回 404)。
- **当前账户与 AI 设置 REST**：任意已登录角色可 `GET /api/v1/account` 并以
  `PUT /api/v1/account/password` 验证当前口令后只修改自己的摘要；成功后控制台主动退出。
  `admin/owner` 可 `GET/PUT /api/v1/settings/ai`，并通过`POST /api/v1/settings/ai/test`手动测试
  已保存的精确版本；密钥仅可写入、永不回显，连接测试也不接收浏览器密钥或返回模型正文，
  组织设置优先于环境 fallback。自助改密不改变角色/启停/用户名，也不会撤销已签发 JWT；旧令牌仍按原
  到期时间失效。
- **攻击链只读 REST**（`api/chains.go`，M3.1a）：`GET /api/v1/chains`(severity/status 过滤 + limit/offset 分页,按 `COALESCE(last_at,created_at)` 倒序即最近活跃优先);`GET /api/v1/chains/{id}`(链头 + 按 `seq` 升序的攻击时间线,不存在回 404)。与 findings/servers 同随 dev-open / JWT 保护两分支挂载。
- **AI 安全报告 REST**（`api/reports.go` + `analysis/report`,M3.3a）：把窗口内 findings/攻击链聚合成结构化安全报告(执行摘要/关键风险/处置建议三段叙述,中英文 HTML/Markdown),`POST /api/v1/reports`(按需生成并落库,query 优先/JSON body 回退;`from`/`to` 须成对且 RFC3339,`format`=html\|markdown、`lang`=zh\|en 白名单校验,201 + 落库报告);`GET /api/v1/reports`(分页/过滤列表,不含正文);`GET /api/v1/reports/{id}`(含正文 JSON);`GET /api/v1/reports/{id}/raw`(按 Format 定 `Content-Type` 直出正文,供浏览器查看/打印)。聚合(`Aggregate`)与渲染(`Render`)是纯函数、时间外注入,叙述(`Narrate`)在 AI 关闭/出错时优雅降级为规则化叙述(`Source="deterministic"`),故报告在无 AI 时照常生成;命中窗口扫描上限如实标注 `Truncated`、不静默截断。与 findings/servers 同随 dev-open / JWT 保护两分支挂载。
- **威胁情报只读 REST**（`api/threatintel.go`，M2.8）：`GET /api/v1/threat-intel/{ip}` 按 IP 反查 worker 富化路径**写穿**沉淀的持久化信誉(`net.ParseIP` 非法 IP→400 且不查库、未沉淀/已过期→404、内部错误→500 不外泄)。handler 只依赖窄读接口 `storage.ThreatIntelReader`(本包**不引 pgx**);**纯只读——绝不触发对外情报查询、绝不写库**,只回放已沉淀的信誉。与 findings/servers 同随 dev-open / JWT 保护两分支挂载。
- **心跳写**（`storage.HeartbeatWriter.UpdateHeartbeat`）：路由先以 mTLS 证书 CN + SHA-256 DER 指纹查询当前 Agent/父 Server 授权，revoked/deleted/指纹错配固定 403、数据库故障固定 503；通过后**单条 CTE 原子**重复状态与指纹守卫，刷新 agent(`last_heartbeat=now()`/`version`)并连带复活父服务器(`servers.last_seen_at=now()`)。状态仅从 `offline/enrolling` 提升为 `online`，不覆盖 `degraded`；只有确实不存在的 Agent 才按呈现指纹自愈入册，revoked/mismatch 绝不进入 Provision 或命令通道。无 Redis bring-up 可仅确认；生产 Redis 缺授权库则启动失败。
- **离线扫描回收**（`storage.LivenessSweeper.SweepOffline` + `internal/liveness.Loop`,worker 后台循环）：心跳的天然反面——心跳把活跃 agent 点亮,扫描把长期沉默者熄灭,使面板在线状态最终一致。判活时间取 `COALESCE(last_heartbeat, enrolled_at, created_at)`(优先最近心跳,从未心跳过的回落入册/建行时间,兜底 `created_at` 非空,绝不因 NULL 比较恒假而漏扫);**单事务**先把超阈 online agent 置 offline,再把因此不再拥有任何在线 agent 的 online 服务器一并置 offline,返回两者改动行数。仅动 `status='online'` 的行,**绝不覆盖 enrolling/degraded/revoked 或"复活"任何行**;全局扫描(不限 org,属运维动作);`staleAfter<=0` 直接拒绝(否则 `now()-0` 瞬间判死全部)。循环先立即扫一次(处理 center 重启期间掉线的 agent)再每 `OFFLINE_SWEEP_INTERVAL` 扫一次,**单次失败只记日志不中断**(库抖动下个 tick 自愈),与进程 ctx 同生命周期优雅退出;仅在已接库时启用(bring-up 无库可扫则跳过)。9 项单测覆盖:事务形状/阈值秒数、无过期资产零改动、非正阈值拒绝、agent 失败回滚,以及循环的立即+周期、错误容忍、取消停机、默认值回落。
- **引导管理员、MFA灾备与主密钥退役状态**（`cmd/adminctl`）：种子只建默认组织、**不含任何用户**(首个可登录账户的口令绝不写死进仓库/镜像);带外执行 `adminctl` 用 argon2id 哈希后幂等 upsert(同名 active 账户重跑即重置口令)。口令**只能**从 `ADMIN_PASSWORD` 环境变量读取，`-password` 明文标志会失败关闭；inactive 账户默认不复活，须由运维显式追加 `--reactivate`。唯一active Owner遗失TOTP与全部恢复码时使用独立灾备模式；该模式不读取`ADMIN_PASSWORD`，也不改变口令或账号状态。`-mfa-key-status`与`-refresh-key-status`是两个互斥、严格隔离的全局只读模式，不接受用户名/组织/角色参数，只输出各自阶段、聚合依赖数与退役就绪布尔值。
- **租户作用域强制**(`api/tenant.go` 的 `orgScope(r)`,M1.6c/M4.149a)：读面统一从已认证 Claims 取得组织；JWT 在注入 context 前已证明 uid/org 为规范 UUID、role 为四态词表且 sub==uid，空/畸形 org 固定401，绝不回落默认租户。仅当 JWT_SECRET 未设置、context 完全无 Claims 的显式 dev-open 模式才使用 `DefaultOrgID`。越权资源 UUID 仍因 org 谓词不匹配落404；`threat_intel` 作为无 org_id 的全局信誉表继续不经过本函数。

```bash
# 1) Compose 会自动按 dbroles → migrate 顺序引导七个 capability 与十四个 LOGIN 槽并迁移。
cd deploy && docker compose up -d --build
# 独立部署必须先以 bootstrap owner 执行 deploy/postgres/roles.sh，再只把
# sentineledr-migrate capability 的 A/B LOGIN 槽交给迁移器；0011 默认拒绝缺失角色，绝不回退 owner。
DATABASE_URL=postgres://sentineledr-migrate-a:REDACTED@db:5432/sentineledr center-migrate
# 2) 引导首个管理员（DATABASE_URL 必须使用 sentineledr-admin-a/-b 当前 active 槽，口令走环境变量）
DATABASE_URL=… ADMIN_PASSWORD='……' center-adminctl -username admin -role owner
# 唯一active Owner遗失全部第二因子时；须使用admin LOGIN槽的DATABASE_URL
DATABASE_URL=… center-adminctl -reset-mfa -approve-mfa-reset -username admin
# MFA主密钥轮换时检查全局旧依赖；不读取ADMIN_PASSWORD
DATABASE_URL=… center-adminctl -mfa-key-status
DATABASE_URL=… center-adminctl -refresh-key-status
# 3) 登录换 JWT
curl -X POST https://center:8080/api/v1/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"……"}'
```

PostgreSQL 每个职责使用 `POSTGRES_<SVC>_ACTIVE_SLOT=a|b`、active `POSTGRES_<SVC>_PASSWORD` 与只注入 `dbroles` 的可选 `POSTGRES_<SVC>_PREVIOUS_PASSWORD`。轮换固定三阶段：① 把 active 指向另一槽并放入新密码，同时把旧密码设为 previous 后运行 `dbroles`；② 滚动对应服务，按 `pg_stat_activity.session_user` 确认旧槽会话归零；③ 清空 previous 并重跑 `dbroles`，旧槽才会 `NOLOGIN PASSWORD NULL`。旧槽仍有会话时第三阶段固定失败且不自动踢连接。首次从 M4.113 无后缀 LOGIN 升级时，普通 `up` 只准备槽位并保留旧登录；滚完并确认七个旧 `session_user` 归零后，才可一拍设置 `POSTGRES_FINALIZE_LEGACY_LOGINS=1` 运行 `dbroles`，随后恢复 0。NOLOGIN、改密或清密码都不会撤销已经认证的会话，因此这不是即时撤销或自动 secret manager。

查询 / 管理 API（`cmd/api`）环境变量：`API_ADDR`（默认 `:8080`）、`DATABASE_URL`（留空则仅 `/healthz`，配置后启用资源端点）。服务固定 5s header / 15s request-read / 90s response-write / 120s keep-alive idle / 32 KiB header 预算；SIGINT/SIGTERM 给在途请求 10s 优雅关闭窗口，随后强制关闭。findings 查询支持 `server_id` / `severity`（可重复或 CSV）/ `status` / `limit`（默认 50，上限 200）以及成对 `before/before_id` 游标；servers/agents 支持 `status` 过滤与 `limit`、成对 `before/before_id` 复合游标，旧 `offset` 仅兼容；chains 支持 `server_id`/`severity`/`status` 过滤与 `limit`(默认 50/上限 200)/`offset` 分页；reports 支持 `server_id`/`kind` 过滤，recordings 支持 `server_id`/`trace_key`/`session_kind` 过滤，两者均以 `limit` + 成对 `before/before_id` 复合游标分页并兼容旧 `offset`；viewer 可读报告列表/详情/raw；`POST /api/v1/reports` 要求 analyst 以上并受每进程单在途、burst=2、refill=1/60s 的按需生成预算(AI 叙述经与 worker 同一套 `AI_PROVIDER` 等环境变量装配,关闭时走确定性叙述);`GET /api/v1/threat-intel/{ip}` 按 IP 反查 worker 写穿沉淀的持久化信誉(非法 IP→400 且不查库、未沉淀/已过期→404,**纯只读、绝不触发对外情报查询或写库**)。

| 变量 | 说明 |
|------|------|
| `JWT_SECRET` | **未设时（且配置了 `DATABASE_URL`）默认拒绝启动**（M4.513a）；仅当另设 `API_ALLOW_UNAUTHENTICATED_DEV=1` 才进入开发直通模式（资源 API 开放、无需登录，启动打 UNAUTHENTICATED 警告）;设置(≥32 字节)即启用 `POST /auth/login` 与全量鉴权保护;设了但非法则启动即退出 |
| `API_ALLOW_UNAUTHENTICATED_DEV` | 仅在 `JWT_SECRET` 为空时生效；严格布尔值，`1` 允许开发直通，空或 `0` 时 API 拒绝启动，其它值启动失败且不回显；生产与 Compose 不得设置 |
| `JWT_PREVIOUS_SECRET` | 可选且必须与active不同、至少32字节；只用于滚动窗口验签，新JWT始终由`JWT_SECRET`签发。先全副本部署`active=old, previous=new`，再交换为`active=new, previous=old`；从旧active最后签发起等待完整`JWT_TTL_MINUTES`后才可清空 |
| `JWT_TTL_MINUTES` | 令牌有效期，默认 15；仅接受可由 `time.Duration` 表示的正整数分钟（最大 153722867），非法值固定回退默认且不回显原值 |
| `JWT_ISSUER` | 令牌签发者，默认 `sentineledr-center`；必须为 1–64 字节有效 UTF-8、无控制字符和边缘空白 |
| `AI_SETTINGS_MASTER_KEY` | AI设置密钥加密主密钥；必须为Raw URL-safe Base64编码的32字节随机值，非法值启动失败 |
| `ALERT_CREDENTIALS_MASTER_KEY` | Telegram/Webhook/Email租户凭据的独立AES-256-GCM主密钥；32字节Raw URL-safe Base64，一键安装自动生成，API与Worker必须相同且不得与其它主密钥复用 |
| `ALERT_OUTBOX_MASTER_KEY` | 人工重试短期告警正文的独立AES-256-GCM主密钥；32字节Raw URL-safe Base64，一键安装自动生成且只注入Worker，不得与凭据/JWT/AI等密钥复用 |
| `ALERT_OUTBOX_PREVIOUS_MASTER_KEY` | 告警outbox轮换重叠期的第二把32字节Raw URL-safe Base64主密钥，只注入Worker且必须与active不同；新密文永远只用active，旧密文按持久化key identity精确选钥 |
| `ALERT_SMTP_SERVER` / `ALERT_SMTP_USERNAME` / `ALERT_SMTP_PASSWORD` / `ALERT_EMAIL_FROM` / `ALERT_EMAIL_TO` | Email通道的Worker环境回退完整组；server使用`host:port`，服务器必须支持STARTTLS，`TO`为最多50个英文逗号分隔地址。任一项缺失即不启用环境回退，控制台数据库凭据可按租户覆盖 |
| `MFA_MASTER_KEY` | TOTP secret与恢复码摘要的active 32字节base64url主密钥；JWT模式必须配置，一键安装自动生成且不得与JWT/AI密钥复用；0044后新MFA材料只允许绑定数据库当前active身份 |
| `MFA_PREVIOUS_MASTER_KEY` | 可选的第二把MFA主密钥，必须与active不同。prepare先部署`active=old, previous=new`，activate再交换为`active=new, previous=old`；旧TOTP依赖重封装且旧恢复码被消费/重生成/停用归零前不得清空 |
| `MFA_TOTP_REWRAP_ENABLED` | 仅接受`0`或`1`，默认`0`。只有全部API副本已完成双钥prepare、交换配置完成activate并确认所有副本都持有新active+旧previous后才设`1`；每拍最多64条，Worker不持钥 |
| `REFRESH_MASTER_KEY` | 浏览器refresh token的MAC、存储摘要、后继和CSRF域分离根密钥；32字节base64url，一键安装独立生成，禁止复用其它密钥 |
| `REFRESH_PREVIOUS_MASTER_KEY` | 可选的上一把refresh主密钥；仅用于有界轮换重叠，必须与active不同。先全副本配置`active=old, previous=new`，再滚为`active=new, previous=old`；从旧钥最后签发起至少30天后才可清空 |
| `AUTH_PUBLIC_ORIGIN` | 浏览器refresh/logout唯一允许的精确Origin（含scheme、host及非默认port）；本地一键安装固定为当前loopback Web地址 |
| `AUTH_REFRESH_COOKIE_SECURE` | 仅接受`0`或`1`；`0`只允许loopback HTTP Origin，生产HTTPS必须设`1`，非法配置启动失败 |

告警outbox主密钥必须按固定三阶段轮换，三个写阶段都要求显式批准参数；非默认Compose项目另传`-ProjectName`：

```powershell
pwsh -File .\Rotate-SentinelEDRAlertOutboxKey.ps1 -Stage Prepare  -ProjectName deploy -ApproveAlertOutboxKeyRotation
pwsh -File .\Rotate-SentinelEDRAlertOutboxKey.ps1 -Stage Activate -ProjectName deploy -ApproveAlertOutboxKeyRotation
pwsh -File .\Rotate-SentinelEDRAlertOutboxKey.ps1 -Stage Status   -ProjectName deploy
pwsh -File .\Rotate-SentinelEDRAlertOutboxKey.ps1 -Stage Finalize -ProjectName deploy -ApproveAlertOutboxKeyRotation
```

Prepare仍以旧active写入并让Worker同时认识新previous；Activate交换两槽，新载荷改用新active，旧active只读；Finalize先通过Worker-only只读状态证明旧identity未过期载荷为0，再清空previous。状态不满足、Worker未收敛或依赖失败时脚本固定失败并保留双钥，不会自动改写密文或发送告警。

## 管理控制台前端（`web/`）
Vue3 + TypeScript(严格模式)单页应用,是 center 只读管理 REST 的运维操作面。深色「安全运营台」风格、手写设计系统(`src/styles/{tokens,base}.css` CSS 变量,严重度调色板锁定 critical `#ef4444`/high `#f97316`/medium `#eab308`/low `#3b82f6`/info `#64748b`),**无 Tailwind/Element 等重型 UI 库**。技术栈 Vite 5 + Vue 3.5(`<script setup>`)+ Vue Router 4(history + 登录守卫)+ Pinia 2(JWT 持有)+ Vitest 2/@vue/test-utils(jsdom)。
- **类型化 API 层（`src/api`,与 Go 结构逐字对齐）**：`client.ts` 注入式 fetch 封装(`getToken`/`onUnauthorized` 钩子可测、数组查询参数序列化为重复键并丢空值、非 2xx 抛 `ApiError` 携带服务端 `error` 文案、401 走钩子登出再抛);`types.ts` 手工镜像 `center/internal/storage` 的 Finding/Server/Agent/Chain/ChainDetail/Report/Recording/ThreatIntel + 全枚举;`resources.ts` 一一对应 `center/internal/api` 端点。**信封契约对齐**——findings/servers/agents/commands/reports/recordings 走成对 `next_before/next_before_id` 复合 keyset，chains 仍走 offset(`{items,count,limit,offset}`)，列表空切片 `[]`、get-by-id 越权/不存在 404。
- **共享原语/组件（`src/components` + `src/composables`）**：`useAsync`(loading/error/reload)、`AsyncState`(加载/错误/空三态壳)、`DataTable`(泛型表,约束用 `T extends object`——**关键**:领域接口无索引签名,若用 `Record<string,unknown>` 会致 ~60 处级联类型报错;动态作用域插槽 `cell-<key>` 暴露 `{item,value}`)、`Pagination`(offset/keyset 两用)、`SeverityBadge`/`StatusBadge`(枚举→中文标签 + 语义色调,未知值优雅降级)、`StatCard`、`AppLayout`(侧栏导航 总览/威胁检测/资产/情报,`isActive()` 前缀匹配使详情路由保持父项高亮)。
- **控制台视图（`src/views`）**：除总览、检测、资产、攻击链、报告、录像与威胁情报外，
  新增 **系统设置**：所有角色可查看自己的账户并修改密码，`admin/owner` 可管理当前组织
  的 AI Provider；告警设置页可只写式替换Telegram/Webhook/Email租户凭据，Email强制STARTTLS，页面永不回显或预填已保存值。HTML报告仍经沙箱iframe预览，所有受保护下载继续走Bearer fetch。
- **前端安全纪律**：报告 HTML 一律沙箱 iframe(`sandbox=""`)杜绝报告正文 XSS;录像 `detail`/事件文本走 `{{ }}` 文本插值绝不 `v-html`;`reportRawPath` 需 Bearer 头故前端从不用普通导航/iframe 打开(会 401)、一律用内存中已取回的 `content`;所有定时器(报告复制提示、录像播放器)`onUnmounted` 清理防泄漏。
- **离线确定性门禁（Docker,与 center/agent 一致）**：源码 `robocopy` 镜像到 tmp(排除 `node_modules/dist/.git`)→ `node:20-alpine` 中 `npm install && npm run build && npm run test`(`build` = `vue-tsc --noEmit` 全 11 视图零类型错误 + `vite build` 103 模块/22 分块;`test` = `vitest run` 24/24 通过[format 12 + badges 5 + client 7])。详见 [`web/README.md`](web/README.md)。
- **后续**：四项确认门控已于 M4.234a–M4.237a 按批准顺序完成；仍保留实时刷新(WebSocket/SSE)、更完整管理员 CRUD、PDF 持久化/签名/PDF-A/对象存储、录像 retention/导出和原始终端/eBPF 行为流等独立能力。它们不属于本次授权的自动延伸。

## 持续集成（CI）与工程规范（`.github/workflows/ci.yml` · `.golangci.yml`）
每次 push / PR 由 GitHub Actions 全量门禁（最小权限 `contents: read`、同 ref 旧运行自动取消），七类作业矩阵并行：
- **go（agent · center 各一）**：`actions/setup-go` 按 `go-version-file` 分别装 agent 的 **Go 1.22**、center 的 **Go 1.25** 工具链（两模块 go 版本不同，绝不混用），`go build`（`CGO_ENABLED=0`，对齐生产静态构建）→ `go vet` → `go test -race -count=1 -covermode=atomic`（竞态检测走 `CGO_ENABLED=1`，ubuntu runner 自带 gcc）。
- **golangci-lint（agent · center 各一）**：`golangci/golangci-lint-action@v8` 跑 **golangci-lint v2.12.2**，两模块共用仓库根 `.golangci.yml`（经父目录查找发现）。配置哲学——**保留全部默认 linter**（errcheck / govet / ineffassign / staticcheck / unused）不藏真 bug，仅启用 `std-error-handling` 排除预设（惯用的 `Close`/`Flush` 未检返回值）+ `_test.go` 内 errcheck 放宽（夹具清理惯例）；额外**打开 `errcheck.check-type-assertions`**（未校验的类型断言会 panic，一律视为错误）并强制 `gofmt -s`。当前两模块均 **0 issue**。
- **govulncheck（agent · center 各一）**：`golang.org/x/vuln/cmd/govulncheck ./...` 按模块依赖图扫已知 CVE。
- **web**：`actions/setup-node`（Node 20 + npm 缓存锁 `web/package-lock.json`）→ `npm ci`（洁净锁文件安装）→ `npm run typecheck`（`vue-tsc --noEmit`）→ `npm run test`（Vitest 24 例）→ `npm run build`。
- **docker（10 目标矩阵，仅构建不推送）**：`center` 八目标（`ingest`/`api`/`worker`/`migrate`/`adminctl`/`quarantinectl`/`retirecursorctl`/`pdf-renderer`）+ 无网络隔离`installer-renderer` + `web` 运行时镜像，`docker/build-push-action@v6` 带 GHA 层缓存，验证 Dockerfile 常青。
- **postgres-acl（真实 PostgreSQL 16）**：空卷执行 `dbroles→migrate`，核对七个 NOLOGIN capability、十四个 A/B LOGIN 槽、精确 membership/ACL、对象 owner、正反业务 SQL 与 timeout；再真实执行 active+previous 重叠、滚槽、旧会话阻止退役、归零后旧认证拒绝、legacy LOGIN 显式 finalize 与重复/非法配置失败，并回归迁移 try-lock 串行和零遗留 advisory lock。

**本地复现（与 CI 等价，全 Docker、离线确定性）**：
```bash
# Go 两模块 lint（golangci-lint v2.12.2，配置经父目录查找命中仓库根 .golangci.yml）
docker run --rm -v "$PWD":/repo -e GOFLAGS=-buildvcs=false golangci/golangci-lint:v2.12.2 \
  sh -c 'cd /repo/agent && golangci-lint run ./... && cd /repo/center && golangci-lint run ./...'
# Go 两模块竞态测试
docker run --rm -v "$PWD":/repo -e GOFLAGS=-buildvcs=false golang:1.25-alpine \
  sh -c 'apk add gcc musl-dev >/dev/null && cd /repo/agent && go test -race ./... && cd /repo/center && go test -race ./...'
# 前端门禁
docker run --rm -v "$PWD/web":/app -w /app node:20-alpine \
  sh -c 'npm ci && npm run typecheck && npm run test && npm run build'
# 工作流自身语法校验
docker run --rm -v "$PWD":/repo -w /repo rhysd/actionlint:latest .github/workflows/ci.yml
```
> 说明：模块是 git 根的子目录，Go 的 VCS 打戳会失败，故全流程统一 `GOFLAGS=-buildvcs=false`。

## 授权与合规
本平台用于**服务器自我防护**的授权场景。所有响应动作（封禁/隔离/kill/权限修复）均记录 Before/After/Operator/Time 审计，支持回滚。
