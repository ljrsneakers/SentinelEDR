# M4.514d Center/Web 滚动上线执行清单（第二版，验收后保持运行）

> 2026-10-14 第二版。docs/19 第一版已于 M4.514c 执行到 S8b，并按 S8 回滚停止（执行记录见 docs/03 `### M4.514c`）。本版从当前状态继续：
> 重建 redis，滚动 api/ingest/worker/web，验收通过后**保持运行**。运行库 schema 保持 107/107，本次不迁移、不重新构建镜像。

状态：**已于2026-10-14执行完成（M4.514d），S0–S8全部通过，运行栈保持运行**（执行记录见docs/03 `### M4.514d`）。原状态：只读起草完成。只有用户逐字批准第八节的批准文本后才可执行。本版不使用 docs/19 的任何批准。

## 〇、与第一版的差异和风险

### D1 当前状态（2026-10-14 只读核实）

| 对象 | 当前 | 本版处置 |
|---|---|---|
| postgres | `6f17e73de0c6`（M4.514c 已在原卷重建），镜像 `57c72fd2a128`（16.14），StopTimeout 120，config-hash 与 compose 一致（`e12471c0…cc654`），Exited 0 | 只 `docker start`，不重建 |
| redis | 旧容器 `df4d65f61362`，镜像 `8b81dd37ff02`，StopTimeout 默认（键不存在），config-hash `940e47fe…37da5` 与 compose（`6822b96b…1f444d`）不同，Exited 0 | 启动、核验 AOF、记录形态、干净停止、在原卷重建（应用 D-50） |
| api / ingest / worker / web | 旧容器，镜像为 `pre-m4514a`（`aa863ae60df6`/`292b0fa1c274`/`41027235e521`/`5f690759d5ac`） | 以 `m4514a-candidate` 滚动 |
| installer-renderer `a9c66acd89cb`、pdf-renderer `97b57830035a` | 旧容器 | 只 `docker start`，不重建 |
| migrate-1 `c3265a05011f`、dbroles-1 `7185aac85206` | 旧容器 | 永不启动 |
| 镜像标签 | `m4514a-candidate`（M4.514c S2 构建）：migrate `840956be2434`、api `73e03ab3ec70`、ingest `cabe5c4fb2cf`、worker `c3a97fe61440`、web `40874686201c`，五者也是当前 `:latest`；`pre-m4514a` 四个回滚标签存在 | 复用，不重新构建 |
| 最新备份 | `sentineledr-pg-20261013T174711Z-0b3fd400`，带 107\|107 恢复 attestation | 本版仍先做新备份与恢复演练 |

### D2 相对第一版的命令修正

1. `$TierFmt` 的挂载名改为 `{{index . "Name"}}`：bind 挂载（redis 的 entrypoint 文件）没有 Name 键，第一版模板在 M4.514c S8b 报错。
2. 每个依赖形态记录的停止动作，都要以形态记录成功为门槛：Core 恰好 10 段且非空，Version 以 `REDIS_VERSION=` 开头。门槛不满足时脚本直接返回，不执行 `docker stop`。
3. 沿用第一版 S0 的两处修正：`{{index .Config "StopTimeout"}}`，以及在会话中清除运行环境自带的 `AI_AGENT`、`ANTHROPIC_*` 变量（compose 均不引用）。
4. 不再重新构建：S0 复核候选镜像 ID 与源码树哈希（`ef76866a…31c7`/`2b042b05…f8f0`）均未变化。
5. 终态改为**保持运行**：S8 只做最终只读快照，不执行停止。

### D3 保持运行的含义（风险，需批准人知晓）

- 运行栈从此处于上线状态：Web 只在 `127.0.0.1:8081` 监听（loopback）；Ingest 的 mTLS 在 `:8443` 接受已注册 Agent 的连接；Worker 持续消费事件。
- **对外动作**：Worker 会按各组织已保存的配置执行告警投递（Telegram/Webhook/Email）和 AI 判定（DeepSeek 等）。D-42 修复后，此前卡在队列里的事件会被补写，可能产生迟到的 Finding、告警或 AI 调用。S6 会在 Worker 启动前记录队列基线，S7 和 S8 记录前后对照。
- 自动封禁、主机响应等默认关闭的开关保持关闭；本版不打开任何开关。
- 以后停止时：postgres（120 s）和 redis（60 s，S5 之后）都已有足够的停止期限；仍建议使用 `docker compose -p sentineledr-m4306 -f deploy/docker-compose.yml stop -t 120`。
- 卡住的 job `11220ff8-…` 仍处于围栏状态（`reconcile_required`）。运行期间 Ingest 不会领取它；docs/15 第3、4阶段仍须另行批准。

### D4 其它沿用第一版的风险

- D-01：新 api 缺少 JWT_SECRET 会拒绝启动；当前长度为 48。若新 api 因此失败，或任一匿名路由返回 200，**禁止回退**（旧镜像会以不鉴权模式启动），只能全部停止。
- D-51、D-52 仍未解决；Agent 侧（M4.485a–M4.512a）不在本次范围。

## 一、前置条件

| # | 条件 |
|---|---|
| C1 | 第一版 C1 的 14 个文件哈希逐项一致（compose `783badf6…f174`） |
| C2 | Ubuntu Stopped |
| C3 | 10 个项目容器的 ID、镜像、状态、StopTimeout、config-hash 与 D1 表一致；全部 Exited，退出码 0，RestartCount 0 |
| C4 | 五个候选标签与 `:latest` 的 ID 等于 D1 表；四个 `pre-m4514a` 等于 D1 表；`pdf-renderer:latest` 为 `2620c8c27a54`；`postgres:16.14-alpine`→`57c72fd2a128`，`redis:7-alpine`→`8b81dd37ff02` |
| C5 | 迁移文件 107 个，最高 0107；center/web 源码树哈希不变 |
| C6 | 磁盘 ≥20 GiB；8081/8443 无监听；无 `sedr-restore-*` 残留 |
| C7 | 旧 api 容器长度模板为 `JWT_PREVIOUS_SECRET_LEN=0,JWT_SECRET_LEN=48`；`.env` 修改时间为 `2026-08-27T17:53:33`；清除后会话环境变量名列表为空 |
| C8 | 用户已逐字批准第八节文本 |

## 二、辅助定义

每次调用都先加载以下定义。内容即第一版第三节（含 S0 两处修正），只把 `$TierFmt` 的挂载名改为 `index` 写法。

```powershell
# 执行中修正②（2026-10-14，用户确认）：清除运行环境注入的11个变量，compose均不引用它们，使C7字面成立
Get-ChildItem Env: | Where-Object Name -match '^(AI_AGENT$|ANTHROPIC_)' | ForEach-Object { Remove-Item -LiteralPath "Env:$($_.Name)" }
$Root   = 'C:\Users\77986\Desktop\杀毒'
$P      = 'sentineledr-m4306'
$C      = Join-Path $Root 'deploy\docker-compose.yml'
$Job    = '11220ff8-f7da-4a30-912e-e18b767324bd'
$Agent  = '55a0f403-6b03-481d-a7d1-67d0c3f828be'
$Actor  = 'db0e8665-4fe8-4c06-9f0a-f452f12553d5'
$Rolled = 'api','ingest','worker','web'
$Built  = 'migrate','api','ingest','worker','web'
function Get-SvcId([string]$Svc) { (docker compose -p $P -f $C ps -a -q $Svc).Trim() }
function Get-PgId { Get-SvcId 'postgres' }
function Invoke-PgOwnerRO([string]$Sql) {
  "BEGIN READ ONLY;`n$Sql`nCOMMIT;" | docker exec -i (Get-PgId) psql --no-psqlrc --no-password `
    --set=ON_ERROR_STOP=1 --tuples-only --no-align --quiet --username=sentinel --dbname=sentineledr
}
function Get-TreeHash([string]$Dir) {
  $base = [IO.Path]::GetFullPath($Dir)
  $lines = Get-ChildItem -LiteralPath $base -Recurse -File |
    Where-Object { $_.FullName -notmatch '\\(node_modules|dist|\.vite)(\\|$)' } |
    Sort-Object FullName | ForEach-Object {
      (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant() + '  ' + $_.FullName.Substring($base.Length)
    }
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
    [Text.Encoding]::UTF8.GetBytes(($lines -join "`n")))).ToLowerInvariant()
}
function Wait-Healthy([string]$Id, [int]$Seconds) {
  $deadline = (Get-Date).AddSeconds($Seconds)
  do {
    $h = docker inspect --format '{{.State.Health.Status}}' $Id
    if ($h -eq 'healthy') { return 'healthy' }
    Start-Sleep -Seconds 3
  } while ((Get-Date) -lt $deadline)
  "timeout:$h"
}
# 只打印长度与键是否存在，绝不打印值
$AuthEnvFmt = '{{range .Config.Env}}{{$k := index (split . "=") 0}}{{if eq $k "JWT_SECRET"}}JWT_SECRET_LEN={{len (slice . 11)}};{{end}}{{if eq $k "JWT_PREVIOUS_SECRET"}}JWT_PREVIOUS_SECRET_LEN={{len (slice . 20)}};{{end}}{{if eq $k "API_ALLOW_UNAUTHENTICATED_DEV"}}API_ALLOW_UNAUTHENTICATED_DEV=PRESENT;{{end}}{{end}}'
function Get-ApiAuthEnvShape([string]$Id) {
  ((docker inspect --format $AuthEnvFmt $Id) -split ';' | Where-Object { $_ } | Sort-Object) -join ','
}
# 数据层形态：只含非秘密字段与环境变量名（方案A的S7/S8使用）
$TierFmt = '{{.Image}}~~{{json .Config.Cmd}}~~{{json .Config.Entrypoint}}~~{{json .Config.Healthcheck}}~~{{.HostConfig.Memory}}~~{{.HostConfig.RestartPolicy.Name}}~~{{range .Mounts}}{{.Type}}={{index . "Name"}}{{.Source}}>{{.Destination}}:{{.RW}},{{end}}~~{{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}~~{{range .Config.Env}}{{index (split . "=") 0}},{{end}}~~{{range .Config.Env}}{{if eq (index (split . "=") 0) "PG_VERSION" "REDIS_VERSION"}}{{.}}{{end}}{{end}}~~{{index .Config "StopTimeout"}}'
function Get-TierShape([string]$Id) {
  $p = (docker inspect --format $TierFmt $Id) -split '~~'
  $set = { param($s) (($s -split ',') | Where-Object { $_ } | Sort-Object) -join ',' }
  [pscustomobject]@{
    Core        = (@($p[0..5]) + (& $set $p[6]) + (& $set $p[7]) + (& $set $p[8]) + $p[9]) -join '~~'
    Version     = $p[9]
    StopTimeout = $p[10]
  }
}
function Get-ComposeEnvNames([string]$Id) {   # 容器环境变量名减去镜像自带的变量名，即compose注入的变量名
  $img = docker inspect --format '{{.Image}}' $Id
  $imgNames = (docker image inspect --format '{{range .Config.Env}}{{index (split . "=") 0}},{{end}}' $img) -split ',' | Where-Object { $_ }
  (docker inspect --format '{{range .Config.Env}}{{index (split . "=") 0}},{{end}}' $Id) -split ',' |
    Where-Object { $_ -and $_ -notin $imgNames }
}
$PgComposeEnv    = 'POSTGRES_DB','POSTGRES_PASSWORD','POSTGRES_USER'
$RedisComposeEnv = 'EVENTS_GROUP','EVENTS_STREAM','REDISCLI_AUTH','REDIS_ADMIN_PASSWORD','REDIS_ADMIN_PREVIOUS_PASSWORD',
  'REDIS_CONTAINER_MEMORY_BYTES','REDIS_INGEST_PASSWORD','REDIS_INGEST_PREVIOUS_PASSWORD','REDIS_MAXMEMORY_BYTES',
  'REDIS_REPLAY_PASSWORD','REDIS_REPLAY_PREVIOUS_PASSWORD','REDIS_RETIRE_PASSWORD','REDIS_RETIRE_PREVIOUS_PASSWORD',
  'REDIS_WORKER_PASSWORD','REDIS_WORKER_PREVIOUS_PASSWORD'
function Get-RedisPersistence([string]$Id) {   # 口令来自容器内既有REDISCLI_AUTH，不进入argv
  docker exec $Id redis-cli --user sentineledr-admin --raw INFO persistence |
    Select-String '^(loading|aof_enabled|aof_rewrite_in_progress|aof_last_bgrewrite_status|aof_last_write_status):' |
    ForEach-Object { $_.Line.Trim() }
}
function Get-QueueBaseline {
  $r = Get-SvcId 'redis'
  $stream = docker inspect --format '{{range .Config.Env}}{{if eq (index (split . "=") 0) "EVENTS_STREAM"}}{{slice . 14}}{{end}}{{end}}' $r
  $group  = docker inspect --format '{{range .Config.Env}}{{if eq (index (split . "=") 0) "EVENTS_GROUP"}}{{slice . 13}}{{end}}{{end}}' $r
  $len  = docker exec $r redis-cli --user sentineledr-admin --raw XLEN $stream
  $pel  = docker exec $r redis-cli --user sentineledr-admin --raw XPENDING $stream $group | Select-Object -First 1
  $qlen = docker exec $r redis-cli --user sentineledr-admin --raw XLEN events:quarantine
  "stream=$stream group=$group xlen=$len pending=$pel quarantine=$qlen"
}
function Get-JsonLogSummary([string]$Id) {   # 只输出 level+msg 计数，不输出任何属性值
  $bad = 0; $rows = @{}
  foreach ($l in @(docker logs $Id 2>&1 | ForEach-Object { "$_" })) {
    if (-not $l.Trim()) { continue }
    try { $o = $l | ConvertFrom-Json -ErrorAction Stop } catch { $bad++; continue }
    if ($null -eq $o.msg) { $bad++; continue }
    $k = "$($o.level) $($o.msg)"; $rows[$k] = 1 + [int]$rows[$k]
  }
  "non_json=$bad"
  $rows.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Value)`t$($_.Name)" }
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
  (SELECT string_agg(rolname,',' ORDER BY rolname) FROM pg_roles WHERE rolname IN ('sentineledr-ingest-a','sentineledr-ingest-b') AND rolcanlogin),
  (SELECT string_agg(rolname,',' ORDER BY rolname) FROM pg_roles WHERE rolname IN ('sentineledr-worker-a','sentineledr-worker-b') AND rolcanlogin),
  (SELECT count(*) FROM pg_hba_file_rules WHERE type='local' AND database=ARRAY['all'] AND user_name=ARRAY['all'] AND auth_method='trust'),
  (SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()));
"@
$D42Db = @"
SELECT concat_ws('|',(SELECT count(*) FROM events),(SELECT count(*) FROM findings),
  (SELECT count(*) FROM events WHERE strpos(trace_key, U&'\2026sha256:')>0),
  (SELECT count(*) FROM alert_delivery_attempts));
"@
$AuditBad = "SELECT COALESCE(string_agg(action||'='||n,',' ORDER BY action),'none') FROM (SELECT action,count(*) n FROM api_audit_activity WHERE NOT fields_ok GROUP BY action) t;"
$EvidenceViews = 'ssh','fim','honeypot','webshell','persistence','ssh_residency','security_baseline',
  'privilege_surface','wordpress_integrity','eyoucms_integrity','inventory_snapshot'
$EvidenceBad = "SELECT concat_ws(','," + (($EvidenceViews | ForEach-Object {
  "'$_='||(SELECT count(*) FROM api_event_${_}_evidence WHERE NOT fields_ok)" }) -join ',') +
  ",'host_response_candidates='||(SELECT count(*) FROM api_host_response_candidates));"
```

## 三、逐步执行（S0–S8）

### S0 冻结快照（只读，约6分钟）

```powershell
wsl.exe --list --verbose
docker compose version; docker version --format '{{.Server.Version}}'; $PSVersionTable.PSVersion.ToString()
$All = '6f17e73de0c6','df4d65f61362','a9c66acd89cb','97b57830035a','7f7c4588cad5',
       'db8fec7195c2','84558685fd37','998c4c72538b','c3265a05011f','7185aac85206'
docker inspect --format '{{.Name}} {{.Id}} {{.Image}} {{.State.Status}} {{.State.ExitCode}} {{.RestartCount}} {{index .Config "StopTimeout"}} {{index .Config.Labels "com.docker.compose.config-hash"}}' $All
docker inspect --format '{{.Name}} {{.State.Status}} {{.State.StartedAt}}' 542ad39a23cb
$Frozen = @((Get-ChildItem "$Root\center\internal\migrate\sql\010[2-7]_*.up.sql").FullName) + @(
  "$Root\deploy\postgres\roles.sh", "$Root\deploy\postgres\roles_test.sh", $C,
  "$Root\deploy\Test-PostgresRestore.ps1", "$Root\deploy\Backup-Postgres.ps1",
  "$Root\center\Dockerfile", "$Root\web\Dockerfile", "$Root\deploy\redis\entrypoint.sh")
Get-FileHash -Algorithm SHA256 -LiteralPath $Frozen | ForEach-Object { "$($_.Hash.ToLower()) $([IO.Path]::GetFileName($_.Path))" }
$Mig = @(Get-ChildItem "$Root\center\internal\migrate\sql\*.up.sql" | Sort-Object Name); "$($Mig.Count) $($Mig[-1].Name)"
"$(Get-TreeHash "$Root\center") $(Get-TreeHash "$Root\web")"
(Get-Item -LiteralPath "$Root\deploy\.env").LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss')
"ENVNAMES=[" + ((Get-ChildItem Env: | Where-Object Name -match '^(JWT_|API_ALLOW_|POSTGRES_|REDIS_|MFA_|REFRESH_|AUTH_|AI_|ALERT_|EVENTS_|WEB_|HOST_RESPONSE_|AUTOBLOCK_|ENROLL_|COMPOSE_|DEEPSEEK_|ANTHROPIC_|TELEGRAM_)' | Select-Object -ExpandProperty Name) -join ',') + "]"
Get-ApiAuthEnvShape 84558685fd37
docker image inspect --format '{{.Id}}' postgres:16.14-alpine redis:7-alpine
foreach ($s in 'migrate','api','ingest','worker','web') {
  "$s latest=$(docker image inspect --format '{{.Id}}' "${P}-${s}:latest") cand=$(docker image inspect --format '{{.Id}}' "${P}-${s}:m4514a-candidate")"
}
foreach ($s in $Rolled) { "$s pre=$(docker image inspect --format '{{.Id}}' "${P}-${s}:pre-m4514a")" }
"pdf latest=$(docker image inspect --format '{{.Id}}' "${P}-pdf-renderer:latest")"
docker compose -p $P -f $C config --hash 'postgres,redis'
"FREE_GB=$((Get-PSDrive C).Free / 1GB)"
"LISTEN=[" + ((Get-NetTCPConnection -State Listen -LocalPort 8081,8443 -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalPort }) -join ',') + "]"
"RESTORE=[" + ((docker ps -a --format '{{.Names}}' | Select-String '^sedr-restore-') -join ',') + "][" + ((docker network ls --format '{{.Name}}' | Select-String '^sedr-restore-') -join ',') + "]"
```

**期望**：满足 C1–C7。postgres 行的 StopTimeout 为 `120`，config-hash 为 `e12471c0…cc654`；redis 行的 StopTimeout 为 `<no value>`，
config-hash 为 `940e47fe…37da5`；其余容器的 StopTimeout 为 `<no value>`。compose 输出为 `postgres e12471c0…cc654`、`redis 6822b96b…1f444d`。
**停止条件**：任何不一致。**回滚**：无需回滚。

### S1 启动 postgres（约1–2分钟）

```powershell
$S1Start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $S1Start
docker start 6f17e73de0c6
Wait-Healthy 6f17e73de0c6 300
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}} {{.Config.StopTimeout}}' 6f17e73de0c6
$PgLog = @(docker logs --since $S1Start 6f17e73de0c6 2>&1 | ForEach-Object { "$_" })
$PgLog | Select-String -SimpleMatch 'database system was shut down at','automatic recovery in progress','database system is ready to accept connections'
$PgLog | Select-String 'PANIC|corrupt|could not (read|open|write)|invalid page'
```

**期望**：300 s 内 healthy；镜像 `57c72fd2a128…`，RestartCount 0，StopTimeout 120；日志含 `database system was shut down at 2026-10-13 18:01:39 UTC`
与 `ready to accept connections`，不含 `automatic recovery in progress`；第二条无输出。
**停止条件**：任一不符。**回滚**：`docker stop -t 120 6f17e73de0c6`。

### S2 只读核对与基线（约3分钟）

```powershell
Invoke-PgOwnerRO $JobRow; Invoke-PgOwnerRO $Verify; Invoke-PgOwnerRO $Tracks; Invoke-PgOwnerRO $Slots
$AuditBadBefore = Invoke-PgOwnerRO $AuditBad; $AuditBadBefore
$EvidenceBadBefore = Invoke-PgOwnerRO $EvidenceBad; $EvidenceBadBefore
$D42Before = Invoke-PgOwnerRO $D42Db; $D42Before
```

**期望**（逐字节，与 M4.514c S4/S7d 相同）：

- `$JobRow`：`107|107|reconcile_required|2|00000000-0000-0000-0000-000000000001|55a0f403-6b03-481d-a7d1-67d0c3f828be|agent-m4412a-maintenance-capability1-linux-amd64|c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342|8773784|wsl-success-20260827a|m4.412a-maintenance-capability1|2026-08-31 07:11:19.931871|2026-08-31 07:11:45.833072|2026-10-13 14:36:51.786151|t|t|db0e8665-4fe8-4c06-9f0a-f452f12553d5`
- `$Verify`：`reconcile_required|2|2026-10-13 14:36:51.786151|2026-08-31 07:11:45.833072|t|t|1|1|1|0|0`
- `$Tracks`：`1|1|0|0|0|0|0|agent_upgrade.requested,agent_upgrade.reconcile_required|0|offline|wsl-success-20260827a|2026-08-31 07:11:45.723603|5829c6b8-a83e-4e93-aed6-90cfee0bff77|t|t|t`
- `$Slots`：`sentineledr-api-a|sentineledr-ingest-a|sentineledr-worker-a|1|0`
- `$AuditBadBefore`：`none`；`$EvidenceBadBefore`：`ssh=0,fim=1,honeypot=1,webshell=1,persistence=1,ssh_residency=1,security_baseline=2,privilege_surface=1,wordpress_integrity=2,eyoucms_integrity=1,inventory_snapshot=156,host_response_candidates=0`；
  `$D42Before`：`562|79|0|0`。

**停止条件**：任一不同或任一查询报错。**回滚**：`docker stop -t 120 6f17e73de0c6`。

### S3 备份、契约与隔离恢复演练（约4分钟）

```powershell
& "$Root\deploy\Backup-Postgres.ps1" -ProjectName $P
$Dump = '<上一行输出的DUMP路径>'
& "$Root\deploy\Test-PostgresBackupContract.ps1" -DumpPath $Dump
Get-Content -Raw ([IO.Path]::ChangeExtension($Dump,'.json'))
& "$Root\deploy\Test-PostgresRestore.ps1" -DumpPath $Dump -MigrationImage "${P}-migrate:m4514a-candidate"
docker ps -a --format '{{.Names}}' | Select-String '^sedr-restore-'
docker network ls --format '{{.Name}}' | Select-String '^sedr-restore-'
```

**期望**：`POSTGRES_BACKUP_OK`；manifest 为 107/107、PG16；`POSTGRES_BACKUP_CONTRACT_TEST_OK`；六个 STAGE 依次出现，
`POSTGRES_RESTORE_REHEARSAL_OK`、`RESTORED_SCHEMA=107|107`、`VALIDATED_SCHEMA=107|107`；attestation 五项均为 true；无残留。
**停止条件**：任一失败。**回滚**：`docker stop -t 120 6f17e73de0c6`；保留制品。

### S4 （编号保留，无操作）

本版没有构建步骤。保留编号，是为了让 S5 以后与第一版的 S8 以后易于对照。

### S5 启动、核验并重建 redis（约5分钟）

```powershell
# S5a 启动旧redis，核验AOF
$S5Start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); $S5Start
docker start df4d65f61362
Wait-Healthy df4d65f61362 120
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' df4d65f61362
$RLog = @(docker logs --since $S5Start df4d65f61362 2>&1 | ForEach-Object { "$_" })
$RLog | Select-String -SimpleMatch 'DB loaded from append only file','Ready to accept connections'
$RLog | Select-String 'Bad file format|Unexpected end of file|truncated|corrupt|FATAL'
Get-RedisPersistence df4d65f61362
```

```powershell
# S5b 记录形态（带门槛）后干净停止
$RedisOldShape = Get-TierShape df4d65f61362; $RedisOldShape | Format-List
$segs = @($RedisOldShape.Core -split '~~')
$envDiff = @(Compare-Object @(Get-ComposeEnvNames df4d65f61362) $RedisComposeEnv)
$hash = docker compose -p $P -f $C config --hash redis
if ($segs.Count -ne 10 -or ($segs | Where-Object { -not $_ }) -or $RedisOldShape.Version -notlike 'REDIS_VERSION=*' -or
    $envDiff.Count -ne 0 -or $hash -ne 'redis 6822b96b3e2b1972dfa508e5070692232a09275cfc482cd5b9310c3ccd1f444d') {
  'S5B_GATE_FAILED'; return
}
'S5B_GATE_OK'
$t0 = Get-Date; docker stop -t 60 df4d65f61362; '{0:N1}s' -f ((Get-Date) - $t0).TotalSeconds
docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' df4d65f61362
@(docker logs --since $S5Start df4d65f61362 2>&1 | ForEach-Object { "$_" }) | Select-String -SimpleMatch 'ready to exit, bye bye'
```

```powershell
# S5c 仅重建redis并对比
$S5cStart = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate redis
$LASTEXITCODE
$RedisNew = Get-SvcId 'redis'; $RedisNew
Wait-Healthy $RedisNew 120
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}} {{.Config.StopTimeout}} {{index .Config.Labels "com.docker.compose.config-hash"}}' $RedisNew
$RedisNewShape = Get-TierShape $RedisNew
$RedisNewShape.Core -ceq $RedisOldShape.Core; $RedisNewShape.Version; $RedisNewShape.StopTimeout
@(docker logs --since $S5cStart $RedisNew 2>&1 | ForEach-Object { "$_" }) | Select-String -SimpleMatch 'DB loaded from append only file','Ready to accept connections'
Get-RedisPersistence $RedisNew
& "$Root\Get-SentinelEDRStatus.ps1" -ProjectName $P | Select-String '^(POSTGRESQL|REDIS) '
Invoke-PgOwnerRO $Verify
```

**期望**：

- **S5a**：120 s 内 healthy；镜像 `8b81dd37ff02…`，RestartCount 0；AOF 加载与 Ready 两行都在；第二条无输出；持久化五项为 `loading:0`、
  `aof_enabled:1`、`aof_rewrite_in_progress:0`、`aof_last_bgrewrite_status:ok`、`aof_last_write_status:ok`。
- **S5b**：输出 `S5B_GATE_OK`；挂载段包含 redisdata 卷与 entrypoint 的只读 bind 挂载，Version 为 `REDIS_VERSION=7.4.8`；停止耗时不超过 60 s，
  输出 `exited 0`，日志含 `ready to exit, bye bye`。
- **S5c**：`up` 退出码 0，输出只涉及 redis；新 ID 不同于 `df4d65f61362`；镜像仍为 `8b81dd37ff02…`；RestartCount 0；StopTimeout `60`；
  config-hash `6822b96b…1f444d`；`Core -ceq` 为 True；Version 不变；AOF 加载成功且持久化五项与 S5a 相同；状态脚本两行为
  `POSTGRESQL healthy | … | schema 107/107` 与 `REDIS healthy | … | AOF ok`；`$Verify` 与 S2 相同。

**停止条件**：任一不符；S5b 输出 `S5B_GATE_FAILED` 时，redis 仍在运行，未被停止。
**回滚**：`docker stop -t 60 <当前redis容器ID>`，再 `docker stop -t 120 6f17e73de0c6`，全部保持停止；不修复 AOF，不再次重建。

### S6 启动不变服务、记录队列基线并滚动四个服务（约5分钟）

```powershell
docker start a9c66acd89cb 97b57830035a
Wait-Healthy a9c66acd89cb 120; Wait-Healthy 97b57830035a 120
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' a9c66acd89cb 97b57830035a
$QueueBefore = Get-QueueBaseline; $QueueBefore
$D42BeforeWorker = Invoke-PgOwnerRO $D42Db; $D42BeforeWorker
foreach ($s in $Rolled) {
  "$s $((docker image inspect --format '{{.Id}}' "${P}-${s}:latest") -eq (docker image inspect --format '{{.Id}}' "${P}-${s}:m4514a-candidate"))"
}
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate ingest worker api
$LASTEXITCODE
Start-Sleep -Seconds 60
foreach ($s in 'ingest','worker','api') { "$s " + (docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' (Get-SvcId $s)) }
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate web
$LASTEXITCODE
Wait-Healthy (Get-SvcId 'web') 120
```

**期望**：两个 renderer 120 s 内 healthy，ID 与镜像不变，RestartCount 0；记录队列基线，且 `$D42BeforeWorker` 等于 S2 的值；4 行为 True；
两次 `up` 退出码 0，输出只涉及所列服务；四个新容器的 `.Image` 等于各自候选 ID，60 s 后仍在运行且 RestartCount 0；web 120 s 内 healthy。
**停止条件**：任一不符；`up` 输出涉及 postgres、redis、migrate、dbroles 或两个 renderer。
**回滚**：见第五节。若 api 日志为缺失 JWT_SECRET 的固定错误，**禁止回滚**，直接 `docker compose -p $P -f $C stop -t 120`。

### S7 上线验收（只读，约10分钟）

```powershell
$WithHealth = 'postgres','redis','installer-renderer','pdf-renderer','web'
$NoHealth   = 'api','ingest','worker'
foreach ($s in $WithHealth) { "$s " + (docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}} {{.State.Health.Status}}' (Get-SvcId $s)) }
foreach ($s in $NoHealth)   { "$s " + (docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' (Get-SvcId $s)) }
docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.Config.User}}' 97b57830035a
curl.exe -sS --max-time 10 -o NUL -w '%{http_code}' http://127.0.0.1:8081/healthz
curl.exe -sS --max-time 10 -k -o NUL -w '%{http_code}' https://127.0.0.1:8443/healthz
foreach ($r in 'findings','agent-upgrades','agent-maintenance-upgrades') {
  "$r " + (curl.exe -sS --max-time 10 -o NUL -w '%{http_code}' "http://127.0.0.1:8081/api/v1/$r")
}
Get-ApiAuthEnvShape (Get-SvcId 'api')
foreach ($s in $NoHealth) { "== $s"; Get-JsonLogSummary (Get-SvcId $s) }
Invoke-PgOwnerRO $JobRow; Invoke-PgOwnerRO $Verify; Invoke-PgOwnerRO $Tracks
Invoke-PgOwnerRO $AuditBad; Invoke-PgOwnerRO $EvidenceBad; Invoke-PgOwnerRO $D42Db
Get-QueueBaseline
docker inspect --format '{{.Name}} {{index .Config.Labels "com.docker.compose.config-hash"}} {{.Config.StopTimeout}}' (Get-SvcId 'postgres') (Get-SvcId 'redis')
docker inspect --format '{{.Name}} {{.State.Status}} {{.State.StartedAt}}' c3265a05011f 7185aac85206 542ad39a23cb
& "$Root\Get-SentinelEDRStatus.ps1" -ProjectName $P
wsl.exe --list --verbose
```

**期望**：

1. **容器**：8 个服务都在运行，RestartCount 0；带 healthcheck 的 5 个为 healthy。postgres 为 `6f17e73de0c6`，redis 为 S5c 的新 ID；两个 renderer 的 ID 不变；
   四个滚动服务的镜像为候选 ID。pdf-renderer 输出 `none true [ALL] [no-new-privileges:true] app`。
2. **HTTP**：两个 healthz 返回 200；三个匿名路由都返回 401。
3. **D-01**：新 api 的长度模板为 `JWT_PREVIOUS_SECRET_LEN=0,JWT_SECRET_LEN=48`，且无 `API_ALLOW_UNAUTHENTICATED_DEV`；日志中没有开发直通或缺失 JWT_SECRET 的消息。
4. **日志**：三份摘要都为 `non_json=0`，只含 level、固定 msg 与计数，原样记录。
5. **job 与围栏**：`$JobRow`、`$Verify`、`$Tracks` 与 S2 逐字节相同。
6. **审计**：与 S2 相同（`none`）。
7. **证据与 D-42**：某个 View 的坏行多于 S2 时，只有在 PEL 减少或有新事件到达时，才视为 R2 所述的预期现象并记录；否则停止。
   `host_response_candidates` 不少于 S2；`$D42Db` 四项都不少于 `$D42BeforeWorker`，增量只记录不判定。
8. **D-50**：postgres 与 redis 的 config-hash 标签等于 compose 输出，StopTimeout 分别为 120 和 60。
9. **未触碰对象**：migrate-1、dbroles-1、loong-pg 的状态与 StartedAt 与 S0 相同。
10. **状态脚本**：`OVERALL HEALTHY`，`SERVICES 8 / 8`，`LATEST BACKUP` 为 S3 的制品且 `RESTORE TEST verified`，PostgreSQL schema 107/107，Redis AOF ok。
11. **WSL**：Ubuntu Stopped。

**停止条件**：任一项不符。若匿名路由返回 200，立即 `docker compose -p $P -f $C stop -t 120`，**不回滚**。
**回滚**：其余失败按第五节处理。

### S8 终态：保持运行（只读，约2分钟）

```powershell
docker ps -a --filter label=com.docker.compose.project=$P --format '{{.ID}} {{.Names}} {{.Status}}'
Get-QueueBaseline
Invoke-PgOwnerRO $D42Db
"LIVE_SINCE_UTC=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
```

**期望**：8 个服务都为 Up，migrate-1 与 dbroles-1 仍为 Exited；记录上线时间与队列/D-42 读数。**不执行任何停止**。
之后在 docs/03 新增执行条目（建议编号 M4.514d），并更新 AGENTS.md §11 与 docs/16 中 D-01/D-42/D-44/D-50 的状态（改为已部署）。

## 四、停止条件总则

任一期望不符就立即停止，不重试、不调参、不改源码或配置，只执行本节和第五节列出的回滚。
如果遇到清单命令自身的缺陷（模板报错等）且尚未产生副作用，同样先停下，请批准人决定。

## 五、回滚方案

| 失败位置 | 默认动作 |
|---|---|
| S0 | 终止，无需回滚 |
| S1–S3 | `docker stop -t 120 6f17e73de0c6`；保留备份制品 |
| S5 | `docker stop -t 60 <当前redis>`，再 `docker stop -t 120 6f17e73de0c6`；不修复 AOF，不再次重建；已重建的 redis 不回退 |
| S6/S7 | ① 只读记录失败容器的 State 与 `Get-JsonLogSummary`；② 若原因为缺失 JWT_SECRET 或匿名路由返回 200：**不回滚**，直接 `docker compose -p $P -f $C stop -t 120`；③ 否则执行下方回滚命令，先回退 ingest、worker、api，再回退 web；④ 复核 S7 的第 1、2、5、6 项后，以 `docker compose -p $P -f $C stop -t 120` 全部停止 |

```powershell
foreach ($s in $Rolled) { docker image tag "${P}-${s}:pre-m4514a" "${P}-${s}:latest" }
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate ingest worker api
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate web
```

回退后的旧镜像与 schema 107 完全兼容；不做任何数据库或 Redis 数据恢复。

## 六、明确不做

- 不对运行库运行 migrate、dbroles 或 `roles_test.sh`；不做 DDL/DML。
- 不改动 job `11220ff8-…`，不执行 docs/15 第3、4阶段，不新建任何任务。
- 不部署 Agent（M4.485a–M4.512a）；不重建 installer-renderer 或 pdf-renderer，也不对二者执行 `up`。
- 不重建 postgres；不执行不带 `--no-deps` 或未显式列出服务名的 `up`；不启动 migrate-1、dbroles-1。
- 不构建、不拉取镜像，不升级 PostgreSQL 或 Redis。
- 不打开任何默认关闭的开关；不对主机响应候选执行准备或批准；不以任何写操作验证功能。
- 不读取 `.env` 秘密或私钥，不输出展开后的 `docker compose config`。
- 不启动 Ubuntu；不触碰 `findx_*`、`discord-bot`、`loong-pg`。
- 除 force-recreate 按设计替换的旧容器外，不删除或清理任何容器、镜像、标签、卷、备份；执行期间不修改 compose、`.env` 或源码。

## 七、预计耗时

S0 6 分钟、S1 2 分钟、S2 3 分钟、S3 4 分钟、S5 5 分钟、S6 5 分钟、S7 10 分钟、S8 2 分钟，合计约 37 分钟。
硬上限 90 分钟，其中从启动 postgres 到 S8 完成不超过 70 分钟。

## 八、精确批准文本

> 批准按 docs/20-center-web-rollout-m4514d-checklist.md（2026-10-14 第二版）严格依次执行 S0 至 S8，把 M4.513a 与 M4.514a 的 Center/Web 修复上线到 Compose 项目 sentineledr-m4306，验收通过后保持运行。冻结条件：compose 文件 SHA-256 为 783badf69103762ed445328dd75a891ef8ccf9f3e9fff2afbf8e9f3817dbf174；center 源码树哈希为 ef76866a3b9f6dca7e7ca01550d436dbefe109c47411d0949a739e44225631c7，web 源码树哈希为 2b042b0510bb006cf3766514991d87e6d98acae3cfb689301693e752fc7fd8f0；迁移文件恰为 107 个且最高为 0107；运行库 schema 必须始终为 107|107。
> 允许以下操作：
> 一、以 docker start 启动已重建的 postgres 容器 6f17e73de0c6，执行 S2 全部只读核对；运行 Backup-Postgres.ps1、Test-PostgresBackupContract.ps1，并以 m4514a-candidate 的 migrate 镜像运行 Test-PostgresRestore.ps1，结果必须为 RESTORED_SCHEMA=107|107 与 VALIDATED_SCHEMA=107|107。
> 二、以 docker start 启动旧 redis 容器 df4d65f61362 并确认 AOF 正常加载；只有在形态记录门槛输出 S5B_GATE_OK 后，才以 docker stop -t 60 干净停止它，退出码必须为 0；然后只以 docker compose up -d --no-deps --no-build --pull never --force-recreate redis 在同一 redisdata 卷上重建 redis。新容器镜像必须仍为 redis:7-alpine，即 8b81dd37ff02；除 StopTimeout 变为 60 外，形态逐项不变。接受 redis 容器 ID 改变、旧容器由 compose 移除。
> 三、以 docker start 启动既有 installer-renderer a9c66acd89cb 与 pdf-renderer 97b57830035a，两者只启动、不重建。
> 四、只读记录 Redis 事件流、PEL 与 D-42 基线后，以 docker compose up -d --no-deps --no-build --pull never --force-recreate 先滚动 ingest、worker、api，再滚动 web，四者必须使用已存在的 m4514a-candidate 镜像：api 73e03ab3ec70、ingest cabe5c4fb2cf、worker c3a97fe61440、web 40874686201c。不重新构建。
> 五、执行 S7 全部只读验收，包括只打印长度的 JWT_SECRET 检查和三个匿名路由均为 401；验收全部通过后保持运行，不执行停止。我知晓保持运行意味着 Worker 会按各组织已保存的配置投递告警与调用 AI，并补写此前卡住的事件。
> 时限：整体不超过 90 分钟，从启动 postgres 到 S8 完成不超过 70 分钟。
> 任一期望不符就立即停止，不重试、不调参、不改源码或配置；清单命令自身出错且尚未产生副作用时，也先停下询问。只允许以下回滚：
> S1 至 S3 失败时，以 docker stop -t 120 停止 postgres。
> S5 失败时，以 -t 60 停止 redis、以 -t 120 停止 postgres，并保持停止；不再次重建，不修复 AOF。
> S6 或 S7 失败时，先只读记录失败类别，再把四个服务的 pre-m4514a 标签重新标为 latest，以同样的 up -d --no-deps --no-build --pull never --force-recreate 依次回退 ingest、worker、api 和 web，复核后以 docker compose stop -t 120 全部停止。
> 若新 api 因缺少 JWT_SECRET 而拒绝启动，或任一匿名路由返回 200，禁止回退，立即以 docker compose stop -t 120 全部停止。
> 以下不在本批准内：重建 postgres；对运行库运行 migrate 或 dbroles；在运行库运行 roles_test.sh；任何数据库或 Redis 数据恢复；docs/15 第3、4阶段；对 job 11220ff8-f7da-4a30-912e-e18b767324bd 的任何写入；任何 Agent 部署；重建 installer-renderer 或 pdf-renderer，或对它们执行 up；任何不带 --no-deps 或未显式列出服务名的 up；启动 migrate-1 或 dbroles-1；构建、拉取或升级任何镜像；打开任何默认关闭的开关；对主机响应候选执行准备或批准；以任何写操作验证功能；读取 .env 秘密或私钥，或输出展开后的 docker compose config；启动 Ubuntu 或任何 WSL 发行版；触碰 findx 前缀容器、discord-bot、loong-pg；除 force-recreate 按设计替换的旧容器外，删除或清理任何容器、镜像、标签、卷、备份；修改 compose、.env 或任何源码。全程 Ubuntu 必须保持 Stopped。
