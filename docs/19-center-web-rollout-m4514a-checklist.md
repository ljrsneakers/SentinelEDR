# M4.514a Center/Web 滚动部署执行清单

> 2026-10-14 第一版；执行S0时经用户确认做了两处只读检查命令修正（见第三节开头与S0期望），范围、期望与回滚不变。把 M4.513a、M4.514a 的 Center/Web 源码滚动到运行栈。运行库 schema 保持 107/107，本次**不迁移**。

状态：**第一版已于2026-10-14按方案A执行至S8b，并按S8回滚停止**（执行记录见docs/03 `### M4.514c`）。postgres已重建为`6f17e73de0c6`，redis与四个应用未变。再次执行前须出第二版：更新容器ID、S1标签前提，并把`$TierFmt`中的挂载名改为`{{index . "Name"}}`（bind挂载无Name键），且所有依赖形态记录的停止动作都须以记录成功为门槛。以下为第一版原文（含S0两处执行中修正）。

原状态：**只读起草完成，未执行任何步骤**。本文件冻结执行范围、命令、期望值、停止条件和回滚边界，它本身不授权启动容器、构建镜像
或改动运行库。只有在用户逐字批准第八节两份批准文本之一（方案A或方案B）后，才可执行。

- 结构沿用`docs/17`第三版（已于2026-10-13作为M4.413c成功执行，执行记录见docs/03的`### M4.413c`条目）。与docs/17不同：
  本次没有迁移，也没有围栏写入；回退到旧镜像与schema 107完全兼容。
- 事实来源：2026-10-14约00:26（+08:00）的只读事实采集，未读`.env`秘密，未启动任何容器。原`<FACT:…>`占位符已全部按采集结果填入，
  名称与取值见附录A；执行中才能得到的值见附录B。
- 起草期间吸收了两项结论：
  - M4.514b：compose中postgres与dbroles的镜像钉到`postgres:16.14-alpine`。可变标签`postgres:16-alpine`在本机已指向16.15，
    钉住之前重建postgres会顺带把运行库升级到16.15。
  - 试构建：pdf-renderer二进制与已部署镜像逐字节相同，所有层都命中缓存，因此本批不构建、不滚动pdf-renderer。

固定对象（全文引用）：

| 项目 | 值 |
|---|---|
| Compose项目 / 文件 | `sentineledr-m4306` / `C:\Users\77986\Desktop\杀毒\deploy\docker-compose.yml`（SHA-256 `783badf69103762ed445328dd75a891ef8ccf9f3e9fff2afbf8e9f3817dbf174`） |
| 工具版本 | Docker Compose v5.4.0，Engine 29.7.2，PowerShell 7.6.0 |
| 运行库 | schema `107\|107`，最高版本0107，无0108；本批不迁移 |
| 滚动服务（4个） | api、ingest、worker、web；migrate只构建，只在隔离恢复演练中运行 |
| 只启动、不重建 | installer-renderer `a9c66acd89cb`、pdf-renderer `97b57830035a`；方案B下还包括postgres `aeb77b2de647`、redis `df4d65f61362` |
| daemon job（全程只读） | `11220ff8-f7da-4a30-912e-e18b767324bd`；Agent `55a0f403-6b03-481d-a7d1-67d0c3f828be`；Server `5829c6b8-a83e-4e93-aed6-90cfee0bff77`；Org `00000000-0000-0000-0000-000000000001` |
| release | `agent-m4412a-maintenance-capability1-linux-amd64`，SHA-256 `c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342`，8,773,784字节；`wsl-success-20260827a`→`m4.412a-maintenance-capability1` |
| 围栏事实（M4.413c S8c，逐字节） | `reconcile_required\|2\|2026-10-13 14:36:51.786151\|2026-08-31 07:11:45.833072\|t\|t\|1\|1\|1\|0\|0`；actor（job.requested_by）`db0e8665-4fe8-4c06-9f0a-f452f12553d5` |
| 卷 / 网络 | `sentineledr-m4306_pgdata`、`_redisdata`、`_pdfsocket`、`_installersocket` / `sentineledr-m4306_core` |

---

## 〇、风险与约束（执行前必须先读）

本清单没有尚未解除的阻塞项。R1–R5是本次上线带来的行为变化，R6–R10是决定步骤写法的操作约束。

### R1 D-01：API缺`JWT_SECRET`时拒绝启动（M4.513a）

- 设置了`DATABASE_URL`且`JWT_SECRET`为空时，新api退出码为1，并输出固定错误`JWT_SECRET not set; refusing to start with an
  unauthenticated resource API …`。只有显式设置`API_ALLOW_UNAUTHENTICATED_DEV=1`才进入开发直通；该开关是严格布尔，其它值也启动失败。
  compose不注入该开关。JWT模式（密钥≥32字节）行为不变，密钥过短仍为fatal。
- 当前api容器`84558685fd37`（M4.413c创建）的环境：`JWT_SECRET`值长48字节；`JWT_PREVIOUS_SECRET`键存在、值为空；
  不存在`API_ALLOW_UNAUTHENTICATED_DEV`。但容器环境只反映创建时刻，新容器由当前`.env`重新插值。所以分两次证明：
  - **前置（C7/S0）**：用只打印长度的inspect模板复核旧容器。`deploy\.env`的修改时间必须仍为`2026-08-27T17:53:33Z`，
    早于旧容器创建；这只读文件元数据，不读内容。当前PowerShell会话中不得存在会覆盖插值的同名环境变量（只列名称）。
  - **上线后（S10）**：对新api容器重跑同一长度模板，结果必须相同；再用匿名GET三个受保护路由，全部为401，证明处于JWT模式。
    若任一返回200，说明是未鉴权模式，立即全部停止（第五节）。
- **回滚陷阱**：旧api（`pre-m4514a`）在缺少secret时会以**开放模式**启动。所以，若新api失败的原因是缺secret的固定错误，
  **禁止回滚**，只能停止。C7通过后，这种情况不应出现。

### R2 D-42：Worker落库规范化与PEL重投（M4.513a）

- Worker在写库前做确定性规范化：
  - trace_key超过2304 B、不是合法UTF-8或含NUL时，改写为“可落库前缀+`…sha256:`+原值摘要”；
  - events.data中的NUL替换为U+FFFD；
  - Finding和攻击链的文本与entities，按读侧常量做rune截断。

  ingest契约和Redis签名原文都不变，已落库的历史行不会被改写。
- 旧Worker因54000/22P05失败的条目仍留在PEL里，它们没有死信（#379）。新Worker启动后会通过XAUTOCLAIM立即重领这些条目，并成功写入。
  因此events和findings的数量可能一次性跳增。这些迟到事件照常生成Finding，可能触发告警投递；若相应组织启用了AI，还会触发AI研判。
  告警和AI配置是密文，本清单无法只读核对，所以只在S9 Worker启动前记录PEL与计数基线，S10再复读对照，用来界定影响范围。
- 被改写成摘要形式的超长trace，会让该条事件的专项证据View判为无效（M4.513a保留项③）。因此S10允许证据坏行增加，
  但前提是同期PEL确实被消化，或者确实到达了新事件。

### R3 D-44①⑦与#244（M4.514a）

- `PUT /account/password`和`POST /account/sessions/revoke`在口令证明失败时，由401改为422 `current credentials are invalid`。
  不再登出，也不再多消耗Argon2或持续速率token。新Web会显示“当前密码错误”或“临时密码错误”。
- 主机处置状态新增可选字段`event_created_at`，从0051视图`api_event_assets`读取，零迁移、零GRANT。该字段是best-effort：
  读取失败时只省略字段。
- 撤销全部会话遇到status 0/408/409/5xx时，清除本地令牌。
- 兼容性：新旧API与新旧Web可以按任意顺序上线；本次api与web同批滚动。残余问题：MFA自助入口遇到422时，页面仍显示英文原文。

### R4 仍未解决、但不是本次回归的问题：D-51、D-52

- D-51：Finding与攻击链的2 MiB整页预算，仍可能被大量满额行打穿，导致整页500。
- D-52：events.data中标题或severity不符合读侧语义时，事件索引仍会整页500（M4.513a刻意不改原始事件）。
- 部署后若出现这两类500，属于既有问题，只记录，不回滚。

### R5 Agent侧不在本次范围内

- M4.485a–M4.512a（含M4.512a D-30的受理回执、背压与保留通道）全部是Agent源码，本次**不部署**，已安装的Agent保持不变。
- installer-renderer不重建，所以新签发的安装包仍携带其镜像`8f61c47661fd`（M4.402a）中的Agent二进制。
- agent源码树哈希只做记录，不作为门禁。

### R6 Compose漂移与级联启动风险（操作约束）

- compose与现有容器已经不一致：M4.513a给postgres和redis加了`stop_grace_period`；M4.514b把postgres和dbroles的镜像名改为
  `postgres:16.14-alpine`，它与运行中的`57c72fd2a128`是同一个镜像ID。postgres、redis、dbroles当前的compose config hash
  （`e12471c0…cc654`、`6822b96b…1f444d`、`de532344…c44d`）都与各自容器标签不同。
- 依赖链：api、ingest、worker依赖`migrate`（service_completed_successfully）；migrate依赖dbroles；dbroles依赖postgres。
  任何不带`--no-deps`、或没有显式列出服务名的`up`，都可能重建postgres和redis，并对**运行库**运行dbroles与migrate。
  **本清单中的每一个`up`都必须写成`up -d --no-deps --no-build --pull never [--force-recreate] <显式服务名>`**。
- 以下两个容器**永不启动**：`migrate-1`（`c3265a05011f`，镜像`a7fe4802869b`已被删除），以及一次性引导容器dbroles-1
  （`7185aac85206`）。不带服务名的`docker compose start`会尝试启动它们，所以本清单对既有容器一律使用`docker start <容器ID>`。
- installer-renderer是由compose 5.3.1创建的，镜像标签按index digest记录；5.4.0改用manifest标签，`up`是否会重建它未经验证。
  因此**只允许`docker start a9c66acd89cb`**。pdf-renderer同样只允许`docker start 97b57830035a`。
- 不带`--quiet`或`--hash`的`docker compose config`会把`.env`的展开值打印到终端，**禁止使用**。
  `--no-interpolate`会因prometheus端口变量（`${PROMETHEUS_BIND_HOST:-127.0.0.1}`）校验失败，也不可依赖。

### R7 首次启动postgres会走崩溃恢复

- M4.413c S11停止时，postgres没能在Docker默认的10秒内完成关闭检查点，被SIGKILL（Exit 137，D-50）。
  fsync和synchronous_commit默认开启，已提交事务已持久化在WAL中。
- S3启动时，PostgreSQL会从2026-10-13 14:37:28Z完成的检查点开始重放，并执行end-of-recovery检查点。本机磁盘较慢，这一过程可能需要
  数十秒；其间健康检查可能短暂显示unhealthy，以300秒内转为healthy为准。
- 恢复后，S4必须逐字复核schema 107|107和围栏，这正是D-50登记时要求的“下次启动后只读核对”。

### R8 构建

- 构建需要联网（goproxy.cn、npm、Alpine apk）。试构建已证明当前源码可以构建，缓存已预热，全程约6分钟。
- 试构建产生的`:m4514a-trial`镜像没有改动`:latest`，只用于预热缓存，本清单不使用它们。compose构建会给镜像加标签，
  所以候选ID不会等于试构建ID，**不要拿试构建ID当期望值**。
- 构建期间不得有其它线程运行`docker build`或`compose build`，否则会覆盖`:latest`。

### R9 回滚兼容性

- 本批零迁移、零GRANT。`pre-m4514a`就是M4.413c在schema 107上验收通过的镜像，回退后与运行库完全兼容（这一点不同于docs/17 R2）。
- 回退只会失去D-01、D-42、D-44①⑦的修复。新Worker已经规范化写入的行仍在读侧预算之内，旧API可以正常读取，无需清理。

### R10 Ubuntu必须全程保持Stopped

- job已经围栏为reconcile_required。新Ingest对不带claim_epoch的旧Agent ACK会失败关闭（docs/17 R3仍然成立）。
- Ubuntu一旦启动，旧Agent会反复得到400/503，还会污染docs/15第3、4阶段要使用的证据。

---

## 一、部署范围

### 1.1 变更来源

| 里程碑 | 内容 | 随哪个镜像或文件生效 |
|---|---|---|
| M4.513a | D-42 Worker落库规范化；D-01 api缺JWT_SECRET拒启动；D-50 compose `stop_grace_period`（postgres 120s、redis 60s） | worker；api；compose（只有方案A会让它在运行容器上生效） |
| M4.514a | D-44①口令错误改为422；D-44⑦`event_created_at`；#244完成不明时清令牌 | api；web |
| M4.514b | compose中postgres/dbroles镜像钉到`postgres:16.14-alpine`（零代码改动） | 只影响以后的重建；方案A重建postgres时靠它保持16.14 |
| 不包含 | M4.485a–M4.512a（Agent）；任何迁移（仍为0001–0107）；D-51、D-52 | — |

ingest本批没有针对性的行为修改，只因共享的center源码重新编译而产生新层。仍与其它服务同批滚动，使四个Center进程来自同一份冻结源码树。

### 1.2 服务处置

| 服务 / 容器 | 方案A | 方案B | 说明 |
|---|---|---|---|
| api / ingest / worker / web | 构建候选镜像；S9执行`up -d --no-deps --no-build --pull never --force-recreate` | 同A | 4个滚动服务；回滚标签为`pre-m4514a` |
| migrate | 构建候选镜像，只在S6隔离演练中运行 | 同A | **绝不对运行库运行** |
| pdf-renderer `97b57830035a` | 只用`docker start`/stop，ID不变 | 同A | 试构建证明其二进制与镜像`2620c8c27a54`逐字节相同 |
| installer-renderer `a9c66acd89cb` | 只用`docker start`/stop，ID不变 | 同A | 重建它等于做Agent分发决定；且`up`的行为未经验证（R6） |
| postgres `aeb77b2de647` | S3启动（崩溃恢复）；S7先`docker stop -t 120`，再用`up --no-deps --force-recreate postgres`重建，镜像与卷不变，ID改变 | 只用`docker start`/stop，ID不变 | 见1.3 |
| redis `df4d65f61362` | S8启动并核验AOF，`docker stop -t 60`后重建，镜像与卷不变，ID改变 | 只用`docker start`/stop，ID不变 | 见1.3 |
| migrate-1 `c3265a05011f`、dbroles-1 `7185aac85206` | 永不启动 | 同A | R6 |
| dbroles、adminctl、quarantinectl、retirecursorctl、nginx（tls profile）、monitoring profile | 不构建、不运行 | 同A | — |

### 1.3 D-50：方案A（重建数据层）与方案B（保留数据层）

为什么不能只靠“以后停止时加-t”：StopTimeout是容器在创建时确定的属性，`docker update`改不了它。现有postgres和redis容器都没有设置
StopTimeout，因此使用daemon默认的10秒。

| | 方案A | 方案B |
|---|---|---|
| D-50 | 持久生效。新容器的StopTimeout为120秒和60秒，此后不论`docker stop`是否带-t，都有足够期限 | 本次不生效。只能靠S11显式`stop -t 120`避免再次SIGKILL；以后有人不带-t停止，仍可能得到137 |
| 镜像 | 不变。M4.514b之后，compose中的名称解析到同一个`57c72fd2a128`（16.14）和`8b81dd37ff02`；S0核对标签到ID的映射，发生漂移即停止 | 不变 |
| 容器ID | postgres和redis的ID改变，旧容器由compose移除，卷不变 | 不变 |
| compose漂移 | 消除。新容器的config hash与compose一致，此后滚动应用服务时语义更简单 | 保留。postgres和redis的config hash仍与compose不同，误执行一次`up postgres`仍会重建它 |
| 额外步骤 | 两次干净停止（分别最长120秒和60秒）、两次重建，以及逐项形态对比；约多10–15分钟 | 无 |
| 额外风险 | 重建数据层（镜像与卷不变，形态对比证明只改了StopTimeout）；若重建失败，旧容器已经无法恢复，但卷不受影响 | 无新增 |

**推荐方案A。** M4.514b钉住镜像以后，重建带来的实际变化只有StopTimeout和compose标签。S7和S8会在重建前后逐项对比镜像、命令、挂载、网络、
内存上限、健康检查、环境变量名以及PG/Redis版本来证明这一点。这样，D-50就从“依赖每个操作者记得加-t”变成了容器自身的属性，
postgres和redis的compose漂移也同时消除。时机也最合适：应用全部停止，且刚完成新备份和107恢复演练。
只有当批准人希望本窗口对数据层零改动时，才选方案B。

---

## 二、前置条件（全部可机器验证；任一项不满足就不开始）

| # | 条件 | 验证方式 |
|---|---|---|
| C1 | 下表14个文件的哈希逐项一致。docs/17 C4的13项中，只有compose因M4.513a/M4.514b改变；redis entrypoint是本次新增的冻结项 | S0 `Get-FileHash` |
| C2 | Ubuntu为Stopped（docker-desktop为Running属正常） | `wsl.exe --list --verbose` |
| C3 | 项目的10个容器全部Exited、RestartCount为0，容器ID与镜像都与附录A一致 | S0 `docker inspect` |
| C4 | 镜像映射：`postgres:16.14-alpine`→`sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`，`redis:7-alpine`→`sha256:8b81dd37ff027bec4e516d41acfbe9fe2460070dc6d4a4570a2ac5b9d59df065`。四个滚动服务以及migrate、pdf-renderer的`:latest`与`:m4413c-candidate`都等于附录A的值，滚动服务的值还要等于其容器镜像。`pre-m4514a`和`m4514a-candidate`标签都不存在 | S0 `docker image inspect` |
| C5 | 源码冻结：迁移文件恰为107个，最高为`0107_event_evidence_producer_shape_alignment`。center源码树哈希为`ef76866a3b9f6dca7e7ca01550d436dbefe109c47411d0949a739e44225631c7`，web为`2b042b0510bb006cf3766514991d87e6d98acae3cfb689301693e752fc7fd8f0`；S0与S2之后复算都必须相同。docs/03中M4.514b之后没有进行中的center/web里程碑；执行期间无人编辑`center/`、`web/`、`deploy/` | S0/S2 `Get-TreeHash` |
| C6 | C盘可用空间≥20 GiB（采集时为179.7 GiB）；宿主8081、8443端口无监听；没有`sedr-restore-*`容器或网络 | S0 |
| C7 | D-01前置：旧api容器的长度模板输出为`JWT_PREVIOUS_SECRET_LEN=0,JWT_SECRET_LEN=48`，且无`API_ALLOW_UNAUTHENTICATED_DEV`；`deploy\.env`的LastWriteTimeUtc为`2026-08-27T17:53:33`（精确到秒）；当前PowerShell会话中没有相关同名环境变量 | S0（只打印长度、名称和时间） |
| C8 | Compose为v5.4.0（支持`up --pull`和`config --hash`）；postgres、redis、dbroles的compose config hash与附录A一致，且都不同于各自容器标签 | S0 |
| C9 | 运行库只读事实（S4）：schema为107\|107；job行与围栏逐字节等于第三节期望；三轨活动数为1\|0\|0，唯一活动项就是本job；execution_unknown为0；维护release/job为0\|0；Agent心跳仍为`2026-08-31 07:11:45.723603`；本地socket认证为trust；没有其它客户端会话 | S4（失败只停止，不修复） |
| C10 | 用户已逐字批准第八节方案A或方案B中的一份，两者不可混用 | 人工核对 |

C1冻结哈希（2026-10-14事实采集与起草时`sha256sum`复核一致）：

| 文件 | SHA-256 |
|---|---|
| `center/internal/migrate/sql/0102_agent_upgrade_reconciliation_schema.up.sql` | `2bd0e53a383b925ff53e48e18ba7acb70ea2d65f72d819af2e6ed393d1925d27` |
| `center/internal/migrate/sql/0103_agent_upgrade_reconciliation_protocol.up.sql` | `22fba625773d44e030a83dd40774e0690a23ad3ce10dff5366da2c7b9ad5189e` |
| `center/internal/migrate/sql/0104_alert_delivery_retention_outbox_guard.up.sql` | `7d51a0a972157bf89f0a32c5c17aedb896de79d7bb5f122fe0edc54bf27445ce` |
| `center/internal/migrate/sql/0105_finding_assignment_audit_view_shape.up.sql` | `57de28a6a12e4e4f7b9068c2e158fe89c2c569da9475b5dd7c5ad38f33b9301e` |
| `center/internal/migrate/sql/0106_audit_view_default_org_and_upgrade_finalize_shape.up.sql` | `17dcf906c2818fd077f4a398318ba1264be706ed1fb4d06a349be276dc44defa` |
| `center/internal/migrate/sql/0107_event_evidence_producer_shape_alignment.up.sql` | `5885f5723c998b37f558e502147dd4cd892036ed5d9c5996c9bfe4401523c804` |
| `deploy/postgres/roles.sh` | `8f3a1947dbbcdb4ee269768ccb6717529271092f93acc0d41698bfdfb5204e27` |
| `deploy/postgres/roles_test.sh` | `d7ba4af433445a38c9ca95b744a9d5f293f3498c7ca6e8956dd01c31a3f33165` |
| `deploy/docker-compose.yml` | `783badf69103762ed445328dd75a891ef8ccf9f3e9fff2afbf8e9f3817dbf174`（docs/17 C4为`6e2836f8…`；M4.513a加stop_grace_period，M4.514b钉镜像） |
| `deploy/Test-PostgresRestore.ps1` | `d752a9ec3ea8e4d9d9ddb9ebda5cf5f227e276d49e2e69cfad61933db84a1c85`（5处`postgres:16.14-alpine`） |
| `deploy/Backup-Postgres.ps1` | `2d287cd355679b8ca8eaecabecdaf5dca28085eee0dd3c664066a412ba81b9b1` |
| `center/Dockerfile` | `19464ca3ff7766e9f318fd2dadf44f30594eefca04d2fccc0213f84cc88138f2` |
| `web/Dockerfile` | `a8439abaa98f20355ca651a74d8da6d27fddb7147228cfb87f6dff58fdc07d9f` |
| `deploy/redis/entrypoint.sh` | `3b0b9fecb290b9661bc09b193006fd5f307af4f38dee91de02b33656ceb406f8`（修改时间2026-08-16T21:53:50Z，早于现有redis容器的历次启动） |

---

## 三、逐步执行（S0–S11）

每一步都必须在上一步的全部期望值逐字符满足之后才能继续。命令都在仓库根目录的PowerShell 7中执行。方案A执行S0–S11（不含S9a）；
方案B跳过S7、S8，并执行S9a。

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
$TierFmt = '{{.Image}}~~{{json .Config.Cmd}}~~{{json .Config.Entrypoint}}~~{{json .Config.Healthcheck}}~~{{.HostConfig.Memory}}~~{{.HostConfig.RestartPolicy.Name}}~~{{range .Mounts}}{{.Type}}={{.Name}}{{.Source}}>{{.Destination}}:{{.RW}},{{end}}~~{{range $k, $v := .NetworkSettings.Networks}}{{$k}},{{end}}~~{{range .Config.Env}}{{index (split . "=") 0}},{{end}}~~{{range .Config.Env}}{{if eq (index (split . "=") 0) "PG_VERSION" "REDIS_VERSION"}}{{.}}{{end}}{{end}}~~{{index .Config "StopTimeout"}}'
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

`$AuditBad`、`$EvidenceBad`、`$Verify`与docs/17逐字相同（`$EvidenceBad`拼出的SQL与docs/17一致）；`$JobRow`、`$Tracks`把docs/17 S4的
`delivered`期望换成围栏后的`reconcile_required`；`$D42Db`是本次新增的D-42基线。`U&'\2026sha256:'`即`…sha256:`，用转义写法是为了
让命令文本保持纯ASCII。

### S0 冻结快照（无运行态变更，约8分钟）

```powershell
wsl.exe --list --verbose
docker compose version; docker version --format '{{.Server.Version}}'; $PSVersionTable.PSVersion.ToString()
$All = 'aeb77b2de647','df4d65f61362','a9c66acd89cb','97b57830035a','7f7c4588cad5',
       'db8fec7195c2','84558685fd37','998c4c72538b','c3265a05011f','7185aac85206'
docker ps -a --filter label=com.docker.compose.project=$P --format '{{.ID}} {{.Names}} {{.Status}}'
docker inspect --format '{{.Name}} {{.Id}} {{.Image}} {{.State.Status}} {{.State.ExitCode}} {{.RestartCount}} {{.State.StartedAt}} {{index .Config "StopTimeout"}}' $All
docker inspect --format '{{.Name}} {{.State.Status}} {{.State.StartedAt}}' 542ad39a23cb     # loong-pg：非本项目，只读记录，不做任何操作
$Frozen = @((Get-ChildItem "$Root\center\internal\migrate\sql\010[2-7]_*.up.sql").FullName) + @(
  "$Root\deploy\postgres\roles.sh", "$Root\deploy\postgres\roles_test.sh", $C,
  "$Root\deploy\Test-PostgresRestore.ps1", "$Root\deploy\Backup-Postgres.ps1",
  "$Root\center\Dockerfile", "$Root\web\Dockerfile", "$Root\deploy\redis\entrypoint.sh")
Get-FileHash -Algorithm SHA256 -LiteralPath $Frozen | Format-Table Hash, Path -AutoSize
$Mig = @(Get-ChildItem "$Root\center\internal\migrate\sql\*.up.sql" | Sort-Object Name); "$($Mig.Count) $($Mig[-1].Name)"
$CenterTree = Get-TreeHash "$Root\center"; $WebTree = Get-TreeHash "$Root\web"; $AgentTree = Get-TreeHash "$Root\agent"
"$CenterTree $WebTree $AgentTree"
(Get-Item -LiteralPath "$Root\deploy\.env").LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ss')          # 只读元数据
Get-ChildItem Env: | Where-Object Name -match '^(JWT_|API_ALLOW_|POSTGRES_|REDIS_|MFA_|REFRESH_|AUTH_|AI_|ALERT_|EVENTS_|WEB_|HOST_RESPONSE_|AUTOBLOCK_|ENROLL_|COMPOSE_|DEEPSEEK_|ANTHROPIC_|TELEGRAM_)' |
  Select-Object -ExpandProperty Name                                                                  # 只列名称
Get-ApiAuthEnvShape 84558685fd37
docker image inspect --format '{{.Id}}' postgres:16.14-alpine redis:7-alpine
foreach ($s in 'api','ingest','worker','web','migrate','pdf-renderer') {
  "$s latest=$(docker image inspect --format '{{.Id}}' "${P}-${s}:latest") cand=$(docker image inspect --format '{{.Id}}' "${P}-${s}:m4413c-candidate")"
}
docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}' | Select-String 'pre-m4514a|m4514a-candidate'
docker compose -p $P -f $C config --hash 'postgres,redis,dbroles'
docker inspect --format '{{.Name}} {{index .Config.Labels "com.docker.compose.config-hash"}}' aeb77b2de647 df4d65f61362 7185aac85206
(Get-PSDrive C).Free / 1GB
Get-NetTCPConnection -State Listen -LocalPort 8081,8443 -ErrorAction SilentlyContinue
docker ps -a --format '{{.Names}}' | Select-String '^sedr-restore-'
docker network ls --format '{{.Name}}' | Select-String '^sedr-restore-'
```

**期望**：

- WSL中Ubuntu为Stopped；Compose v5.4.0，Engine 29.7.2，PowerShell 7.6.0。
- 10个容器的ID、镜像、状态都与附录A一致：全部exited、RestartCount为0；postgres的ExitCode为137，redis为0；postgres与redis的StopTimeout
  为`<no value>`（键不存在，即daemon默认10秒）或`10`。
  执行中修正①（2026-10-14，用户确认）：旧容器缺少该键时`{{.Config.StopTimeout}}`会使整条inspect报错，S0与`$TierFmt`改用`{{index .Config "StopTimeout"}}`；新容器仍须读出`120`/`60`。记录全部StartedAt，以及loong-pg的状态与StartedAt。
- 14个文件的哈希等于C1表。迁移文件输出为`107 0107_event_evidence_producer_shape_alignment.up.sql`。
- 源码树哈希：center为`ef76866a…31c7`，web为`2b042b05…f8f0`（全值见C5）；agent为`acf2ee4c…36b1`，只记录。
- `.env`的修改时间输出为`2026-08-27T17:53:33`；环境变量名列表为空；长度模板输出为`JWT_PREVIOUS_SECRET_LEN=0,JWT_SECRET_LEN=48`。
- 两个镜像ID等于C4；6个服务的`latest`与`cand`都等于附录A的值；`pre-m4514a`与`m4514a-candidate`没有任何输出。
- 三个config hash分别为`postgres e12471c0…cc654`、`redis 6822b96b…1f444d`、`dbroles de532344…c44d`，并且都不等于对应容器标签。
- C盘可用空间≥20 GiB；8081/8443没有监听；没有`sedr-restore-*`。

`m4514a-trial`标签可能存在，不检查也不使用。

**停止条件**：任何一项不一致，尤其是源码树、compose或镜像映射发生漂移，或者出现0108。**回滚**：无需回滚。

### S1 打回滚标签（只增加标签，约1分钟）

```powershell
foreach ($s in $Rolled) {
  $img = docker inspect --format '{{.Image}}' (Get-SvcId $s)
  docker image tag $img "${P}-${s}:pre-m4514a"
}
docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}' | Select-String 'pre-m4514a'
```

**期望**：恰好4行：api `aa863ae60df6`、ingest `292b0fa1c274`、worker `41027235e521`、web `5f690759d5ac`，与`:m4413c-candidate`相同。
pdf-renderer不滚动，不打标签；migrate已有`:m4413c-candidate`标签保留`355d9028b838`，不再另打。
**停止条件**：标签已存在，或ID不一致。**回滚**：无需回滚（只多了标签）。

### S2 构建候选镜像（无运行态变更，约6–15分钟，上限45分钟）

```powershell
docker compose -p $P -f $C build migrate api ingest worker web
$LASTEXITCODE                                                          # 期望 0
foreach ($s in $Built) {
  docker image tag "${P}-${s}:latest" "${P}-${s}:m4514a-candidate"
  docker image inspect --format "$s {{.Id}} {{.Created}}" "${P}-${s}:m4514a-candidate"
}
docker image inspect --format '{{.Id}}' "${P}-pdf-renderer:latest"     # 仍为 2620c8c27a54
"$(Get-TreeHash "$Root\center") $(Get-TreeHash "$Root\web")"          # 必须等于S0与C5
```

**期望**：
- 构建退出码为0，且没有构建pdf-renderer或installer-renderer。
- 5个候选ID的创建时间都在本次执行窗口内。api、ingest、worker、web的候选ID都不同于各自的`pre-m4514a`，migrate的候选ID不同于
  `355d9028b838`。记录这5个ID（附录B）。不与`m4514a-trial`做比较（R8）。
- `pdf-renderer:latest`仍为`2620c8c27a54`。
- 两个源码树哈希不变。

**停止条件**：构建失败（包括网络失败）、任一候选ID未变化、源码树哈希变化，或超时。
**回滚**：无需回滚。运行容器按镜像ID引用镜像，`latest`被覆盖不影响它们；`pre-m4514a`和`m4413c-candidate`都保留着旧镜像。

### S3 只启动PostgreSQL（第一个运行态变更；崩溃恢复，约2–5分钟）

```powershell
$S3Start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
docker start aeb77b2de647
Wait-Healthy aeb77b2de647 300
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' aeb77b2de647
(Get-PgId).StartsWith('aeb77b2de647')
$PgLog = @(docker logs --since $S3Start aeb77b2de647 2>&1 | ForEach-Object { "$_" })
$PgLog | Select-String -SimpleMatch 'automatic recovery in progress','redo done at','redo is not required',
  'database system was shut down at','database system is ready to accept connections'
$PgLog | Select-String 'PANIC|corrupt|could not (read|open|write)|invalid page'
```

**期望**：
- 300秒内变为`healthy`（期间短暂的unhealthy可以接受）；镜像为`sha256:57c72fd2a128…`；RestartCount为0；`Get-PgId`以
  `aeb77b2de647`开头。
- 日志命中下面两种情形之一，并且都包含`database system is ready to accept connections`：
  - (a) `automatic recovery in progress`，加上`redo done at`或`redo is not required`（预期情形：上次SIGKILL）；
  - (b) `database system was shut down at`（检查点其实已完成，只是进程退出前被kill）。
- 第二条`Select-String`无输出。记录崩溃恢复的日志要点。

**停止条件**：容器被重建、镜像变化、300秒内不健康、出现PANIC或损坏类日志。
**回滚**：`docker stop -t 120 aeb77b2de647`；不尝试修复。

### S4 只读核对与基线（约5–7分钟）

```powershell
Invoke-PgOwnerRO $JobRow
Invoke-PgOwnerRO $Verify
Invoke-PgOwnerRO $Tracks
Invoke-PgOwnerRO $Slots
$AuditBadBefore    = Invoke-PgOwnerRO $AuditBad;    $AuditBadBefore
$EvidenceBadBefore = Invoke-PgOwnerRO $EvidenceBad; $EvidenceBadBefore
$D42Before         = Invoke-PgOwnerRO $D42Db;       $D42Before
```

**期望**（逐字节）：

- `$JobRow`：
  `107|107|reconcile_required|2|00000000-0000-0000-0000-000000000001|55a0f403-6b03-481d-a7d1-67d0c3f828be|agent-m4412a-maintenance-capability1-linux-amd64|c84f2606dc2c3f159c278685682d0a9f444d0432e9af624e83ec2bf69a873342|8773784|wsl-success-20260827a|m4.412a-maintenance-capability1|2026-08-31 07:11:19.931871|2026-08-31 07:11:45.833072|2026-10-13 14:36:51.786151|t|t|db0e8665-4fe8-4c06-9f0a-f452f12553d5`
- `$Verify`：`reconcile_required|2|2026-10-13 14:36:51.786151|2026-08-31 07:11:45.833072|t|t|1|1|1|0|0`（与M4.413c S8c相同）
- `$Tracks`：
  `1|1|0|0|0|0|0|agent_upgrade.requested,agent_upgrade.reconcile_required|0|offline|wsl-success-20260827a|2026-08-31 07:11:45.723603|5829c6b8-a83e-4e93-aed6-90cfee0bff77|t|t|t`
- `$Slots`：`sentineledr-api-a|sentineledr-ingest-a|sentineledr-worker-<z>|1|0`，每个职责恰好一个LOGIN槽；记录worker槽。
- 以下三项只记录、不判定，作为后续对照基线：
  - `$AuditBadBefore`：预期为`none`（M4.413c S10的记录值）。
  - `$EvidenceBadBefore`：预期为ssh 0、fim 1、honeypot 1、webshell 1、persistence 1、ssh_residency 1、security_baseline 2、
    privilege_surface 1、wordpress_integrity 2、eyoucms_integrity 1、inventory_snapshot 156、host_response_candidates 0。
    若与M4.413c不同，在执行记录中说明（M4.413c从S10到S11期间Worker仍在运行）。
  - `$D42Before`：格式为`events|findings|带摘要标记的trace数|alert_delivery_attempts`；其中第三项预期为0，因为新规范化代码从未运行过。

**停止条件**：
- schema不是`107|107`，或出现0108；
- job、围栏、三轨、Agent的任一字段不同，包括心跳时间发生变化；
- 某个职责有零个或两个LOGIN槽；本地认证不是trust；存在其它客户端会话；
- 任一查询报错。

**回滚**：`docker stop -t 120 aeb77b2de647`。只停止，不修复。

### S5 备份与篡改契约（约3分钟）

```powershell
& "$Root\deploy\Backup-Postgres.ps1" -ProjectName $P        # 记录 DUMP= / MANIFEST= / SHA256=
$Dump = '<上一行输出的DUMP路径>'
& "$Root\deploy\Test-PostgresBackupContract.ps1" -DumpPath $Dump
Get-Content -Raw ([IO.Path]::ChangeExtension($Dump,'.json'))
```

**期望**：输出`POSTGRES_BACKUP_OK`；manifest中为`migration_count=107`、`migration_max=107`、`postgres_major=16`；输出
`POSTGRES_BACKUP_CONTRACT_TEST_OK`；新制品名晚于`sentineledr-pg-20261013T143305Z-ab0cbb81`。
**停止条件**：任一失败。**回滚**：`docker stop -t 120 aeb77b2de647`；保留已生成的制品，不删除。

### S6 隔离恢复演练与完整角色矩阵（约5–10分钟）

```powershell
& "$Root\deploy\Test-PostgresRestore.ps1" -DumpPath $Dump -MigrationImage "${P}-migrate:m4514a-candidate"
docker ps -a --format '{{.Names}}' | Select-String '^sedr-restore-'
docker network ls --format '{{.Name}}' | Select-String '^sedr-restore-'
```

**期望**：
- 依次出现STAGE artifact-verified → role-bootstrap → restore → validate → forward-migrate → role-matrix。
- 随后输出`POSTGRES_RESTORE_REHEARSAL_OK`、`RESTORED_SCHEMA=107|107`、`VALIDATED_SCHEMA=107|107`，并给出`ATTESTATION=…`。
  attestation中forward_migrated、catalog、restore、audit_projection、role_matrix均为true，validation_migration_max为107。
- 演练结束后没有`sedr-restore-*`残留。

演练镜像固定为`postgres:16.14-alpine`，与运行库同为16.14。forward-migrate阶段是空操作：候选迁移器面对107账本，应用0个版本。
这一步证明三件事：候选migrate镜像认可107账本；生产副本（含M4.413c写入的围栏）可以完整恢复；`roles_test.sh`在该副本上仍然通过。

**停止条件**：任一STAGE失败；`VALIDATED_SCHEMA`不是107\|107（意味着候选镜像带了新迁移或有异常）；有残留。不得使用`-KeepOnFailure`。
**回滚**：`docker stop -t 120 aeb77b2de647`。运行库至此未变。

### S7（仅方案A）干净停止并重建PostgreSQL（约6–8分钟）

```powershell
# S7a 重建前的形态与compose注入变量名（只含非秘密字段）
$PgOld = Get-PgId
$PgOldShape = Get-TierShape $PgOld; $PgOldShape | Format-List
Compare-Object @(Get-ComposeEnvNames $PgOld) $PgComposeEnv                         # 期望无输出
docker compose -p $P -f $C config --hash postgres                                    # 期望 postgres e12471c0…cc654
# S7b 干净停止（显式120秒，不依赖compose是否沿用新期限）
$t0 = Get-Date; docker stop -t 120 $PgOld; '{0:N1}s' -f ((Get-Date) - $t0).TotalSeconds
docker inspect --format '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}' $PgOld
@(docker logs --since $S3Start $PgOld 2>&1 | ForEach-Object { "$_" }) | Select-String -SimpleMatch 'database system is shut down'
# S7c 仅重建postgres（不得触发dbroles/migrate）
$S7Start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate postgres
$LASTEXITCODE
$PgNew = Get-PgId
Wait-Healthy $PgNew 300
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}} {{.Config.StopTimeout}} {{index .Config.Labels "com.docker.compose.config-hash"}}' $PgNew
$PgNewShape = Get-TierShape $PgNew
$PgNewShape.Core -ceq $PgOldShape.Core; $PgNewShape.Version; $PgNewShape.StopTimeout
$PgNewLog = @(docker logs --since $S7Start $PgNew 2>&1 | ForEach-Object { "$_" })
$PgNewLog | Select-String -SimpleMatch 'database system was shut down at','automatic recovery in progress','database system is ready to accept connections'
docker inspect --format '{{.Name}} {{.State.Status}} {{.State.StartedAt}}' c3265a05011f 7185aac85206
docker ps -a --filter label=com.docker.compose.project=$P --format '{{.ID}} {{.Names}} {{.Status}}'
# S7d 只读复核（必须与S4逐字节相同）
Invoke-PgOwnerRO $JobRow; Invoke-PgOwnerRO $Verify; Invoke-PgOwnerRO $Tracks; Invoke-PgOwnerRO $Slots
Invoke-PgOwnerRO $AuditBad; Invoke-PgOwnerRO $EvidenceBad; Invoke-PgOwnerRO $D42Db
```

**期望**：
- **S7a**：`$PgOld`以`aeb77b2de647`开头；compose注入的变量名恰为`POSTGRES_DB`、`POSTGRES_PASSWORD`、`POSTGRES_USER`；
  config hash与S0相同。
- **S7b**：停止耗时不超过120秒（慢盘上约40秒属正常），输出`exited 0 false`，日志包含`database system is shut down`。
- **S7c**：
  - `up`退出码为0，输出只涉及postgres。
  - 新容器ID不同于`aeb77b2de647`，镜像仍为`sha256:57c72fd2a128…`，状态running，RestartCount为0，StopTimeout为`120`，
    config-hash标签等于`e12471c0…cc654`。
  - `Core -ceq`为True；Version为`PG_VERSION=16.14`。
  - 新日志包含`database system was shut down at`与`ready to accept connections`，**不包含**`automatic recovery in progress`，
    说明上一次停止是干净的。
  - migrate-1与dbroles-1的状态和StartedAt与S0相同。项目容器列表中，旧postgres容器已被compose移除；若compose中途失败而留下
    改名的旧容器，保留它，不手工删除，也不启动。
- **S7d**：7项输出与S4逐字节相同。

记录新的postgres容器ID（附录B）。

**停止条件**：
- S7a：变量名或config hash不符。此时还没有停止postgres，按S3–S6的回滚处理。
- S7b：退出码不为0（再次被kill），或日志里没有干净关闭。**不重建**，postgres保持停止，下次启动仍会崩溃恢复，等待另行决定。
- S7c/S7d：任一项不符。
- **回滚**：`docker compose -p $P -f $C stop -t 120 postgres`，保持停止。不再次`up`、不恢复数据库、不尝试找回旧容器。
  数据卷除PostgreSQL自身的启动写入外未被改动，后续诊断需另行批准。

### S8（仅方案A）启动、核验并重建Redis（约5–7分钟）

```powershell
# S8a 启动既有redis，核验AOF正常加载
$S8Start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
docker start df4d65f61362
Wait-Healthy df4d65f61362 120
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' df4d65f61362
$RLog = @(docker logs --since $S8Start df4d65f61362 2>&1 | ForEach-Object { "$_" })
$RLog | Select-String -SimpleMatch 'DB loaded from append only file','Ready to accept connections'
$RLog | Select-String 'Bad file format|Unexpected end of file|truncated|corrupt|FATAL'
Get-RedisPersistence df4d65f61362
# S8b 记录形态后干净停止
$RedisOldShape = Get-TierShape df4d65f61362
Compare-Object @(Get-ComposeEnvNames df4d65f61362) $RedisComposeEnv                # 期望无输出
docker compose -p $P -f $C config --hash redis                                       # 期望 redis 6822b96b…1f444d
$t0 = Get-Date; docker stop -t 60 df4d65f61362; '{0:N1}s' -f ((Get-Date) - $t0).TotalSeconds
docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' df4d65f61362
@(docker logs --since $S8Start df4d65f61362 2>&1 | ForEach-Object { "$_" }) | Select-String -SimpleMatch 'ready to exit, bye bye'
# S8c 仅重建redis
$S8cStart = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate redis
$LASTEXITCODE
$RedisNew = Get-SvcId 'redis'
Wait-Healthy $RedisNew 120
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}} {{.Config.StopTimeout}} {{index .Config.Labels "com.docker.compose.config-hash"}}' $RedisNew
$RedisNewShape = Get-TierShape $RedisNew
$RedisNewShape.Core -ceq $RedisOldShape.Core; $RedisNewShape.Version; $RedisNewShape.StopTimeout
@(docker logs --since $S8cStart $RedisNew 2>&1 | ForEach-Object { "$_" }) |
  Select-String -SimpleMatch 'DB loaded from append only file','Ready to accept connections'
Get-RedisPersistence $RedisNew
& "$Root\Get-SentinelEDRStatus.ps1" -ProjectName $P | Select-String '^(POSTGRESQL|REDIS) '
Invoke-PgOwnerRO $Verify
```

**期望**：
- **S8a**：120秒内healthy；ID以`df4d65f61362`开头，镜像为`sha256:8b81dd37ff02…`，RestartCount为0；日志包含`DB loaded from
  append only file`与`Ready to accept connections`，并且第二条`Select-String`无输出；持久化信息为`loading:0`、`aof_enabled:1`、
  `aof_rewrite_in_progress:0`、`aof_last_bgrewrite_status:ok`、`aof_last_write_status:ok`。
- **S8b**：compose注入的变量名与`$RedisComposeEnv`集合相同；config hash与S0相同；停止耗时不超过60秒；输出`exited 0`；
  日志包含`ready to exit, bye bye`。
- **S8c**：
  - `up`退出码为0；新ID不同于`df4d65f61362`；镜像仍为`sha256:8b81dd37ff02…`；RestartCount为0；StopTimeout为`60`；
    config-hash标签等于`6822b96b…1f444d`。
  - `Core -ceq`为True；Version与S8b的旧值相同（`REDIS_VERSION=…`）。
  - 日志中AOF加载成功；持久化五项与S8a相同。
  - 状态脚本的两行为`POSTGRESQL healthy | … | schema 107/107`和`REDIS healthy | … | AOF ok`。此时应用都未启动，
    OVERALL不会是healthy，本步不判定OVERALL。
  - `$Verify`与S4相同。

记录新的redis容器ID（附录B）。

**停止条件**：
- **S8a**：Redis无法healthy，或以RestartCount>0循环重启（可能是`aof-load-truncated no`拒绝了损坏的AOF，见#88），
  或日志出现损坏类关键词。**不得修复AOF**。
- **S8b**：变量名或config hash不符（此时redis仍在运行，先`docker stop -t 60 df4d65f61362`）；或退出码不为0。
- **S8c**：任一项不符。

**回滚**：`docker stop -t 60 <当前redis容器ID>`和`docker stop -t 120 <当前postgres容器ID>`，全部保持停止。
不再次重建，不修复AOF，不清理Redis。已经重建的postgres不回退（第五节）。

### S9 启动不变服务、记录队列基线并滚动四个服务（约5–8分钟）

**S9a（仅方案B）**：启动既有redis并核验AOF。执行S8a的全部命令，期望和停止条件都与S8a相同。
停止时的回滚：`docker stop -t 60 df4d65f61362`，再`docker stop -t 120 aeb77b2de647`。

```powershell
# S9b 只启动 installer-renderer 与 pdf-renderer（不重建）
docker start a9c66acd89cb 97b57830035a
Wait-Healthy a9c66acd89cb 120; Wait-Healthy 97b57830035a 120
docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' a9c66acd89cb 97b57830035a
# S9c Worker启动前的D-42基线
$QueueBefore = Get-QueueBaseline; $QueueBefore
$D42BeforeWorker = Invoke-PgOwnerRO $D42Db; $D42BeforeWorker
# S9d 确认compose将使用的latest就是候选
foreach ($s in $Rolled) {
  "$s $((docker image inspect --format '{{.Id}}' "${P}-${s}:latest") -eq (docker image inspect --format '{{.Id}}' "${P}-${s}:m4514a-candidate"))"
}
# S9e 滚动（先ingest/worker/api，再web）
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate ingest worker api
$LASTEXITCODE
Start-Sleep -Seconds 60
foreach ($s in 'ingest','worker','api') { "$s " + (docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' (Get-SvcId $s)) }
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate web
$LASTEXITCODE
Wait-Healthy (Get-SvcId 'web') 120
```

**期望**：
- **S9b**：两者在120秒内healthy；ID分别以`a9c66acd89cb`和`97b57830035a`开头；镜像分别为`8f61c47661fd`和`2620c8c27a54`；
  RestartCount都为0。
- **S9c**：流与组为`stream=events:raw group=analysis`（compose默认值；若不同，以实际值为准并记录），记录xlen、pending、quarantine
  以及`$D42BeforeWorker`。因为此前没有应用运行，`$D42BeforeWorker`应与S4的`$D42Before`相同。
- **S9d**：4行都为True。
- **S9e**：
  - 两次`up`的退出码都为0，输出只涉及所列服务；
  - 四个新容器的`.Image`都等于各自的`m4514a-candidate`ID，状态running；观察60秒后RestartCount仍为0；
  - web在120秒内healthy。

记录四个新容器的ID（附录B）。

**停止条件**：
- 任一新容器退出、重启或不健康；
- `.Image`与候选不符；
- `up`的输出涉及postgres、redis、migrate、dbroles、installer-renderer或pdf-renderer；
- `pending`或`xlen`读取失败。

**回滚**：见第五节S9/S10一行。若api日志的msg为缺失JWT_SECRET的固定错误，**禁止回滚**，直接执行
`docker compose -p $P -f $C stop -t 120`（R1）。

### S10 上线验收（只读，约10分钟）

```powershell
$WithHealth = 'postgres','redis','installer-renderer','pdf-renderer','web'
$NoHealth   = 'api','ingest','worker'
foreach ($s in $WithHealth) { "$s " + (docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}} {{.State.Health.Status}}' (Get-SvcId $s)) }
foreach ($s in $NoHealth)   { "$s " + (docker inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.RestartCount}}' (Get-SvcId $s)) }
docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.Config.User}}' 97b57830035a
curl.exe -sS --max-time 10 -o NUL -w '%{http_code}' http://127.0.0.1:8081/healthz           # 200
curl.exe -sS --max-time 10 -k -o NUL -w '%{http_code}' https://127.0.0.1:8443/healthz       # 200
foreach ($r in 'findings','agent-upgrades','agent-maintenance-upgrades') {
  "$r " + (curl.exe -sS --max-time 10 -o NUL -w '%{http_code}' "http://127.0.0.1:8081/api/v1/$r")   # 401
}
Get-ApiAuthEnvShape (Get-SvcId 'api')
foreach ($s in $NoHealth) { "== $s"; Get-JsonLogSummary (Get-SvcId $s) }
Invoke-PgOwnerRO $JobRow; Invoke-PgOwnerRO $Verify; Invoke-PgOwnerRO $Tracks
Invoke-PgOwnerRO $AuditBad
Invoke-PgOwnerRO $EvidenceBad
Invoke-PgOwnerRO $D42Db
Get-QueueBaseline
docker compose -p $P -f $C config --hash 'postgres,redis'
docker inspect --format '{{.Name}} {{index .Config.Labels "com.docker.compose.config-hash"}} {{.Config.StopTimeout}}' (Get-SvcId 'postgres') (Get-SvcId 'redis')
docker inspect --format '{{.Name}} {{.State.Status}} {{.State.StartedAt}}' c3265a05011f 7185aac85206 542ad39a23cb
& "$Root\Get-SentinelEDRStatus.ps1" -ProjectName $P
wsl.exe --list --verbose
```

**期望**：

1. **容器**：8个服务都为running、RestartCount为0，带healthcheck的5个为healthy。
   - 方案A：postgres与redis的ID分别等于S7、S8记录的新ID；方案B：仍为`aeb77b2de647`和`df4d65f61362`。
   - installer-renderer与pdf-renderer的ID不变；四个滚动服务的`.Image`等于候选ID。
   - pdf-renderer的安全配置为`none true [ALL] [no-new-privileges:true] app`。
2. **HTTP**：两个healthz返回200，三个匿名路由都返回401。`/api/v1/findings`返回401是JWT模式的直接证明；
   开发直通模式下这里会是200。
3. **D-01**：新api的长度模板输出为`JWT_PREVIOUS_SECRET_LEN=0,JWT_SECRET_LEN=48`，且无`API_ALLOW_UNAUTHENTICATED_DEV`。
   api日志摘要中不存在msg `JWT_SECRET not set; resource API is UNAUTHENTICATED (dev mode)`，也不存在缺失JWT_SECRET的固定错误。
4. **日志**：api、ingest、worker三份日志摘要都为`non_json=0`；非JSON行意味着panic堆栈。
   摘要只包含level和固定msg及其计数，原样记入执行记录；msg中若出现路径、SQL片段等疑似动态内容，记录为发现，不作为停止条件。
5. **job与围栏**：`$JobRow`、`$Verify`、`$Tracks`与S4逐字节相同。新Ingest没有领取或改动job，Agent心跳也未变化。
6. **审计**：`$AuditBad`与S4的`$AuditBadBefore`逐字相同。
7. **证据与D-42**：
   - 若`$EvidenceBad`中有View的坏行多于S4，只有在同期PEL减少（S10 `pending` < S9）或有新事件到达（S10 `xlen` > S9）时，
     才视为R2所述的预期现象并记录增量；否则停止。
   - `host_response_candidates`不得小于S4的值。
   - `$D42Db`四项都不得小于S9记录的`$D42BeforeWorker`，增量只记录不判定。
   - 记录xlen、pending、quarantine的前后对照。
8. **compose漂移**：方案A中，postgres与redis的config-hash标签分别等于compose输出，StopTimeout为`120`和`60`；
   方案B中，二者仍与compose不同（记录），StopTimeout仍为默认值。
9. **未触碰对象**：migrate-1、dbroles-1、loong-pg的状态与StartedAt都与S0相同。
10. **状态脚本**：
    - `OVERALL HEALTHY`，`SERVICES 8 / 8`；
    - `LATEST BACKUP`为S5的制品，`RESTORE TEST verified …`；
    - `POSTGRESQL healthy | … | schema 107/107`，`REDIS healthy | … | AOF ok`。
11. **WSL**：Ubuntu为Stopped。
12. **可选**：只有在浏览器里已经存在有效的Owner会话时，才只读打开以下页面；不为此登录：
    - `/agent-upgrades`：该job显示为待只读取证；
    - 组织审计目录：可读；
    - 主机处置状态页：若有来源事件，显示“返回原始事件”链接。

    不以错误口令验证422，不做任何写操作。

**停止条件**：任一项不符。若匿名路由返回200，立即执行`docker compose -p $P -f $C stop -t 120`，**不回滚**（R1）。
**回滚**：其余失败按第五节S9/S10一行处理。

### S11 回到停止态（约3–5分钟）

```powershell
docker compose -p $P -f $C stop -t 120
docker ps -a --filter label=com.docker.compose.project=$P --format '{{.ID}} {{.Names}} {{.Status}}'
docker inspect --format '{{.Name}} {{.State.ExitCode}}' (Get-PgId) (Get-SvcId 'redis')
wsl.exe --list --verbose
```

**期望**：项目的全部容器都为Exited，没有删除任何卷，也没有删除`--force-recreate`替换之外的容器；Ubuntu为Stopped。
postgres与redis的ExitCode都为0，其余容器的退出码只记录。

两个方案都显式使用`-t 120`，不依赖compose是否沿用新的`stop_grace_period`。方案A额外以S7/S8证明了容器自身的StopTimeout，
使以后不带`-t`的停止也安全。

若postgres的ExitCode不为0，记录为“D-50在本机仍未解决”：下次启动会再次崩溃恢复。这不触发回滚。

之后才在docs/03新增执行条目（建议编号M4.514c），并同步更新AGENTS.md §11和docs/16 D-01/D-42/D-44/D-50的状态。执行条目须包括：
- 所选方案与执行窗口；
- 回滚标签与候选镜像ID；
- 备份与attestation；
- 新容器ID；
- 崩溃恢复日志要点；
- 审计、证据、D-42、队列的前后对照；
- 日志摘要；
- 各容器退出码。

---

## 四、停止条件总则

- 任一实际输出与期望不逐字一致，就立即停止：不自动重试，不换命令，不调参数，不改源码或配置，只执行对应步骤列明的回滚。
- 出现以下任何情况，也立即停止：
  - WSL中Ubuntu不再是Stopped；
  - execution_unknown大于0；`$JobRow`、`$Verify`、`$Tracks`中任一项与S4不同；
  - 执行了不带`--no-deps`或未显式列出服务名的`up`；启动了migrate-1或dbroles-1；
  - 对installer-renderer或pdf-renderer执行了`start`/`stop`以外的操作；方案B中对postgres或redis执行了`start`/`stop`以外的操作；
  - 运行库出现迁移或DDL；S0之后源码树、compose或镜像映射发生漂移；
  - 有任何API请求返回未鉴权的200。
- 时限：
  - 方案A：整体150分钟，从S3启动postgres到S11不超过100分钟；
  - 方案B：整体150分钟，从S3到S11不超过90分钟。

  超时就在当前步骤停止，执行该步的回滚，然后只做只读记录。

## 五、回滚方案

| 失败位置 | 数据库与数据层状态 | 默认动作（本批准内） | 需要另行批准的选项 |
|---|---|---|---|
| S0–S2 | 未启动 | 终止。标签和候选镜像可以保留，没有风险 | — |
| S3–S6 | 107，未变；只有旧postgres在运行 | `docker stop -t 120 aeb77b2de647`；保留备份与attestation | — |
| S7（方案A） | 107；postgres可能已停止、已重建或重建失败 | 若S7b失败：保持停止，不重建；若S7c/S7d失败：`compose stop -t 120 postgres`。不再次`up`，不找回旧容器，不恢复数据库 | 诊断、再次重建或从备份恢复到新卷 |
| S8（方案A） | 107；postgres已重建且运行中；redis为旧容器或新容器 | `docker stop -t 60`当前redis，再`docker stop -t 120`当前postgres，保持停止；不修复AOF，不再次重建 | AOF诊断与修复、再次重建 |
| S9a（方案B） | 107；旧redis无法启动 | 同S8a的回滚 | 同上 |
| S9/S10 | 107；数据层正常；新应用异常 | ① 只读记录失败容器的State（ExitCode/RestartCount）与`Get-JsonLogSummary`；② 若原因为缺失JWT_SECRET，或匿名路由返回200：**不回滚**，直接`docker compose -p $P -f $C stop -t 120`；③ 否则把四个服务的`pre-m4514a`重新标记为`latest`，并以`up -d --no-deps --no-build --pull never --force-recreate`先回退ingest、worker、api，再回退web；④ 复核S10的第1、2、5、6项（容器、HTTP 401、job与围栏、审计），然后执行S11 | 回滚后仍失败时的诊断与重试 |
| S11 | 107 | postgres ExitCode不为0时只记录（D-50未解决） | — |

回滚命令（只用于S9/S10的③）：

```powershell
foreach ($s in $Rolled) { docker image tag "${P}-${s}:pre-m4514a" "${P}-${s}:latest" }
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate ingest worker api
docker compose -p $P -f $C up -d --no-deps --no-build --pull never --force-recreate web
```

- 镜像回退与schema 107完全兼容（R9）：`pre-m4514a`就是M4.413c在107上验收通过的镜像。回退后，D-01、D-42、D-44①⑦的修复失效，
  PEL中剩余的毒丸条目恢复到部署前的停滞状态；新Worker已规范化写入的行保留，旧API可读。候选镜像仍由`m4514a-candidate`标签保留。
- 方案A重建的postgres和redis**不回退**：二者与旧容器使用同一镜像、同一卷，只是StopTimeout更长、compose标签更新，对旧应用镜像无害；
  而回退还需要再停止、再重建一次，只会增加风险。
- 本批准**不包含**任何数据库恢复、数据卷还原或Redis数据修改。无论如何都不撤销围栏，不直接UPDATE或DELETE job和审计。

## 六、明确不做

- **迁移与角色**：不对运行库运行migrate或dbroles；不对运行库运行`roles_test.sh`；不做任何DDL/DML。
- **job**：不改动job `11220ff8-…`；不重放围栏，不做claim探针，不调用record或finalize，不执行docs/15第3、4阶段，
  不重发、不新建daemon、config或维护任务。
- **Agent**：不部署M4.485a–M4.512a；不重建installer-renderer和pdf-renderer，也不对二者执行`up`；不修改Agent主机、密钥或证书。
- **compose**：不执行不带`--no-deps`的`up`，也不执行未显式列出服务名的`up`或`start`；不启动migrate-1（`c3265a05011f`）或
  dbroles-1（`7185aac85206`）；不执行会打印展开值的`docker compose config`，不依赖`--no-interpolate`。
- **镜像**：不`docker pull`任何镜像，不升级PostgreSQL（包括16.15）或Redis；不使用`m4514a-trial`镜像。
- **开关与写操作**：不打开`HOST_RESPONSE_CHANNEL_ENABLED`、`AUTOBLOCK_ENABLED`、`MFA_TOTP_REWRAP_ENABLED`或任何默认关闭的开关；
  不对主机响应候选执行准备或批准；不以写操作验证功能，包括登录、错误口令、Finding处置、入队和告警测试。
- **秘密**：不读取`.env`中的秘密值或任何私钥；只读取`.env`的修改时间，以及环境变量的名称和长度。
- **非本项目对象**：不启动Ubuntu或任何WSL发行版；不触碰`findx_*`、`discord-bot`、`loong-pg`（`542ad39a23cb`，宿主端口5460）
  等非本项目容器。
- **清理**：不删除或清理任何容器、镜像、标签（包括`pre-m4413c`、`m4413c-candidate`、`m4514a-trial`）、卷、备份或attestation；
  不执行`docker image prune`或`system prune`；不修复Redis AOF，也不执行XACK、XDEL、XTRIM。
- **文件**：执行期间不修改compose、`.env`、迁移、业务源码或部署脚本；S11之后才更新文档。

## 七、预计耗时

| 步骤 | 方案A | 方案B |
|---|---|---|
| S0冻结快照（含三棵源码树哈希） | 8分钟 | 8分钟 |
| S1回滚标签 | 1分钟 | 1分钟 |
| S2构建与源码树复算 | 6–15分钟（上限45） | 6–15分钟（上限45） |
| S3启动postgres（崩溃恢复） | 2–5分钟 | 2–5分钟 |
| S4只读核对与基线 | 5–7分钟 | 5–7分钟 |
| S5备份与契约 | 3分钟 | 3分钟 |
| S6隔离恢复演练 | 5–10分钟 | 5–10分钟 |
| S7停止并重建postgres | 6–8分钟 | — |
| S8核验并重建redis | 5–7分钟 | — |
| S9启动与滚动（B含S9a） | 5–7分钟 | 6–8分钟 |
| S10验收 | 10分钟 | 10分钟 |
| S11停止 | 3–5分钟 | 3–5分钟 |
| **合计** | **约60–85分钟**；硬上限150分钟，其中S3→S11不超过100分钟 | **约50–70分钟**；硬上限150分钟，其中S3→S11不超过90分钟 |

## 八、精确批准文本

两份文本相互独立，各自完整，只能选一份逐字粘贴。文本中故意不使用反引号和勾选框。

**方案A全文（推荐）**

> 批准按 docs/19-center-web-rollout-m4514a-checklist.md（2026-10-14 第一版）的方案A，严格依次执行 S0 至 S11（包含 S7、S8，不包含 S9a），把 M4.513a 与 M4.514a 的 Center/Web 源码滚动到 Compose 项目 sentineledr-m4306，并对 postgres 与 redis 应用 D-50 停止期限。冻结条件：compose 文件 SHA-256 为 783badf69103762ed445328dd75a891ef8ccf9f3e9fff2afbf8e9f3817dbf174；center 源码树哈希为 ef76866a3b9f6dca7e7ca01550d436dbefe109c47411d0949a739e44225631c7，web 源码树哈希为 2b042b0510bb006cf3766514991d87e6d98acae3cfb689301693e752fc7fd8f0，S0 与 S2 后复算任一不同即停止；迁移文件恰为 107 个且最高为 0107；第二节 C1 的 14 项文件哈希逐项一致；运行库 schema 必须始终为 107|107。
> 允许以下操作：
> 一、把 api、ingest、worker、web 当前容器使用的镜像 aa863ae60df6、292b0fa1c274、41027235e521、5f690759d5ac 打上 pre-m4514a 标签；以 docker compose build 从冻结源码构建 migrate、api、ingest、worker、web 五个镜像，并打上 m4514a-candidate 标签。migrate 候选镜像只用于隔离恢复演练。
> 二、以 docker start 启动既有 postgres 容器 aeb77b2de647，接受由上次 SIGKILL 引起的崩溃恢复；执行 S4 全部只读核对；运行 Backup-Postgres.ps1、Test-PostgresBackupContract.ps1，并以 m4514a-candidate 的 migrate 镜像运行 Test-PostgresRestore.ps1，结果必须为 RESTORED_SCHEMA=107|107 与 VALIDATED_SCHEMA=107|107。
> 三、以 docker stop -t 120 干净停止 aeb77b2de647，退出码必须为 0；然后只以 docker compose up -d --no-deps --no-build --pull never --force-recreate postgres 在同一 pgdata 卷上重建 postgres。新容器镜像必须仍为 postgres:16.14-alpine，即 57c72fd2a128；除 StopTimeout 变为 120 外，容器形态逐项不变；schema、围栏和 S4 只读结果逐字节不变。
> 四、以 docker start 启动既有 redis 容器 df4d65f61362，并确认 AOF 正常加载；以 docker stop -t 60 干净停止，退出码必须为 0；然后只以 docker compose up -d --no-deps --no-build --pull never --force-recreate redis 在同一 redisdata 卷上重建 redis。新容器镜像必须仍为 redis:7-alpine，即 8b81dd37ff02；除 StopTimeout 变为 60 外，形态逐项不变。接受 postgres 和 redis 的容器 ID 改变、旧容器由 compose 移除，数据卷保持不变。
> 五、以 docker start 启动既有 installer-renderer a9c66acd89cb 与 pdf-renderer 97b57830035a，两者只启动、不重建，容器 ID 不变。
> 六、只读记录 Redis 事件流与 PEL 基线后，以 docker compose up -d --no-deps --no-build --pull never --force-recreate 先滚动 ingest、worker、api，再滚动 web，四者必须使用 m4514a-candidate 镜像。
> 七、执行 S10 全部只读验收，包括只打印长度的 JWT_SECRET 检查和三个匿名路由均为 401；然后以 docker compose stop -t 120 让全部项目容器回到停止态，保留全部容器、卷、镜像、标签、备份与 attestation。
> 时限：整体不超过 150 分钟，从启动 postgres 到最终停止不超过 100 分钟。
> 任一期望不符就立即停止，不重试、不调参、不改源码或配置，只允许以下回滚：
> S3 至 S6 失败时，以 docker stop -t 120 停止 postgres。
> S7 或 S8 失败时，以 -t 60 停止 redis、以 -t 120 停止 postgres，并保持停止；不再次重建，不修复 AOF，不恢复数据库。
> S9 或 S10 失败时，先只读记录失败类别，再把四个服务的 pre-m4514a 标签重新标为 latest，以同样的 up -d --no-deps --no-build --pull never --force-recreate 依次回退 ingest、worker、api 和 web，复核后执行最终停止。
> 若新 api 因缺少 JWT_SECRET 而拒绝启动，或任一匿名路由返回 200，禁止回退，立即以 docker compose stop -t 120 全部停止。
> 已重建的 postgres 与 redis 不回退。
> 以下不在本批准内：对运行库运行 migrate 或 dbroles；在运行库运行 roles_test.sh；任何数据库或 Redis 数据恢复；docs/15 第3、4阶段；对 job 11220ff8-f7da-4a30-912e-e18b767324bd 的任何写入，包括围栏重放与 claim 探针；任何 Agent 部署（M4.485a 至 M4.512a）；重建 installer-renderer 或 pdf-renderer，或对它们执行 up；任何不带 --no-deps 或未显式列出服务名的 up；启动 migrate-1 或 dbroles-1 容器；拉取或升级任何镜像，包括 PostgreSQL 16.15；打开任何默认关闭的开关；对主机响应候选执行准备或批准；以任何写操作验证功能，包括登录、错误口令与入队；读取 .env 秘密或私钥，或输出展开后的 docker compose config；启动 Ubuntu 或任何 WSL 发行版；触碰 findx 前缀容器、discord-bot、loong-pg 等非本项目容器；除 force-recreate 按设计替换的旧容器外，删除或清理任何容器、镜像、标签、卷、备份；修改 compose、.env 或任何源码。全程 Ubuntu 必须保持 Stopped。

**方案B全文**

> 批准按 docs/19-center-web-rollout-m4514a-checklist.md（2026-10-14 第一版）的方案B，严格依次执行 S0 至 S6、S9（包含 S9a）、S10、S11，跳过 S7 与 S8，把 M4.513a 与 M4.514a 的 Center/Web 源码滚动到 Compose 项目 sentineledr-m4306；本次不对 postgres、redis 应用 D-50，只在最终停止时显式使用 120 秒期限。冻结条件：compose 文件 SHA-256 为 783badf69103762ed445328dd75a891ef8ccf9f3e9fff2afbf8e9f3817dbf174；center 源码树哈希为 ef76866a3b9f6dca7e7ca01550d436dbefe109c47411d0949a739e44225631c7，web 源码树哈希为 2b042b0510bb006cf3766514991d87e6d98acae3cfb689301693e752fc7fd8f0，S0 与 S2 后复算任一不同即停止；迁移文件恰为 107 个且最高为 0107；第二节 C1 的 14 项文件哈希逐项一致；运行库 schema 必须始终为 107|107。
> 允许以下操作：
> 一、把 api、ingest、worker、web 当前容器使用的镜像 aa863ae60df6、292b0fa1c274、41027235e521、5f690759d5ac 打上 pre-m4514a 标签；以 docker compose build 从冻结源码构建 migrate、api、ingest、worker、web 五个镜像，并打上 m4514a-candidate 标签。migrate 候选镜像只用于隔离恢复演练。
> 二、以 docker start 启动既有 postgres 容器 aeb77b2de647，接受由上次 SIGKILL 引起的崩溃恢复；执行 S4 全部只读核对；运行 Backup-Postgres.ps1、Test-PostgresBackupContract.ps1，并以 m4514a-candidate 的 migrate 镜像运行 Test-PostgresRestore.ps1，结果必须为 RESTORED_SCHEMA=107|107 与 VALIDATED_SCHEMA=107|107。
> 三、以 docker start 启动既有 redis 容器 df4d65f61362 并确认 AOF 正常加载；以 docker start 启动既有 installer-renderer a9c66acd89cb 与 pdf-renderer 97b57830035a。postgres、redis、installer-renderer、pdf-renderer 四者只启动和停止，不重建，容器 ID 不变。
> 四、只读记录 Redis 事件流与 PEL 基线后，以 docker compose up -d --no-deps --no-build --pull never --force-recreate 先滚动 ingest、worker、api，再滚动 web，四者必须使用 m4514a-candidate 镜像。
> 五、执行 S10 全部只读验收，包括只打印长度的 JWT_SECRET 检查和三个匿名路由均为 401；然后以 docker compose stop -t 120 让全部项目容器回到停止态，保留全部容器、卷、镜像、标签、备份与 attestation。postgres 退出码不为 0 时只记录。
> 时限：整体不超过 150 分钟，从启动 postgres 到最终停止不超过 90 分钟。
> 任一期望不符就立即停止，不重试、不调参、不改源码或配置，只允许以下回滚：
> S3 至 S6 失败时，以 docker stop -t 120 停止 postgres。
> S9a 失败时，以 -t 60 停止 redis、以 -t 120 停止 postgres，并保持停止，不修复 AOF。
> S9 或 S10 失败时，先只读记录失败类别，再把四个服务的 pre-m4514a 标签重新标为 latest，以同样的 up -d --no-deps --no-build --pull never --force-recreate 依次回退 ingest、worker、api 和 web，复核后执行最终停止。
> 若新 api 因缺少 JWT_SECRET 而拒绝启动，或任一匿名路由返回 200，禁止回退，立即以 docker compose stop -t 120 全部停止。
> 以下不在本批准内：重建 postgres 或 redis；对运行库运行 migrate 或 dbroles；在运行库运行 roles_test.sh；任何数据库或 Redis 数据恢复；docs/15 第3、4阶段；对 job 11220ff8-f7da-4a30-912e-e18b767324bd 的任何写入，包括围栏重放与 claim 探针；任何 Agent 部署（M4.485a 至 M4.512a）；重建 installer-renderer 或 pdf-renderer，或对它们执行 up；任何不带 --no-deps 或未显式列出服务名的 up；启动 migrate-1 或 dbroles-1 容器；拉取或升级任何镜像，包括 PostgreSQL 16.15；打开任何默认关闭的开关；对主机响应候选执行准备或批准；以任何写操作验证功能，包括登录、错误口令与入队；读取 .env 秘密或私钥，或输出展开后的 docker compose config；启动 Ubuntu 或任何 WSL 发行版；触碰 findx 前缀容器、discord-bot、loong-pg 等非本项目容器；除 force-recreate 按设计替换的旧应用容器外，删除或清理任何容器、镜像、标签、卷、备份；修改 compose、.env 或任何源码。全程 Ubuntu 必须保持 Stopped。

---

## 附录A 事实表（原占位符→已填值）

来源：2026-10-14约00:26（+08:00）的只读事实采集；标注“起草时读取”的几项，是本文起草时用`sha256sum`/`stat`读取的文件元数据（未运行docker或wsl）。

| 占位符 | 值 | 用于 |
|---|---|---|
| `<FACT:compose_version>` | Docker Compose v5.4.0；Engine 29.7.2；PowerShell 7.6.0 | C8、S0 |
| `<FACT:wsl_state>` | Ubuntu Stopped；docker-desktop Running | C2、S0、S10、S11 |
| `<FACT:cid_postgres>` | `aeb77b2de647`，镜像`57c72fd2a128`，Exited(137)（SIGKILL，D-50），StopTimeout默认10秒，RestartCount 0 | S0、S3、S7 |
| `<FACT:cid_redis>` | `df4d65f61362`，镜像`8b81dd37ff02`，Exited(0)，StopTimeout默认10秒 | S0、S8/S9a |
| `<FACT:cid_installer_renderer>` | `a9c66acd89cb`，镜像`8f61c47661fd`（由compose 5.3.1创建，只允许start） | S0、S9b |
| `<FACT:cid_pdf_renderer>` | `97b57830035a`，镜像`2620c8c27a54` | S0、S9b |
| `<FACT:cid_ingest>` | `7f7c4588cad5`，镜像`292b0fa1c274` | S0、S1 |
| `<FACT:cid_worker>` | `db8fec7195c2`，镜像`41027235e521` | S0、S1 |
| `<FACT:cid_api>` | `84558685fd37`，镜像`aa863ae60df6` | S0、S1、C7 |
| `<FACT:cid_web>` | `998c4c72538b`，镜像`5f690759d5ac` | S0、S1 |
| `<FACT:cid_migrate_1>` | `c3265a05011f`（镜像`a7fe4802869b`已删除，永不启动） | R6、S0、S10 |
| `<FACT:cid_dbroles_1>` | `7185aac85206`（永不启动） | R6、S0、S10 |
| `<FACT:img_postgres_16_14_alpine>` | `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` | C4、S7 |
| `<FACT:img_redis_7_alpine>` | `sha256:8b81dd37ff027bec4e516d41acfbe9fe2460070dc6d4a4570a2ac5b9d59df065` | C4、S8 |
| `<FACT:img_postgres_16_alpine>` | `cf78e76683b9`（PG 16.15；compose已不再引用，不使用） | R6、M4.514b |
| `<FACT:img_current_apps>` | api `aa863ae60df6`、ingest `292b0fa1c274`、worker `41027235e521`、web `5f690759d5ac`、pdf-renderer `2620c8c27a54`、migrate `355d9028b838`；均等于`:latest`与`:m4413c-candidate`（旧`:pre-m4413c`标签如api `9fdf97f6e633`等保留不动） | C4、S1 |
| `<FACT:sha_compose>` | `783badf69103762ed445328dd75a891ef8ccf9f3e9fff2afbf8e9f3817dbf174` | C1 |
| `<FACT:sha_c4_others>` | 其余12项与docs/17 C4相同（见C1表） | C1 |
| `<FACT:sha_redis_entrypoint>` | `3b0b9fecb290b9661bc09b193006fd5f307af4f38dee91de02b33656ceb406f8`，修改时间2026-08-16T21:53:50Z（起草时读取） | C1 |
| `<FACT:env_mtime>` | `deploy\.env` LastWriteTimeUtc `2026-08-27T17:53:33`（本地时间2026-08-28 01:53:33 +08:00；起草时读取，未读内容） | C7 |
| `<FACT:tree_center>` | `ef76866a3b9f6dca7e7ca01550d436dbefe109c47411d0949a739e44225631c7`（711个文件；试构建前后相同） | C5、S0、S2 |
| `<FACT:tree_web>` | `2b042b0510bb006cf3766514991d87e6d98acae3cfb689301693e752fc7fd8f0`（148个文件） | C5、S0、S2 |
| `<FACT:tree_agent>` | `acf2ee4c68448c3dcd1e3cdae5336634ef48d4d29dfe7a0d5c0fae373cc036b1`（449个文件；只记录） | S0 |
| `<FACT:migrations>` | 107个`*.up.sql`，最高为`0107_event_evidence_producer_shape_alignment`，无0108 | C5、S0 |
| `<FACT:jwt_env_shape>` | api `84558685fd37`：JWT_SECRET长度48；JWT_PREVIOUS_SECRET存在、值为空；API_ALLOW_UNAUTHENTICATED_DEV不存在 | C7、S10 |
| `<FACT:config_hash>` | postgres `e12471c0…cc654`；redis `6822b96b…1f444d`；dbroles `de532344…c44d`；三者都不等于容器标签 | C8、S7、S8、S10 |
| `<FACT:volumes_network>` | 卷`sentineledr-m4306_pgdata`、`_redisdata`、`_pdfsocket`、`_installersocket`；网络`sentineledr-m4306_core` | 固定对象 |
| `<FACT:disk_free_c>` | 179.7 GiB | C6 |
| `<FACT:ports>` | 8081、8443空闲 | C6 |
| `<FACT:latest_backup>` | `sentineledr-pg-20261013T143305Z-ab0cbb81`（.dump 794,121 B、.json，attestation `…restore-20261013T143330Z-b8c2c0a89900.json`） | S5、S10 |
| `<FACT:restore_residue>` | 没有`sedr-restore-*`容器或网络 | C6 |
| `<FACT:foreign_containers>` | `loong-pg` `542ad39a23cb`（宿主端口5460，正在运行，不属于本项目）；以及`findx_*`、`discord-bot` | 第六节、S0、S10 |
| `<FACT:trial_images>` | `:m4514a-trial`已构建，未改动`:latest`；pdf-renderer全部层命中缓存，二进制与已部署镜像逐字节相同；试构建ID不作为期望值 | R8、1.2 |
| `<FACT:fence>` | `$Verify`期望来自M4.413c S8c；actor `db0e8665-4fe8-4c06-9f0a-f452f12553d5`；RRA `2026-10-13 14:36:51.786151` | S4、S7、S10 |

## 附录B 执行时记录项（执行时才能得到的值）

| 记录项 | 产生步骤 |
|---|---|
| 10个容器的StartedAt，以及loong-pg的StartedAt | S0 |
| 5个候选镜像ID与创建时间 | S2 |
| `$S3Start`与崩溃恢复日志要点 | S3 |
| worker LOGIN槽；`$AuditBadBefore`、`$EvidenceBadBefore`、`$D42Before` | S4 |
| DUMP、MANIFEST、SHA256 | S5 |
| ATTESTATION文件名 | S6 |
| （方案A）postgres停止耗时与退出码；新postgres容器ID；形态对比结果 | S7 |
| （方案A）redis停止耗时与退出码；新redis容器ID；形态对比结果 | S8 |
| 流名与组名、xlen、pending、quarantine；`$D42BeforeWorker` | S9 |
| api、ingest、worker、web四个新容器ID | S9 |
| S10全部输出，包括三份日志摘要和D-42、队列的前后对照 | S10 |
| 各容器退出码 | S11 |
