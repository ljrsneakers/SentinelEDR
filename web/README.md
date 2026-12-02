# SentinelEDR 控制台（Web）

Vue 3 + TypeScript 单页应用，是 SentinelEDR 中心（center）管理 REST API 的前端控制台。资产与证据面默认只读；经服务端 RBAC 授权的 analyst/admin/owner 可执行 Finding 状态处置、命令、规则、告警策略、报告、组织设置，以及Owner专属Agent永久吊销等受控写操作。深色「安全运营台」风格，手写设计系统（无重型 UI 库），与 center 的真实端点对接。

## 技术栈

- **Vite 5** + **Vue 3.5**（`<script setup>` + TS 严格模式）
- **Vue Router 4**（history 模式，全局登录守卫）
- **Pinia 2**（会话状态 / JWT 持有）
- **Vitest 2** + **@vue/test-utils**（jsdom 单测）
- 设计系统：`src/styles/tokens.css` + `base.css`（CSS 变量），无 Tailwind / Element 等依赖

## 目录结构

```
src/
  api/          类型化 fetch 客户端 + 每资源端点绑定 + 与 Go 结构对齐的 TS 类型
  components/   共享组件（SeverityBadge/StatusBadge/DataTable/Pagination/StatCard/AsyncState/AppLayout）
  composables/  useAsync —— 统一的加载/错误/重载原语
  router/       路由表 + 鉴权守卫
  stores/       auth —— 登录 / 令牌持久化 / 401 处置
  styles/       设计令牌 + 基础样式
  utils/        format（时间/数字）+ labels（枚举中文标签）
  views/        各路由视图（Login/Dashboard 已接线,其余按里程碑补齐）
```

## 本地开发

```bash
npm install
npm run dev          # http://localhost:5173，/api 代理到 VITE_API_TARGET（默认 :8080）
VITE_API_TARGET=http://center-host:8080 npm run dev
```

## 构建与测试

```bash
npm run build        # vue-tsc --noEmit（类型检查）+ vite build → dist/
npm run test         # vitest run
npm run typecheck    # 仅类型检查
```

## 离线确定性门禁（Docker，与 center/agent 一致）

```powershell
# 1) 镜像到 tmp（robocopy 退出码 <8 视为成功）
robocopy .\web C:\tmp\sedr\web /MIR /NFL /NDL /NJH /NJS /NC /NS /NP /XD node_modules dist .git
```

```bash
# 2) node:20-alpine 中安装 + 构建 + 测试（npm 缓存复用命名卷）
MSYS_NO_PATHCONV=1 docker run --rm \
  -v C:/tmp/sedr/web:/src -v sedr-npm:/root/.npm -w /src \
  node:20-alpine sh -c "npm install && npm run build && npm run test"
```

## 生产部署

多阶段 `Dockerfile`：`node:20-alpine` 构建 → `nginx:1.27-alpine` 托管 `dist/`。`nginx.conf` 提供 SPA history 回退，并将 `/api`、`/healthz` 反代到 `center:8080`（compose 网络）；上游经 Docker 内置 DNS 动态重解析，API 容器滚动替换后不会固化旧 IP。`access-log.conf` 同时供 Web 与可选 TLS edge 使用，只输出固定类别与有界传输元数据，不记录原始 URI/query、Referer、UA、Authorization 或正文；Compose 另以 `local` 日志驱动限制每层最多约 50 MiB 的当前轮换文件。

```bash
docker build -t sentineledr-web ./web
docker run -p 127.0.0.1:8081:80 sentineledr-web
```

## 与 center 契约的对齐

`src/api/types.ts` 是 `center/internal/storage` 中 Go 结构体的手工镜像，`src/api/resources.ts` 一一对应 `center/internal/api` 的端点。Go 侧字段变更时，按 `types.ts` 顶部的对照规则同步更新。列表信封：findings、commands、reports、owner账户目录和已删除身份目录走成对时间/UUID keyset（`next_before/next_before_id`），其余列表走 offset（`offset`）。账号管理页只向owner展示，可查看无凭据目录、创建带首次改密要求的账号，并以当前`auth_version`为CAS修改角色/active、设置临时密码、撤销全部既有JWT、软删除或分阶段恢复其它账号；409会刷新目录而不覆盖并发操作。设置页允许当前用户再次验证口令后撤销本人全部JWT，也可管理TOTP、一次性恢复码和访问会话；TOTP pending secret只有PostgreSQL权威十分钟确认窗口，过期后页面清除本地secret并要求重新开始。删除与恢复均须输入完整用户名确认；恢复原UUID时还要设置新临时密码，结果固定保持停用，必须再单独启用。历史协作身份不重写，同名新UUID占用时不会合并。服务端在每个JWT请求上回查当前用户，隐藏按钮从来不是权限边界。临时口令登录会被服务端和路由共同限制到独立改密页，成功后清空会话并要求重新登录；邮件找回、物理purge、可信设备识别和WebAuthn仍未开放。

安装新探针页只向Owner开放，签发请求必须明确确认`.run`含一次性注册凭据且只提供一次下载。
页面刷新不会缓存或恢复包正文，只从无秘密账本读取目标主机、架构、过期时间和注册/在线/Sites/升级
阶段；遗失包应重新签发。浏览器端的角色隐藏不替代API的full-session Owner门禁。

告警设置页的生产投递历史只在服务端明确返回`retry_available=true`时向admin/owner显示“人工重试”。第一次点击只展开“原发送可能已成功”的重复风险说明，第二次确认才用浏览器生成的稳定UUID创建一次新尝试；轮询和网络失败后的继续查询复用该UUID，不会创建额外发送。浏览器从不接收outbox正文、密文、nonce、地址、凭据或Provider诊断；`accepted`仍只代表上游接口接受，不代表送达或已读。

Agents页只向Owner显示永久吊销入口，并要求输入目标完整UUID。请求携带当前`lifecycle_version`；409、404或网络完成未知后，页面会重读权威列表，只有目标已显示revoked才收敛为成功。该操作不恢复原身份、不删除父Server、证书指纹、历史数据或证据，也不自动执行Redis cursor退休。

Agent详情页是独立身份档案：从Agents列表或Server详情的Agent行进入，展示状态、生命周期版本、版本、关键时间和父Server链接，并以`agent_id`精确过滤、复合游标分页读取命令历史。身份与命令历史使用独立失败域，命令端点失败不会抹掉已加载的Agent事实。Owner可在详情页复用完整UUID确认与版本CAS永久吊销；该页不提供替换、重新注册、批量动作或清理能力。签名升级统一进入独立的`/agent-upgrades`控制轨道。

探针升级页只向Owner开放：先导入不超过16KiB的签名manifest元数据，Center再从固定只读发行目录复核对应二进制；随后必须明确选择一个Agent并勾选单机确认，才能建立升级任务。页面每8秒读取任务账本，区分等待领取、已下发、已暂存、成功、失败与已回滚；不上传二进制、不接受URL/路径、不提供批量升级或远程脚本执行。终态可在“已提交管理活动”中看到固定事务审计事实。

维护工具升级使用独立Owner专属`/agent-maintenance-upgrades`轨道，只接受`release-tool sign-maintenance`生成且固定`tool=quarantinekeyctl`的签名清单。Center从固定目录复核ELF、大小、摘要、架构和签名，但浏览器成功投影不返回摘要、签名、路径或制品。提交前必须选择单个未吊销Agent并明确确认；页面将`activated`显示为“已激活，待自检”，将`execution_unknown`显示为永久阻断和人工现场核查，不提供重试、强制成功、解除阻断、批量、URL、命令或其它工具入口。

M4.406a已把该页面窄部署到本地`http://127.0.0.1:8081/agent-maintenance-upgrades`：运行库为101/101，仅滚动API、Ingest、Web；Owner只读验收显示发行和任务账本均为空，未登记真实发行、创建任务或触发Agent升级。部署前备份、隔离恢复演练、回滚标签和未触碰服务证据记录在`docs/03-development-plan.md`。

Sites页是只读站点拓扑目录：可从资产导航读取组织清册，也可从Server详情携带`server_id`进入精确父级范围；加载更多始终回传成对`before/before_id`。页头数字仅统计当前已加载窗口。单站点档案展示Server→Site→Runtime血缘、文档根、系统用户与首次入册时间，并链接回父Server及同Server目录；不显示Worker内部`labels`，也不提供编辑、重扫、删除或清册替换入口。

原始事件页是统一事实索引而不是raw导出器：可按Server/Site、事件类型和时间窗口过滤，并以时间+BIGINT字符串成对游标加载更早事件。行和详情只展示标准标题、严重度、评分、类型、观测时间及Event→Server→Site血缘；详情URL必须保留`id`与`at`完整分区身份。浏览器契约没有通用`data/detail`、message/entities、trace key、Agent序号或下载字段，也不使用`v-html`或自动链接。

SSH事件详情会额外请求独立类型白名单：成功登录展示来源IP、认证方法与来源端口，爆破事件展示阈值计数、检测窗口、触发样本类别和固定建议。页面明确说明计数不是精确总次数、`invalid_user`只描述触发样本，当前采集写面也没有持久化username；私有/保留IP只作本地观测，不自动查询外部情报或封禁。

进程事件详情使用另一条独立白名单，只展示已验证七规则映射后的进程/父进程名、PID/PPID/UID、采集时状态、可选RSS和纯文本可执行路径。`has_cmdline`只显示“采集时是否存在”，绝不回显或推断argv；路径没有自动链接、读取或下载能力。页面明确状态、RSS和PID均是周期快照，不能作为实时存活事实，也不提供kill/quarantine。Cmdline、环境、原始evidence、recording_v1与通用JSON不可达。FIM、蜜罐、WebShell等其余类型证据各有独立白名单视图（见下文及M4.306a–M4.316a、M4.509a/M4.511a）。

网络事件详情使用五规则固定白名单，外联以IPv6安全格式展示“本地端点→远端端点”，监听只展示绑定端点与“无远端对端”，不会把collector占位地址当作通信对端或把任意监听称为公网暴露。协议、状态、UID及可选进程字段均是30秒轮询命中时的部分清册；页面明确它不是实时连接、完整socket清单、NetFlow或PCAP，同一socket也可能命中多规则。Packet/payload、流量计数、DNS/SNI、cmdline、原始evidence、通用JSON和自动情报/封禁/断连/kill/quarantine均不可达。

Findings 的 `version` 是人工处置的并发令牌。详情页仅向 analyst 及以上展示状态编辑器；提交 `PATCH /api/v1/findings/{id}/status` 时必须回传当前 `expected_version`。409 表示另一位用户已先更新，页面会重新加载而不会覆盖对方结果；viewer 始终没有写入口。

处置历史对已认证viewer及以上可见，通过`GET /api/v1/findings/{id}/history`按字符串audit identity加载。时间线显示状态与version变化、持久actor user ID及可用时的当前用户名；用户名不是历史快照。无JWT开发直通不提供该端点，通用审计detail与请求IP也不会进入Web。

负责人使用独立于状态的 `assignee_version`。已认证viewer可在Finding详情查看当前负责人；analyst及以上才会加载同组织active用户候选，并可分配或取消分配。提交`PATCH /api/v1/findings/{id}/assignment`必须携带当前`expected_assignment_version`；409只刷新负责人事实，不覆盖他人结果，也不会改变状态编辑器的`version`。无JWT开发直通不提供负责人读取、目录或写入口。

协作评论对已认证viewer及以上可见，analyst及以上可追加最多4096 UTF-8字节的多行正文。一次提交使用浏览器生成的UUID作为`request_id`；网络失败且正文未编辑时重试沿用该ID，避免重复评论，编辑正文后会换新ID。服务端没有评论编辑/删除端点；列表的`comment_id/next_before_id`是字符串游标，禁止转成JavaScript number。

安全报告生成同样由浏览器为一次规范表单参数生成UUID `request_id`。网络或响应失败后原参数重试沿用该ID，服务端返回原报告而不再消耗窗口查询、AI、生成配额或新增审计；修改任一表单参数才换新ID。默认且当前唯一报告种类是`security_summary`。同ID被不同actor或参数复用会固定409，页面保留失败提示；该ID不显示在列表、详情或审计活动中。
