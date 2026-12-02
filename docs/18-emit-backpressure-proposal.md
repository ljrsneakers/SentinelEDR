# Agent 事件 emit 背压与受理回执设计提案（D-30）

> **摘要**
> 1. 现状：18 个事件生产者经无返回值的 `collector.Emit` 向容量 1024 的通道非阻塞发送，满即丢；生产者把“emit 返回且未 panic”当作送达并提交去重键 / 基线 / 清册摘要，被丢事件在条件持续期间不再重报，FIM 与蜜罐的持久基线甚至跨重启永久前移。
> 2. 影响：远程未认证攻击者只需持续发送命中 weblog 签名的 HTTP 请求即可占满通道，挤掉 SSH 爆破（连同 `block_ip` 自动封禁）、蜜罐 tripwire、FIM/WebShell、进程/网络检测与 CMS/软件包清册快照；建议把 D-30 从“中”上调为“高”。
> 3. 推荐：阶段 1 让 `Emit` 返回 error，生产者只在受理后提交（中止路径同样执行 #394 上限）；阶段 2 按来源实施有界背压；阶段 3 为不可阻塞来源保留通道并限制 weblog 占用。不改 Center、wire、配置 schema 与持久化格式。
> 4. 工作量：阶段 1 9–12h、阶段 2 4–6h、阶段 3 4–6h，合计约 17–24h（D-30 原估 6–10h 只覆盖阶段 1 的核心部分）。

状态：**纯调研 / 设计文档，未实现任何方案**。本轮只读 2026-10-12 工作树中的代码与文档，未运行 Docker、构建或测试。
文中 `文件:行号` 均为本次读取时的位置；路径相对 `agent/`。吞吐数字凡标“估计”的都未实测，须在阶段 1 先测量。

---

## 一、现状精确刻画

### 1.1 契约与装配

- 契约：`internal/collector/collector.go:12` `type Emit func(model.Event)`。注释只要求并发安全，没有任何结果语义。
  多个生产者已自行意识到这一点，例如 `internal/collector/persist/persist.go:184–185`：“Emit has no error return, so a normal
  return is the only available acknowledgement”。
- 装配：`cmd/agent/main.go:109` 由 `newPipeline` 创建唯一 emit；`:171` `registerCollectors` 通过 `:1247` `register` 把**同一个**
  emit 交给全部 15 个采集器；`:180` `sweepLoop` 也用它发 TTL 解封审计。关联器与响应器经回调间接使用。

### 1.2 管线与消费链（对照 #32）

`cmd/agent/main.go:891–988`：

| 环节 | 位置 | 行为 |
|---|---|---|
| 通道 | `:898` | `make(chan model.Event, 1024)`，从不关闭，消费者靠 ctx 停止 |
| emit | `:901–910` | 补时间戳后 `select { case events <- e: default: log.Warn("event buffer full; dropping", "type", …, "title", …) }` |
| 单消费者 | `:966–977` | 循环 `handle(e)`；ctx 取消后 `drainRemaining` 再退出 |
| ① 持久化 | `:915–924` | `ship.Enqueue` → `internal/core/shipper/shipper.go:79` → `internal/core/buffer/bolt.go:174`：持 `writeMu` 执行一次 bbolt `Update`（默认同步提交、序号对账、超 `buffer_max_entries` 逐出最旧）。失败只记 Error 并改用本地序号——事件**不再持久**，但后续响应照常 |
| ② 日志 | `:925`、`:1037` | 每条事件一行 Info（含 entities） |
| ③ 关联 | `:927–940` | 关联器在**消费者 goroutine 内联**运行，派生事件经 `correlationEmit` 送回**同一通道** |
| ④ 响应 | `:941–963` | 仅精确 `recommend=block_ip`；占 16 个 `responseSlots` 之一起 goroutine，满则固定日志跳过；审计经 `responseEmit` 回同一通道 |
| 停机 | `:979–987`、`:206–209` | 等消费者退出 → 等在途响应 → 排空迟到审计 → `ship.Shutdown()` |

Shipper 在 `shipper.go:90` 每 2s Flush（批 256），Dequeue 读事务、发送、Ack 写事务；Ack 与 Enqueue 争同一 `writeMu`。
**#30 的至少一次边界从 `Buffer.Enqueue` 提交开始；通道里的事件处在该边界之外。**

### 1.3 吞吐不对称（估计，未实测）

- 生产者是纯内存循环，每条事件微秒级；1024 个槽在毫秒级填满。
- 消费者每条事件做一次带同步提交的 bbolt `Update`，再写一行 JSON 日志，并与 Shipper 的 Ack 争锁。云盘上单次同步提交约
  1–10 ms，即约 100–1000 条/秒；tmpfs / NVMe 更快。日志与 bbolt 通常位于同一磁盘。
- 结论：任何一次超过约 1024 条的突发都会确定性丢弃尾部；突发之后通道还要保持满载约 `1024 / 消费速率`（估计 1–10 秒），
  期间**所有其它生产者的事件也被丢弃**。

### 1.4 丢弃点与可观测性

| 丢弃点 | 位置 | 现状 |
|---|---|---|
| A 通道满 | `main.go:908` | 每丢一条写一行 Warn：无计数、无限频，并带 `title` 字段。洪泛时日志与 bbolt 争磁盘，进一步拖慢消费；lumberjack 下限 10 MB×3（`internal/core/logging/logging.go:79–82`）会把其它取证日志轮转掉 |
| B 受理后入队失败 | `main.go:917–919` | 事件只进日志，生产者却已提交 |
| C 持久队列逐出 | `bolt.go:236` | 超 `buffer_max_entries`（默认 200,000，`internal/core/config/config.go:380`）逐出最旧，计入 `Dropped()`（`bolt.go:390`），但全仓没有调用方读取 |

三处都不上报 Center，心跳也没有相关字段：Center 只看到一台“在线、健康”的 Agent。本提案处理 A；B、C 列为残余（第 4.5 节）。

### 1.5 生产者清单

“每轮最坏事件数”按代码中的遍历 / 解析上限推算，表示可达上界的量级，不是实测值。

| # | 生产者 | 形态 / 默认周期 | emit 位置 | 提交物与时机 | 每轮最坏事件数 | 被丢后 |
|---|---|---|---|---|---|---|
| 1 | ssh | 流式（auth.log tailer） | `collector/ssh/detector.go:116` 登录成功；`:169` 爆破 | 爆破：`lastAlert` 在 emit 返回后提交（`:174–176`）；登录成功无状态 | 每行 1 条成功登录；爆破每 IP 每 Window（300s）≤1 | 登录事件永久丢失（关联链失去输入）；爆破被 `lastAlert` 抑制一个 Window，**同时丢掉 `block_ip`** |
| 2 | weblog | 流式（每个日志路径一个 tailer） | `collector/weblog/weblog.go:171` | 无状态，无去重、无限频 | 每条命中行 1 条，速率只受请求速率限制 | 永久丢失 |
| 3 | fim | 周期 30s + inotify 唤醒 | `collector/fim/scanner.go:68` 冷基线（基线已在 `:61` 先持久化）；`:138` 差异 | 每个 mutation 的事件 emit 返回后才 `Save/Delete`（`:143`/`:150`）并更新内存；基线持久于 bbolt | 新增与删除合计可达 2×200,000 个 mutation，每个 1–2 条 | **永久**（基线已前移，跨重启不再产生差异） |
| 4 | honeypot | 周期 60s | `collector/honeypot/honeypot.go:392/411/443/510` | 整轮事件全部 emit 后 `SaveAll`（`:450`）并替换内存基线 | 约 2×MaxDecoys(256)+2 | **永久**（基线前移） |
| 5 | process | 周期 15s | `collector/process/process.go:177` | `seen` 在 emit 后（`:181`） | 受 pid_max/ulimit 约束，可达数万 | 进程存活期内不重报 |
| 6 | network | 周期 30s | `collector/network/network.go:211` | `seen` 在 emit 后（`:215`） | 16 MiB 套接字表，约十万行级 | 连接存续期内不重报 |
| 7 | privesc | 周期 15m | `collector/privesc/privesc.go:281` | `:285` emit 后 | ≤200,000 项 | 条件存续期内不重报 |
| 8 | vulnscan | 周期 15m | `collector/vulnscan/vulnscan.go:180` | `:184` emit 后 | 约 4×4096 + 固定规则 | 同上 |
| 9 | persist | 周期 5m | `collector/persist/persist.go:170` | `:174` emit 后 | 千级（单文件读取 1 MiB） | 同上 |
| 10 | sshkeys | 周期 10m | `collector/sshkeys/sshkeys.go:173` | `:177` emit 后 | 千级 | 同上 |
| 11 | eyoucms | 周期 10m | `collector/eyoucms/eyoucms.go:279`；清册 `:347` | `seen` 在 **emit 前**（`:278`）；清册摘要 `inventoryDigests` 在 emit 后（`:348`） | 单站仅 content 一项即 4 目录×20,000，最多 64 站 | 同上；清册快照要等清册变化或重启才重发 |
| 12 | wordpress | 周期 10m | `collector/wordpress/wordpress.go:248`；清册 `:321`（三个生态） | `seen` 在 **emit 前**（`:247`）；摘要 `:322` | 单站 uploads + blogs.dir 2×6,000，最多 64 站 | 同上 |
| 13 | siteguard | 周期 15m | `collector/siteguard/siteguard.go:314` | `seen` 在 **emit 前**（`:313`） | 1 条站点清册 + 嵌套审计 O(n²)，n≤128 | 同上；`site_inventory` 去重键跨轮不变，丢失后 Center 站点注册表要等重启才补 |
| 14 | cmsdbaudit | 周期 15m | `collector/cmsdbaudit/collector.go:153/183` | 循环结束后无条件提交当前整集（`:194`） | 每个目标 ≤256 账号 + 512 插件 | 同上 |
| 15 | pkginventory | 周期 6h | `collector/pkginventory/inventory.go:137` | `lastDigest` 在 emit 后（`:138`） | 1 条（大事件，≤10,000 包） | 包集合变化或重启前不重发；Center 包漏洞完整快照陈旧 |
| 16 | correlate | 派生，**在消费者 goroutine 内** | `detect/correlate/correlate.go:201` | `emitted` 在 emit 前（`:198`） | 每 (ip, pid, rule) 在 2×Window 内 ≤1 | 2×Window 内抑制。通道满时消费者无法给自己腾位，**饱和即必丢** |
| 17 | response.Handle | 派生（≤16 goroutine） | `response/response.go:160–213`，经 `safeEmit:568` | 防火墙动作已完成 | 每个动作 1 条 | 审计永久丢失（动作已发生） |
| 18 | response.Sweep | 派生（`sweepLoop`，每分钟） | `response/response.go:390` | 已解封 | 单拍可达 MaxActive(16,384)：重启时 `Reconcile`（#386）以同一时刻登记的租约会在同一拍到期 | 审计永久丢失 |

### 1.6 其它关键事实

1. **失败通道大部分已就位。** ssh、fim、honeypot、process、network、privesc、vulnscan、persist、sshkeys 共 9 个生产者已经有
   “投递失败则不提交、中止本轮”的分支（`emitNetworkEvent` 一类 recover 包装），只是失败信号目前只有 panic。
2. **eyoucms / wordpress 先发 finding 再发清册**（`eyoucms.go:259–264`、`wordpress.go:228–233`）。finding 超过约 1024 条时，
   同一采集器的清册快照会确定性被丢，摘要却已提交，Center 的 CMS 漏洞事实随之陈旧。
3. **启动突发。** `sup.Run` 同时启动全部采集器，每个都在进入 ticker 前立即扫一次：存量 finding、pkginventory 快照和 5 个
   CMS 清册集中涌入。存量新键超过约 1024 的主机每次重启都会确定性丢失一部分。
4. FIM 与蜜罐把 `errEventDeliveryFailed` 当作暂态（下一拍重试），但**首轮**扫描出错会把错误返回给 Supervisor 并退避重启
   （`fim/fim.go:212`、`honeypot/honeypot.go:343`）。FIM 按 mutation 部分提交，语义正确；蜜罐整轮提交。
5. Supervisor（`internal/core/supervisor/supervisor.go`）没有卡死检测，systemd watchdog 在独立 goroutine 中运行。所以采集器
   阻塞不会触发重启；反过来，消费者卡死也不会被发现（既有问题）。
6. FIM 实时通知通道容量为 1，以非阻塞方式合并（`fim/realtime_linux.go:156–175`），FIM 扫描阻塞再久也不会卡住 inotify 监视器。
7. **SSH 滑动窗口使用处理时刻** `d.now()`（`ssh/detector.go:108`），不用日志时间。tailer 一旦积压，追读时失败记录被压缩到同一时刻，
   会产生 M4.448a 同类的误报爆破和误封 `block_ip`。所以 SSH **不能背压**。
8. tailer 的排空循环（`internal/util/tailer/tailer.go:177–193`）不逐行检查 ctx。今天没有积压所以无害；一旦引入背压就会影响停机。

---

## 二、影响评估

### 2.1 无需攻击者即可触发

Agent 启动或重启（见 1.6-3）；CMS 升级、恢复备份、`chmod -R`、批量部署造成大批 FIM mutation；插件在 uploads 中写缓存 PHP；
首次在大型宝塔主机上启用 eyoucms/wordpress；重启后大批 TTL 租约同拍到期。这些都是生产可达的确定性丢失。

### 2.2 攻击者与逃逸面

| 攻击者能力 | 手段 | 规模 | 能挤掉的高价值事件 |
|---|---|---|---|
| 远程、未认证 | 对任一站点发送命中 weblog 签名、扫描器 UA 或敏感路径的请求 | 每行一条事件，无去重限频；请求速率高于消费速率即可**持续**占满 | 全部其它生产者 |
| 远程 + 上传能力（CMS 漏洞常见） | 在 uploads 投放数千个 `.php` 或双扩展名文件 | 每 10 分钟一次超过 1024 的突发，同时触发 FIM added 事件 | 同一窗口内的全部事件 |
| 远程僵尸网络 | 多源 IP SSH 失败登录 | 每 IP 每 Window 一条 | 中等 |
| 本地低权限 | 大量可疑进程、外联，在 /tmp 自建 setuid 文件 | 数千到数万 | 全部其它生产者 |

组合场景：攻击者一边用扫描器向 Web 发洪泛，一边

- 爆破 SSH：爆破事件被丢，`lastAlert` 已提交，**不触发 `block_ip`**，可以按 Window 周期持续爆破；
- 投放 webshell：FIM added 与 WebShell 事件被丢且基线前移（永久），eyoucms uploads finding 被丢且键已提交；
- 触碰诱饵：蜜罐 tripwire 被丢且基线前移（永久）；
- 运行反弹 shell：进程与网络检测被丢，键在进程 / 连接存续期内保持已提交。

洪泛结束后这些检测**都不会补报**。Center 只看到一台在线 Agent 和一批 weblog 事件，而这些 weblog 事件本身也有大半被丢弃。
Agent 本机的逐条丢弃日志还会把取证日志轮转掉。这是对检测面的逃逸，不涉及 Center 数据完整性。

### 2.3 漏报持续时间

| 状态类型 | 生产者 | 持续时间 |
|---|---|---|
| 内存 `seen` | process、network、privesc、vulnscan、persist、sshkeys、eyoucms、wordpress、siteguard、cmsdbaudit | 条件存续期间；只有条件在一次完整轮次中消失后再现，或 Agent 重启，才会重报 |
| 清册摘要 | pkginventory、eyoucms/wordpress 清册 | 直到清册变化或重启 |
| 持久基线 | fim、honeypot | **永久，跨重启** |
| 时间窗 | ssh 爆破、correlate | 一个 Window / 2×Window；条件持续时可能重新触发，但洪泛期间仍会被丢 |
| 无状态流式与审计 | ssh 登录成功、weblog、response | 永久 |

### 2.4 严重度建议

D-30 目前登记为“中”。远程未认证攻击者能以近零成本持续压制 FIM/蜜罐（永久）、SSH 自动封禁和主机检测，因此建议上调为**高**。

---

## 三、方案对比

### 方案 0：仅扩大通道容量（否决）

只是把阈值从 1024 挪到更大的值：持续洪泛照样占满，突发上界（数十万级）远超任何合理容量。在途内存以“容量 × 单事件大小”放大
（#58 允许单事件原始输入达 2 MiB），还会扩大停机时的排空量。**否决。**

### 方案 ①：`Emit` 返回受理结果，生产者只在受理后提交

**契约**：`type Emit func(model.Event) error`。`nil` 表示**已进入管线队列**（还不等于已持久）；失败返回
`collector.ErrQueueFull` 或 `collector.ErrStopping`。选择 `error` 而不是 `bool`，是因为仓库 lint 在生产代码中启用了 errcheck
（`.golangci.yml`，测试文件豁免）：调用方忽略返回值预期会被门禁标出，能防止未来新增采集器回归。该判断须在阶段 1 用临时探针确认。

**管线**（`cmd/agent/main.go`）：

- 保持非阻塞；失败时按事件类型做原子计数，日志改为限频（例如每 30s 至多一行）的固定文案 + 整数计数，去掉 `title`，
  停机时再输出一次汇总。
- 关联派生事件改为在消费者内联 `handle`，不再送回通道，消除“消费者自己填满自己”的必丢；关联事件不会再触发关联，递归深度为 1。
  `observeCommand` 在 emit 前已释放锁（`correlate.go:199`），内联不会死锁。
- 响应审计在 main 中做适配，`response` 包保持 `func(model.Event)` 签名、零改动。

**生产者**：

- eyoucms、wordpress、siteguard：把 `seen` 提交挪到 emit 成功之后。
- `emitVersionSnapshot` 与 pkginventory：摘要只在成功后提交。
- cmsdbaudit：提交集合改为“上一轮已提交 ∩ 本轮观察”加上本轮成功送达的键；全部成功时与现状完全相同。
- 其余 9 个：把包装器的 `ok` 接到返回的 error 上。
- **观察续扫规则**（凡有 `seen` 的生产者都适用）：第一次失败后停止 emit 和提交，但继续遍历以计算完整的 `alive`，然后照常
  执行原有剪枝 / 上限逻辑，最后返回失败。这样完整路径逐字等价，未遍历的已有键不会被误剪（否则下一轮会重复），中止路径也执行 #394 上限。

**对既有铁律的影响**：

- **#394 必须同步修改。** 现在 network/process/privesc/vulnscan 失败时在剪枝 / 上限之前就 `return false`。今天失败只来自 panic，
  所以不可达；①之后持续拒收会让每轮都在执行上限前返回，`seen` 跨轮无界增长，直接违反 #394。观察续扫规则就是为了堵这个口子。
- **#30**：Shipper 的至少一次边界不变。“送达”的含义从“未 panic”增强为“已入队”，“已入队 ≠ 已持久”仍是残余（4.5 R1）。
- **#32**：关联仍在消费者内联、不阻塞；响应仍是 16 并发、饱和即跳过；审计仍非阻塞；停机顺序不变。
- **#40/#42**：FIM/蜜罐“事件全部送达后才持久化”中的“送达”同样得到加强。
- **#57/#58**：不涉及。

**性能**：快路径与现状相同；失败路径省掉逐条 Warn，反而减轻洪泛时的磁盘压力。

**风险**：

- 单独做 ① 时，周期采集器靠“每轮推进一段前缀”收敛，速度很慢。例如 8 万条 eyoucms finding 每 10 分钟一轮、每轮约进 1024 条，
  约需 13 小时才能报全。持续洪泛时可能长期推进不动，不过只是延迟，不会丢失。
- 蜜罐整轮提交，中途失败会把已送达的 tripwire 整轮重发（重复，不是漏报）。
- 流式来源仍然会丢。

**测试**：脚本化 emit（前 N 次受理，之后拒收）驱动每个生产者，断言“两轮后恰好各送达一次”、未送达项不提交、#394 有界、完整路径等价。

**工作量**：9–12h。15 个采集器 + 关联 + 管线；约 33 个测试文件、75 处 emit 闭包需机械改签名；新增测试与变异证伪。

### 方案 ②：按来源的有界背压

`newPipeline` 返回管线对象，`registerCollectors` 改为按来源取 emitter：`pipe.emitter(source, policy)`。`source` 是
`registerCollectors` 内的编译期常量，不使用可变的 `Name()`（#33）。核心逻辑：

```go
select { case events <- e: return nil; default: }   // 先尝试，保留停机后迟到审计的排空语义
if policy == nonBlocking || ctx.Err() != nil { count(source); return ErrQueueFull / ErrStopping }
select {
case events <- e:   return nil
case <-ctx.Done():  return ErrStopping
case <-timeout:     count(source); return ErrQueueFull   // 只有 bounded 策略有 timeout
}
```

| 来源 | 策略 | 理由 |
|---|---|---|
| 13 个周期采集器（fim、honeypot、process、network、privesc、vulnscan、persist、sshkeys、eyoucms、wordpress、siteguard、cmsdbaudit、pkginventory） | 有界等待，`periodicEmitWait`（建议 30s，阶段 1 实测后定） | 拒收后下一轮重试；超时只用于发现消费者卡死 |
| response.Sweep（`sweepLoop`） | 有界等待 | 在 `op.Unlock()` 之后发审计（`response.go:387–390`），不持锁也不占响应槽 |
| weblog | 等到停机为止 | 日志文件本身就是缓冲，阻塞只会让 tailer 滞后；返回失败就等于丢行 |
| ssh | 非阻塞 | 处理时刻滑动窗口（1.6-7），背压会造成误封 |
| response.Handle 审计 | 非阻塞 | 阻塞会占住 16 个响应槽，违背 #32 的“饱和不得阻塞” |
| correlate | 消费者内联（阶段 1 已做） | 不经过通道 |

**公平性**：Go 带缓冲通道满时，阻塞的发送者在 `sendq` 中按 FIFO 排队，每腾出一个槽就唤醒队首。因此通道满载后，各阻塞
goroutine 大致轮流获得吞吐，洪泛者无法独占。但份额按 **goroutine 数**分配：weblog 每个日志路径一个 tailer，宝塔多站点时份额会被放大（由方案 ③ 处理）。

**对既有铁律的影响**：

- Supervisor 无卡死检测，阻塞不会触发重启；watchdog 不受影响；READY 在采集器启动前发出，不会被延迟。
- 停机：ctx 取消后立即返回 `ErrStopping`。“先尝试”分支保证停机时迟到的审计仍能入队，由 `drain()` 收走
  （须保持 `TestPipelineDrainWaitsForLateResponseAudit` 等现有测试为绿）。
- 停机时 tailer 可能积压大量行，必须让 `util/tailer` 排空循环逐行检查 ctx（新改动；#37 的逐行 panic 隔离不变）。
- **#57/#58**：bbolt 的写入速率仍由消费者决定，背压**不会提高写入量**，只改变“谁能进去”。Center 离线时持久队列逐出最旧的风险与现状相同（R2）。
- #32 见上表；#394 不受影响。

**性能**：快路径不变；慢路径按需分配一个 timer；阻塞的 goroutine 数受采集器数量限制。

**风险**：

- 洪泛期间 weblog 自身滞后，可能长达数小时，混在洪泛里的真实攻击行会延迟告警；
- 滞后期间遇到 copytruncate，截断点之前未读的行会丢；
- weblog 以 `FromEnd` 启动、不持久化偏移，重启时积压会被跳过；
- 若把 SSH 误设为阻塞，就会引入误封。

单独做 ② 不可行：超时之后仍要把结果告诉调用方，所以 ② 依赖 ①。

**工作量**：4–6h（emitter 工厂、策略表、tailer ctx 检查、测试缝、测试）。

### 方案 ③：按来源保留通道与占用上限

- 槽位信号量：共享 1024（不变）+ 保留 ssh 64、response.Handle 32；weblog 在共享池中最多占 512。通道容量改为 1024+96，
  取得槽位后再发送就不会阻塞；消费者 `handle` 结束后释放事件所带的槽位类型。
- **解决的问题**：即使有了 ②，weblog 洪泛时阻塞的 tailer 会立刻补满每个空出的槽，非阻塞的 SSH 和响应审计尝试发送几乎总是失败，
  SSH 登录 / 爆破仍然对攻击者失明。保留通道让它们在洪泛下仍有确定的入口；weblog 上限则消除“日志路径越多份额越大”的放大，
  并把其它来源的排队延迟控制在约 512 条以内。
- **为什么不按严重度排优先级**：严重度部分由攻击者可控的输入决定（weblog RCE 签名即为 Critical / 95 分，
  `weblog/signature.go:284`），洪泛者可以利用；按来源分区则不是攻击者能选的。
- **影响**：在途内存上界增加约 9%；#32 不变；SSH 保留通道可能被僵尸网络耗尽，但只影响 SSH 自身（R5）。
- **工作量**：4–6h。

### 方案 ④：采集器侧聚合（本轮不推荐）

做法是 weblog 按 (ip, attack_type, 时间窗) 合并带计数；uploads 多文件合并为一条带计数的 finding。

- **Center 契约代价高**：#280 weblog 证据是 6–7 个固定 detail 键的严格联合，#285/#286 WordPress/EyouCMS 是固定规则联合。
  新形态在 Center 读面会整项失败关闭，必须双端同步修改并另行批准。
- 去重粒度改变：新文件进入已聚合的目录需要重发计数，并改变 finding 语义。
- 适合在 ①–③ 落地并实测后，作为降低 Center 负载的联合里程碑。**工作量**：双端 10–16h 以上。

### 方案 ⑤：持久回执（后续）

emit 等到 bbolt 提交后才返回（每事件回执，或批量接口一次事务写多条），可以闭合 R1，以及 FIM/蜜罐“已入队未持久就崩溃”的窗口。

- 代价：生产者受同步提交延迟约束；批量写入要改 Buffer/Shipper 接口，触及 #57–#60 的序号与容量对账，风险较高。
- 只值得为持久基线类生产者单独做。**工作量**：8–12h。

### 3.1 对比总表

| 方案 | 修复永久漏报 | 防挤占 | 流式来源 | Center 改动 | 风险 | 工作量 |
|---|---|---|---|---|---|---|
| 0 扩容 | 否 | 否 | 否 | 无 | 内存 | — |
| ① 受理回执 | **是**（转为延迟） | 否 | 否 | 无 | 低 | 9–12h |
| ①+② 背压 | 是，且快速收敛 | 部分（FIFO 公平） | weblog 是 / SSH 否 | 无 | 中低 | +4–6h |
| ①+②+③ 分区 | 是 | **是** | 是（SSH 有保留通道） | 无 | 中低 | +4–6h |
| ④ 聚合 | 间接 | 是 | weblog 是 | **有** | 中 | 10–16h+ |
| ⑤ 持久回执 | 是，含崩溃窗口 | 否 | 否 | 无 | 中高 | 8–12h |

---

## 四、推荐方案与分阶段计划

推荐 **① → ② → ③** 依次实施，全部只改 agent 模块。三个阶段都不改 wire、配置 schema（通道容量与等待时长为代码常量，
不进入 ManagedConfig）和持久化格式（bbolt 队列、FIM/蜜罐基线格式不变），因此每个阶段都可以单独回退到上一版二进制，没有数据迁移问题。
④、⑤ 与 Center 可见计数另行决策。

### 阶段 1：受理回执（方案 ①）

1. `collector.Emit` 改为返回 error，新增两个导出哨兵错误，并更新契约注释：受理不等于持久；生产者必须只在 nil 后提交，
   失败时中止本轮且不提交。
2. 管线：非阻塞受理；按类型计数；限频固定文案日志；关联派生事件内联 `handle`；响应审计适配器。
3. 生产者按 3.① 修改（含观察续扫规则）。另外：
   - FIM 与蜜罐首轮扫描遇到投递失败时，与 ticker 循环一样记日志后继续，不再交给 Supervisor 退避重启——
     否则启动突发会让 FIM 反复重载 20 万条基线；
   - 蜜罐建议改为按路径部分提交：已送达 finding 的路径和无 finding 的路径采用本轮值，未送达的路径保留旧值，避免整轮重复。
     可单独回退。
4. 测量（约 1h，计入本阶段）：在一次性 `--network none` 容器中测出 tmpfs 与绑定磁盘上的消费速率，用来确定阶段 2 的等待常量。
5. 验收：4.4 节阶段 1 用例全绿；变异证伪全部按预期失败；门禁 0 issues。
6. 文档：AGENTS.md #394 末句改写，并新增“受理后提交”不变量；docs/03 记录里程碑；docs/16 D-30 状态更新。
7. 回退：恢复上一版源码 / 二进制即可，无持久状态变化。

### 阶段 2：按来源有界背压（方案 ②）

1. emitter 工厂与 3.② 的策略表；`registerCollectors` 与 `sweepLoop` 按来源接线。
2. `util/tailer` 排空循环逐行检查 ctx。
3. 测试缝（参照 #387 的 `ackCommitHook`：生产环境恒为 nil、不得在生产中赋值）：通道容量、可注入的持久缓冲接口、timer 工厂、`onWait` 钩子。
4. 验收：e2e 洪泛用例中 eyoucms 1,100 条 finding 加并发的蜜罐 tripwire 一轮内全部送达且各一次；停机在有阻塞发送者时及时完成；SSH 从不进入等待。
5. 回退：把全部来源的策略改回非阻塞，即退化为阶段 1 的行为。

### 阶段 3：保留通道与占用上限（方案 ③）

1. 槽位信号量、保留额度与 weblog 上限，计数按通道分别统计。
2. 验收：多个 weblog goroutine 持续洪泛时，SSH 事件与响应审计在保留额度内 100% 受理，周期采集器仍有进展，weblog 在途峰值不超过 512。
3. 回退：保留额度设为 0、取消 weblog 上限，即退化为阶段 2 的行为。

### 不在本批准范围

方案 ④、⑤；经心跳把计数上报 Center（需改 Center 契约）；持久队列按来源配额（R2）；消费者存活接入 systemd watchdog（R6，会触发重启，需单独评估）；
部署与主机升级（Agent 二进制发布走签名 daemon 升级轨道，另行批准）。

### 4.4 验收测试：如何稳定制造缓冲满

**测试缝**（unexported，生产使用常量或 nil）：

```go
type eventBuffer interface{ Enqueue(model.Event) (uint64, error) } // *shipper.Shipper 满足
type pipelineOptions struct {
    capacity int                                          // 生产 1024
    buffer   eventBuffer                                  // 生产 ship，或 nil（独立模式）
    newTimer func(time.Duration) (<-chan time.Time, func() bool)
    onWait   func(source string)                          // 生产 nil；证明“已进入阻塞等待”
}
```

**确定性配方**（只用通道同步，不靠 sleep）：

1. `gatedBuffer.Enqueue` 先向 `entered` 发信号，再阻塞在 `release` 上。
2. 容量设为 4。emit e0，等 `<-entered`（此时消费者手持 e0 卡住）。
3. emit e1…e4，全部返回 nil，缓冲正好满。
4. 非阻塞来源的 e5 立即返回 `ErrQueueFull`。
5. 有界来源的 e6 放在 goroutine 中发送，`onWait` 触发后：触发假 timer → 得到 `ErrQueueFull`；或释放一条 → 得到 nil。
6. 发送者阻塞时取消 ctx：在限定时间内返回 `ErrStopping`；`drain` 之后，所有已受理事件在假缓冲中恰好各出现一次。

另加一个用例在真实容量 1024 下运行，锁定该常量。

**用例清单**：

- 阶段 1：
  - 每个生产者用脚本化 emit（`acceptN(n)`）跑两轮，断言送达集合等于全集、无重复、`seen`/摘要/基线只含已送达项。
  - network/process/privesc/vulnscan 跑 100 轮 `acceptN(k)` 且每轮都有新键，`len(seen) ≤ maxSeenKeys`。
  - 完整快照路径与现状逐字等价。
  - 清册快照被拒后下一轮重发。
  - FIM/蜜罐被拒后基线不前移，重启后仍能报出（Linux 容器真实文件系统）。
  - 关联：通道满时链事件仍内联持久化，且不死锁（带 watchdog 超时）。
  - 现有管线测试保持为绿。
- 阶段 2：
  - 真实 eyoucms 临时站点（uploads 下 1,100 个 PHP）+ 容量 64 + 匀速释放的 gatedBuffer + 并发蜜罐事件：一轮内全部送达。
  - SSH 来源在消费者卡死时从不调用 `onWait`，`handle` 在限定时间内返回。
  - tailer 大积压时取消 ctx，取消后处理的行数 ≤1。
  - 停机顺序与迟到审计排空。
- 阶段 3：持续洪泛下的 SSH / 审计受理率、weblog 在途峰值、周期采集器的进展。

**单变量证伪**：

| 变异 | 期望失败的用例 |
|---|---|
| eyoucms/wordpress/siteguard 恢复“emit 前提交” | 第二轮缺项 |
| 删除中止路径的上限 | 100 轮后 `seen` 超过上限 |
| 删除观察续扫 | 完整快照中止后下一轮出现重复 |
| 摘要恢复无条件提交 | 清册不重发 |
| 关联改回经通道 | 饱和时链事件丢失 |
| SSH 改为阻塞策略 | `onWait` 被调用 |
| 删除 tailer 的 ctx 检查 | 停机超时 |
| 删除“先尝试”分支 | 迟到审计排空用例失败 |
| 阶段 3 删除保留通道 | SSH 受理率低于 100% |
| 临时探针：生产代码中忽略 emit 返回值 | errcheck 报警（验证后还原） |

**门禁**：Go 1.22.12 `--network none` 一次性容器内 gofmt 空、`go vet ./...`、`go test ./...`；cmd/agent 及受影响包 `-race`；
golangci-lint v2.12.2 0 issues。涉及真实文件系统的 FIM/蜜罐/tailer 用例在 Linux 容器内运行。

### 4.5 残余风险

- **R1 受理 ≠ 持久**：崩溃时最多丢失约“容量 + 1”条在途事件；FIM/蜜罐基线已前移的部分会永久丢失。由方案 ⑤ 闭合。
- **R2 持久队列逐出**：Center 离线叠加持续洪泛时，超过 200,000 条后逐出最旧事件，这与现状相同。可考虑按来源的队列配额。
- **R3 Center 不可见**：计数只在本机日志中，上报需要改 Center 契约。
- **R4 weblog 滞后**：洪泛期间延迟告警；copytruncate 与重启会丢掉积压行。由方案 ④ 缓解。
- **R5 SSH 保留通道被僵尸网络耗尽**：只影响 SSH 自身；爆破在下一条失败记录时会重新触发。
- **R6 消费者卡死无告警**：阶段 2 之后不会崩溃，但只能从计数日志看出来。
- **R7 在途内存理论上界**：（1024+96）× 单事件大小，与现状同一量级。

---

## 五、建议批准文本

完整（推荐）：

> 批准按 docs/18 第四节依次实施 D-30 阶段 1–3：只修改 agent 模块源码与测试，范围是 `collector.Emit` 改为返回 error、
> cmd/agent 事件管线的受理计数 / 限频日志 / 按来源背压 / 保留通道、全部采集器与关联器改为受理成功后才提交去重键 / 基线 / 摘要，
> 以及 `util/tailer` 逐行检查 ctx。不改 Center、wire 协议、配置 schema 与持久化格式；只允许使用一次性 `--network none` 门禁容器，
> 不启动或修改任何 `sentineledr-m4306-*` 业务容器、卷或 WSL，不部署、不升级任何主机。每个阶段完成门禁并记录里程碑后才进入下一阶段；
> 第四节“不在本批准范围”所列事项不在本批准内。

仅阶段 1（最小）：

> 批准按 docs/18 第四节只实施 D-30 阶段 1（方案 ①），范围与限制同上；阶段 2、3 另行批准。
