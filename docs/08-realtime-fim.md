# 实时 FIM（M4.236a）

## 目标与事实边界

实时层只把 Linux `inotify` 当作**低延迟唤醒信号**。它不把内核事件路径直接写入证据，也不据此修改基线；每次唤醒最终仍调用 M4.54a/M4.55a 已有的完整、有界、根 FD 锚定扫描。只有“事件已送达 → bbolt Save/Delete 成功 → 内存基线提交”才能确认变更。

这样即使 inotify 合并、丢失、队列溢出或 watch 临时失效，也不会把不完整事件流冒充完整文件系统事实。30 秒周期扫描继续作为权威兜底。

## Linux watch 建立

- 默认关闭，须显式设置 `collectors.fim.realtime_enabled: true`。
- 每个目录先通过已固定的监控根逐段 `openat(O_DIRECTORY|O_NOFOLLOW)` 打开；`inotify_add_watch` 只经 `/proc/self/fd/<fd>` 绑定该目录身份，注册后立即关闭临时目录 FD。
- `WalkDir` 不跟随符号链接；根身份在 watch 树建立后再次核对。外部软链目标不会被监听，也不会授权读取。
- 默认最多 16,384 个目录 watch，硬上限 65,536。超量、根替换、AddWatch/Poll/Read 错误或畸形内核记录只产生固定诊断并保留周期 FIM。
- `IN_Q_OVERFLOW`、目录创建/删除/移动和 watch 丢失会要求重建整棵 watch；新 watch 建立后再跑一次完整扫描，闭合安装窗口。

## 调度与资源预算

写关闭、属性和目录结构事件先合并 500 ms；实时完整扫描最多每 5 秒一拍。持续事件风暴可以延迟实时拍，但不能突破该速率，周期扫描仍会执行。一个缓冲 wakeup 被后来的目录结构事件覆盖时会升级为“必须重建”，不会丢失重建要求。

实时扫描沿用周期 FIM 的 200,000 文件、400,000 遍历项、单文件哈希和 Webshell 读取预算。没有新的并行 scanner goroutine；`Run` 内串行执行所有扫描，避免两个完整快照并发提交。

## 配置

```yaml
collectors:
  fim:
    enabled: true
    paths: [/www/wwwroot]
    scan_interval_seconds: 30
    baseline_path: /opt/security-agent/data/fim-baseline.db
    realtime_enabled: true
    realtime_max_watches: 16384
```

启用前应核对主机 `fs.inotify.max_user_watches` 能覆盖目标目录数。若内核额度不足，Agent 不会自动提高 sysctl，也不会关闭周期 FIM。

## 明确限制

- 这是写入/属性/树结构的近实时检测，不记录文件“读取”访问，也不使用 fanotify permission 模式阻断 I/O。
- 不是无丢失审计日志：inotify 队列溢出后由完整扫描恢复当前状态，无法重建两个扫描之间所有瞬态中间版本。
- 非 Linux 构建保持可编译，但实时 monitor 不可用并回退周期扫描。
- 不改变 FIM 事件 schema、Center API、Web、Webshell 判定、基线格式或生产部署状态。
