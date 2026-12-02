# Agent 可疑进程元数据录像

M4.237a 在用户明确批准 Agent 录像采集后，选择了默认关闭、metadata-only 的最小安全实现：复用既有 `process` 周期采集器，只在既有可疑进程规则命中时，把一帧严格限界的 `recording_v1` 元数据附加到同一条持久 Event。它不会附加到普通进程，也不会开启新的常驻特权探针。

## 1. 启用

```yaml
collectors:
  process:
    enabled: true
    scan_interval_seconds: 15
    recording_enabled: true
```

`recording_enabled` 默认 `false`。配置只控制可疑进程事件是否附带录像帧；原有进程检测、事件投递与周期仍按既有语义运行。

## 2. 采集内容

单次命中只产生一条 `exec` 帧，`recording_v1` 只含：

- 规范会话类别：`ssh_pty`、`webshell`、`reverse_shell` 或 `other`；
- 合成操作者：`uid:<number>`；
- 合成关联键：`proc:<pid>`；
- UTC 起止时间；
- 一句由规则名、清洗后的进程短名、PID 与 PPID组成的动作摘要。

以下字节明确禁止进入录像：argv/cmdline、环境变量、PTY 输入输出、进程内存、可执行文件路径、文件正文、检测 Evidence、口令、token 或其它凭据。录像关联键也不得复用事件中的路径或自由文本。

本功能因此是“可疑进程检测的可回放元数据帧”，不是终端视频、Shell transcript，也不等价于 ptrace/eBPF 全行为采集。短于轮询窗口的进程仍可能被遗漏。

## 3. Center 摄取与完成语义

Worker 先按既有流程持久化原始 Event，再解析严格的六字段 `recording_v1` 对象。组织和 Server 身份只来自当前 Agent 映射，不信任事件正文；录像字段、时间线数量、UTF-8、控制字符、枚举、时间顺序及累计成本在写库前再次验证。

确定性畸形录像不会阻断已持久 Event：Worker 写固定诊断、跳过录像并 ACK。数据库 error/panic、异常成功 ID 或完成不明则按普通 Handler error 保留 Redis PEL，等待 reclaim；错误、recovered value 和录像正文均不得进入日志。

迁移 `0014_event_recording_ingest` 为 `session_recordings` 增加可空 `source_event_id` 与非空值唯一索引。同一 Event 重放只得到同一个录像 UUID，不会新增第二条录像。由于 `events` 是按时间分区且主键包含 `created_at`，没有伪造一个只引用 `events(id)` 的外键。

M4.238a 再在同一事务内证明 `source_event_id` 在全部 Event 分区中恰好一行，且其组织/Server 与录像一致；唯一索引冲突后也只允许返回同谱系旧录像。缺失、跨租户/Server、分区重复 ID 或历史错绑固定失败并保留 PEL，不自动修正证据。迁移 `0015_event_recording_lineage_columns` 只补 Worker 对录像 `org_id/server_id` 的列级读取；Worker 仍不能读取 timeline、其它录像元数据或 Event data，也不能更新录像。owner/直接 SQL 仍可绕过应用不变量，历史错绑须带外审计处置。

## 4. 已知限制

- 每个可疑进程命中只有一帧；没有跨进程会话合并、文件/网络动作流或终端按键。
- 不使用 ptrace、eBPF 或 PTY hook，不需要新增 Linux capability；也不声称无丢失。
- `src_ip` 在当前进程检测上下文中通常为空；后续若要关联网络来源，必须使用独立、可证明的身份链路，不能从命令行猜测。
- 当前通过既有 Event 管道摄取，不提供专用流、对象存储、录像 retention、导出或实时推送。
- 本轮只完成代码与隔离验证；是否在生产启用仍由运维显式决定。
