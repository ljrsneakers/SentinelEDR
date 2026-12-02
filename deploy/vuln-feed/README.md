# SentinelEDR 本地漏洞情报目录

Worker 只读加载本目录下（可递归）的 OSV JSON 记录，并在 Center 内部完成软件包版本匹配。
主机软件清单不会发送给 OSV API 或其它外部漏洞服务。

数据格式以 [OSV Schema](https://ossf.github.io/osv-schema/) 为准；发行版 ecosystem
名称也必须使用该规范（例如 `Debian:12`、`Ubuntu:22.04:LTS`、`Rocky Linux:9`、
`AlmaLinux:9`）。RHEL 必须使用 OSV 记录对应的完整产品流 CPE，例如
`Red Hat:enterprise_linux:9::baseos`，不能只按主版本猜测。

当前 Agent 只采用 `/etc/os-release` 中可证明的 Red Hat CPE；这通常覆盖操作系统
BaseOS 流。AppStream、EUS、OpenShift 等附加/扩展流需要结合已启用仓库与 Red Hat
repository-to-CPE 映射，尚未纳入本里程碑。不要为了扩大命中率自行派生这些 CPE。

部署时请由运维流水线把所需发行版的官方 OSV 数据同步到本目录。支持单条 OSV 记录文件，
也支持由多条记录组成的 JSON 数组。建议先在同文件系统的暂存目录完成下载和校验，再原子
替换整个目录，避免 Worker 看到半套同步中的文件。

只有存在以下 `manifest.json`、`record_count` 与实际加载记录数完全一致时，Worker 才有权
把“本次未命中”的旧事实标为已修复；没有 manifest 的数据仍会产生正向漏洞命中，但只增不减：

```json
{
  "schema_version": 1,
  "record_count": 12345,
  "complete_ecosystems": ["Debian:12", "Ubuntu:22.04:LTS", "Rocky Linux:9"]
}
```

目录为空、manifest 缺失或未声明当前 ecosystem 时，Worker 不会把任何既有漏洞事实误标
为已修复；manifest 声明与实际记录数不符则整次刷新失败并继续使用上一版索引。

Agent 对 Debian/Ubuntu 直接有界读取 `dpkg` 状态数据库；对 Rocky/Alma/RHEL/CentOS
使用固定绝对路径 `/usr/bin/rpm --noplugins -qa --queryformat ...`。执行前要求文件为
root 所有、普通文件且不可被 group/other 写，root Agent 将查询子进程降到 UID/GID
65534；另有 30 秒、64MiB 与 `max_packages` 三重上限。任何畸形行、截断或超时都会把
快照标为不完整或拒绝快照，Center 因而不会误关闭旧漏洞事实。

OSV 当前没有 CentOS ecosystem。Agent 会在 `SentinelEDR RPM:centos:<major>` 私有命名
空间上报清单，便于留存与后续接入权威 CentOS feed；Center 对未知生态只接受记录中
明确列出的 `affected.versions`，绝不套用 RHEL 区间。不要把 CentOS 主机手工映射成
RHEL：RHEL 官方数据按仓库对应的产品流 CPE 划分，这种猜测会制造误报/误关闭。
