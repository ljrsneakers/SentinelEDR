# SentinelEDR Agent 一键安装包

此目录存放安装器模板。不要手工把 enrollment token 写进脚本，也不要通过带 token
的 URL 分发 Agent。

在 Center 主机的 `deploy` 目录执行：

```powershell
pwsh -File .\New-AgentInstaller.ps1
```

脚本会自动选择默认路由的 IPv4 地址；生产或多网卡环境必须显式指定 Agent 实际访问的
DNS/IP：

```powershell
pwsh -File .\New-AgentInstaller.ps1 -CenterAddress edr.example.com -Architecture amd64
```

输出是单个包含二进制、默认配置、Center CA 与一次性注册令牌的 `.run` 文件。该文件在
注册前等同于凭据，只能通过可信通道传到目标 Linux，并在安装成功后删除。目标机只需：

```bash
sudo bash ./sentineledr-agent-linux-amd64.run
```

安装器会校验包内 SHA-256、拒绝覆盖已有安装、安装 systemd 单元、等待 mTLS 注册成功、
原子清空配置里的注册令牌，再重启并验证服务。它不通过 SSH 自动取得目标机控制权，也不
把 token 放进命令行、URL 或日志。

批量首次安装按主机名创建独立、24小时默认有效的包（最多64台）：

```powershell
pwsh -File .\New-AgentInstaller.ps1 `
  -CenterAddress edr.example.com `
  -TargetHostnames web-01,db-01 `
  -OrganizationID 00000000-0000-0000-0000-000000000001
```

也可用 `-TargetFile .\hosts.txt`（每行一个规范DNS主机名）；`-TokenTTLHours` 范围1–168。
每个包带独立token和`expected-hostname`，复制到错误主机时会在文件系统写入和网络请求前
拒绝；Center还会在数据库行锁内二次比较主机名。整批Agent只编译一次，全部包准备完成后
一次播种所有摘要，再用空token重建一次Ingest。若当前栈使用非默认Compose项目名，显式传
`-ComposeProjectName`。

打包前 `.env` 中的 `ENROLL_TOKENS` 与 `ENROLL_TARGETS_JSON` 必须为空；打包器只把新
token放进当前PowerShell与播种那一拍Ingest的进程环境，随后立即清空并重建，原文不会写入
`.env`。`.run.sha256`只证明首次安装包传输完整性，不是发行签名。

后续Agent升级使用独立的Ed25519签名轨道。在`deploy`目录执行：

```powershell
# 首次部署已生成密钥时不要重复；私钥必须离线备份且绝不复制进容器。
pwsh -File .\New-AgentRelease.ps1 -Version 1.2.3 -Architecture amd64
```

脚本只在固定`agent-releases`目录生成`<sha256>.bin`和同摘要manifest。随后以Owner登录控制台
`探针升级`，导入manifest、选择一个Agent并完成显式单机确认。Center会从只读目录再次验证
ELF架构、大小、摘要和签名；Agent下载后还会再验证一次，并在新服务未按期READY时恢复
known-good。当前刻意不提供批量升级、外部软件仓库、URL下载或远程Shell。
