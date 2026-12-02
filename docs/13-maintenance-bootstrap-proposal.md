# 维护CLI初始可信基线bootstrap执行提案

状态：**M4.410a源码与隔离门禁已完成；M4.411a获精确批准后在daemon capability预检处停止**。
本次没有停止/启动systemd Agent、读取Windows release私钥、构建/签名真实release或把文件写入目标主机。

## 一、为什么必须独立bootstrap

M4.409a已证明目标旧Agent缺少`/opt/security-agent/bin/security-agent-quarantinekeyctl`。远程maintenance
事务会把“当前CLI”作为唯一known-good再换位；当前文件不存在时没有回滚起点，因此不能通过伪造`previous`、
`state.json`或maintenance succeeded账本补齐。新版首次安装包虽然已经携带CLI，但安装器会在发现现有
`/opt/security-agent`或systemd unit时失败关闭，不能拿来覆盖既有身份、配置、证书、数据和服务。

M4.410a新增的`security-agent-maintenance-bootstrap`是独立本地工具，不挂Center API、heartbeat、远程命令或
安装器覆盖路径。它只允许在CLI目标不存在、maintenance事务根不存在或可信空目录时创建第一个可信CLI。

## 二、源码已落地的不变量

- 生产目标、staging、事务根、release公钥、Agent二进制、client证书/私钥和CA路径全部编译期固定；argv只允许
  精确Agent UUID、`amd64|arm64`和两个显式确认开关，不接受路径、URL、工具名、命令、Shell、manifest、
  candidate、签名或私钥。
- 必须root运行，systemd `security-agent.service`必须精确`inactive`，`/proc`中不得残留该Agent可执行进程。
- client证书必须由本机CA验证为ClientAuth、证书/私钥必须配对且CN精确等于批准的Agent UUID；涉及的文件必须
  是当前euid拥有、单硬链接、非软链普通文件，私钥不得有group/other权限。
- 现有daemon必须用无配置、无网络的固定`-maintenance-cli-capability`返回精确
  `maintenance-cli-upgrade-v1`。旧daemon不支持就停止；bootstrap绝不顺带替换daemon或稳定updater。
- staging目录固定0700，manifest限4 KiB且严格单JSON/拒绝未知字段；candidate限128 MiB。使用既有release公钥
  复核固定`quarantinekeyctl`签名域、release/version/架构/SHA-256/大小，再复核ELF64和固定`-self-test`。
- 在目标`bin`目录以0600 `O_EXCL|O_NOFOLLOW`临时文件完整写入、fsync、chmod 0700并自检，最后只允许
  `renameat2(RENAME_NOREPLACE)`提交并fsync目录；不支持no-replace的文件系统失败关闭，不回退普通rename。
- 首次成功不创建`previous`、`staged`、`state.json`或远程job。响应丢失后，只有目标metadata、摘要和自检仍
  精确匹配同一签名release时才幂等成功；已有不同目标永不覆盖。
- 命令只输出`status=bootstrapped`或固定失败句，不回显路径、Agent身份、manifest、签名、证书、密钥或底层错误。

## 三、已完成验证

- `go test`、`go test -race`、`go vet`：`internal/toolupgrade`、`cmd/maintenance-bootstrap`、`cmd/agent`通过；
- golangci-lint v2.12.2目标包`0 issues`；
- Linux `amd64`与`arm64` bootstrap交叉构建通过；
- `deploy/Test-MaintenanceBootstrapContract.ps1`解析0错误且合同通过；
- `deploy/maintenance-bootstrap-test.Dockerfile`在`network none`、只读根、`cap-drop ALL`、
  `no-new-privileges`、受限PID/内存/CPU容器中通过成功、幂等和所有失败关闭用例。

上述只是源码/隔离证明；没有启动Ubuntu、没有构建或签名真实release、没有读取私钥、没有写目标CLI、没有停止
或启动systemd Agent，也没有登记Center maintenance release/job。

## 四、建议的唯一目标与bootstrap发行

| 字段 | 冻结建议 |
|---|---|
| WSL发行版 | `Ubuntu` |
| Agent UUID | `55a0f403-6b03-481d-a7d1-67d0c3f828be` |
| 父Server UUID | `5829c6b8-a83e-4e93-aed6-90cfee0bff77` |
| 组织UUID | `00000000-0000-0000-0000-000000000001` |
| 架构 | `amd64` |
| bootstrap release ID | `quarantinekeyctl-m4410a-bootstrap1-linux-amd64` |
| bootstrap version | `m4.410a-bootstrap1` |
| staging | 固定`/opt/security-agent/tool-bootstrap/quarantinekeyctl/{release.json,candidate}` |
| 目标 | 固定`/opt/security-agent/bin/security-agent-quarantinekeyctl`，必须不存在 |
| 事务根 | 固定`/opt/security-agent/tool-update/quarantinekeyctl`，必须不存在或可信空目录 |
| 制品策略 | Windows侧签名ELF/manifest与摘要保留；目标staging清理另行批准 |

bootstrap baseline与后续远程Canary必须使用不同release/version。bootstrap成功后只证明“首次可信CLI存在”；
必须重新跑M4.407 readiness和完整宿主预检。之后若另行批准远程Canary，建议使用新的
`quarantinekeyctl-m4410a-canary2-linux-amd64`/`m4.410a-canary2`，才能真实证明known-good换位与回滚。

## 五、执行顺序与硬停止条件

1. 重跑M4.407 readiness与候选合同，冻结八容器、schema、三轨、`execution_unknown`和零maintenance账本；
2. 启动唯一`Ubuntu`，先只读复核UUID谱系、证书链/配对/CN、公钥、目标缺失、空事务根和daemon capability；
3. daemon capability缺失、身份漂移或任一门禁失败时立即终止并恢复Ubuntu Stopped；不构建、不签名、不补daemon；
4. 仅全部通过后，从当前源码构建amd64 candidate与bootstrap工具，在受限环境执行candidate `-self-test`；
5. 私钥只在Windows既有固定文件中由`release-tool sign-maintenance`读取，不复制进WSL/容器镜像、不输出；
6. 以root、0700目录和no-replace方式把签名manifest/candidate放入固定staging；停止Agent并证明inactive+无残留进程；
7. 运行bootstrap命令；成功后只读复核目标root:root 0700、单硬链接、摘要/ELF/自检，且事务根仍无状态文件；
8. 启动Agent，等待精确身份heartbeat；重跑readiness/宿主预检。任一步失败停止，不自动重试、覆盖、删账本或伪造known-good。

特别注意：历史版本`wsl-success-20260827a`很可能早于M4.404 daemon capability。第2步若确认缺失，bootstrap
必须停止；已有daemon签名升级轨道是否用于先升级daemon属于另一项变更，需要独立提案和授权。

## 六、真实执行所需精确批准

若接受上述边界，请明确批准：

> 批准仅为WSL发行版`Ubuntu`、Agent`55a0f403-6b03-481d-a7d1-67d0c3f828be`、父Server
> `5829c6b8-a83e-4e93-aed6-90cfee0bff77`、组织`00000000-0000-0000-0000-000000000001`执行
> maintenance CLI初始可信基线bootstrap。批准先启动Ubuntu并只读验证身份、公钥、空事务和
> `maintenance-cli-upgrade-v1` daemon capability；任一失败立即恢复Stopped且禁止补daemon或重试。
> 仅全部通过时，批准从当前源码构建amd64 `quarantinekeyctl-m4410a-bootstrap1-linux-amd64`，版本
> `m4.410a-bootstrap1`，在受限环境自检并用既有Windows release私钥离线签名；批准写入固定0700 staging、
> 停止`security-agent.service`、运行固定bootstrap命令、复核后重新启动Agent。禁止覆盖已有CLI、创建
> `previous/state.json`、登记Center release/job、触碰其它Agent/容器/生产主机或替换daemon/updater。
> 保留Windows签名制品与摘要；目标staging清理、daemon兼容升级和后续远程Canary均须另行批准。

“请继续”“授权”或只说“bootstrap”不替代上述主机、发行、停止条件、私钥、systemd和保留策略的精确授权。

## 七、M4.411a真实预检结果

用户已逐字批准第六节范围。执行前bootstrap静态合同、M4.407 readiness与候选合同全部通过：schema
`101|101`、daemon/config/maintenance三轨`0|0|0`、`execution_unknown=0`、maintenance manifest为0；
八个业务容器running、restart=0并冻结身份。随后只启动指定`Ubuntu`，以新增的纯只读
`deploy/maintenance-bootstrap-host-preflight.sh`按顺序验证：systemd Agent active、目标CLI不存在、client
证书由本机CA以ClientAuth验证、证书/私钥配对、CN精确等于批准Agent、release公钥摘要一致、Agent为amd64、
事务根不存在或可信空、bootstrap staging不存在，以及daemon版本精确为`wsl-success-20260827a`。

最后的daemon无配置能力调用未返回精确`maintenance-cli-upgrade-v1`，预检以合成类别
`MAINTENANCE_BOOTSTRAP_HOST_PREFLIGHT_FAILED=daemon-capability`停止。按第3步硬边界，没有构建candidate或
bootstrap工具、没有读取Windows release签名私钥、没有签名或写staging、没有停止Agent、没有安装CLI、没有
创建`previous/staged/state.json`，也没有登记Center release/job或升级daemon/updater。

随后只终止精确`Ubuntu`并恢复`Stopped`。短暂启动中的既有Agent正常刷新最后心跳至
`2026-08-31 06:14:51 UTC`，离线清扫后重新为offline。最终readiness仍为schema `101|101`、三轨全零、
`execution_unknown=0`、maintenance manifest=0；八容器ID/镜像/restart=0无漂移，bootstrap catalog文件为0。
本提案不可自动重试。下一步只能是另行审核并批准daemon兼容升级；即使升级成功，也必须重新获得本bootstrap
执行授权并从第1步开始。
