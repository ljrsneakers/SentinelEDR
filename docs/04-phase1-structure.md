# Phase 1 代码目录结构

> Monorepo：`agent/`（Go 模块）、`center/`（Go 模块）、`frontend/`（P3）、`deploy/`、`docs/`。

```
sentineledr/
├── docs/
│   ├── 01-architecture.md
│   ├── 02-database-er.md
│   ├── 03-development-plan.md
│   └── 04-phase1-structure.md
│
├── agent/                              # security-agent (Go)
│   ├── go.mod
│   ├── configs/
│   │   └── agent.yaml                  # 默认配置（可热更新）
│   ├── cmd/
│   │   └── agent/
│   │       └── main.go                 # 入口：装配 supervisor + collectors
│   └── internal/
│       ├── model/
│       │   └── event.go                # 统一 Event 结构 + 类型
│       ├── core/
│       │   ├── config/
│       │   │   └── config.go           # 加载/校验/热更新
│       │   ├── logging/
│       │   │   └── logging.go          # zap + lumberjack 轮转
│       │   ├── supervisor/
│       │   │   └── supervisor.go       # 模块生命周期/恢复/退避
│       │   ├── transport/              # P1.2 mTLS 上报（本阶段留接口）
│       │   │   └── transport.go
│       │   └── buffer/                 # P1.2 bbolt 离线队列（留接口）
│       │       └── buffer.go
│       ├── collector/
│       │   ├── collector.go            # Collector 接口 + 注册
│       │   ├── ssh/
│       │   │   ├── parser.go           # auth.log 解析（纯函数，可测）
│       │   │   ├── parser_test.go      # 单元测试
│       │   │   └── detector.go         # tail + 滑窗爆破 + 事件产出
│       │   ├── fim/                     # M1.3（下一步实现）
│       │   │   └── fim.go
│       │   └── weblog/                  # M1.5（下一步实现）
│       │       └── weblog.go
│       ├── response/                    # M1.4a 本地响应执行器
│       │   ├── response.go             # Manager：白名单/去重/TTL/审计
│       │   ├── response_test.go        # 单元测试
│       │   └── firewall/
│       │       ├── firewall.go         # Backend 抽象 + iptables/nftables
│       │       └── firewall_test.go    # 单元测试（注入 Runner）
│       └── util/
│           └── tailer/
│               └── tailer.go           # 通用日志尾随（inode+offset+rotate）
│
├── center/                             # security-center (Go)
│   ├── go.mod
│   ├── cmd/
│   │   ├── ingest/main.go              # 事件接入（mTLS）
│   │   ├── api/main.go                 # 管理 API（Gin）
│   │   └── worker/main.go              # 分析 worker
│   └── internal/
│       ├── model/                      # 领域模型
│       ├── store/                      # 仓储（PostgreSQL）
│       ├── pipeline/                   # Redis Stream
│       ├── analysis/
│       │   └── ai/                     # M3.2a AI 扫描分析引擎
│       │       ├── ai.go               # Provider 接口 + Analyzer + Config
│       │       ├── redact.go           # 外发前敏感数据脱敏
│       │       ├── prompt.go           # system/user prompt + JSON 解析
│       │       ├── anthropic.go        # Claude 官方 SDK provider（云端）
│       │       ├── local.go            # OpenAI 兼容 provider（离线/私有化）
│       │       └── *_test.go           # redact/prompt/analyzer 单测
│       └── alerting/
│           └── telegram/               # Telegram 通道
│
├── deploy/
│   ├── postgres/
│   │   └── schema.sql
│   ├── docker-compose.yml              # center 全家桶
│   └── systemd/
│       └── security-agent.service
│
├── Makefile
├── README.md
└── .gitignore
```

## 本阶段落地范围（累计）
- 项目骨架：两 Go 模块、Makefile、README、.gitignore、docker-compose、systemd。
- Agent 核心：`model.Event`、`config`、`logging`、`supervisor`、`Collector` 接口。
- **SSH 采集器**：`parser.go`（纯函数解析 auth.log）+ `parser_test.go`（单测）+ `detector.go`（滑窗爆破识别 + 事件产出）+ 通用 `tailer`。
- **本地响应执行器**：`response`（Manager：白名单/去重/TTL/审计）+ `response/firewall`（iptables/nftables 双后端）+ 两包单测；`main.go` 装配 + `sweepLoop` 自动解封。
- **AI 扫描分析引擎**：`analysis/ai`（Provider 抽象 + Redactor + prompt/JSON 解析 + anthropic/local 两实现）+ 单测；`worker` 由环境变量装配、`AI_SELFTEST` 自检。
- Center：`ingest/api/worker` 入口骨架（下一步接 DB/Redis）。
- Web资产读面：`SitesView`/`SiteDetailView`与`api/resources.ts`已接入Site目录、父Server过滤、复合游标和稳定详情；只消费冻结清册投影，不包含`labels`或站点写动作。

## 紧接着的实现顺序
1. `core/transport` + `core/buffer`（mTLS + 离线队列），打通 Agent→Center。
2. Center `ingest` 落库 + `alerting/telegram`。
3. **P1.6**：worker Redis Stream 消费者 → 对 webshell/FIM 命中调用 `ai.Analyzer.Analyze`，结果落库 + 高危 Telegram 告警。
4. FIM（fanotify/inotify）与 weblog 采集器。

## 平台说明
- Agent 生产目标为 Linux；fanotify/inotify/netlink/eBPF 采集器使用 Go build tag（`//go:build linux`）。
- SSH `parser.go` 为纯函数、跨平台，可在任意开发机跑单测；文件尾随逻辑用标准库实现，兼容 Linux 日志轮转。
- Go 版本：`agent` 需 Go 1.22+；`center` 因引入 Anthropic 官方 SDK 需 **Go 1.25+**（`center/Dockerfile` 用 `golang:1.25-alpine` 构建，运行镜像 `alpine:3.20`）。
- 响应执行器 `firewall` 通过注入命令 `Runner` 实现跨平台单测；生产依赖目标机的 `iptables`/`ip6tables` 或 `nft`。
