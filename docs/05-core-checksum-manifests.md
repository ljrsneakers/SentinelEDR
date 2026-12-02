# CMS 核心逐版本校验清单

SentinelEDR Agent 对 WordPress 与 EyouCMS 使用本地、只读、逐版本 SHA-256 清单做核心完整性核验。Agent **不会联网下载清单或 CMS 发布包**；发布包来源、厂商签名/哈希核验和清单分发由运维供应链负责。

## 信任与安全边界

- 清单目录默认是 `/opt/security-agent/core-manifests`，运行时只接受与 Agent 进程同属主、且 group/other 不可写的普通文件；Linux 使用 `O_NOFOLLOW` 拒绝清单符号链接，并以站点目录文件描述符为锚逐段 `openat`，任何中间目录符号链接也不会被跟随。
- WordPress 仅允许 `wp-admin/`、`wp-includes/` 和代码内固定的发行版根文件；明确排除 `wp-config.php` 与整个 `wp-content/`。
- EyouCMS 仅允许发行版 `core/`；明确排除 `application/database.php`、`data/`、`uploads/` 等凭据或可变数据面。
- 清单路径含绝对路径、`..`、反斜杠、重复项、越界文件、未知 JSON 字段或错误产品/版本时，整份清单在读取站点文件前拒绝。
- 单清单 8 MiB、单文件 32 MiB、单版本 20,000 文件、单站点 64 个问题上限。目录不可读属于未知状态，不伪造成删除；结果截断会写安全日志。
- 事件只携带问题类型和相对/绝对目标路径，绝不携带文件内容、预期哈希或实际哈希。

## 目录结构

```text
/opt/security-agent/core-manifests/
├── wordpress/
│   └── 6.8.1.json
└── eyoucms/
    └── 1.6.7.json
```

清单格式固定为 `sentineledr-core-checksum-v1`：

```json
{
  "schema": "sentineledr-core-checksum-v1",
  "product": "wordpress",
  "version": "6.8.1",
  "files": [
    {
      "path": "wp-admin/about.php",
      "sha256": "64位小写SHA-256十六进制值"
    }
  ]
}
```

不要手工制作生产清单。使用仓库内的有界生成工具，让同一份编译期范围同时约束生成端与 Agent 校验端。

## 从可信发布包生成

先在隔离构建机上取得厂商官方发布包并完成厂商签名/哈希核验，再解压到只含该版本原始文件的绝对目录。生成工具不下载、不执行发布包内容；M4.53a 起遍历最多 80,000 个目录项/20,000 个文件，单文件最多 32 MiB，最终格式化 JSON 必须不超过运行时同值 8 MiB。工具先在输出同目录生成 `0600` 临时文件并完整 Write/Sync/Close，再以 hard link 原子提交新路径；目标存在时拒绝覆盖，失败时不会留下不可重跑的半份清单。

```bash
make coremanifest

install -d -o root -g root -m 0755 /opt/security-agent/core-manifests/wordpress
./agent/bin/coremanifest \
  -product wordpress \
  -version 6.8.1 \
  -source /srv/trusted-releases/wordpress-6.8.1 \
  -output /opt/security-agent/core-manifests/wordpress/6.8.1.json

chown root:root /opt/security-agent/core-manifests/wordpress/6.8.1.json
chmod 0600 /opt/security-agent/core-manifests/wordpress/6.8.1.json
```

EyouCMS 使用 `-product eyoucms`，`-source` 指向含 `core/` 的可信解压根目录。

同一产品版本的清单应视为不可变事实。需要纠正供应链错误时，先在构建机重新验证发布包，再通过包管理/配置管理系统做受审计的原子替换，不在受保护主机上临时编辑 JSON。

## 运行行为

- `checksum_enabled: true` 且发现匹配版本清单：核验缺失、修改、非普通文件和核心目录额外文件。
- 站点版本未知：跳过精确核验，原有结构/词法检测继续工作。
- 版本清单缺失：不产生入侵告警，但每个缺失版本仅写一次 coverage warning；清单出现后自动恢复核验，无需重启。
- 清单非法或权限不可信：拒绝使用并写安全日志；不会把清单错误伪造成站点被篡改。
- `checksum_enabled: false`：只关闭逐版本核验，现有 WordPress/EyouCMS 结构检测不受影响。
