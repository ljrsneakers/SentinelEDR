# Web TLS edge 证书

本目录只供可选的公网 HTTPS edge 使用。启用 Compose `tls` profile 前，由部署系统提供：

- `server.crt`：公网证书及所需中间证书链。
- `server.key`：与证书匹配的私钥。

禁止把 Agent 注册 CA（`ca.crt` 或 `ca.key`）放入本目录。反方向也不得把
`server.crt` 或 `server.key` 留在 `deploy/certs`；ingest 因承担 Agent 证书签发职责，
会可写挂载该 CA 目录。

现有部署须显式把旧 `server.*` 从 `deploy/certs` 移到本目录，核对证书配对与权限后
才能启用 `tls` profile；项目不会自动复制、删除或读取旧私钥。Compose 通过
`secrets` 逐文件挂载，但 standalone Compose 的 file secret 仍依赖宿主文件，
并不是加密 secret manager。
