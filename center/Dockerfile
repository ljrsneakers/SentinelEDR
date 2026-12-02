# Multi-target build for Center services and one-shot tools.
# docker build --target ingest -t sentineledr-ingest ./center
FROM golang:1.25-alpine AS build
WORKDIR /src
# GOPROXY defaults to a China-reachable proxy so `go mod download` works behind
# networks that cannot reach proxy.golang.org; ",direct" keeps it correct
# elsewhere, and goproxy.cn also proxies the checksum DB so GOSUMDB stays valid.
# Override at build time with --build-arg GOPROXY=... if you have your own proxy.
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
COPY go.mod go.sum* ./
RUN go mod download || true
COPY . .
RUN CGO_ENABLED=0 go build -o /out/ingest   ./cmd/ingest \
 && CGO_ENABLED=0 go build -o /out/api      ./cmd/api \
 && CGO_ENABLED=0 go build -o /out/worker   ./cmd/worker \
 && CGO_ENABLED=0 go build -o /out/migrate  ./cmd/migrate \
 && CGO_ENABLED=0 go build -o /out/adminctl ./cmd/adminctl \
 && CGO_ENABLED=0 go build -o /out/quarantinectl ./cmd/quarantinectl \
 && CGO_ENABLED=0 go build -o /out/retirecursorctl ./cmd/retirecursorctl \
 && CGO_ENABLED=0 go build -o /out/pdf-renderer ./cmd/pdf-renderer

FROM alpine:3.20 AS ingest
RUN adduser -D -u 10001 app
USER app
COPY --from=build /out/ingest /usr/local/bin/ingest
ENTRYPOINT ["ingest"]

FROM alpine:3.20 AS api
RUN adduser -D -u 10001 app \
 && mkdir -p /run/sentineledr-pdf \
 && chown app:app /run/sentineledr-pdf
USER app
COPY --from=build /out/api /usr/local/bin/api
ENTRYPOINT ["api"]

# Networkless, secretless PDF renderer. Chromium is isolated from the API's DB/JWT environment;
# Compose additionally drops capabilities, uses a read-only root and disables networking.
FROM alpine:3.20 AS pdf-renderer
RUN apk add --no-cache chromium font-noto-cjk \
 && adduser -D -u 10001 app \
 && mkdir -p /run/sentineledr-pdf \
 && chown app:app /run/sentineledr-pdf
USER app
COPY --from=build /out/pdf-renderer /usr/local/bin/pdf-renderer
ENTRYPOINT ["pdf-renderer"]

FROM alpine:3.20 AS worker
RUN adduser -D -u 10001 app
USER app
COPY --from=build /out/worker /usr/local/bin/worker
ENTRYPOINT ["worker"]

# 一次性 schema 迁移器（init 容器 / CI 步骤）：先于 api/worker/ingest 跑,
# 用 advisory lock 串行化,多副本并发也安全。
FROM alpine:3.20 AS migrate
RUN adduser -D -u 10001 app
USER app
COPY --from=build /out/migrate /usr/local/bin/migrate
ENTRYPOINT ["migrate"]

# 带外运维:引导/重置首个管理员。默认不随栈启动,用
#   docker compose run --rm adminctl -username admin -role owner
# 触发(口令走 ADMIN_PASSWORD 环境变量)。
FROM alpine:3.20 AS adminctl
RUN adduser -D -u 10001 app
USER app
COPY --from=build /out/adminctl /usr/local/bin/adminctl
ENTRYPOINT ["adminctl"]

# 带外逐条 quarantine 回放。默认不随栈启动，且使用独立 Redis replay 身份。
FROM alpine:3.20 AS quarantinectl
RUN adduser -D -u 10001 app
USER app
COPY --from=build /out/quarantinectl /usr/local/bin/quarantinectl
ENTRYPOINT ["quarantinectl"]

# 带外逐个回收永久退役 Agent 的 Redis ingest cursor。默认不随栈启动。
FROM alpine:3.20 AS retirecursorctl
RUN adduser -D -u 10001 app
USER app
COPY --from=build /out/retirecursorctl /usr/local/bin/retirecursorctl
ENTRYPOINT ["retirecursorctl"]
