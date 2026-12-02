# Build context is the repository root because this isolated renderer needs the
# Center socket service and both Linux Agent architectures.
FROM golang:1.25-alpine AS center-build
WORKDIR /src
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
COPY center/go.mod center/go.sum* ./
RUN go mod download || true
COPY center/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/installer-renderer ./cmd/installer-renderer

FROM golang:1.22-alpine AS agent-build
WORKDIR /src
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
COPY agent/go.mod agent/go.sum* ./
RUN go mod download || true
COPY agent/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=m4.329a" -o /out/amd64/security-agent ./cmd/agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/amd64/security-agent-updater ./cmd/update-helper \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/amd64/security-agent-retentionctl ./cmd/retentionctl \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/amd64/security-agent-quarantinekeyctl ./cmd/quarantinekeyctl \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/amd64/security-agent-maintenance-bootstrap ./cmd/maintenance-bootstrap \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.version=m4.329a" -o /out/arm64/security-agent ./cmd/agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/arm64/security-agent-updater ./cmd/update-helper \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/arm64/security-agent-retentionctl ./cmd/retentionctl \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/arm64/security-agent-quarantinekeyctl ./cmd/quarantinekeyctl \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/arm64/security-agent-maintenance-bootstrap ./cmd/maintenance-bootstrap

FROM alpine:3.20 AS runtime
RUN adduser -D -u 10001 app \
 && mkdir -p /run/sentineledr-installer /opt/sentineledr-installer/amd64 /opt/sentineledr-installer/arm64 \
 && chown -R app:app /run/sentineledr-installer /opt/sentineledr-installer
COPY --from=center-build /out/installer-renderer /usr/local/bin/installer-renderer
COPY --from=agent-build /out/amd64/ /opt/sentineledr-installer/amd64/
COPY --from=agent-build /out/arm64/ /opt/sentineledr-installer/arm64/
COPY --chown=app:app agent/configs/agent.yaml /opt/sentineledr-installer/agent.yaml
COPY --chown=app:app deploy/agent-installer/launcher.sh /opt/sentineledr-installer/launcher.sh
COPY --chown=app:app deploy/agent-installer/install.sh /opt/sentineledr-installer/install.sh
COPY --chown=app:app deploy/systemd/security-agent.service /opt/sentineledr-installer/security-agent.service
RUN chmod 0755 /opt/sentineledr-installer/launcher.sh /opt/sentineledr-installer/install.sh \
    /opt/sentineledr-installer/amd64/security-agent /opt/sentineledr-installer/amd64/security-agent-updater \
    /opt/sentineledr-installer/amd64/security-agent-retentionctl \
    /opt/sentineledr-installer/amd64/security-agent-quarantinekeyctl \
    /opt/sentineledr-installer/amd64/security-agent-maintenance-bootstrap \
    /opt/sentineledr-installer/arm64/security-agent /opt/sentineledr-installer/arm64/security-agent-updater \
    /opt/sentineledr-installer/arm64/security-agent-retentionctl \
    /opt/sentineledr-installer/arm64/security-agent-quarantinekeyctl \
    /opt/sentineledr-installer/arm64/security-agent-maintenance-bootstrap
USER app
ENTRYPOINT ["installer-renderer"]
