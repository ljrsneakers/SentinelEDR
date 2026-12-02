FROM golang:1.22-alpine AS build
WORKDIR /src
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
COPY agent/go.mod agent/go.sum* ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 go test -c -o /out/toolupgrade.test ./internal/toolupgrade \
 && CGO_ENABLED=0 go test -c -o /out/bootstrap-command.test ./cmd/maintenance-bootstrap

FROM alpine:3.20
COPY --from=build /out/toolupgrade.test /tests/toolupgrade.test
COPY --from=build /out/bootstrap-command.test /tests/bootstrap-command.test
ENTRYPOINT ["/bin/sh", "-c", "/tests/toolupgrade.test -test.v && /tests/bootstrap-command.test -test.v"]
