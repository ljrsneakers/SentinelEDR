FROM golang:1.25-bookworm AS build

ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src
COPY agent/go.mod agent/go.sum ./
RUN go mod download
COPY agent/ ./
RUN CGO_ENABLED=0 go test -c -o /out/host-response-fixture.test ./internal/response/hostaction

FROM golang:1.25-bookworm
COPY --from=build /out/host-response-fixture.test /usr/local/bin/host-response-fixture.test
ENTRYPOINT ["/usr/local/bin/host-response-fixture.test", "-test.run=^TestM4382aDestructiveFixture$", "-test.v", "-test.count=1"]
