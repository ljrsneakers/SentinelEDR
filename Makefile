.PHONY: help agent agent-linux coremanifest center test test-race vet fmt fmt-check lint \
	govulncheck web ci tidy compose-up compose-down

GO        ?= go
AGENT_DIR  = agent
CENTER_DIR = center
VERSION   ?= 0.1.0
LDFLAGS    = -s -w -X main.version=$(VERSION)
# Pin to the version CI runs so local results match the pipeline.
GOVULN     = golang.org/x/vuln/cmd/govulncheck@latest
# Go's VCS stamping fails because the modules are subdirectories of the git root.
export GOFLAGS = -buildvcs=false

help:
	@echo "make agent        - build agent for host OS"
	@echo "make agent-linux  - cross-build agent for linux/amd64"
	@echo "make coremanifest - build the offline CMS checksum manifest tool"
	@echo "make center       - build center binaries (ingest/api/worker)"
	@echo "make test         - run all unit tests"
	@echo "make test-race    - run all unit tests with the race detector"
	@echo "make vet          - go vet both modules"
	@echo "make fmt          - gofmt -s -w both modules (rewrite in place)"
	@echo "make fmt-check    - fail if any file is not gofmt -s clean"
	@echo "make lint         - golangci-lint (needs install)"
	@echo "make govulncheck  - scan both modules for known-CVE dependencies"
	@echo "make web          - web SPA: npm ci + typecheck + test + build"
	@echo "make ci           - full local mirror of the CI pipeline"
	@echo "make tidy         - go mod tidy in both modules"
	@echo "make compose-up   - start center stack"

agent:
	cd $(AGENT_DIR) && $(GO) build -ldflags "$(LDFLAGS)" -o bin/security-agent ./cmd/agent

agent-linux:
	cd $(AGENT_DIR) && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
		$(GO) build -ldflags "$(LDFLAGS)" -o bin/security-agent-linux-amd64 ./cmd/agent

coremanifest:
	mkdir -p $(AGENT_DIR)/bin
	cd $(AGENT_DIR) && $(GO) build -o bin/coremanifest ./cmd/coremanifest

center:
	cd $(CENTER_DIR) && $(GO) build -o bin/ingest ./cmd/ingest && \
	$(GO) build -o bin/api ./cmd/api && $(GO) build -o bin/worker ./cmd/worker

test:
	cd $(AGENT_DIR) && $(GO) test ./... ; \
	cd $(CENTER_DIR) && $(GO) test ./...

test-race:
	cd $(AGENT_DIR) && CGO_ENABLED=1 $(GO) test -race -count=1 ./...
	cd $(CENTER_DIR) && CGO_ENABLED=1 $(GO) test -race -count=1 ./...

vet:
	cd $(AGENT_DIR) && $(GO) vet ./...
	cd $(CENTER_DIR) && $(GO) vet ./...

fmt:
	gofmt -s -w $(AGENT_DIR) $(CENTER_DIR)

# CI enforces gofmt -s; fail loudly (and list offenders) if the tree drifts.
fmt-check:
	@out="$$(gofmt -s -l $(AGENT_DIR) $(CENTER_DIR))"; \
	if [ -n "$$out" ]; then echo "not gofmt -s clean:"; echo "$$out"; exit 1; fi; \
	echo "gofmt -s clean"

lint:
	cd $(AGENT_DIR) && golangci-lint run ; \
	cd $(CENTER_DIR) && golangci-lint run

# govulncheck@latest needs a recent Go to *build*; GOTOOLCHAIN=auto lets `go`
# fetch it even when the host toolchain is older. It still scans each module
# against that module's own go.mod.
govulncheck:
	cd $(AGENT_DIR) && GOTOOLCHAIN=auto $(GO) run $(GOVULN) ./...
	cd $(CENTER_DIR) && GOTOOLCHAIN=auto $(GO) run $(GOVULN) ./...

web:
	cd web && npm ci && npm run typecheck && npm run test && npm run build

# Local mirror of .github/workflows/ci.yml (minus the docker image builds).
ci: fmt-check vet lint test-race govulncheck web
	@echo "== local CI passed =="

tidy:
	cd $(AGENT_DIR) && $(GO) mod tidy ; \
	cd $(CENTER_DIR) && $(GO) mod tidy

compose-up:
	cd deploy && docker compose up -d

compose-down:
	cd deploy && docker compose down
