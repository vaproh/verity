SHELL := /bin/bash
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.Version=$(VERSION)
BIN := bin/verity
GOFILES := cmd internal sdk examples/go examples/step-up scripts
MKDOCS ?= mkdocs

.DEFAULT_GOAL := help
.PHONY: help setup build build-gate build-mcp pq-check wasm web build-web build-widget build-dashboard run test test-go test-web test-e2e test-e2e-widget test-e2e-dashboard test-e2e-stack lint fmt vet bench load docker docker-run assets audio crawlers clean check packs docs docs-serve

help: ## Show available targets
	@grep -E '^[a-zA-Z_:.-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

setup: ## Install Go modules and Node dev dependencies
	go mod download
	npm ci

build: ## Build the standalone binary (uses committed web bundles)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/verity
	@ls -la $(BIN)

build-gate: ## Build the reference reverse-proxy page gate binary (bin/verity-gate)
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/verity-gate ./cmd/verity-gate
	@ls -la bin/verity-gate

build-mcp: ## Build the read-only stdio MCP server (bin/verity-mcp)
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/verity-mcp ./cmd/verity-mcp
	@ls -la bin/verity-mcp

web: build-web ## Rebuild the widget and dashboard bundles (alias)

build-web: ## Rebuild the widget and dashboard bundles
	npm run build

build-widget: ## Rebuild the embeddable widget only
	npm run build:widget

build-dashboard: ## Rebuild the admin dashboard only
	npm run build:dashboard

run: build ## Run in development mode on http://localhost:8080 (admin / dev-password unless set)
	VERITY_ENV=development VERITY_ADMIN_PASSWORD=$${VERITY_ADMIN_PASSWORD:-dev-password} VERITY_DATA_DIR=$${VERITY_DATA_DIR:-./data} $(BIN) serve

test: test-go test-web ## Run all Go and frontend unit tests

test-go: ## Run Go tests with the race detector
	go test -race -count=1 ./...
	cd examples/go && go build ./... && go vet ./...

test-web: ## Run widget and dashboard unit tests
	npm run test

test-e2e: ## Run Playwright suites (widget, dashboard, full-stack)
	npm run test:e2e

test-e2e-widget: ## Run the widget Playwright suite (mocked API)
	npm run test:e2e:widget

test-e2e-dashboard: ## Run the dashboard Playwright suite (mocked API)
	npm run test:e2e:dashboard

test-e2e-stack: ## Run the full-stack Playwright suite against the real binary
	npm run test:e2e:stack

lint: ## Formatting, vet and type checks
	@out=$$(gofmt -l $(GOFILES)); if [ -n "$$out" ]; then echo "gofmt needed for:"; echo "$$out"; exit 1; fi
	go vet ./...
	cd examples/go && go vet ./...
	npm run typecheck

fmt: ## Format Go sources
	gofmt -w $(GOFILES)

vet: ## Run go vet
	go vet ./...
	cd examples/go && go vet ./...
	go vet ./examples/step-up

check: lint test ## Lint + unit tests (what CI runs before e2e)

pq-check: ## Scan first-party files for banned legacy/classical crypto terms
	go run ./scripts/checkpq

wasm: ## Rebuild web/widget/dist/widget-pq.wasm from vendored Argon2 C (needs clang)
	./scripts/build-pq-wasm.sh

packs-check: ## Validate add-on packs (manifest, categories, 256px tiles, upload limits)
	go run ./scripts/checkpacks

packs: packs-check ## Build add-on pack archives into packs/dist/*.zip
	@mkdir -p packs/dist
	@for d in packs/*/; do \
	  [ -f "$$d/pack.json" ] || continue; \
	  n=$$(basename "$$d"); \
	  rm -f "packs/dist/$$n.zip"; \
	  (cd "$$d" && zip -q -r -X "../dist/$$n.zip" pack.json CREDITS.md tiles); \
	  echo "built packs/dist/$$n.zip"; \
	done
	@go run ./scripts/checkpacks

bench: ## Run Go micro-benchmarks
	go test -run '^$$' -bench . -benchmem ./internal/engine/ ./internal/api/ ./internal/risk/...

load: build ## Run the HTTP load test (50 workers, 15s; set VERITY_ADMIN_PASSWORD or VERITY_SITEKEY+VERITY_SECRET_KEY)
	@go run ./scripts/loadtest -url "$${VERITY_URL:-http://127.0.0.1:8080}" \
	  $${VERITY_SITEKEY:+-sitekey "$$VERITY_SITEKEY"} $${VERITY_SECRET_KEY:+-secret "$$VERITY_SECRET_KEY"} \
	  -admin-password "$${VERITY_ADMIN_PASSWORD:-dev-password}" -duration 15s -concurrency "$${VERITY_CONCURRENCY:-50}"

docker: ## Build the container image locally
	docker build --build-arg VERSION=$(VERSION) -t verity:$(VERSION) -t verity:local .

docker-run: docker ## Run the image locally in development mode
	docker run --rm -p 8080:8080 -e VERITY_ENV=development -e VERITY_ADMIN_PASSWORD=dev-password -v verity-local-data:/data verity:local

assets: ## Regenerate the built-in illustration packs (needs rsvg-convert)
	node scripts/gen-assets.mjs

audio: ## Regenerate eSpeak NG digit samples (needs espeak-ng, ffmpeg)
	bash scripts/gen-audio.sh

crawlers: ## Regenerate the UA bot/crawler token table from crawler-user-agents (needs network)
	node scripts/gen-crawlers.mjs

docs: ## Build the documentation site into site/ (needs mkdocs installed)
	$(MKDOCS) build --strict -d site

docs-serve: ## Serve the documentation site locally (needs mkdocs installed)
	$(MKDOCS) serve

clean: ## Remove build output and local data
	rm -rf bin data packs/dist site
