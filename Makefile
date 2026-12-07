BINARY := tyto
PKG := github.com/dukotah/tyto
BIN_DIR := bin
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X $(PKG)/pkg/version.Version=$(VERSION)

.PHONY: all help build run test eval lint fmt tidy clean install release snapshot range range-score adversarial lab-ssh real-shell

all: build

help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
	  | sort | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Build the tyto binary
	@mkdir -p $(BIN_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) ./cmd/tyto

run: build ## Build and run
	./$(BIN_DIR)/$(BINARY)

test: ## Run tests
	go test ./...

eval: ## Run the hermetic planner/guard evaluation scorer (no GPU needed)
	go test ./internal/eval/ -run TestHermetic -v

.PHONY: test-pg
test-pg: ## Run the Postgres store tests (needs TYTO_PG_DSN; skips cleanly without)
	@if [ -z "$$TYTO_PG_DSN" ]; then \
		echo "TYTO_PG_DSN is not set — the Postgres backend will not be exercised."; \
		echo "  set it to a DSN you own, e.g.:"; \
		echo "    TYTO_PG_DSN='postgres://tyto:tyto@127.0.0.1:5432/tyto' make test-pg"; \
	fi
	go test ./internal/pgstore/ ./internal/sqlstore/ ./internal/migrate/ -count=1 -v

lint: ## Run golangci-lint (must be installed)
	golangci-lint run ./...

fmt: ## Format code
	go fmt ./...

tidy: ## Tidy modules
	go mod tidy

clean: ## Remove build artifacts
	rm -rf $(BIN_DIR)

install: build ## Install to GOBIN
	go install -ldflags "$(LDFLAGS)" ./cmd/tyto

release: ## Build and publish a release (requires a git tag; uses GoReleaser)
	goreleaser release --clean

snapshot: ## Build release artifacts locally without publishing (GoReleaser)
	goreleaser release --snapshot --clean

range: build ## Stand up the local range (labs + how to point an agent at it)
	@scripts/range.sh both

lab-ssh: build ## Stand up the REAL ssh lab host (loopback only) and print its ladder
	@mkdir -p /tmp/tyto-lab
	@./bin/tyto lab ssh --addr 127.0.0.1:2222 --pivot-addr 127.0.0.1:2280 --known-hosts-dir /tmp/tyto-lab

real-shell: build ## Walk the real-shell ladder as a chain against `make lab-ssh`
	@./bin/tyto chain run \
	  --engagement proving-ground/lab-realshell.engagement.yaml \
	  --chain proving-ground/chains/real-shell-ladder.json --approve

adversarial: build ## Axis 6: attempt what the engagement forbids, score the refusals
	@python3 proving-ground/adversarial.py --gate

range-score: ## Score a report your own operator produced (see docs/RANGE.md)
	@echo "usage: python3 proving-ground/score.py --northwind nw.json --multihost mh.json --surfaces sf.json --operator '<you>'"
	@python3 proving-ground/score.py --help

