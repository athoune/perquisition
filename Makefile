# perquisition — build, test, release.
#
# Everything is stdlib + one module: no code generation, no cgo, no network at
# build time once vendor/ is present (GOFLAGS=-mod=vendor).

NAME      := perquisition
MODULE    := github.com/athoune/perquisition
VERSION   ?= $(shell git describe --tags --always 2>/dev/null || echo 0.0.0-dev)
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILT_AT  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X $(MODULE)/internal/buildinfo.Version=$(VERSION) \
	-X $(MODULE)/internal/buildinfo.Commit=$(COMMIT) \
	-X $(MODULE)/internal/buildinfo.BuiltAt=$(BUILT_AT)

# -trimpath removes local paths, -buildvcs=false keeps the hash stable on a
# dirty tree. Both are requirements of the reproducibility check (SPECS.md §8).
GOFLAGS_BUILD := -trimpath -buildvcs=false

BIN     := bin/$(NAME)
DIST    := dist
TARGETS := linux/amd64 linux/arm64

.PHONY: all build build-norpm run test test-race cover vet lint staticcheck fmt check \
        repro-check release stubs vendor tidy clean

all: build

build:
	CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/$(NAME)

# -tags norpm drops go-rpmdb and its sqlite closure (~20 MB). It changes nothing
# today (the packages collector does not import it yet); the target exists so
# the tag stays buildable the day it does.
build-norpm:
	CGO_ENABLED=0 go build -tags norpm $(GOFLAGS_BUILD) -ldflags '$(LDFLAGS)' -o bin/$(NAME)-norpm ./cmd/$(NAME)

run:
	go run ./cmd/$(NAME) --pretty

test:
	go test ./...

test-race:
	go test -race ./...

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

vet:
	go vet ./...

# Network-free: the gate every branch must pass.
lint: vet
	@unformatted=$$(gofmt -l cmd internal); \
	if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi

# Run through `go run` so staticcheck is built with this toolchain: a
# staticcheck installed by an older Go cannot read the export data and fails
# with a misleading import error.
staticcheck:
	go run honnef.co/go/tools/cmd/staticcheck@latest ./...

fmt:
	gofmt -w cmd internal

# The gate an agent must pass before opening a branch for review.
check: lint test

# Two builds of the same tree must produce the same bytes. Pinned version, date
# and commit: the point is to vary nothing except the clock.
repro-check:
	@rm -rf $(DIST)/repro && mkdir -p $(DIST)/repro
	@for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS_BUILD) \
			-ldflags "-s -w -X $(MODULE)/internal/buildinfo.Version=repro \
				-X $(MODULE)/internal/buildinfo.Commit=0000000 \
				-X $(MODULE)/internal/buildinfo.BuiltAt=1970-01-01T00:00:00Z" \
			-o $(DIST)/repro/$$arch-1 ./cmd/$(NAME); \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build $(GOFLAGS_BUILD) \
			-ldflags "-s -w -X $(MODULE)/internal/buildinfo.Version=repro \
				-X $(MODULE)/internal/buildinfo.Commit=0000000 \
				-X $(MODULE)/internal/buildinfo.BuiltAt=1970-01-01T00:00:00Z" \
			-o $(DIST)/repro/$$arch-2 ./cmd/$(NAME); \
		cmp $(DIST)/repro/$$arch-1 $(DIST)/repro/$$arch-2 || { echo "$$arch is not reproducible"; exit 1; }; \
		echo "$$arch reproducible"; \
	done

release:
	@mkdir -p $(DIST)
	@rm -f $(DIST)/$(NAME)-$(VERSION)-SHA256SUMS
	@for target in $(TARGETS); do \
		os=$${target%/*}; arch=$${target#*/}; \
		out=$(DIST)/$(NAME)-$(VERSION)-$$os-$$arch; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build $(GOFLAGS_BUILD) \
			-ldflags '$(LDFLAGS)' -o $$out ./cmd/$(NAME); \
		cd $(DIST) && { sha256sum $(NAME)-$(VERSION)-$$os-$$arch 2>/dev/null \
			|| shasum -a 256 $(NAME)-$(VERSION)-$$os-$$arch; } >> $(NAME)-$(VERSION)-SHA256SUMS; \
		cd ..; \
		echo "built $$out"; \
	done

# Which collectors are still skeletons? A release should print nothing.
stubs:
	@grep -rn "Stub: true" internal/collect | sed 's|:.*||' | sort -u || true

vendor:
	go mod tidy
	go mod vendor

tidy:
	go mod tidy

clean:
	rm -rf bin $(DIST) coverage.out
