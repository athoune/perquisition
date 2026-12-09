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

# Static analysis runs its tools at a pinned version through `go run`, never
# `@latest`: a new linter release must not be able to turn a green tree red
# overnight. The tools deliberately stay out of go.mod — the allowlist in
# DEPENDENCIES.md governs what ships in the binary, and a linter in the module
# graph would also land in vendor/ and in `go version -m`.
STATICCHECK  ?= honnef.co/go/tools/cmd/staticcheck@2026.2.2
GOVULNCHECK  ?= golang.org/x/vuln/cmd/govulncheck@v1.10.0
GOLANGCI_LINT ?= github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0

BIN     := bin/$(NAME)
DIST    := dist
TARGETS := linux/amd64 linux/arm64

# The write/socket contract runs inside this image (see `write-contract`).
CONTAINER_IMAGE ?= debian:bookworm-slim
export CONTAINER_IMAGE

.PHONY: all build build-norpm run test test-race cover vet lint ruff staticcheck golangci \
        equivalence mem-budget systemd-contract no-network \
        govulncheck mod-verify vendor-sync fmt check ci repro-check \
        check-schema fixture release-tag check-release write-contract \
        print-version release stubs vendor tidy clean

all: build

build:
	CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/$(NAME)

# -tags norpm drops go-rpmdb and its sqlite closure (7 MB of binary), so an
# operator on a text-only distro can carry the smaller probe. The rpm path then
# reports `unsupported` instead of a package list.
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

# The Python here is only scripts/ and the fixture generators under
# internal/collect/*/testdata/ — no package, nothing that ships. `uv run
# --group dev` installs the version pyproject.toml pins and runs it from there,
# so the gate uses that pin and never whatever ruff happens to be on PATH: the
# same guarantee `go run ...@version` gives below, and, like those tools, it
# stays out of the Go module (no go.mod entry, no vendor/ file, nothing in
# `go version -m`). The first run fetches the wheel into uv's cache; the
# resolution afterwards comes from the committed uv.lock.
ruff:
	uv run --group dev ruff check

# Run through `go run` so staticcheck is built with this toolchain: a
# staticcheck installed by an older Go cannot read the export data and fails
# with a misleading import error.
#
# The pin sets its own floor: 2026.2.2 requires Go >= 1.26, while go.mod says
# 1.25 because that is what the *binary* needs. GOTOOLCHAIN=auto (the default)
# downloads the right toolchain for an older local Go; CI's runners pin
# GOTOOLCHAIN=local, so ci.yml gives this job Go 1.27.4 explicitly instead of
# reading go.mod — otherwise the job fails before the linter runs.
staticcheck:
	go run $(STATICCHECK) ./...

# golangci-lint, pinned like staticcheck above and for the same reason: run
# through `go run`, it is built by this toolchain, so what it sees of the type
# information cannot drift from the compiler that produced it. v2 carries the
# major version in the module path (`/v2`) and its config format is versioned
# too — see .golangci.yml.
#
# Deliberately outside `lint` and outside CI. `lint` is network-free and cheap,
# and it is what every branch runs before review; and no CI job can know that
# the next push is a release. This target is the first prerequisite of
# `release-tag`, where a release is the only thing that can be happening.
# README.md carries the procedure.
golangci:
	go run $(GOLANGCI_LINT) run ./...

# Needs network, strictly speaking: the vulnerability database is fetched. It
# is a CI gate, not part of the build, and the binary still builds offline.
# v1.10.0 carries the same Go >= 1.26 requirement as staticcheck above, so it
# runs on the same CI toolchain.
govulncheck:
	go run $(GOVULNCHECK) ./...

mod-verify:
	go mod verify

# The committed vendor/ must be exactly what `go mod vendor` produces, or the
# sources the auditor reads are not the sources the build compiles. Rewrites
# the tree with identical bytes when it is in sync; needs the module cache
# populated (`go mod download`) on a fresh clone.
vendor-sync:
	@go mod vendor
	@if ! git diff --quiet -- vendor go.mod go.sum; then \
		echo "vendor/ is out of sync with go.mod:"; \
		git diff --stat -- vendor go.mod go.sum; \
		exit 1; \
	fi

# Every gate this repository promises, in the order CI runs them.
ci: check staticcheck govulncheck mod-verify vendor-sync repro-check check-schema spec-status write-contract equivalence mem-budget systemd-contract no-network
	@echo "ci: all gates green"

fmt:
	gofmt -w cmd internal

# The gate an agent must pass before opening a branch for review.
check: lint ruff test

# The published schema is the source of truth for the envelope, so it is a gate
# of its own. The test is stdlib-only (no JSON-Schema dependency): it checks the
# drift that happens in practice — a required field the probe never emits, or a
# field the probe emits that the schema does not declare. Semantic evaluation of
# the schema belongs to the consumers.
check-schema:
	go test ./internal/engine/ -run 'TestFixturesMatchPublishedSchema' -count=1

# The status paragraph is the one claim every reader meets first, and it is
# prose: no compiler sees it drift. It went stale once — announcing 21
# collectors and calling `containers` unwritten after the collector shipped.
# This gate re-derives the list and the count from `internal/collect/all/all.go`
# and fails naming what the document forgot.
#
# In `ci`, deliberately not in `check`: a collector branch may not edit
# SPECS.md (AGENTS.md), so the failure belongs to the platform merge, not to
# the agent's own pre-review gate.
spec-status:
	python3 scripts/spec-status.py

# The fixture consumers vendor (schema/fixtures/audit-offline.json), rebuilt
# from the miniature tree committed beside it. Two rules, both learned from a
# fixture that shipped as `0.0.0-dev` / `unknown`:
#
#  1. It comes from a STAMPED build — $(BIN) carries VERSION, COMMIT and
#     BUILT_AT through ldflags. `go run` stamps internal/buildinfo's
#     placeholders, and 0.0.0-dev sorts below every release by design (the
#     envelope schema says so), which means every `probe.version >= …` rule a
#     consumer writes rejects the project's own reference audit. Off a tag,
#     `git describe` yields v0.6-N-gX and the probe normalises it to
#     0.6.0+N.gX — build metadata that still names the build, and that
#     consumers' semver compares as 0.6.0.
#  2. The identity (hostname, machine_id, boot_id, resolved root) is sanitised
#     by scripts/sanitize-fixture.py while the `probe` block is copied
#     verbatim: provenance is the fixture's whole job. The test beside
#     check-schema refuses a fixture that lost it.
fixture: build
	@set -eu; \
	raw=$$(mktemp); \
	trap 'rm -f "$$raw"' EXIT; \
	$(BIN) --root schema/fixtures/root --sample 0 --pretty > "$$raw"; \
	python3 scripts/sanitize-fixture.py < "$$raw" \
	  > schema/fixtures/audit-offline.json.tmp; \
	mv schema/fixtures/audit-offline.json.tmp schema/fixtures/audit-offline.json
	@python3 -c "import json; p = json.load(open('schema/fixtures/audit-offline.json'))['probe']; print('fixture: probe %s (%s)' % (p['version'], p['commit']))"

# Cut a release: regenerate the offline fixture with the release identity
# stamped, COMMIT IT, and only then tag that commit. The order is the whole
# point, and the procedure had it backwards — `git tag v0.9.0 && git push`,
# then `make fixture` and its commit. The tag therefore pointed at a tree whose
# fixture still named 0.8.0, and the fixture that matched v0.9.0 existed only
# on main afterwards, where no consumer looks: the reference library vendors
# schema/fixtures/audit-offline.json *at the tag*, so it received the previous
# release's audit. A tag is never moved, so that could not be repaired.
#
# `golangci` is a prerequisite, not a suggestion: the full linter runs here and
# nowhere else, because no CI job can tell a release push from any other one.
# A red run stops the tag before anything is regenerated or committed.
#
# scripts/release.py owns the preflight (`make check`, clean main, unused tag),
# the regeneration, and the refusal to tag a fixture that does not name the
# tag. It never pushes: publishing is the maintainer's decision, and the last
# line prints the two commands. TAG is a version or a bump keyword.
# `python3 scripts/release.py <version> --dry-run` is the rehearsal.
release-tag: golangci
	@test -n "$(TAG)" || { \
		echo "usage: make release-tag TAG=<vX.Y.Z|major|minor|patch>" >&2; \
		echo "       TAG is a make variable, not an argument: 'make release-tag TAG=minor'" >&2; \
		exit 2; }
	@python3 scripts/release.py "$(TAG)"

# The invariant release-tag produces, asserted from the tag rather than from
# the working tree: at <tag>, the fixture names <tag> and was built from a
# commit the tag contains. release.yml runs it before publishing, so a
# hand-made tag that skipped the fixture step fails instead of shipping a
# fixture that lies about its release.
check-release:
	@python3 scripts/release.py --verify "$(VERSION)"

# Golden integration runs (SPECS.md §11): one audit per image, as root and as an
# unprivileged user, compared to a baseline under testdata/golden/<arch>/.
# Docker is required, and the harness builds its own linux/<arch> binary.
# `golden-update` rewrites the baselines — review the diff, it is the gate's
# evidence. Every case runs on *both* architectures (amd64 and arm64): the
# foreign one under emulation, on the facts a container translator does not
# mediate (scripts/golden.py names them at the end of the run), because a gate
# that only ran the host's architecture was "tested on arm64" and meant "only on
# arm64". An emulated baseline is never written, so a missing one prints
# `skipped` — CI passes STRICT=1 so it fails instead, and NATIVE_ONLY=1 because a
# runner has no binfmt translator: it judges the architecture it runs on, and the
# other half is judged locally.
# An arm64 host that needs to *write* the amd64 set boots a guest instead:
# `make -C scripts/golden-vm` (provisioned by cloud-init, measured to produce
# the runner's bytes exactly). See scripts/golden-vm/README.md.
golden:
	@python3 scripts/golden.py $(if $(STRICT),--strict,) $(if $(NATIVE_ONLY),--native-only,)

golden-update:
	@python3 scripts/golden.py --update

# No network (SPECS.md §11, §8): the full audit under a seccomp profile that
# refuses socket(AF_INET), AF_INET6 and AF_PACKET. Two controls make it a gate
# rather than a formality: the same helper reports the socket was *allowed*
# without the profile, and refused with it — so a pass cannot mean the filter
# was inert. The audit itself must then be unchanged: no collector in `error`.
#
# This gate judges the host's architecture only, and deliberately: its subject is
# the probe's own syscalls, the same Go source on both, and the golden gate now
# *runs* that binary on both (see the golden comment). Adding the foreign one
# would need a binfmt translator, which no CI runner has.
no-network:
	@./scripts/no-network.sh

# Offline equivalence (SPECS.md §11): the same image audited live and through
# --root must agree on every config-level collector, and every runtime collector
# must report `offline_mode` on the second run — with the unprivileged user as
# well as root, which is where a permission asymmetry would show.
#
# Like the golden gate, every case runs on both architectures; NATIVE_ONLY=1 is
# what CI passes, for the reason the golden comment gives.
#
# Deliberately no baseline: it compares two runs of one machine, so there is
# nothing to re-generate when an image moves, and nothing to review on every
# image update. The image is built inside a container (no host export): Docker
# Desktop maps a bind-mounted file's owner onto the reader, which would let the
# non-root audit read a /etc/shadow a real image refuses.
equivalence:
	@python3 scripts/equivalence.py $(if $(NATIVE_ONLY),--native-only,) $(EQUIV_ARGS)

# systemd contract (SPECS.md §11): a real systemd as PID 1 (privileged,
# cgroup writable), seven fixture units named pq-* that exist to be judged one
# way or another, and the cells §11 names — the rule, §13 finding 1 and 2's
# exceptions, the socket-activated cell, and control_group as a slice. Two of
# them double as the parseShow attribution regression (a unit keeps its own pid
# and cgroup). It prints a NOTICE every run: §6.1 promises triggers[] and this
# build does not publish it, so one half of §11's socket cell is asserted
# nowhere until collect/systemd implements it.
systemd-contract:
	@python3 scripts/systemd-contract.py

# Memory budget (SPECS.md §11, §4): the full audit under `docker run
# --memory=256m`. The gate asserts that the measurement *exists* — a null peak
# is not "within budget", and §11 records it being null on every Linux host
# until 2026-11-27, when `VmHWM`'s " kB" suffix turned out to defeat the parse —
# then that it is under the ceiling, and reads `docker inspect
# .State.OOMKilled` instead of interpreting an exit code. MEM_ARGS=--limit 8
# makes it fail on purpose, which is how the gate was checked.
mem-budget:
	@python3 scripts/mem-budget.py $(if $(NATIVE_ONLY),--native-only,) $(MEM_ARGS)

# The write and socket contract of SPECS.md §1.2/§11 runs inside a pinned
# container: strace needs SYS_PTRACE, and the audit must not inherit the CI
# runner's toolset. The repository is mounted read-only there, so a write that
# escaped the tracer still cannot land on the host tree. The audit is live
# because --root would skip the `ip` netlink tier and the gate would measure
# nothing. Docker is required; CONTAINER_IMAGE picks another image.
#
# Host architecture only, for the reason no-network gives: strace names one
# binary's syscalls, and that binary is exercised on both architectures by the
# golden gate.
write-contract:
	@./scripts/write-contract-container.sh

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

# The version dist files are named after, printed for scripts
# (smoke-test.sh): one definition for the build and for whatever pushes its
# output. Tags (`git describe --tags --always`) and `make release VERSION=…`
# overrides are handled here, once — a script recomputing the name by hand
# will disagree with this line the day the repository gains a tag.
print-version:
	@echo $(VERSION)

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
