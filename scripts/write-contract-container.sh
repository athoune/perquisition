#!/usr/bin/env bash
# Run the write/socket contract inside a pinned container (SPECS.md §1.2, §8,
# §11).
#
# strace needs CAP_SYS_PTRACE, and the audit must see a controlled toolset
# rather than the CI runner's. The repository is mounted read-only: a write that
# escaped the tracer would still fail with EROFS and appear in the trace, so the
# contract is enforced twice.
#
# The container needs network only to install strace; the probe itself opens no
# AF_INET/AF_INET6 socket, which is what the trace asserts.
#
#   ./scripts/write-contract-container.sh            # debian:bookworm-slim
#   CONTAINER_IMAGE=ubuntu:24.04 ./scripts/...       # another image
#   DOCKER_CONTEXT=kiri ./scripts/...                # a non-default daemon
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1; then
	echo "write-contract: docker is required (the gate runs in a container)" >&2
	exit 2
fi

image=${CONTAINER_IMAGE:-debian:bookworm-slim}
arch=$(docker version --format '{{.Server.Arch}}' 2>/dev/null) || {
	echo "write-contract: cannot reach the Docker daemon" >&2
	exit 2
}
case "$arch" in
amd64 | x86_64) goarch=amd64 ;;
arm64 | aarch64) goarch=arm64 ;;
*)
	echo "write-contract: unsupported container architecture: $arch" >&2
	exit 2
	;;
esac

# A static binary is the one artifact the container needs from the host, and it
# is built for the container's architecture, not the host's.
bin="bin/perquisition-linux-$goarch"
echo "write-contract: building $bin for linux/$goarch" >&2
mkdir -p bin
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -buildvcs=false \
	-ldflags '-s -w' -o "$bin" ./cmd/perquisition

echo "write-contract: running the audit in $image (SYS_PTRACE, /src read-only)" >&2
exec docker run --rm --cap-add=SYS_PTRACE \
	-v "$ROOT:/src:ro" -w /src \
	"$image" \
	bash -c "set -e; apt-get update -qq; apt-get install -y -qq --no-install-recommends strace >/dev/null; BIN=$bin ./scripts/write-contract.sh"
