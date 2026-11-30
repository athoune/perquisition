#!/usr/bin/env bash
# SPECS.md §11/§8: the probe opens no outbound connection — asserted, not
# promised.
#
# The test this replaces was "a DialContext that panics on TCP dial, exercised
# by a full audit". There is nothing to install it into: no collector exposes a
# dialer, and the two that touch a socket do it through a constant path (the
# Docker unix socket, internal/dockerapi) or through netlink (the `ip` tier).
# A hook invented for the test would assert that the hook is not called, which
# is a statement about the hook.
#
# So the claim is enforced one layer down, where the kernel applies it to the
# whole process tree — execs included:
#
#   1. a control proves the filter bites: a stdlib-only helper asks for an
#      AF_INET socket and must be refused with EPERM (exit 3). Without the
#      profile the same helper reports that it was allowed (exit 0), so the gate
#      cannot pass by measuring nothing;
#   2. the full audit runs under the same profile and must be unchanged: exit
#      0, a parseable envelope, and no collector in `error`. A probe that could
#      only answer with the network would fail here, on every collector.
#
# `make write-contract` keeps its `socket()` trace: that one proves no AF_INET
# socket is ever *created*; this one proves the audit does not *need* one.
#
#   ./scripts/no-network.sh                       # debian, pinned by digest
#   CONTAINER_IMAGE=alpine:3.22 ./scripts/no-network.sh
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1; then
	echo "no-network: docker is required (the gate runs in a container)" >&2
	exit 2
fi

image=${CONTAINER_IMAGE:-debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e}
profile="$ROOT/scripts/no-inet.json"
arch=$(docker version --format '{{.Server.Arch}}' 2>/dev/null) || {
	echo "no-network: cannot reach the Docker daemon" >&2
	exit 2
}
case "$arch" in
amd64 | x86_64) goarch=amd64 ;;
arm64 | aarch64) goarch=arm64 ;;
*)
	echo "no-network: unsupported container architecture: $arch" >&2
	exit 2
	;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "no-network: building the probe and its control for linux/$goarch" >&2
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -buildvcs=false \
	-ldflags '-s -w' -o "$work/perquisition" ./cmd/perquisition

# The control: stdlib only, no dependency, built outside the module because it
# is a fixture of this script and not a command of this repository.
cat >"$work/netprobe.go" <<'GO'
// Command netprobe is the control of scripts/no-network.sh: it reports whether
// the kernel let it create an AF_INET socket, and nothing else.
//
//   exit 0: the socket was allowed (the profile is not in force)
//   exit 3: socket(2) was refused (the filter works)
package main

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

func main() {
	// TEST-NET-1, unroutable on purpose: the probe asks the kernel for the
	// socket and stops. A connection error is still a socket that was allowed.
	c, err := net.DialTimeout("tcp", "192.0.2.1:9", 500*time.Millisecond)
	if err == nil {
		_ = c.Close()
		os.Exit(0)
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
		strings.Contains(err.Error(), "operation not permitted") {
		os.Exit(3)
	}
	os.Exit(0)
}
GO
CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath -buildvcs=false \
	-o "$work/netprobe" "$work/netprobe.go"

echo "no-network: control, without the profile (must report the socket was allowed)" >&2
if docker run --rm -v "$work/netprobe:/netprobe:ro" "$image" /netprobe; then
	echo "no-network: control reports 'allowed' without the profile — as it should" >&2
else
	echo "no-network: the control cannot report 'allowed' without the profile; the gate would prove nothing" >&2
	exit 1
fi

echo "no-network: control, with the profile (must be refused)" >&2
set +e
docker run --rm --security-opt "seccomp=$profile" -v "$work/netprobe:/netprobe:ro" "$image" /netprobe
rc=$?
set -e
if [ "$rc" -ne 3 ]; then
	echo "no-network: the profile did not refuse an AF_INET socket (exit $rc, want 3)" >&2
	exit 1
fi
echo "no-network: the profile refuses AF_INET, AF_INET6 and AF_PACKET" >&2

echo "no-network: full audit under the same profile" >&2
audit="$work/audit.json"
docker run --rm --network=none --read-only --security-opt "seccomp=$profile" \
	-v "$work/perquisition:/usr/local/bin/perquisition:ro" \
	"$image" /usr/local/bin/perquisition --sample 0 >"$audit"

python3 - "$audit" <<'PY'
import json
import sys

env = json.load(open(sys.argv[1]))
results = env.get("results") or {}
errors = [(name, res.get("status"), (res.get("error") or {}).get("code"))
          for name, res in results.items() if res.get("status") == "error"]
if errors:
    print("no-network: the audit needs a network elsewhere:", file=sys.stderr)
    for name, status, code in errors:
        print(f"  - {name}: {status}/{code}", file=sys.stderr)
    sys.exit(1)
print(f"no-network: {len(results)} collectors, none in error, under a kernel "
      f"that refuses AF_INET", file=sys.stderr)
PY
