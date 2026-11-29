#!/bin/bash
# Smoke test: push the dist build to a host and run it there.
#
# The probe owns STDOUT (SPECS.md §3): rsync's chatter goes to STDERR, or a
# redirected run puts "sent 109 bytes …" in front of the JSON — which is
# exactly what happened to the first audit.json.
#
#   ./smoke-test.sh kitten > audit.json            # JSON only
#   ./smoke-test.sh kitten > audit.json 2>run.log  # progress kept aside
#
# Write beside the file and rename on success:
#
#   ./smoke-test.sh kitten > audit.json.new 2>run.log && mv audit.json.new audit.json
#
# The shell truncates `> audit.json` before this script starts, so a run that
# dies here — no dist build for the current version, wrong arch, ssh refused —
# leaves an empty file where the previous audit was. That has already cost one
# audit in this repository.
set -euo pipefail

if [ $# -lt 1 ]; then
	echo "usage: $0 <[user@]host>   (ARCH=… and SAMPLE=… optional)" >&2
	exit 2
fi

# Everything below reads the build's own definitions: repository root only.
[ -f Makefile ] || { echo "smoke-test: run me from the repository root" >&2; exit 2; }

# One definition of the version — the Makefile's, not `git rev-parse --short
# HEAD`: the repository carries tags, so `make release` writes
# perquisition-$(git describe --tags --always)-linux-* (today
# perquisition-v0.1-11-g7b82043-linux-arm64). A script counting hashes by
# itself looks for a file that was never built. Asking make also follows
# `make release VERSION=…` overrides for free.
VERSION=$(make -s print-version)
BIN="perquisition-${VERSION}-linux-${ARCH:-}"

# ARCH defaults to the *remote* machine's, not to amd64: a wrong-arch push
# rsyncs happily and only fails at exec time with "Exec format error" — after
# an 11 MB upload, on a box three states away. An explicit ARCH still wins.
if [ -z "${ARCH:-}" ]; then
	remote=$(ssh "$1" uname -m 2>/dev/null || true)
	case "$remote" in
	aarch64 | arm64) ARCH=arm64 ;;
	x86_64 | amd64) ARCH=amd64 ;;
	*)
		echo "smoke-test: cannot guess the arch of $1 (uname -m said ${remote:-nothing}); set ARCH=" >&2
		exit 2
		;;
	esac
	BIN="perquisition-${VERSION}-linux-${ARCH}"
fi

# A build the naming step cannot find must fail HERE, with the fix spelled
# out — not as rsync's "No such file" after a tag or a VERSION override moved
# the name under us.
if [ ! -f "dist/${BIN}" ]; then
	{
		echo "smoke-test: dist/${BIN} does not exist."
		echo "  build it : make release"
		echo "  name it  : make -s print-version   (currently: ${VERSION})"
	} >&2
	exit 1
fi

# The default measurement window is one minute, and the exclusive `load`
# sampler holds the whole audit for it: a smoke test would take ~62 s to
# print what it already knows after two seconds. SAMPLE="" restores the
# probe's default when you want a representative audit.
SAMPLE=${SAMPLE:-5s}

rsync -av "dist/${BIN}" "$1:/tmp/" >&2
ssh "$1" "/tmp/${BIN} -verbose -pretty ${SAMPLE:+-sample ${SAMPLE}}"
