#!/usr/bin/env bash
# Write and socket contract (SPECS.md §1.2, §6.16, §8, §11).
#
# Runs a full, live audit of the host under strace and proves three properties
# the probe promises and no unit test can see:
#
#   1. no write on the host filesystem: no creat/unlink/rename/mkdir/…, and no
#      openat/openat2 with a write-capable flag. /dev/null is exempt: it is a
#      device, and Go's os/exec opens it O_RDWR for a child that was given no
#      stdin. That is not state, and it is not a file on the host filesystem.
#   2. the only socket address families ever created are AF_UNIX (the Docker
#      socket, §6.10) and AF_NETLINK (the `ip` tier, §6.16). No AF_INET or
#      AF_INET6, ever.
#   3. no shell is ever executed: every execve/execveat names its target
#      directly, argv only, so nothing in the run is re-parsed (the execx
#      contract). The match is on the execve path — the path the kernel
#      actually executes, not argv[0], which is a caller-chosen string.
#      A helper that is itself a shell script does not trip it, because the
#      kernel loads its interpreter inside the same execve and strace never
#      sees a second one — but a helper that spawns `sh -c` does, and should:
#      the re-parsing happens either way.
#
# The script also prints every distinct binary the run executed (sorted):
# that is the list a reader of the contract asks for first, and it keeps the
# "no shell" claim readable — here is what *was* executed instead.
#
# The second trace is not redundant with the DialContext test of §8: a netlink
# socket never goes through DialContext, so the no-network gate would pass
# while the probe asked the kernel for the host's addresses. This script also
# asserts that an AF_NETLINK socket *was* created — a gate that passes by
# measuring nothing is the VmHWM defect §11 names explicitly.
#
# The audit must run live (never --root): offline mode skips every RuntimeOnly
# collector, `ip` among them, and the netlink tier would never be exercised.
# --sample 0 keeps the sampler from holding the audit open for a minute.
#
# Runs on a Linux host or inside a container; scripts/write-contract-container.sh
# provides the pinned container CI uses (SYS_PTRACE, tree mounted read-only).
# Set TRACE=/path/to/trace to skip the run and parse an existing trace instead —
# that is how the parser is tested on a developer's machine without a Linux host.
# The trace set includes execve/execveat, so a trace recorded before those
# syscalls were added predates check 3: regenerate it rather than parse it.
set -euo pipefail
export LC_ALL=C

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
INVOKE_DIR=$PWD
cd "$ROOT"

if [ -n "${TRACE:-}" ]; then
	case "$TRACE" in
	/*) trace=$TRACE ;;
	*) trace=$INVOKE_DIR/$TRACE ;;
	esac
	[ -s "$trace" ] || { echo "write-contract: TRACE=$trace is missing or empty" >&2; exit 2; }
else
	if [ "$(uname -s)" != Linux ]; then
		echo "write-contract: Linux only (strace and /proc are required)" >&2
		exit 2
	fi
	if ! command -v strace >/dev/null 2>&1; then
		echo "write-contract: strace not found; install it (apt-get install strace)" >&2
		exit 2
	fi

	BIN=${BIN:-bin/perquisition}
	[ -x "$BIN" ] || make -s build

	trace=$(mktemp)
	trap 'rm -f "$trace"' EXIT

	# Run the traced audit as root when passwordless sudo is available: the
	# `sudo` collector then reads /etc/sudoers instead of executing
	# `sudo -n -l`, which keeps the trace about the probe rather than about a
	# helper's timestamp bookkeeping. The contract is meant to hold either way.
	trace_runner=()
	if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
		trace_runner=(sudo -n)
	fi

	echo "write-contract: tracing a full live audit under strace…" >&2
	"${trace_runner[@]}" strace -f -qq -s 512 -o "$trace" \
		-e trace=openat,openat2,creat,unlink,unlinkat,rmdir,mkdirat,rename,renameat,renameat2,symlinkat,linkat,truncate,ftruncate,socket,execve,execveat \
		"$BIN" --sample 0 >/dev/null
fi

if [ ! -s "$trace" ]; then
	echo "write-contract: the trace is empty: this gate measured nothing" >&2
	exit 1
fi

status=0

# 1. Write-capable opens. A read-only open is fine; any of these flags is a
#    write. /dev/null is filtered out for the reason in the header.
write_opens=$(grep -E 'open(at|at2)?\(' "$trace" \
	| grep -v '"/dev/null"' \
	| grep -E 'O_(WRONLY|RDWR|CREAT|TRUNC|APPEND|TMPFILE)' || true)
if [ -n "$write_opens" ]; then
	echo "write-contract: write-capable open on the host filesystem:" >&2
	printf '%s\n' "$write_opens" | sed 's/^/  /' >&2
	status=1
fi

# 2. Metadata and content-mutating syscalls. listing the names one by one is a
#    vocabulary decision: an unknown syscall here would be a silent gap, so the
#    list covers what Go's os package actually emits (unlinkat, renameat2,
#    mkdirat, …) rather than the older names alone.
write_meta=$(grep -E '(^|[[:space:]])(creat|unlink|unlinkat|rmdir|mkdirat|rename|renameat|renameat2|symlinkat|linkat|truncate|ftruncate)\(' "$trace" || true)
if [ -n "$write_meta" ]; then
	echo "write-contract: mutating syscall on the host filesystem:" >&2
	printf '%s\n' "$write_meta" | sed 's/^/  /' >&2
	status=1
fi

# 3. Socket families. AF_UNIX is local IPC (the Docker socket); AF_NETLINK is
#    the kernel API of the `ip` tier. Everything else is an outbound family and
#    the probe does not get to open one, directly or through a helper.
bad_sockets=$(grep -E '(^|[[:space:]])socket\(' "$trace" \
	| grep -vE 'socket\(AF_UNIX|socket\(AF_NETLINK' || true)
if [ -n "$bad_sockets" ]; then
	echo "write-contract: forbidden socket family (only AF_UNIX and AF_NETLINK are allowed):" >&2
	printf '%s\n' "$bad_sockets" | sed 's/^/  /' >&2
	status=1
fi

# 4. Prove the netlink tier actually ran. Without this, a build that skipped
#    `ip` would still pass the first three checks by measuring nothing.
netlink=$(grep -cE '(^|[[:space:]])socket\(AF_NETLINK' "$trace" || true)
if [ "${netlink:-0}" -eq 0 ]; then
	echo "write-contract: no AF_NETLINK socket was created: the \`ip\` tier did not run, so this gate measured nothing" >&2
	status=1
fi

# 5. At least one execve was seen. The probe binary's own execve is in the
#    trace, so zero means the trace set predates this check (see header) or
#    the filter silently dropped execve — a gate measuring nothing.
exec_count=$(grep -cE 'execve(at)?\(' "$trace" || true)
if [ "${exec_count:-0}" -eq 0 ]; then
	echo "write-contract: no execve in the trace: this gate measured nothing (regenerate the trace: the set now includes execve/execveat)" >&2
	status=1
fi

# 6. No shell, anywhere in the traced tree (hard gate — see header). The
#    comparison is on the execve path only: argv is not matched, because argv[0]
#    is a caller-chosen string and judging it would be guessing (rule 7). The
#    path is what the kernel executes, and it is a fact.
exec_list=$(grep -oE 'execve(at)?\(([A-Za-z_0-9]+, )?"[^"]+"' "$trace" \
	| sed -E 's/^execve(at)?\(([A-Za-z_0-9]+, )?"//; s/"$//' \
	| sort -u || true)
shell_execs=$(printf '%s\n' "$exec_list" | grep -E '(^|/)(sh|bash|dash|ash|zsh|ksh|csh|tcsh|fish)$' || true)
if [ -n "$shell_execs" ]; then
	echo "write-contract: shell execution (the probe passes argv, never a string for a shell to re-parse):" >&2
	printf '%s\n' "$shell_execs" | sed 's/^/  /' >&2
	status=1
fi

if [ "$status" -eq 0 ]; then
	echo "write-contract: ok — no write-capable syscall; only AF_UNIX/AF_NETLINK sockets ($netlink netlink); no shell ($exec_count execs)" >&2
fi

# 7. Evidence, printed whatever the verdict: every distinct path the run
#    executed, sorted. This is the list the reader of the contract asks for
#    first, and it is what makes "no shell" checkable rather than asserted.
if [ -n "$exec_list" ]; then
	printf '%s\n' "$exec_list" | sed 's/^/  exec: /'
fi
exit "$status"
