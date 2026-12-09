#!/bin/sh
# Pick the host port qemu forwards to a guest's sshd (issue #79).
#
# A fixed port is not a contract: qemu's `hostfwd` binds a host port, so two
# guests on one machine collide, and two worktrees running two guests is
# exactly the case this harness has to support. This scans from the guest's
# preferred port and answers the first one nothing listens on, naming what
# holds each port it skips — the other guest when the holder is a state
# directory of ours, the process otherwise.
#
#   vm-port.sh <preferred> <cache-root>    chosen port on stdout, notes on stderr
#
# Exit 1 when the whole window is taken, every holder named.

set -eu

preferred=${1:?usage: vm-port.sh <preferred> <cache-root>}
root=${2:?usage: vm-port.sh <preferred> <cache-root>}

# The preference comes from a file `up` wrote, so a truncated or hand-edited
# record must be reported rather than turned into a shell arithmetic error.
case $preferred in
'' | *[!0-9]*)
	printf 'vm-port.sh: preferred port is not a number: %s\n' "$preferred" >&2
	exit 2
	;;
esac

# Sixteen is enough for the two or three guests a machine runs, and small
# enough that a mistake (a wild SSH_PORT=) is reported instead of scanning.
window=16

# `lsof` first because it only asks the kernel; `nc -z` connects, and a probe
# that connects to qemu's slirp makes slirp dial the guest — harmless, but not
# something a port scan should be doing. Neither tool is guaranteed, and a
# missing probe must not stop a guest from booting: answer "free" then, and let
# qemu's own bind fail loudly if it is wrong.
listening() {
	p=$1
	if command -v lsof >/dev/null 2>&1; then
		lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1
		return $?
	fi
	if command -v nc >/dev/null 2>&1; then
		nc -z -w 1 127.0.0.1 "$p" >/dev/null 2>&1
		return $?
	fi
	return 1
}

# The guest of ours that recorded this port and is still alive. Its pidfile is
# the proof: a state directory whose qemu died is a stale record, not a holder.
holder_guest() {
	p=$1
	for state in "$root"/*; do
		[ -f "$state/ssh_port" ] || continue
		[ "$(cat "$state/ssh_port" 2>/dev/null)" = "$p" ] || continue
		[ -f "$state/qemu.pid" ] || continue
		pid=$(cat "$state/qemu.pid" 2>/dev/null) || continue
		kill -0 "$pid" 2>/dev/null || continue
		printf '%s (pid %s, %s)\n' "$(basename "$state")" "$pid" "$state"
		return 0
	done
	return 1
}

# A qemu this harness did not start — a hand-run guest, or another clone.
holder_process() {
	p=$1
	pid=
	if command -v lsof >/dev/null 2>&1; then
		pid=$(lsof -nP -iTCP:"$p" -sTCP:LISTEN -t 2>/dev/null | head -1)
	fi
	if [ -z "$pid" ]; then
		pid=$(pgrep -f "hostfwd=tcp:[^ ]*:$p-" 2>/dev/null | head -1)
	fi
	[ -n "$pid" ] || return 1
	printf 'pid %s (%s)\n' "$pid" "$(ps -o command= -p "$pid" 2>/dev/null | cut -c1-70)"
}

port=$preferred
last=$((preferred + window - 1))

while [ "$port" -le "$last" ]; do
	if ! listening "$port"; then
		printf '%s\n' "$port"
		exit 0
	fi
	if who=$(holder_guest "$port"); then
		:
	elif who=$(holder_process "$port"); then
		:
	else
		who="an unidentified process"
	fi
	printf 'port %s is held by %s\n' "$port" "$who" >&2
	port=$((port + 1))
done

printf 'no free port in %s-%s\n' "$preferred" "$last" >&2
printf 'set SSH_PORT= to move the window\n' >&2
exit 1
