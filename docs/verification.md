# Verifying what the probe does

This document is for the person receiving `perquisition` as a deliverable. The
repository shows where the code came from and how it was vendored; this page is
about **behaviour**: what the binary opens, what it launches, what it connects
to — and how to check those claims yourself rather than take them on faith.

Everything here is read-only observation of the binary. Nothing in this guide
modifies the audited host, and nothing requires network access.

> **Linux only.** Every method below uses `strace` or eBPF on Linux. None of
> them works on macOS (strace does not exist there, `dtruss` is blocked by SIP,
> and eBPF does not exist on macOS at all). Run the verification on a Linux
> machine or in a Linux container — never on a Mac.

## 1. The contract, in one screen

The probe promises, for a full live audit:

| Claim | Where it is specified |
|---|---|
| No write on the host filesystem: no `creat`/`unlink`/`rename`/`mkdir`, no `openat` with a write-capable flag | `SPECS.md` §1.2 |
| No outbound connection: the only socket families created are `AF_UNIX` (container runtime sockets) and `AF_NETLINK` (kernel routing API) — never `AF_INET`/`AF_INET6` | `SPECS.md` §1.2, §6.16 |
| No shell, ever: helper commands are executed with argv directly, so nothing in the run is re-parsed by a shell | `SPECS.md` §1.1, `internal/execx` |
| Bounded work: every walk and every read has an explicit budget | `SPECS.md` §1.4 |
| A single JSON audit on STDOUT; progress and diagnostics on STDERR | `README.md` |

Methods A and B below verify the first three rows directly, from outside the
process — which is the only kind of verification worth something.

## 2. Method A — the executable proof (`make write-contract`)

`scripts/write-contract.sh` runs a **full live audit under `strace`** and
asserts the contract, line by line on the trace:

1. no write-capable `open`, no mutating syscall (`creat`, `unlink`, …);
2. only `AF_UNIX` / `AF_NETLINK` sockets — **and** at least one `AF_NETLINK`
   socket was actually created, so the gate cannot pass by measuring nothing;
3. no `execve`/`execveat` of a shell anywhere in the traced process tree;
4. as evidence (not a gate), it prints every distinct binary the run executed,
   sorted — the list of commands you are entitled to see.

Run it:

```sh
make write-contract   # pinned container: SYS_PTRACE, audited tree read-only
```

The container wrapper is what CI uses; it needs Docker. On a Linux host with
`strace` installed you can run the script directly (`./scripts/write-contract.sh`).

**Reading the output.** A passing run prints one `write-contract: ok — …` line
plus the `exec:` list. A failing run prints each offending line indented under
a `write-contract: …` heading and exits `1`. An empty trace, or a trace without
`execve`, is a failure too: *a gate that passes by measuring nothing is a
failure*, not a pass.

## 3. Method A′ — the same proof, by hand

If you prefer reading the commands yourself over running the script:

```sh
# one strace run; the JSON goes to audit.json, the trace to trace.log
sudo strace -f -qq -s 512 -o trace.log \
  -e trace=%file,%process,%network \
  ./perquisition --sample 0 > audit.json

grep -E 'execve\(' trace.log                 # every command launched (scripts included: -f follows the tree)
grep -E 'open(at|at2)?\(' trace.log          # every file opened; the O_* flags say read or write
grep -E '(^|[[:space:]])socket\(' trace.log  # every socket family
```

Notes that matter:

- **`-f` follows children**, so a shell script launched by the probe is traced
  too — the interpreter is a child process, and so are its children. What
  `strace` does *not* see is listed in §6.
- **Do not pipe to `grep` live** on the same stream as the audit JSON: strace
  writes to STDERR (or to `-o`), the audit to STDOUT, and interleaving them
  destroys both. Redirect the JSON to a file, then grep the trace.
- **Filter before you grep**: `-e trace=…` shrinks the trace at the source.
  Grepping an unfiltered trace of a full audit produces gigabytes for nothing.
- A `read(2)`-level trace (every buffer read) is not bounded and not useful:
  the contract is about *which files* are opened with *which flags*, not about
  every byte. Tracing at buffer level would be a full-disk scan of your trace
  file.

## 4. Method B — eBPF, for machines that support it

If the target runs a kernel with eBPF (≥ 4.x, with `bpftrace` or the packaged
bcc tools installed), you can observe the same facts **continuously and
system-wide**, without ptrace and at much lower overhead. This is the right
tool on a preproduction host you do not want to slow down, and it sees processes
that strace cannot (see §6).

```sh
# every exec on the machine (bpftrace, one line, no Python, no clang)
sudo bpftrace -e 'tracepoint:syscalls:sys_enter_execve
  { printf("%d %d %s\n", comm, pid, str(args->filename)); }'

# files opened by the probe only
sudo bpftrace -e 'tracepoint:syscalls:sys_enter_openat /comm == "perquisition"/
  { printf("%s\n", str(args->filename)); }'
```

Or the precompiled tools (Debian/Ubuntu: `apt install bpfcc-tools`; Fedora:
`dnf install bcc-tools`):

```sh
sudo execsnoop-bpfcc     # execs with PPID, so you can attribute them to the probe's tree
sudo opensnoop-bpfcc     # opens with PID/comm
```

We recommend these over a custom script: a packaged, audited tool is itself
easier to verify than a script you would have to trust. Requirements: root (or
`CAP_BPF`/`CAP_PERFMON`), a compatible kernel, and Linux — eBPF does not exist
on macOS.

## 5. Preproduction is enough — if it mirrors production

A verification run on a preproduction machine validates the binary's behaviour
**for that machine's configuration**. The probe's code paths vary with what it
finds, so the mirror matters:

- **same OS family and kernel** — parsing paths differ between distros;
- **same privileges** — run it once as root and once unprivileged: some
  collectors degrade (`sudo` reads `/etc/sudoers` as root, executes
  `sudo -n -l` otherwise), and you want both regimes covered;
- **same container runtime presence** — with Docker, `AF_UNIX` sockets to the
  runtime socket appear; without, they do not;
- **live, not `--root`** — offline mode skips every runtime collector, so the
  live behaviour you want to observe never happens.

Two runs (root + unprivileged) on a mirrored preprod host are a sound basis.
A single run on a machine that differs from production proves nothing about
production.

## 6. What neither method sees — read this before trusting the output

A verification method that does not state its blind spots is marketing, not
evidence. Both methods above share these limits:

- **Processes outside the traced tree.** The probe talks to the container
  runtime through its `AF_UNIX` socket; what `dockerd` then does *on its own*
  is invisible to `strace -f`, because dockerd is not a child of the probe.
  (eBPF in system-wide mode does see it — that is Method B's real advantage.)
- **setuid transitions.** Tracing `sudo` without root loses the setuid exec;
  the script runs the trace under `sudo -n` when available for this reason.
- **Kernel-internal effects.** A `netlink` socket is visible as a syscall; what
  the kernel does with the request is not. Netlink is local IPC with the
  kernel, not a network connection — but you are trusting the kernel's
  accounting, not seeing inside it.
- **Timing.** `strace` slows the probe substantially (2–10×). It changes
  *when* things happen, never *what* — but a deadline-bound helper may time
  out under strace and succeed without it, or the reverse. If a result differs
  under strace, check the deadline first.
- **A single run shows a single code path.** Collectors branch on what exists
  on the host. One run exercises one set of branches; the mirrors above are
  how you cover more.

## 7. The safe mode: observing without participating

If the concern is that the audit itself might do something undesirable on a
sensitive host, there is a mode with no runtime behaviour at all:

```sh
sudo ./perquisition --root /mnt/image --sample 0
```

`--root` audits a *mounted image*, not the running system: every runtime-only
collector is skipped, no helper is ever executed (the exec layer refuses in
offline mode), and strace will show only file reads. It is the strongest
possible demonstration — you can read the whole trace and see nothing but
`openat(…, O_RDONLY)`.

On a production host where even a read-only audit is a decision, prefer this
mode, or run methods A/B on the preprod mirror (§5).

## 8. What the audit itself tells you

Independent of tracing, the binary reports its own scope: `--list-collectors`
names every collector and its prerequisites; `--verbose` traces each command
the probe executes to STDERR as it runs (`exec start` / `exec done` lines); the
JSON envelope records `requested[]`, the audit mode (live/offline), and per
collector a status of `ok` / `partial` / `skipped` — a `skipped` with its error
code is the probe telling you what it did *not* do.

Self-reported data is weaker evidence than the external trace of §2–§4 — that
is exactly why both exist.
