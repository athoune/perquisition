# perquisition

Audits a legacy Linux server ("kitten", not "cattle") over SSH: one static Go
binary, pushed, executed, and one JSON audit printed on STDOUT. No agent, no
installation, no prerequisites on the target.

Phase 1 is **collection only — facts, not standards**. Local analysis and the
MCP server are separate projects: this repository publishes what they consume,
namely the audit envelope and its schema in [`schema/`](schema/). The full design
lives in [`SPECS.md`](SPECS.md); dependency policy in
[`DEPENDENCIES.md`](DEPENDENCIES.md); what the binary actually does at runtime
and how to check it from outside the process in
[`docs/verification.md`](docs/verification.md).

## Status

Phase 1 is **feature-complete**: the engine, the contracts and all thirty
collectors are implemented — the thirteen of the v1 scope plus `machine`
(`SPECS.md` §6.13), `vpn` (§6.15), `ip` (§6.16), `processes` (§6.17), `containers`
(§6.18), `supervisors` (§6.19), `accounts` (§6.20), `provenance` (§6.21), `vhosts`
(§6.22, the five web servers behind one model), `pam` (§6.23), `auditd` (§6.24),
`ssh` (§6.25), `etcd` (§6.26), `consul` (§6.27), `nomad` (§6.28), `vault` (§6.29) and
`observability` (§6.30, seven telemetry agents behind one model). The
write-and-socket contract of §1.2/§11 is a gate (`make write-contract`): a
full live audit under `strace` performs no write-capable syscall, creates no
socket family besides `AF_UNIX` and `AF_NETLINK`, and executes no shell. What
is missing before a release is **live coverage, not code**: the fixtures pin
what a filesystem and a container image can show, and `COVERAGE.md` keeps, as
a ledger, the hosts and images that would exercise what they cannot.

A first live pass has been run by hand (2026-11-27: one arm64 host, systemd
259, root and unprivileged, envelope read against the host's own answers). It
caught three defects no fixture could have — a `systemctl show` batch poisoned
by one refused unit name, blocks delimited by a `Name=` line systemd never
prints, and dpkg entries dropped for lacking a version — all three since
fixed. A second pass (2026-11-28, macOS — runnable via `kernel_darwin.go`)
exercised `ip` and caught three defects the Linux fixtures could not: zoned
IPv6 literals, hex netmasks, and a bare `scopeid` read as an RT_SCOPE byte —
all three fixed. §11's golden runs are that gate now (`make golden STRICT=1`:
six images, root and unprivileged, on amd64 in CI, with the arm64 baselines
compared from an arm64 host); what they cannot reach — a real service manager,
a non-root run on a hardened tree, an rpm host — is the ledger of `COVERAGE.md`, not a
missing gate.

A third pass (2026-11-29, Ubuntu 26.04, arm64, root, all twenty collectors)
exercised `supervisors`: it published the host's real `crond` and tmux server,
deduplicated `/var/run` against `/run`, and named every absent manager. It
also caught two defects — `atjobs`/`atspool` read as crontabs, and an entry
budget applied to the raw `/tmp` listing instead of the filtered one. Both
were fixed and the pass was re-run on the same host: the spool defect is gone
from the new output, while the budget one cannot be observed on a host that
never reaches the cap and still rests on its test. `COVERAGE.md` keeps the
ledger of what a host actually exercised and what only fixtures have, because
the two are not the same claim.

| Collector | State | Notes |
|---|---|---|
| `init` | implemented | PID 1, init system, container signals; publishes shared facts |
| `distribution` | implemented | os-release parsing, in-tree, absolute-symlink aware |
| `load` | implemented | uptime, loadavg, PSI, per-window CPU/steal |
| `ansible` | implemented | multi-signal managed-host heuristic, `confidence: high\|medium\|low\|none` and a scan budget |
| `apparmor` | implemented | kernel flag, loaded profiles, our own LSM context, installed-profile count; `systemctl`/`aa-status` as gated fallbacks |
| `network` | implemented | listening TCP / bound UDP from `/proc/net`, socket→process mapping (`partial` without root), `ss -lntup` as fallback |
| `ip` | implemented | interfaces, addresses and routes from `/sys/class/net`, the `/proc/net` tables, AF_NETLINK and an `ip`/`ifconfig`/`route` ladder; addresses stay flat with a nullable `dev` (no file maps IPv4 to an interface), `class` is derived while `scope` is measured, and `tables_visible` discloses policy routing without degrading the status |
| `cpu` | implemented | `/proc/cpuinfo` identity across x86/ARM layouts, features, `/sys` topology and count cross-check |
| `processes` | implemented | the process table from `/proc/<pid>/{stat,status,cgroup,exe,cmdline}`, with **no exec and no root**: `cgroup` (unified) and `cgroup_v1` (`name=systemd`) are the join key that places a process under a unit or inside a container, `ns_pids` (`NSpid: 4812 1`) names a container's init without `nsenter`, `start_ticks` plus `btime` dates a process, and `cmdline` is argv0 only — the rest of it is where `-p hunter2` lives. Bounded at 8192 rows, `PF_KTHREAD` separates a kernel thread from a zombie, a vanished pid is a busy host rather than a gap, and an `exe` refused by `CAP_SYS_PTRACE` degrades a field, not the join |
| `openrc` | implemented | runlevels from `/etc/runlevels`, state from `rc-status`, `/run/openrc` file fallback for images |
| `selinux` | implemented | selinuxfs enforce/policyvers, `/etc/selinux/config`, boot parameters, our own context; `disabled`/`not_booted`/`unknown` kept apart |
| `sudo` | implemented | `NOPASSWD: ALL` + `!authenticate` from sudoers and includes, specific `NOPASSWD` commands in `nopasswd_commands[]`, aliases in `unresolved_aliases[]`, all anchored `file:line`; `sudo -n -l` fallback, `partial` by construction |
| `packages` | implemented | dpkg, apk, pacman, rpm, gentoo into one normalized inventory, each parse cross-checked against the manager's own tally (a dpkg stanza with no `Version:` is kept, `version: null`); container packages via the Docker HTTP API over its unix socket; `--collect-raw-pkgdb` opt-in |
| `accounts` | implemented | `/etc/passwd`, `/etc/group` and `/etc/shadow` into `users[]` and `groups[]`; `locked` is `true`/`false`/`null` — null when shadow refused for that row rather than a guess — and `users[].authorized_keys` is the credential half: the two conventional paths resolved against each account's home, per key the type, the fingerprint `ssh-keygen -lf` prints, the comment and options parsed rather than comma-split — `command` and `from` carry their value, every other option name only, `environment=` included. `[]` means looked-and-none; `null` means could-not-look — never `[]` for a home the probe could not open, which is the `locked` lie in a second column — and `sources[]` names every file that answered or refused |
| `provenance` | implemented | the owner of every running executable, from the five managers' file lists (dpkg `.list`, apk `F:`/`R:`, pacman `files`, gentoo `CONTENTS`, rpm headers), resolved through `update-alternatives` so the owner is the *target's* — `/usr/bin/awk` belongs to no package, `/usr/bin/mawk` does; `state` carries the upgrade-without-restart case (`" (deleted)"`), `location` is a closed vocabulary orthogonal to `owner` (distro, usr_local, opt, home, …, container_overlay — a merged-root path is never attributed to the host's databases), and PATH shadowing is published both ways; `repos[]` (apt one-line + deb822, `.repo`, apk, pacman with `Include`, key *paths* never key bytes, `trusted=yes` as `gpg_check: false`) and `history[]` (apt `history.log` + `.gz` with its `Commandline:`, zypper with its repository column) are evidence, never an origin verdict — an unowned path degrades the result whenever a database exists and could not be read |
| `kernelmodules` | implemented | loaded modules from `/proc/modules`, built-in ones from the `/sys/module` difference, readable parameters under the 4 KB bound; an unreadable one is named, not just counted. A kernel built without loadable-module support has no `/proc/modules` at all: the sysfs rows and their parameters are still published with `built_in: null` and the counts `null` (`partial`), and a host where neither source answers is `skipped` — never `error` for a legitimate absence |
| `machine` | implemented | bare metal vs VM, hypervisor and platform from DMI, `/proc/cpuinfo`, sysfs and a fallback `systemd-detect-virt`; every consulted source publishes an outcome (`read\|absent\|denied\|unparsable\|not_attempted\|failed`), and a hardware-vendor DMI with virtualization evidence is published as a conflict, not averaged away |
| `systemd` | implemented | the should-run rule with the oneshot, crash-loop, active-trigger and template exceptions; `--failed` with causes; file fallback in `--root` |
| `vpn` | implemented | WireGuard, OpenVPN, IPsec and Tailscale from config files plus `/proc/net/dev` and `IFF_UP` — no exec in the first cut, so it answers without root and inside an image; `sources[]` carries every artefact consulted (`read\|absent\|denied\|unparsable\|not_attempted\|failed`); directives are published from an allowlist, so `secrets[]` names the material an instance carries and never its bytes; CNI overlays are out of scope by an explicit trust-boundary argument |
| `supervisors` | implemented | the layers that are not the init system — `supervisord`, s6/s6-overlay, runit, dinit, `@reboot` cron, tmux and screen — as *declarations* plus presence markers: `observed` is `up`/`down`/`unknown` and never "running" (a pidfile outlives its daemon), `sessions` is a count of screen files and `null` for tmux, a manager running without a readable config is a row rather than an omission, and `sources[]` names every config and runtime path consulted — including the ones another uid refused |
| `containers` | implemented | which containers run, under which runtime, with what lifecycle promise, and what they are allowed to do: `containers[]` with the image, the `distro` read inside the container's own root, `user`, `mounts` with a volume's driver options kept, `namespaces`, `security` verbatim, `labels` through an allowlist, `pid` and `cgroup` from the kernel, and `writable` — the bytes and paths a container wrote outside every mount, which is the leak metric; `runtimes[]` carries what each daemon says about itself; the inventory `packages` used to publish and should not have — §6.18 |
| `vhosts` | implemented | the five web servers behind one frozen model: nginx, apache, haproxy, caddy and traefik read through `include`/`Include`/`import` (globs, depth, cycles on the realpath), with the disabled `sites-available`/`sites-enabled` pair published as one row (`enabled: false`, `origin.realpath`); `names[]` normalises five matcher spellings, `listen[]` keeps `ssl`/`default_server`/`udp`/`unix:`, `tls` is `termination` or `passthrough` with `key_present` by Stat and never a key read, and credentials in a target are redacted with only their presence published; caddy publishes the loaded autosave JSON and the declared Caddyfile as two rows, and a traefik provider nobody can read forces `partial` instead of an empty list — §6.22 |
| `pam` | implemented | the login declaration: the three directories with their own outcomes (`/etc/pam.d`, `/usr/lib/pam.d`, `/usr/share/pam/pam.d`), every service file with its entries **in file order**, and both include arities — Debian's two-token `@include` (`type: null`) and upstream's four-token `include` — published as edges carrying the target's state and never expanded, resolved across the precedence ladder so a vendor file including a target that lives in `/etc/pam.d` is not reported broken; `/etc/pam.conf` is read and published `ignored: true` once `/etc/pam.d` exists, and the six policy files (`nologin`, `securetty`, `access`, `time`, `faillock`, `pwquality`) each carry their own outcome, with a `key = value` parser that accepts the bare-flag form those files use — §6.23 |
| `auditd` | implemented | the audit policy, declared and observed: `rules.d/*.rules` through the **augenrules model** (`sort -zV`, the last bare `-D`/`-b`/`-f` emitted first, the last `-e` last — so watches after an early `-e 2` do load, and a replay in file order would publish the opposite), `auditd.conf` through a closed allowlist of local keys where a line longer than 160 characters is `unparsed[]` because the daemon skips it, the kernel's own `AUDIT_GET` over `AF_NETLINK` (the three refusals are three facts, and `ECONNREFUSED` is never "disabled"), and `AUDIT_LIST_RULES` as a count compared to nothing since `-w` expands per syscall. `state` is the kernel's or it is `unknown`; a refused `/etc/audit` (0750 on RHEL) is `denied` per path with every field `null`, never "not installed" — §6.24 |
| `ssh` | implemented | the SSH policy a host *declares*: `sshd_config` walked the way sshd walks it — first obtained value wins, `Include` expanded in place at the line that names it, glob matches in lexical order — so a drop-in read through the Include Debian and Alpine ship at the top of the file overrides the directives below it, and `settings[].status` says which lines are dead (`shadowed` only when the file proves it, `ambiguous` when overlapping Match blocks decide); host keys are a `stat` plus the one `.pub` line, so the private material is never opened, and `permissions_ok` carries the refusal sshd(8) documents; `/etc/conf.d/sshd` declarations are published and never evaluated (`in_force: null`, forcing `partial`); dropbear is detected and published `not_parsed`, never as an empty list — §6.25 |
| `etcd` | implemented | the standalone member's declaration — cluster name, endpoints, TLS *paths* with `key_present` by Stat, quota and compaction, plus the data directory's shape (`db_bytes`, `wal_segments`, `snapshots`): never the bbolt store (§6.22 refused it), never `ExecStart` (§6.1), and never the API. Debian's `etcd-server` ships no configuration file at all, so on that host the answer is `evidence[]` plus a note naming our limit; the kubeadm static pod is detected and published `not_parsed` because the `cluster` candidate owns it — §6.26 |
| `consul` | implemented | the agent's declaration and the service catalogue it registers: `config_paths` in **lexical read order** (the documented merge order, so the later file wins a scalar and `conflicts[]` names both), a merge that appends for list keys published as a union instead of a winner claim, a bounded HCL reader whose unsupported constructs make the whole file `unparsable` rather than half-parsed, `secrets[]` naming `encrypt` and every `acl.tokens.*` slot — and the persisted `acl-tokens.json` published as a `Stat` and never opened, because its entire content is secret — §6.27 |
| `nomad` | implemented | the agent's declaration: one directory (`-config` is argv, §6.1), the documented lexical merge with `ignored[]` publishing the line an operator wrote that the daemon discarded (`reason: empty`, decided by the field's type — a plain bool's empty is `false`, a pointer's is never), `role` from Nomad's two independent switches, `conflicts[]` with `winner_path` always a string, `secrets[]` naming `server.encrypt`, `acl.replication_token`, `consul.token` and `consul.auth`, `environment` as variable names only, and `data_dir` stat'ed (`keystore` is `<server data dir>/keystore`; `alloc.entries` is null when the listing was refused); jobs are cluster state, not files, so there is no `jobs[]` — §6.28 |
| `vault` | implemented | the server's and its agents' declaration: one ladder, two daemons (the stanza set says which one a file configures, and a file carrying both is a `partial` finding rather than a guess), `config_paths` **sorted** because Vault documents no order and refuses two `storage` stanzas, `conflicts[]` with no winner field at all, `secret_refs[]` publishing a seal's `literal`/`env`/`file` form and reference and never a byte, listeners with cert *paths* and `key_present` by Stat, storage with path/node-id/retry-join (a go-discover `auto_join` string as its provider plus parameter *names*), and `data_dir` for a local backend only; the agent half publishes sinks' paths and never a token, templates' paths and never contents, and exec's program with an argument count and never argv — §6.29 |

`make stubs` prints the collectors that are registered but not implemented in
this build: the platform lands the envelope key, the ladder and the budget
first, and the implementation follows on its own branch (that is how `etcd` and
`consul` arrive). The binary always produces a complete, schema-valid envelope
with every collector present, which is what makes parallel work possible: a
branch that implements one collector never changes the shape of the output.

## Usage

```sh
scp perquisition host:~/bin/              # not /tmp: often mounted noexec
ssh host '~/bin/perquisition --pretty' > audit-$(date +%F).json
```

```
--version              print version and exit
--list-collectors      show collectors, their state and their --root behaviour
--only a,b             run only these collectors (prerequisites always run)
--skip x               skip these collectors
--packages on|off      sugar for --skip packages
--collect-raw-pkgdb    embed raw text package databases (base64), off by default
--root DIR             audit a mounted image or a container MergedDir (offline)
--sample DUR           window for sampled collectors (default 1m, 0 disables; `--sample 0` is the fast path)
--timeout DUR          overall watchdog; unfinished collectors report a timeout
--pretty               indent the JSON
--verbose              per-command trace on STDERR (progress is on by default)
```

Progress — `audit starting`, one line per wave, per collector start and finish,
and the sampler's measurement window — goes to STDERR by default, so a
redirected run keeps its JSON while an operator still sees what the probe is
waiting for. `--verbose` adds every helper command with its exit code and
duration.

The default window is one minute, so a default audit takes at least that long:
the window is what buys `load`'s per-window CPU/steal percentages. Pass
`--sample 0` when you only want the since-boot figures — the rest of the audit
is sub-second.

Exit codes: `0` audit emitted (possibly partial), `1` fatal (no JSON), `2` usage
error. STDOUT carries the JSON object and nothing else, ever.

## Build

```sh
make build          # bin/perquisition, host platform
make build-norpm    # same, without the rpm reader and its sqlite closure
make release        # dist/perquisition-<version>-linux-{amd64,arm64} + SHA256SUMS
make release-tag    # fixture regenerated, committed, THEN tagged (TAG=vX.Y.Z or major|minor|patch)
make check-release  # the tag carries the fixture it names (release.yml gate)
make check          # gofmt + vet + ruff + tests: the gate before review
make ruff           # ruff, pin read from pyproject.toml, run through uv
make staticcheck    # staticcheck, pinned version, run through `go run`
make golangci       # errcheck + staticcheck together, pinned, `go run`; release-tag runs it first
make govulncheck    # vulnerability scan (needs network: the vulnerability DB)
make repro-check    # two builds must produce identical bytes
make write-contract # strace in a pinned container: no write, only AF_UNIX/AF_NETLINK, no shell
make ci             # all of the above; needs Docker for write-contract
```

`.github/workflows/ci.yml` is the same gates, nine jobs: static analysis,
supply chain (`go mod verify`, vendor sync), build and test, the golden
integration of §11 (six images, root and unprivileged, `STRICT=1`), offline
equivalence (a live audit and a `--root` one must agree), the full audit under a
256 MiB ceiling, a real systemd as PID 1 in a privileged container with seven
fixture units, a kernel that refuses `AF_INET`/`AF_INET6`/`AF_PACKET` at
`socket(2)`, and the write-and-socket contract (a full live audit under `strace`
in a pinned `debian:bookworm-slim` container with `SYS_PTRACE`, the tree mounted
read-only: no write, only `AF_UNIX`/`AF_NETLINK`, no shell). The published
schema is checked by `make check-schema`, which fails when the probe's output
and `schema/envelope.schema.json` stop agreeing. Actions are
pinned by commit SHA and the linters by version, so a new release of either
cannot turn a green tree red overnight.

`.github/workflows/release.yml` is the release: on a `v*` tag it re-runs
`make check` and `make check-release`, builds the two targets, **attests** them
(SLSA provenance through GitHub Artifact Attestations) and only then creates
the GitHub Release with `dist/*` as assets — a failed attestation publishes
nothing, never an unsigned binary. Publishing uses `gh`, already on the
runner, so no third-party action is trusted for it. See **Verify** below for
what a user does with that.

`make release-tag TAG=minor` is what makes that tag honest. It regenerates
`schema/fixtures/audit-offline.json` with the release identity stamped,
commits it, and tags that commit — in that order, because a consumer vendors
the fixture *at the tag*. The order used to be the other way round: the tag
went out first, the regenerated fixture was committed afterwards, and every
consumer refreshing at that tag received the previous release's audit.
`make check-release VERSION=vX.Y.Z` asserts the invariant from the tag itself,
and the release job runs it before publishing.

`make release-tag` starts with `make golangci`, and a finding stops the tag before
anything is regenerated, committed or pushed. That is the one gate deliberately
kept out of CI: no CI job can know that the next push is a release, so running
it on every push would pay continuously for a check that matters once. The
version is pinned in the `Makefile` and built by `go run`, so there is nothing to
install; if you want the standalone binary for an editor or for
`golangci-lint run --fix`, install it from
<https://golangci-lint.run/docs/welcome/install/local/> — `make golangci` stays
the run a release is judged by.

Requirements: Go ≥ 1.25 (`os.Root`), no cgo, no network at build time
(`vendor/` is committed, builds use `-mod=vendor`).

Measured stripped size with every collector linked, on 2026-12-09:
**14.3 MB** (`linux/amd64`, 14,262,432 bytes), 13.4 MB on `linux/arm64`,
12.4 MB on `linux/riscv64` (builds, untested), and **10.5 MB** with
`-tags norpm` on amd64. That leaves 0.7 MB under the 15 MB ceiling of
`SPECS.md` §9: re-measure before adding a dependency. The binary
is not where `go-rpmdb` costs:
`vendor/` is 137 MB of source, 70 MB of it `modernc.org/libc` shims, and
`-tags norpm` does not shrink that. See `DEPENDENCIES.md` §2.1.

## Verify

Every tag is published as a GitHub Release carrying both targets and a
`SHA256SUMS` file. Verify **the file you downloaded from that Release**, never
a binary you rebuilt yourself:

```sh
gh release download <version>                               # the release assets

sha256sum -c perquisition-<version>-SHA256SUMS              # integrity
gh attestation verify \
  ./perquisition-<version>-linux-amd64 \
  --repo athoune/perquisition                               # provenance
```

(`shasum -a 256 -c` instead of `sha256sum` on macOS.)

A locally built `make release` output is a **different artifact** by design: it
embeds its own build timestamp, so its digest never matches the one on the
release page, and it was never signed. Verifying it returns
`HTTP 404: Not Found` — the correct answer to "who signed this file?", not a
broken command.

The `sha256sum` check is the weak one and worth knowing why: the sums live on
the same release page as the binary, so an attacker who replaces one replaces
both. It catches corruption, not substitution.

The attestation check is the one that matters. It answers *where this binary
came from* without trusting the download channel or this page: Fulcio issues a
certificate binding a short-lived key to the identity of
`.github/workflows/release.yml` in `athoune/perquisition`, `gh` fetches the
attestation from GitHub and checks the binary's digest against it. Requires
`gh` ≥ 2.49 and network access to the GitHub API.

What it does **not** prove: that the binary is safe. A compromised repository
produces perfectly valid attestations — provenance narrows the trust decision
to *this repository and this workflow*, it does not replace it. And like every
signature, it only exists if someone runs the command: a check nobody performs
blocks nothing.

Provenance says where the binary came from; it says nothing about what it does
once running. That question is answered separately, from outside the process:
[`docs/verification.md`](docs/verification.md) is the client-facing guide —
the contract in one screen, the executable proof (`make write-contract`), the
same proof by hand under `strace`, the eBPF alternative for a live host, and
the blind spots every one of those methods shares.

## Layout

```
cmd/perquisition/          flags, exit codes, STDOUT discipline
internal/engine/           envelope, Result contract, registry, runner, scheduler
internal/fsx/              audited root: chroot-style symlink resolution, bounded walks
internal/execx/            exec helper: explicit PATH, allowed exit codes, no shell
internal/config/           keywords.yaml, embedded and hashed into every audit
internal/facts/            cross-collector facts (init detection)
internal/collect/<name>/   one package per collector — the unit of parallel work
internal/collect/all/      the single list of collectors (blank imports)
internal/pkgdb/            package-database parsers, owned by `packages`
internal/dockerapi/        the one Docker HTTP client over its unix socket (§6.10, §6.18)
internal/hclconf/          the bounded HCL/JSON reader for HashiCorp agent files (§6.27)
internal/svc/              init and declared services for a root: "/" or a container's (§6.18)
internal/buildinfo/        build identity (version, commit, date), injected by ldflags
internal/vhosts/           the vhosts model, plus one parser package per web server (§6.22)
SPECS.md                   the contract; CHANGELOG.md is its history, COVERAGE.md the live-evidence ledger
docs/                      verification guide: what the binary does, how to check it
scripts/                   CI helpers: the strace write/socket contract (host script + container wrapper)
```

## Working in parallel

Read [`AGENTS.md`](AGENTS.md) before touching a collector. Short version: one
agent, one collector package, one branch. Agents never edit shared files, so
merges stay boring. The one collector with several grammars keeps the same
property one directory down: `vhosts` (§6.22) is a frozen model plus one parser
package per web server, so five servers are five worktrees and five branches
that share no file.

## License

MIT — see [`LICENSE`](LICENSE). The dependency closure is MIT / BSD-3 only
(notices in [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES)), so the whole
repository, vendored code included, is under permissive terms with no
file-level copyleft to review at release time.
