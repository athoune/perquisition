# Working on perquisition

`SPECS.md` is the truth about *what* the probe collects. This file is the truth
about *how* to change it without stepping on another agent.

The repository is built so that N agents can implement N collectors at the same
time, each in its own worktree, with merges that are boring.

## The one rule

**One agent, one collector package, one branch.** You own
`internal/collect/<name>/` and, if you need fixtures large enough to commit,
`testdata/roots/<name>/`. You do not edit any other file.

That is not a style preference: a shared file edited by twelve branches is a
twelve-way conflict at merge time. The skeleton was written to keep the number of
shared files at zero for collector work.

**The one collector with several grammars.** `vhosts` (§6.22) owns five web
servers and `observability` (§6.30) seven telemetry agents, so the platform lands
the model and one parser package per engine *first*, then N agents take one
engine each: `internal/vhosts/<engine>/` or `internal/observability/<engine>/`,
its own `<engine>:` sub-block of the collector's ladder in `keywords.yaml`, its
own fixtures. Same rule, one directory down — the parser registers itself from
`init()`, so `internal/collect/vhosts/`, `internal/collect/observability/`,
`internal/collect/all/all.go` and the shared budgets are written once and never
touched by an engine branch. A new engine is a platform edit (one field in
`internal/config/config.go`, one keywords block, one registration line); an
existing one is entirely its owner's.

## Ownership

| Path | Owner | You may touch it? |
|---|---|---|
| `internal/collect/<your-name>/` | you | yes, entirely |
| `testdata/roots/<your-name>/` | you | yes |
| `internal/vhosts/<your-engine>/` | you, if you took that engine (§6.22) | yes, entirely |
| `internal/vhosts/` (the model) | platform | no — frozen before the fan-out |
| `internal/observability/<your-engine>/` | you, if you took that engine (§6.30) | yes, entirely |
| `internal/observability/` (the model) | platform | no — frozen before the fan-out |
| `internal/engine/` | platform | no — see *If you need the engine changed* |
| `internal/svc/` | platform | no — the ladders `init`, `systemd`, `openrc` and `supervisors` all read; same route as the engine |
| `internal/pkgdb/` | the agent that owns `packages` | no — `provenance` reads its file lists too |
| `internal/dockerapi/` | platform | no — one client for `packages` and `containers` |
| `internal/fsx/`, `internal/execx/` | platform | no |
| `internal/facts/` | platform | no |
| `internal/hclconf/` | shared | only to add a grammar construct the corpus needs (`Labels` came with Vault's `storage "raft" {}`), with a test per construct and a note in the commit message — the grammar is one contract for every HashiCorp agent collector |
| `internal/tomlconf/` | shared | same rule: one contract for every collector that reads TOML (Vector, Telegraf, and traefik's static file), a test per construct, and a note in the commit message |
| `internal/config/keywords.yaml` | shared | only to add a tunable your collector needs; say so in the commit message. Under `vhosts:` and `observability:`, the budgets are the platform's and one `<engine>:` sub-block is its owner's |
| `internal/collect/all/all.go` | shared | no (your collector is already listed) |
| `cmd/`, `Makefile`, `go.mod`, `go.sum`, `vendor/` | shared | no, except adding a dependency (see below) |
| `SPECS.md`, `README.md`, `DEPENDENCIES.md` | shared | no; report a spec problem in your PR description |

## Workflow

```sh
git worktree add ../pq-systemd -b collect/systemd
cd ../pq-systemd
make check                       # gofmt + vet + tests, must be green before and after
make staticcheck                 # part of CI; fix a finding before handing over
# ... implement, test, repeat ...
go test ./internal/collect/all/  # the conformance suite: every collector, empty root
```

Branch names: `collect/<name>`, `collect/vhosts-<engine>`, `engine/<topic>`,
`docs/<topic>`.

Commit granularity: one collector is one commit unless the work is genuinely
separable. Author line:

```
git commit --author="OpenCode <model name> <opencode@garambrogne.net>"
```

**Branches are pushed, `main` is not.** The agent pushes the feature branch it
worked on — that is the only way a PR exists — and never pushes to `main`,
never merges, never tags. Merging and publishing remain the maintainer's
decision.

**The work happens in a worktree with its own branch.** `git worktree add
../<name> -b <branch>`. Two agents in one working directory collide on the
index before they collide on the code, and a single `git add -A` in a shared
tree sweeps another agent's uncommitted work into an unrelated commit — which
is exactly what happened here on 2026-11-30 and why this paragraph exists.
`git add` names paths, never `-A`, outside your own package.

**The agent opens PRs, as drafts when a decision is still pending.** A PR that
only needs review is opened ready, with the description carrying the why, the
evidence and what to run. A PR whose merge depends on a choice the maintainer
has not made yet — which of two designs, whether a spec section is amended,
which version a break ships in — is opened **draft**, that decision written in
the description, and marked ready once it is taken. A ready PR that hides a
pending decision asks the reviewer to guess it.

## The collector contract

A collector is one package, one file for the meta and the entry point, tests next
to it:

```go
type collector struct{}

func init() { engine.Register(&collector{}) }

func (c *collector) Meta() engine.Meta { ... }

func (c *collector) Collect(ctx *engine.Context) *engine.Result { ... }
```

### Meta, field by field

| Field | Meaning |
|---|---|
| `Name` | stable id: the `results` key, the `--only` value. Never changes once shipped. |
| `Summary` | one line for `--list-collectors`. Required. |
| `RuntimeOnly` | `true` means the engine skips it in `--root` mode with `offline_mode`. Only for collectors that cannot answer offline at all (`load`, `cpu`, `network`, `kernelmodules`). |
| `Privileged` | `true` when the *full* answer needs root. The collector still runs unprivileged and degrades to `partial` or `skipped` with a code. |
| `Prerequisite` | `true` runs it even when `--only` excludes it. Only `init` qualifies. |
| `Exclusive` | runs alone, in its own wave, before the fan-out. Only sampled collectors (`load`). |
| `Priority` | scheduling order; equal priority = concurrent wave. `0` init, `1` exclusive samplers, `10` cheap identity, `50` normal, `90` heavy (`packages`). |
| `Stub` | `true` while `Collect` only returns `NotImplemented`. Delete it when you implement the collector — the conformance suite fails if it disagrees with reality. |

### Context

`engine.Context` is the whole API surface, and it has **no writer**:

- `ctx.Root` — every read goes through it (`ReadFile`, `ReadFileLimited`,
  `ReadDir`, `Stat`, `Lstat`, `Readlink`, `Exists`, `fsx.Walk`). Never
  `os.ReadFile` on an absolute path: that would audit the operator's machine in
  `--root` mode. Absolute, slash-separated paths only; absolute symlinks are
  resolved with chroot semantics.
- `ctx.Exec` — the only way to run a helper binary. `Offline` mode refuses.
- `ctx.Config` — the parsed `keywords.yaml`.
- `ctx.Sample` — the measurement window (`--sample`); `0` means disabled.
- `ctx.Log` — `slog` to STDERR. Never log to STDOUT.
- `ctx.Facts` — facts from `init` (`InitSystem()`, `Container()`).
- `ctx.Offline` — `true` in `--root` mode. A hybrid collector (config + runtime)
  checks this and degrades with a note.
- `ctx.RawPkgDB` — `--collect-raw-pkgdb`, only `packages` reads it.

### Result

Use the builders; they enforce the invariants:

```go
engine.OK(data)
engine.Partial(engine.CodeIncomplete, "journal unreadable without root", data)
engine.Skipped(engine.CodeNotFound, "no package database on this host")
engine.Failed(engine.CodeParseFailed, "truncated dpkg status", err)
engine.NotImplemented("systemd")            // stubs only
res.WithNote("PSI unavailable before kernel 4.20")
```

Invariants, enforced by `Result.Validate()` at runtime and in tests:

- `ok` carries no error;
- `skipped` and `error` carry an error or at least a note;
- the error code comes from the closed list in `internal/engine/status.go`.

Pick the code for its meaning, not for convenience: `no_data` (nothing here),
`not_found` (this artifact does not exist), `permission_denied`,
`incomplete_data` (partial result), `budget_exceeded`, `offline_mode`,
`unsupported`, `parse_error`, `timeout`, `exec_failed`, `internal_error`.
Phase 2 branches on these strings, so adding one is a schema decision.

## Hard rules

1. **Read-only.** No writes, anywhere, ever. No temp file, no lock, no state
   (§1.2). A collector that needs scratch space is a design bug.
2. **No network.** The probe opens no outbound connection. A test installs a
   panicking `DialContext`; do not break it.
3. **No shell.** `ctx.Exec` takes argv, never a string to be parsed.
4. **Bounded work.** Every walk and every read has an explicit budget. Use
   `ReadFileLimited` and `fsx.Walk` with `MaxFiles`; an unbounded walk is a
   full-disk scan (§1.4).
5. **Deterministic output.** Sort every array. Iterate maps only through sorted
   keys. Never print durations, PIDs or absolute host paths that vary per run
   inside `data`. **One exception, stated and narrow:** a PID that is the join
   key of the service graph is published together with `start_ticks` and
   `boot_id`, which is what makes it stable across two runs of the same boot;
   the golden harness renumbers it in one place (`SPECS.md` §3.1). Publishing a
   bare PID, or renumbering inside a collector, is still a bug.
6. **No new dependency.** The allowlist in `DEPENDENCIES.md` has two entries.
   The only collector that added one is `packages` (`anchore/go-rpmdb`, MIT,
   behind `-tags norpm`). Anything else: justify it in `DEPENDENCIES.md`
   first, and say so in the commit message.
7. **Facts are not guesses.** "unknown" is a valid answer; a wrong positive
   sends someone to a server at 3 a.m.
8. **Never blame the host for a limit we imposed.** A budget, a deadline, a
   truncated read, an unparsable fragment: when the probe cannot see
   something, *that* is the fact to report — not a property of the host.
   `null` plus a note beats a confident wrong value (SPECS.md §1.3), and the
   sentence in `data` or in the message must name the limit when it is ours.
   This has already been the same bug four times, each found by re-reading a
   collector after it was merged:
   - `selinux` — `/proc/cmdline` read through a mounted image is the build
     machine's boot line, not "this host booted without SELinux".
   - `kernelmodules` — a module outside a capped `/sys/module` listing is not
     "absent from sysfs", and a fragment cut by our own budget is not a line.
   - `load` — the tail of a budget-cut `/proc/stat` is not a processor, and an
     average we could not parse is not "no pressure".
   - `cpu` — a topology read from some of the `cpuN` directories is a lower
     bound, not a count, and a permission error on `/proc/cpuinfo` is not "the
     file does not exist".
9. **Do not read or commit `session-*.md`.** They are private transcripts and
   gitignored.

## Definition of done

A collector is done when:

- [ ] it implements its section of `SPECS.md` and nothing more;
- [ ] `make check` passes;
- [ ] `go test ./internal/collect/all/` passes (conformance: no nil result, no
      panic, valid status, JSON-marshalable);
- [ ] unit tests cover the normal case **and** the degraded case (non-root,
      missing file, truncated input), through `enginetest.Run`;
- [ ] `Meta.Stub` is gone;
- [ ] every array in `data` is sorted;
- [ ] the collector never reads outside `ctx.Root` and never calls `os/exec`
      directly;
- [ ] `--list-collectors` still prints it as `ready`;
- [ ] if you changed the shape of the collector's `data`, you added a row to
      `DATA-CHANGELOG.md` under the version that first ships it — consumers gate
      capabilities on `probe.version`, which is the release tag
      (`git describe --tags`), so this is the only thing that keeps that promise
      true;
- [ ] `git diff --stat` shows only your package (plus `keywords.yaml` if you
      added a tunable).

## If you need the engine changed

Do not edit `internal/engine/` or `internal/svc/` inside a collector branch: the
conflict is guaranteed, and `internal/svc/` is read by four collectors (`init`,
`systemd`, `openrc`, `supervisors`) the way the engine is read by all of them.
Instead:

1. open a small branch `engine/<topic>` from `main`, containing the change and
   its tests;
2. keep it minimal and behaviour-preserving for the other collectors;
3. rebase your collector branch on it.

If the change is not obviously safe for everyone (a new `Meta` field, a new
`Context` method, a new error code), say so explicitly in the description: those
are shared contracts, and everyone pays for them.

## Current state

| Collector | State |
|---|---|
| `init`, `distribution`, `load` | implemented, reference patterns — read them before writing a new one |
| `ansible` | implemented — the reference for a multi-signal heuristic collector |
| `apparmor` | implemented — the reference for null-plus-note degradation and gated exec fallbacks |
| `network` | implemented — the reference for an exec fallback behind a capability check, and for evidence-based partials |
| `cpu` | implemented — the reference for architecture-dependent `/proc` parsing and for committed fixture roots (`testdata/roots/<name>/`) |
| `openrc` | implemented — the reference for gating on an init fact, for a fake-exec test PATH, and for a file-based fallback that refuses to guess |
| `selinux` | implemented — the reference for a closed state vocabulary (`enforcing`/`permissive`/`disabled`/`not_booted`/`unknown`) where config and runtime never get averaged |
| `sudo` | implemented — the reference for a real grammar (rules, tags, aliases, includes) that publishes what it cannot certify instead of guessing |
| `packages` | implemented — the reference for a collector that parses five formats, owns `internal/pkgdb/`, cross-checks every parse against the manager's own tally, and is the only one allowed a dependency |
| `kernelmodules` | implemented — the reference for a two-source diff (`/proc` versus `/sys`) where the difference *is* the fact, for never blaming the host for a budget we imposed, and for a legitimate absence that is a `skipped`, not an `error`: a kernel without `CONFIG_MODULES` has no `/proc/modules`, and the sysfs rows are published with the split `null` rather than inferred from an attribute layout |
| `systemd` | implemented — the reference for a rule with exceptions (oneshot, crash loop, active trigger) where the facts that would excuse a unit are read *before* it is judged |
| `machine` | implemented — the reference for a per-source fallback ladder (DMI → `/proc`/`/sys` → exec) where every consulted artifact publishes an outcome, and for publishing a conflict between sources as the finding instead of averaging it |
| `vpn` | implemented — the reference for publishing configuration through an **allowlist** (`secrets[]` names the material an instance carries, never its bytes), for a config-level collector that still answers inside an image (states become `unknown`, not `skipped`), and for four detection ladders sharing one parser |
| `ip` | implemented — the reference for a file tier, a kernel-API tier (`net` + `AF_NETLINK`) and an exec tier in one ladder, and for publishing the tables it could see rather than half a policy engine |
| `processes` | implemented — the reference for a `/proc` walk that is bounded, unprivileged and honest about an `exe` it cannot read; publishes the cgroup that is the join key of the service graph, and `ns_pids` as the only way to name a container's init without entering its namespace |
| `accounts` | implemented — the reference for a three-file fact set where one file (`/etc/shadow`) is optional and its refusal is a `null` per row, not a verdict about the host |
| `provenance` | implemented — the reference for a negative claim: "unowned" degrades the whole result when a package database exists and could not be read (AGENTS rule 8), and for publishing configured repositories plus install history instead of inventing the one repo a version came from |
| `containers` | implemented — the reference for an inventory that owns one fact (the list left `packages`, §6.10), for reading a container's own root as a second `Root` instead of entering it, for a cgroup tier that publishes what the kernel can name, and for a socket ladder whose identity is the *resolved* path: `/var/run` and `/run` are one daemon, and a real host published twelve rows for six containers before that was fixed |
| `supervisors` | implemented — the reference for splitting the declaration from the observation (`observed` is `up`/`down`/`unknown`, never "running"), for a marker vocabulary kept in configuration rather than in code, and for attributing a host-level marker set to one instance instead of all of them |
| `vhosts` | implemented — the reference for **five grammars behind one frozen model** (`internal/vhosts/`, one package per engine, registered from `init()`), and for a collector that publishes declarations only: no exec, so it answers complete in `--root`; `enabled` is tri-state because haproxy's `-f` and traefik's flags live in ExecStart, which §6.1 refuses to read; and a traefik provider nobody can read is published as a row that forces `partial`, never as an empty list |
| `pam` | implemented — the reference for two spellings of one include (upstream's four-token `include` against Debian's two-token `@include`, with `type: null` on the second), for a `key = value` file that also accepts a bare flag (`faillock.conf`'s `silent`, published as a setting with an empty value rather than a value the file never wrote), and for publishing an include as an edge carrying its target's outcome instead of expanding the stack |
| `auditd` | implemented — the reference for a declared policy that is **not the file order** (`augenrules`: version-sorted fragments, the last bare `-D`/`-b`/`-f` hoisted first and the last `-e` last, so watches after an early `-e 2` do load), for a kernel tier whose three refusals are three facts (`EPROTONOSUPPORT` is the only evidence of absence; `ECONNREFUSED` is never "disabled"), and for the first collector whose privileged half no container can exercise (`COVERAGE.md`) |
| `ssh` | implemented — the reference for a declaration that refuses to run (`Port`/`ListenAddress` are settings; a socket is `network`'s and a service is `systemd`'s, `openrc`'s or `supervisors`'s), for publishing no default the host never set, and for detecting dropbear as a `not_parsed` row that forces `partial` rather than parsing an argv grammar or publishing an empty list |
| `etcd` | implemented — the reference for a declaration a *distribution* does not ship (Debian's `etcd-server` carries no configuration file: binaries, unit, sysusers/tmpfiles only), where the honest answer is `evidence[]` plus a note naming §6.1's refusal, and for a `partial` that distinguishes "this is the Kubernetes control plane, and that artefact has another owner" from "there is no etcd here" |
| `consul` | implemented — the reference for a documented merge order (lexical within a directory, later file wins a scalar, the command line outranks every file), for a conflict published with its winner instead of averaged, and for a bounded HCL reader whose unsupported constructs make the whole file `unparsable` rather than half-parsed |
| `nomad` | implemented — the reference for a merge that **discards a later empty value**, where "empty" is decided by the field's type, and for `ignored[]` publishing the line an operator wrote that did nothing; also for a data-directory shape that is a `Stat` and a bounded count, never an entry |
| `vault` | implemented — the reference for **one ladder, two daemons** (the file's stanza set says which one it configures, and a file carrying both is a `partial` finding rather than a guess), for a merge that is *not* lexical (`config_paths` sorted, `conflicts[]` without a winner field at all, because Vault documents no order and refuses two `storage` stanzas), for secrets published as a **form and a reference** (`literal`/`env`/`file`, from the seal stanza's own `env://`/`file://`/`string://` indirection) with the go-discover `auto_join` string published as parameter *names*, and for stating an absence instead of implying silence (no file can say whether Vault audits: `vault audit enable` persists in the store) |
| `observability` | **registered, grammars in flight** — the reference for the rule that decides what may leave a collector's `data` at all: *on this host, the path; off this host, the shape*. `outputs[].target` names a local file or socket and nothing else; a remote destination is `null` with `target_scope: offhost`, and `kind`/`protocol`/`tls`/`auth` survive as the audit-grade half. Also the reference for `inputs[].kind` refusing to conflate five ways of reading (a `beats` input has no path because the file is on another host), for `in_force` and `enabled` as two different tri-states (`null` when activation lives in `ExecStart`), for `managed_by` (a fleet-pushed configuration makes the file not the truth), and for an agent published with `evidence[]` instead of "not installed". Model, ladder and seven parser packages landed on `engine/observability-model`; each grammar is its own branch, and until one lands the engine answers `partial`/`not_implemented` naming it |

Thirty collectors are registered — the thirteen of the original scope
plus `machine` (§6.13), `vpn` (§6.15), `ip` (§6.16), `processes` (§6.17),
`accounts` (§6.20), `provenance` (§6.21), `supervisors` (§6.19), `vhosts`
(§6.22), `containers` (§6.18), `pam` (§6.23), `auditd` (§6.24), `ssh` (§6.25),
`etcd` (§6.26), `consul` (§6.27), `vault` (§6.29), `nomad` (§6.28) and
`observability` (§6.30 — implemented as a collector, its seven grammars in
flight). `etcd`, `consul` and
`vault` were registered before their collectors landed: the platform wrote the
ladder in `keywords.yaml`, the envelope key, the `DATA-CHANGELOG.md` rows and
their sections, so each implementation proceeded on its own branch without
touching a shared file. `vault` is the one that needed a shared package changed
first — `internal/hclconf` gained labelled blocks, which no Consul file uses —
and that is recorded in its commit.
`make stubs` prints whichever collector is still a stub in the tree you are on.
`Meta.Stub` stays in the contract for exactly this: it must answer
`not_implemented`, never `ok` with an empty list.
New collector work still follows the one-agent-one-package rule above.
