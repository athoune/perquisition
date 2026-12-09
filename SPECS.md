# SPECS — perquisition

Status: draft v0.30 (2026-12-08) — v1 scope is decided and **twenty-nine**
collectors are implemented (`init`, `distribution`, `load`, `ansible`,
`apparmor`, `network`, `cpu`, `openrc`, `selinux`, `sudo`, `packages`,
`kernelmodules`, `systemd`, `machine`, `vpn`, `ip`, `processes`, `containers`,
`accounts`, `provenance`, `supervisors`, `vhosts`, `pam`, `auditd`, `ssh`,
`etcd`, `consul`, `vault`, `nomad`): engine and contracts are feature-complete,
and §6.28 and §6.29 are implemented by `collect/nomad` and `collect/vault`.
The write-and-socket contract of §11 is a gate in CI (`make write-contract`),
and so is the golden suite (`make golden STRICT=1`) — on amd64 in CI, with the
arm64 baselines checked from an arm64 host (§11 says why). What
is missing before a release is **live coverage, not code**: the fixtures pin
what a filesystem and a container image can show, and §11.1 keeps, as a ledger,
the hosts and images that would exercise what they cannot.
Changes in v0.30: §6.29 is exercised against a real Vault — Vault 2.2.2 in the
official `hashicorp/vault` container, live and through `--root`, as the image's own
user and as root — and the run corrected a claim rather than adding a field. The
offline sentence said "an image answers it completely, including a data directory
captured with the image"; the image declares `/vault/file` and `/vault/logs` as
VOLUMEs, `docker export` drops a volume's contents, and the honest condition is a
*capture that carries the volume*, **read by the same uid**: with `docker cp` and
root the two runs are byte-identical; from a `docker export` the store is
`present: true` with every size `null`, and a capture re-owned to root read as the
daemon's user publishes exactly the refusals a foreign uid gets live.
The non-root sentence said the full answer "needs root"; what it needs is a uid
that can read, and the image's own user has it (`0644` config, `0755` store), so
§6.29 now says which packaging gives which. §11.1 carries the row, the behaviour
table, and the one shape the run kept out of the payload on purpose
(`raft/snapshots/` exists right after `operator init`, so it is not evidence a
snapshot was taken). The agent half is exercised on a declaration written by hand
— the image ships none — and the ladder's one undocumented convention
(`/etc/vault-agent.d`) is now labelled as a convention in `keywords.yaml` instead
of implying a package.
Changes in v0.29: §6.28 is exercised against a real host — Nomad 2.1.1 from
HashiCorp's package, in the amd64 guest — and the run corrected two field
shapes rather than adding features: `data_dir.keystore` is
`<server data dir>/keystore` (the daemon joins "keystore" to *its* data
directory; `<data_dir>/keystore` is a path a live host does not create), and
`data_dir.alloc.entries` is `null` when the directory exists and refuses its
listing, because `present: false` for a 0711 allocation directory blamed the
host for our own read (rule 8). §11.1 carries the row, including the trap the
run confirmed against the daemon itself: a later `server { enabled = false }`
is discarded, and `ignored[]` is what says so.
Changes in v0.28: §12 gains the one candidate §6.28 leaves open — Nomad's job
inventory, which is a cluster fact (the local agent's `/v1/jobs`) and not a
file, so the section's missing `jobs[]` is a decision on record rather than an
omission a reader has to guess.
Changes in v0.27: §6.28 lands its collector, `collect/nomad`, and the status
paragraph names it. One correction comes with the code: the merge paragraph's
pointer example was `vault.enabled`, but `vault` is published one row **per
declaration**, so that field's merge is never visible in the data — `log_json`
(a plain bool) against `disable_update_check` (a pointer) is the same asymmetry
with two keys the collector actually merges. `ignored[]`, the type table and the
rest of the section are unchanged.
Changes in v0.26: §6.29 (`vault`) adds the secrets server and its agents. One
collector, two daemons: the server stanza set (`storage`, `seal`, `listener`) and
the agent's (`auto_auth`, `cache`, `template`) do not overlap, so the file says
which daemon it configures and a file that carries both is a finding rather than
a guess. Three decisions are written down because each is a place the shape had
to change to stay true: Vault documents **no order** for `-config=<dir>` and
refuses two `storage` stanzas, so `config_paths` is sorted — no third exemption to
AGENTS rule 5 — and `conflicts[]` has no winner field at all; the `seal` grammar's
`env://`, `file://` and `string://` indirection is published as a *form and a
reference*, which is the only reason "the unseal PIN is in this file" and "the
seal key is written in clear in the configuration" are two different facts; and
an agent's sink is a file that holds a live token, so `sinks[]` publishes where it
lands while `template.contents` and `exec.command`'s argv are never published at
all. The audit-device gap is stated rather than implied: `vault audit enable`
persists in the store, so no file can say whether this server audits anything.
The reader needed no change of its own: #73 landed labelled blocks for Nomad's
`plugin "docker"` and Vault's `storage "raft" {}` is the same construct. What
this branch does correct is the package comment, which claimed that all three
agents load a directory in lexical order — true for Consul, false for Vault.
Changes in v0.25: §6.28 (`nomad`) adds the orchestrator a host declares, and it is
deliberately not §6.27 in another font. Three differences are written into the
section because they are the ones a reader would otherwise have to re-derive:
Nomad's jobs are cluster state and not files, so there is no `jobs[]` and the
section says why; Nomad's merge **discards a later empty value**, and "empty" is
decided by the field's type — a plain bool's empty is `false`, a pointer's is
never — which is why the collector carries the type of every key it models and why
`ignored[]` exists, publishing the line an operator wrote that did nothing; and
the ladder is one directory (`-config` is argv, §6.1), which makes
`conflicts[].winner_path` a string where §6.27's is nullable. The shared grammar
gained labelled blocks (`plugin "docker" { … }`), because Nomad and Vault write
them and refusing a construct the daemon decodes is our limit (rule 8) — stated in
§6.27, where the reader is now a package of its own rather than Consul's private
file.
Changes in v0.24: §6.26 (`etcd`) and §6.27 (`consul`) add the two coordinators a
host declares. Both publish declarations, never runtime facts: the bbolt and raft
stores are out by §6.22's own precedent, `ExecStart` is out by §6.1's, and the
API is out by §1.2's. Three decisions are written into the sections because they
are the ones a reader would otherwise have to re-derive: the Debian `etcd-server`
package ships **no** configuration file, so `evidence[]` plus a note is the
honest answer there; the Kubernetes static pod belongs to the `cluster` candidate
of §12 and is detected, never parsed; and Consul's documented merge order (lexical
within a directory, later file wins a scalar, the command line outranks every
file) is what makes `config_paths` the second list in this spec exempted from
sorting and `conflicts[]` a finding with a winner rather than an average. A
bounded HCL reader carries the subset it supports and the refusals it makes.
Changes in v0.23: §11.1 records the 2026-12-06 17:51 run — the reference host, as
root, with `pam` and `ssh` linked — and gives the two sections the rows they
were owed: the two include arities on one host, the ladder that resolves an
include from `usr/lib/pam.d` to a target in `etc/pam.d`, the `.pub`-only
host-key read, the keywords a closed arity table leaves `unmodelled`, and the
forms no host has reached yet (a bare `faillock.conf` flag, a proven `shadowed`
line, a `Match`, dropbear). Two corrections came with the rows: §6.25 named the
collectors that own "enabled or up" without §6.1, the one that publishes a
unit's own state, and the ledger said four runs where it now holds five.
Changes in v0.22: §6.19 publishes the s6-rc **oneshot**, in `declared[].oneshot`.
The ladder keyed on `run` and called it a longrun; an exported
`lscr.io/linuxserver/baseimage-alpine:3.20` showed that v3 images keeping a v2
layout carry `run` on their oneshots too, so seven healthy `init-*`
declarations were published as services that should be running and had no
process. The flag is `true` on oneshots and omitted elsewhere, `expected` keeps
its meaning (the manager starts it at boot) and `oneshot` adds the part that
was missing (then it exits). Bundles stay unpublished, for the reason already
written down: what a bundle starts is membership, not a service.
Changes in v0.21: §6.25 (`ssh`) is implemented — the section specified in
v0.19 lands, and the code forced two corrections the section now carries:
`host_keys[].named_by` gains a third value, `not_loaded`, because a `HostKey`
directive is authoritative over the conventional path — sshd loads only what
the directives name, so a key sitting in `/etc/ssh` uninvited is dead weight the
operator should see, and `default_path` would claim the daemon comes to load it —
and the budget list gains a Match cap of 256, which the settings cap cannot
imply: a `Match` line adds a row to `matches[]` without one in `settings[]`. The
status paragraph, the list and §7 count it because the binary now links it. The
golden baselines follow separately, as they did for `pam` and `auditd` (§11).
Changes in v0.20: §6.24 (`auditd`) is implemented — the section specified in
v0.18 lands, and the code forced four corrections the section now carries: the
`kernel` and `declared` blocks are always present (an outcome of `denied` is a
row, and a null block would erase it), `config.outcome` loses its `unparsable`
value (parsing is line-granular and lives in `unparsed[]`), a rule row carries
`keys[]` because auditctl allows more than one key, and every published array
is `[]`, never `null`, on a refused tree. The status paragraph, the list and §7
count it because the binary now links it. The golden baselines follow
separately, as they did for `pam` (§11): a new collector key changes every
baseline, and a baseline is only the host's that generated it.
Changes in v0.19: §6.25 (`ssh`) is specified and **not yet implemented**, and
§6.20 (`accounts`) gains a field it does not publish yet. The two halves are one
decision: §6.25 publishes the SSH policy this host *declares* — `Include` expanded
in place, first-obtained resolution, `Match` shadowing decided only where the file
can decide it, host-key permissions — and detects dropbear without parsing it,
while the credential half (`authorized_keys`) is §6.20's, because the account is
the row and the key is its credential. A second owner for "which key logs in as
this user" would be the five-status split §6.22 spent a section undoing. Neither
section's §7 row moves until its collector does, and the status line keeps
`twenty-three`: two sections landed, no collector key yet. The SSH section is
numbered §6.25 because §6.24 is auditd's: the two were written in parallel, and a
number is cheaper to take after one than to renumber under it.
Changes in v0.18: §6.24 (`auditd`) is specified and **not yet implemented**. It is
a new section rather than a §12 promotion, and like §6.23 it lands before the
collector so the contract is reviewed on its own. It publishes the *policy* —
the declared rules, the daemon configuration, and the kernel's own answer — and
states seven things it refuses to claim (that the daemon runs, that a rule was
loaded, that `-e 2` is in force, that a watch is effective, that a record is
kept, that a plugin forwards, that two rule counts compare). Two implementation
orders are fixed here because they are where a naive version is wrong: the
`augenrules` hoist that decides what the declared policy even is, and the three
distinct refusals of the audit netlink. The collector is the first whose
privileged half no container can exercise; §6.24 says so, and §11.1 will owe the
host rather than the fixture.
Changes in v0.17: §6.23 (`pam`) is implemented — the section specified in v0.16
lands unchanged, plus one sentence the code forced: a bare word in
`faillock.conf` is a flag, not a parse error (`faillock.conf(5)`'s own example
writes `silent` that way). The status paragraph, the list and §7 count it
because the binary now links it. The golden baselines and the offline reference
fixture follow separately: a new collector key changes every baseline, and a
baseline is only the host's that generated it (§11).
Changes in v0.16: §6.23 (`pam`) is specified and **not yet implemented**. It is
a new section rather than a §12 promotion — the candidate list never named PAM —
and it lands before the collector deliberately: the contract is reviewed without
the code next to it, which is the order §6.21 could not have and §6.18 paid for.
The section publishes the login *declaration* only, and says in six lines what it
refuses to claim (that a service uses PAM, that the stack is the effective one,
that a module is installed, that an account may log in, that a `pam.conf` has an
effect, that an authentication happened). What it leaves out — effective-stack
expansion, module presence, and the runtime of an authentication — is written
down in §12 instead of being implied by an empty result.
Changes in v0.15: §11.1 takes the 2026-12-04 **non-root** run of the same host —
the one the v0.14 ledger named as the cheapest audit left. Six rows flip from
fixture-only to observed, and the last consequence becomes the measured fact it
was guessing at: 11 of 22 collectors are `partial` without root, for three
different reasons and under two error codes, so `status` alone cannot say
whether a privileged field was refused or our own scan missed something. The
provenance surface collapses to the probe itself in that mode, which is why the
corrected root reading stays owed and is not claimed from it.
Changes in v0.14: §11.1 becomes the ledger it claimed to be. It was scoped to
`supervisors` and one host; it now records what the 2026-12-01 live audit of that
same host actually exercised across `systemd`, `containers`, `supervisors`,
`accounts`, `provenance`, `vhosts`, `ip`, `network`, `packages`, `load`,
`machine` and `kernelmodules` — and, in the same tables, the behaviours no host
has reached yet: supervisord/s6/runit/dinit, four of the five vhost grammars, a
non-root run, an rpm host, bare metal. The provenance row is the 0.8.0 reading,
which measured both defects #25 and #26 fixed; the corrected reading is named as
owed rather than presented as taken.
Changes in v0.13: the header and four sections stopped claiming things the code
had already settled. `containers` (§6.18) shipped, so the status line lists it
and no longer describes it as unwritten; §10 no longer promises a private temp
directory §1.2 forbids; §8 counts the dependency closure `vendor/modules.txt`
actually carries, names the baseline of every size it quotes, and states the
os-release argument once instead of twice; §6.1 names the two unit-file states
the collector had been treating as enabled while the rule named only two of the
four; §11 says out loud that the golden gate runs on amd64 in CI and on arm64
from this project's own host.
Changes in v0.12: `supervisors` (§6.19) and `vhosts` (§6.22) are implemented,
from two branches written in parallel and merged here — each side's own changes
are recorded below, under the version it was written against.
Changes in v0.11 (from v0.10): `vhosts` (§6.22) is implemented — the model, the collector
and the five grammars (nginx, apache, haproxy, caddy, traefik). The section
itself is unchanged: what the five ports produced is the shape it specified,
and the two corrections they forced are recorded where they belong (the one
path spelling, §6.22; a provider nobody can read forcing `partial`, §6.22 and
§13).
Changes from v0.9.4: `supervisors` (§6.19) is implemented — the declaration
half was already in `internal/svc` (`Supervisord`, `S6`, `Runit`, `Dinit`,
`Cron`), so this version adds the other half: the runtime markers, the tmux and
screen enumeration, the rows for a manager that runs without a config we can
read, and the three-valued `observed`. Five decisions the section had left
implicit are now written down because the code needed an answer: the marker
vocabulary gains `rundir` (a directory is presence evidence too, and calling it
a "pidfile" would have been a lie Phase 2 could not undo), `down` is only
publishable when *every* configured marker answered absent, host-level markers
of a kind with several instances are attributed to one row instead of to all of
them, a refusal is `permission_denied` wherever it lands — declaration or
marker, because "may I look" is one question — while `incomplete_data` is kept
for a declaration that parsed badly, and a list our own budget cut is
`budget_exceeded` rather than an `ok` with a note. The
s6-overlay limitation the table had hidden — a `run` script is a longrun, and a
oneshot (`up`) or a bundle is not that shape — is stated instead of implied.
Changes from v0.9.2: `provenance` (§6.21) is implemented — the section and the
collector landed together, which is the order this project prefers and the one
this branch could not have.
Changes from v0.9.1: `accounts` (§6.20) is implemented. The section was
written with the posture half (v0.9) and needed no change: three file reads,
and `sources[]` names every path that refused.
Changes from v0.9: `processes` (§6.17) is implemented. The section is
unchanged — same fields, same fixtures — so this is a status line, not a
redesign: the collector now does what the draft already said it would.
Changes from v0.8: the **posture** half of `containers`, and the accounts that
make one of its verdicts computable. §6.18 gains four blocks read from the same
`GET /containers/{id}/json` response the collector already parses — `user`
(the declared user and the uid/gid it resolves to), `mounts[]` (what the
container can reach of the host), `namespaces` (which host namespaces it
shares), `security` (`privileged`, capabilities, devices, seccomp/AppArmor) —
plus a `daemon` block on `runtimes[]` read from `GET /info`, the only source
that answers `userns`/`rootless` when the daemon's flags come from the unit's
`ExecStart` and there is no `daemon.json` to read. The fields were chosen
because five verdicts the local phase has to reach were otherwise
uncomputable: *does this container run as the host's root*, *has it mounted a
host path it must not have*, *does it share the host's namespaces*, *is it
privileged*, *may the account its uid lands on log in*. The envelope could say
"containers exist" and nothing about what they are allowed to do. §6.20
(`accounts`) is new for the same reason seen from the host side: nothing has
ever read `/etc/passwd` or `/etc/group`, so *which uid a container's user is
on this host*, *whether that account may log in*, and *who is in the `docker`
group* (root-equivalence by membership) are all `not_evaluable` today. §6.18 is
still unshipped, so its new fields ride the collector's own first changelog row
instead of earning one; `accounts` earns a row at the version that first ships
it. `schema_version` still does not move: `results` is open in the schema
(`additionalProperties` → `result`), so a new collector key and new `data`
blocks are `probe.version` facts, not structural ones.
Changes from v0.7: three collectors and one ownership move, all for the same
question — the **supervised service graph**. `processes` (§6.17) publishes the
process table with its cgroup: that is the join key, and without it the other
three sections below cannot be assembled into anything. `containers` (§6.18)
becomes a collector of its own instead of a by-product of `packages` (§6.10):
the inventory gains the fields the daemon was already sending and the identity
of the container's own init, and `packages` stops publishing a container list
it never owned. `supervisors` (§6.19) publishes the *declaration* side —
supervisord programs, s6/runit services, screen sessions, tmux servers,
`@reboot` cron — and leaves observed state to the process table rather than
guessing it from a pidfile. `systemd` (§6.1) publishes `MainPID`,
`ControlGroup` (two property names in a call it already makes) and the
`.socket`/`.timer`/`.path` units it was reading without publishing: without
them `ssh.service` is `disabled` and `active` on the same line, and nothing
explains it. `network` (§6.9) publishes the owning process's cgroup, because
`docker-proxy` holds nine listening sockets on the reference host and "the
process that listens" is not the service. §3.1 states the join once, so that
four collectors do not each invent a tree. `schema_version` does **not** move:
the envelope's structure is unchanged and its `data` payload is deliberately
outside the schema. What moves is `probe.version` (0.4.0 for the first batch) —
pre-1.0, so a removal rides the minor — with seven `DATA-CHANGELOG.md` rows,
each naming the version its change first ships in: four collectors
(§6.17–§6.20), one removal (`packages.containers[]`), two enriched shapes
(§6.1, §6.9).
Changes from v0.6: collector `ip` (§6.16) — the host's addresses and routing
table, i.e. what `ip address list` and `ip route list` show, on a target whose
toolset is unknown ahead of time. The section also writes down the one gap the
spec cannot paper over: no file maps an IPv4 address to an interface, so the
collector gains a kernel-API tier (`net` + `AF_NETLINK`, standard library,
Linux only) between the files and the exec fallback — and §1.2's no-network
sentence is amended in the open rather than broken quietly.
Changes from v0.5: collector `vpn` (§6.15) — which VPN technologies are
configured on a host and which are up, with their exposure and authentication
mode. Four products (WireGuard, OpenVPN, IPsec, Tailscale), no exec in the
first cut, an allowlisted publication of configuration directives so that no
private key can leak into an archived audit, and CNI plugins excluded by an
explicit trust-boundary argument rather than by omission (§12 keeps a
`cluster` candidate so the facts are not thrown away). Implemented and tested
the same day: four ladders and one shared parser for 136 KiB of `linux/amd64`
binary, and a first live pass on an arm64 host where the only finding was a
`partial`/`permission_denied` — a tailnet node whose enrolment could not be
read without root, reported as unknown rather than as "not enrolled".
Changes from v0.4: collector `machine` (§6.13) — bare-metal vs VM, hypervisor
and platform, with a per-source fallback ladder in which every source that
could not answer publishes an explicit outcome; no CPUID assembly stub in the
first cut (documented as a candidate), and hoster/ASN identification
deliberately deferred (§12, §13).
Changes from v0.3: the envelope is decided (structured `error`, `notes[]`,
`audit.id`/`machine_id`/`boot_id`/`requested[]`, `cap_eff`), the os-release
parser is in-tree rather than a module, and the parallel-work contract is
written down in `AGENTS.md`.
Earlier: syft removed, collector `sbom` → `packages`, `initrd` deferred to v2
(design kept in §12), `--collect-raw-pkgdb` added, read-only contract strict
(no temp dir), riscv64 demoted to a cited candidate target.

`perquisition` audits a legacy server ("kitten", not "cattle") over SSH: a single
static Go binary is pushed to the target, executed, and prints one JSON audit to
STDOUT. No agent, no installation, no prerequisites on the target.

Phase 1 (this spec): collection only — **facts, not standards**. Phase 2 (out of
scope): local analysis (Python, SQLite + SQL, per `TODO.md`), which is where
SBOM documents (SPDX/CycloneDX via syft) are produced and fed to Grype. Phase 3
(out of scope): MCP server.

## 1. Design principles

1. **Files first, exec last resort.** Prefer reading `/proc`, `/sys`, `/etc`
   directly. Executed commands are a fallback, used only after capability
   detection (`exec.LookPath`) and always with a timeout. The target's command
   set is unknown by construction. One kernel-API tier exists, and only because
   files cannot answer the question at all: `AF_NETLINK` through the standard
   library's `net` package (§6.16), which is not a command, needs no privilege
   and outranks exec for the facts it alone can attribute.
2. **Strict read-only contract.** The probe writes nothing on the target — not
   `/tmp`, not logs, not state. The only write is the operator's `scp` of the
   binary itself. No scratch directory: every collector reads existing files,
   and the package scanners parse in place (go-rpmdb opens the rpmdb read-only —
   no lock file, no scratch copy). If a future collector genuinely needs scratch
   space, the contract is amended deliberately, in the open — never by accident.
   **Asserted by test, not promised**: an integration run under `strace` must
   show zero write-capable syscalls on the host filesystem — and, same rule as
   §4's argv-only exec, zero shells executed (§11 carries the gate and its
   exact trace set).
   No outbound network connection (the Docker unix socket is local IPC, not
   network). An `AF_NETLINK` socket to the running kernel (§6.16) is local IPC
   of the same kind: no packet leaves the machine. The CI gate traces
   `socket()` and allows only `AF_UNIX` and `AF_NETLINK` (§11) — a `DialContext`
   check alone cannot see a netlink socket, and a guarantee that holds because
   nothing was measured is the `VmHWM` defect §11 records.
3. **Partial results are first-class.** Every collector reports its own status;
   one failure never aborts the audit. "Silently incomplete" is the worst
   failure mode for an audit tool.
4. **Bounded work.** Every walk, grep, exec and parse has an explicit budget
   (file count, depth, size, duration) and the process has a memory ceiling
   (§4). No unbounded full-disk scan and no unbounded buffer: memory
   exhaustion is the one failure that produces no JSON at all.
5. **Non-root is a design constraint**, not an afterthought: see §7 coverage
   matrix. Each collector declares its privilege requirement and degrades
   explicitly (`skipped` with a reason) instead of pretending.
6. **Deterministic output.** Same machine, same input → same JSON (arrays
   sorted, `LC_ALL=C` for exec, UTC timestamps). Enables golden-file tests.

## 2. Architecture

```
perquisition/
  cmd/perquisition/main.go       # flags, exit codes, STDOUT discipline
  internal/engine/               # collector contract, envelope, registry, runner, scheduler
  internal/fsx/                  # audited root: chroot-style symlinks, bounded walks
  internal/execx/                # exec helper: explicit PATH, allowed exit codes, no shell
  internal/buildinfo/            # build identity (version, commit, date), injected by ldflags
  internal/config/keywords.yaml  # tunable patterns, go:embed'd and hashed
  internal/facts/                # cross-collector facts (init detection)
  internal/collect/<name>/       # one package per collector
  internal/collect/all/          # the single list of collectors (blank imports)
  internal/pkgdb/                # package-DB parsers: dpkg, apk, pacman, rpm, ... (§6.10)
  internal/dockerapi/            # the one Docker HTTP client over its unix socket (§6.10, §6.18)
  internal/hclconf/              # bounded HCL reader shared by consul, nomad, vault (§6.27)
  internal/svc/                  # init + declared services for a root: "/" or a container's (§6.18)
  internal/vhosts/               # vhosts model + one parser package per engine (§6.22)
  SPECS.md
  THIRD_PARTY_NOTICES            # go-rpmdb (MIT), yaml (MIT)

A collector registers itself from its own `init()`; `internal/collect/all` only
blank-imports the packages. That is deliberate: with one package per collector
and a single list written once, two collectors can be developed on two branches
without touching a shared file — the property the skeleton exists to provide
(see `AGENTS.md`).

`internal/vhosts/` applies the same rule one level down (§6.22). The model —
`servers[]`, `virtual_hosts[]`, `providers[]`, the `Parser` interface — is one
package, written and frozen before any parser; each engine is a package of its
own, registers itself from its `init()`, and carries its own fixtures. Five
engines then land as five branches that share no file, which is the only reason
one collector can own five grammars without one branch rewriting the other
four.
```

- **Build-time modules** (per `TODO.md`): collectors can be excluded with build
  tags. With syft gone, the only remaining candidate is the rpm backend of
  §6.10 (`-tags norpm` drops go-rpmdb and its sqlite closure: 3.8 MB off the
  stripped binary, measured): useful for a dpkg/apk-only deployment. Pattern: the collector imports its backend
  from a tagged file. Measure before shipping the tag — one tag nobody uses is
  worse than none.
- **Constants in YAML** (per `TODO.md`): keyword lists (Ansible markers,
  sudo patterns, excluded walk dirs) live in
  `internal/config/keywords.yaml`, embedded with `go:embed`, so an auditor
  tunes detection without touching Go code. The embedded blob's SHA-256 is
  reported as `probe.config_sha256` (§3): editing the YAML otherwise changes
  audit results silently at a constant binary version, which breaks both
  determinism (§1.6) and the ability to reproduce a past audit.
  YAML is now a *chosen* dependency rather than a free ride (§8): JSON would
  cost zero dependencies but cannot carry comments, and a keyword file nobody
  can annotate ages badly.
- **Filesystem root indirection**: collectors never touch absolute paths
  directly; they read through an injected root (§4), which is what makes
  `--root` and the unit tests possible.
- Code and comments in English (project is public).

## 3. Output contract

Single JSON object on STDOUT. Human diagnostics only on STDERR, and the
progress stream is on by default: one line for `audit starting`, one per wave,
one per collector start and one per finish, plus the exclusive sampler's
measurement window. The default is deliberate — an audit that says nothing for
a minute is indistinguishable from a hung one, and `--sample 1m` really does
hold the whole run for a minute on purpose. `--verbose` adds the per-command
trace: `exec start` is written *before* the call (so a `journalctl` that
blocks says so while it blocks), and `exec done` carries the exit code
resolved ahead of the line. Nothing else on STDOUT, ever.

Exit codes: `0` = audit emitted (possibly partial), `1` = fatal (no JSON),
`2` = usage error.

```jsonc
{
  "schema_version": "1.0.0",          // semver of THIS envelope
  "probe":   { "name": "perquisition", "version": "0.1.0", "commit": "…", "built_at": "…",
               "config_sha256": "…" },
  "audit":   {
    "id": "5b0c…",                    // random UUID per run: identifies the audit, not the host
    "mode": "live | offline",         // offline = --root
    "started_at": "…Z", "finished_at": "…Z", "duration_ms": 4210,
    "hostname": "…", "machine_id": "…", "boot_id": "…",   // null when unavailable
    "kernel": "…", "arch": "amd64",
    "container": false, "init_system": "systemd",
    "privileges": { "uid": 0, "euid": 0, "gid": 0, "egid": 0, "groups": [0],
                    "is_root": true, "cap_eff": "000001ffffffffff",
                    "cap_eff_names": ["CAP_CHOWN", "…"] },
    "sample_window_ms": 60000,        // 0 if --sample 0
    "peak_rss_bytes": 24117248,       // VmHWM; null where /proc has no answer
    "root": null,                     // the audited directory in offline mode
    "requested": ["…"], "implicit": ["init"], "excluded": ["…"]
  },
  "results": {
    "<collector>": {
      "status": "ok | partial | error | skipped",
      "error": { "code": "…", "message": "…", "detail": { } },   // null when ok
      "notes": [ { "message": "…", "path": "…" } ],
      "duration_ms": 12,
      "data": { }
    }
  }
}
```

- `schema_version` bumps: major = breaking field change, minor = additive.
- `error` is **structured** (§13): a free-text string is not something Phase 2
  can branch on. The `code` comes from a closed list (`internal/engine/status.go`):
  `not_implemented`, `offline_mode`, `permission_denied`, `not_found`,
  `timeout`, `exec_failed`, `parse_error`, `unsupported`, `no_data`,
  `incomplete_data`, `budget_exceeded`, `internal_error`, `invalid_input`.
  Adding one is a schema decision, not an implementation detail.
- `notes[]` exists because "field `null` + note" needed somewhere to put the
  note. Notes are human context; they carry no code.
- `requested` / `implicit` / `excluded` make the selection auditable. `init` is
  a prerequisite: it runs even under `--only`, and lands in `implicit` so a
  collector missing from `results` is never confused with one never asked for.
- `data` is `null` when a collector produced nothing (`skipped`, `error`). It is
  never `{}`: an empty object reads as a successful empty answer.
- **A list is `[]`, never a nil slice.** Empty is `[]`; a field documented as
  optional may be omitted. An accidental `null` is always a bug: it is what Go
  does to a nil slice, and a consumer that has to special-case a missing list is
  a consumer that will forget to. An empty list says "there is none".
  **The one deliberate exception is `null` for "we could not look"**, and it is
  legitimate only where the section documents it and the result carries a note
  and a degraded status (§1.3) — `sessions: null` for tmux (§6.19),
  `entries: null` on a refused allocation directory (§6.28). It is never how a
  list with nothing in it is written: that is `[]`. The envelope schema does not
  see inside `data`, so this is a contract between each collector and Phase 2:
  review enforces it, and the golden gate catches a regression only where a
  baseline exercises the case. An empty surface escapes both — which is how
  `coverage.managers` shipped `null` for an audit with nothing to attribute
  until 0.9.1, in the very collector whose comment stated the rule
  (`DATA-CHANGELOG`).
- Volatile fields (timestamps, `audit.id`, durations, PID lists) are excluded
  from golden tests; everything else must be byte-identical between two runs on
  the same input.
- Sensitive output warning: the audit contains hostnames, users, ports,
  package versions — treat the file as confidential.

CLI (kept minimal): `--version`, `--list-collectors`, `--only a,b`,
`--skip x`, `--timeout DUR`, `--sample DUR`, `--root DIR`,
`--packages=on|off` (sugar for `--skip packages`),
`--collect-raw-pkgdb` (opt-in, §6.10), `--collect-argv` (opt-in, §6.17),
`--pretty`, `--verbose`.

Defaults: per-collector timeout 15 s, `--sample 1m`, `--packages=on`,
`--root` unset (= live mode, the host itself), no global timeout (`--timeout`
optional watchdog).

### 3.1 The supervised service graph

The local phase has one question it cannot answer from four parallel lists:
*what runs on this host, supervised by what, and what runs the supervisor?*
That is a tree, and the probe publishes the **edges**, never the tree —
assembling a tree means resolving a join, resolving a join means arbitrating
between two sources that may disagree, and arbitrating is a judgment (§1:
facts, not standards).

The contract, in five lines:

1. any process a collector names carries its `cgroup` (`processes` §6.17, and
   the socket owner in `network` §6.9);
2. a systemd unit carries `control_group` and `main_pid` (§6.1);
3. a container carries `pid`, `cgroup` and a readable root (§6.18);
4. a supervisor carries its *declaration* — the names it says it runs — and the
   file-level markers that say it exists (§6.19);
5. no collector publishes a parent, a child, or a `supervisor` field.

The join then needs no heuristic: *process → `cgroup`* matches *unit →
`control_group`* and *container → `cgroup`*; *container `pid` →
`/proc/<pid>/root`* is the interior's root; inside that root the same detection
code says which supervisor declares what. `ns_pids` (§6.17) is what makes a
container's init identifiable without entering its namespace:
`/proc/<pid>/status` reports `NSpid: 4812 1`.

Three rules follow, and they are why this is a contract rather than advice:

- **`cgroup` is never optional.** A collector that publishes a `pid` and not
  its cgroup leaves the local phase unable to place that process, and the
  fallback it will reach for — matching names — is the heuristic this contract
  exists to replace. `null` with a named reason is acceptable; silence is not.
- **cgroup v1 hosts get both spellings.** A 2016-vintage server is this tool's
  audience. `cgroup` is the unified path (or `null` when the host has none) and
  `cgroup_v1` is the `name=systemd` line; `cgroup_version` says which kind of
  host it is. A v1 host that published only the v2 field would publish `null`
  for every process and produce a perfectly flat, perfectly wrong inventory.
- **PIDs are published, and golden tests renumber them.** A process table
  without its identifiers cannot be joined to anything. `AGENTS.md` rule 5
  ("never print durations, PIDs or absolute host paths that vary per run inside
  `data`") was written for values that vary between two runs of the same input;
  a PID paired with `start_ticks` and `audit.boot_id` does not, and that pairing
  *is* the compensating fact. The rule is amended here rather than bent quietly
  (§13); its intent is preserved and its exception is now stated. The
  golden-test harness applies a stable renumbering, in one place, so no
  collector invents its own normalisation.

## 4. Collection engine

`internal/engine` provides:

- **Exec helper**: `exec.CommandContext` + timeout; before running, verify the
  binary exists (`exec.LookPath` against an explicit PATH:
  `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`); force
  `LC_ALL=C LANG=C`; never invoke a shell (`sh -c`) — argv only; capture
  stdout/stderr separately; non-zero exit → collector `partial`, not `error`,
  unless no data at all was obtained.
- **Budgets**: shared helpers for bounded directory walks (max depth, max
  files, skip-list) and bounded file content scans (max file size, max matches).
- **Filesystem root indirection** (`--root DIR`, v1): every collector reads
  through an injected root, never through absolute paths. Live mode opens `/`
  with `os.OpenRoot` (Go ≥ 1.25, `Root.FS()`) so the same code path also guards
  against symlink escapes when the tree is untrusted; unit tests inject
  `testdata/roots/<case>/`; `--root` points at a mounted disk image or a
  container `MergedDir` for an offline audit.
  This is an **offline, config-level** audit and must say so rather than
  degrade silently: an image tree carries no `/proc` and no `/sys`, so every
  runtime collector (systemd runtime state, network, load, kernelmodules,
  selinux runtime, apparmor runtime, docker socket, `machine`'s `/sys` and
  `/proc` reads) reports `skipped` with
  `error: "offline mode: runtime data unavailable"`, exec-based fallbacks are
  disabled (no foreign binary is ever executed against a mounted image), and
  config-level collectors (distribution, packages, sudo, ansible, systemd
  unit-file state, vhosts) run unchanged.
  One escape hatch exists, and it is named rather than implicit:
  `Root.OSPath` returns the host path of an audited path for the one kind of
  reader that cannot go through the root at all — a third-party parser that
  opens the file itself (`go-rpmdb`, §6.10). The path comes from the same
  resolver every other read uses, so it is symlink-free *inside* the root and
  has the same chroot semantics: an absolute symlink in a mounted image points
  at its in-root target, never at the operator's disk. The caller keeps the
  obligations that are its own: refusing characters that change how its parser
  opens the file, and accepting the path-to-descriptor window (§6.10, §13).
- **Memory budget**: peak RSS ceiling at 200 MB, enforced with
  `debug.SetMemoryLimit` so the Go GC trades CPU for heap instead of letting the
  OOM killer take the process — a killed probe emits no JSON, which would
  violate principle 3. With syft gone the expected peak is in the tens of MB
  (text package DBs, bounded walks); the ceiling is cheap insurance and the
  guard against any pathological allocation. The probe reports
  `audit.peak_rss_bytes` (VmHWM from `/proc/self/status`) so the cost is
  measured, and re-checked at each release. Verified in CI by a full audit in a
  container with `--memory=256m` (§11).
- **Parallelism**: light collectors run concurrently (semaphore ≈ GOMAXPROCS);
  `packages` (Priority 90) runs last, with its own budget. JSON map keys are
  sorted by `encoding/json` → deterministic order.

## 5. Init detection (collector `init`)

Shared by everything below; runs first.

- PID 1: read `/proc/1/comm` (+ `/proc/1/exe` symlink when readable).
- Artifacts: systemd (`/run/systemd/system`), OpenRC (`/etc/runlevels`,
  `/sbin/rc-status`), sysvinit (`/etc/inittab` + `/etc/rc*.d`), container hints
  (`/.dockerenv`, `/proc/1/cgroup`).
- Output: `{ "pid1": "…", "init_system": "systemd|openrc|sysvinit|busybox|unknown",
  "is_container": true|false }`.
- Collectors whose init system is absent report `skipped` with
  `error: "init system not detected"` — they never invent data.
- **PID 1 only.** The init system *inside* a container is
  `containers[].interior.init_system` (§6.18), detected by the same code
  against `/proc/<pid>/root`; `audit.init_system` stays the host's answer and
  the two are never averaged. A cascaded host has as many init systems as it
  has containers plus one, and this collector owns exactly the one.

## 6. Collectors (v1)

### 6.1 systemd (`systemd`)

**Goal** (per user): find services that *should* be running but are not, and
know the *cause*.

Sources, in order:

1. `systemctl list-units --type=service --all --no-legend --no-pager --plain`
2. `systemctl list-unit-files --type=service --no-legend --no-pager --plain`
3. `systemctl --failed --no-legend --no-pager`
4. `systemctl show <unit>` with properties: `Id`, `ActiveState`, `SubState`,
   `NRestarts`, `UnitFileState`, `Type`, `RemainAfterExit`, `Result`,
   `ExecMainStatus`, `ExecMainCode`, `StatusText`, `ConditionResult`,
   `FragmentPath`, `NeedDaemonReload`, `MainPID`, `ControlGroup`; plus one
   `list-units` round over `.timer`/`.socket`/`.path`, because an inactive
   service with an active trigger is healthy (§13 finding 2).

   One exec carries the whole batch (capped at 256 names) and systemd answers
   with one flat stream, so `Id` is not decoration: it is the line that says
   which unit each block belongs to. systemd has no `Name` property —
   `systemctl show -p Name …` prints nothing and exits 0 (verified on systemd
   259) — and asking for one made every block unattributable while the call
   itself looked successful. For the same reason a name systemd refuses
   (`getty@.service`, systemd/systemd#19305) must not cost the other names
   their properties: non-instantiated templates are filtered out before the
   call, and a refusal drops the offending name with a note instead of
   returning nothing at all.

   The same call also returns `MainPID` and `ControlGroup`: two more names in a
   batch that is already paid for, and they are what turns a unit from a label
   into the root of a subtree (§3.1). Both are published, and `null` is an
   answer — `MainPID=0` for a `oneshot`, for a `Type=forking` unit between two
   forks, or for a socket-activated service between two connections. A unit
   with no process still owns a cgroup path, which is why `control_group` is
   the field the join needs and `main_pid` is the one that explains a live row.
   Their **coverage** is every unit that runs, not only the ones the rule has
   to judge (§13 finding 10): an active unit has nothing to decide, but it is
   the only place a pid and a cgroup come from, and without it `services[]` is
   a problem list rather than an inventory.
5. Cause enrichment (best effort, may be denied without root):
   `journalctl -b -n 40 --no-pager -u <unit>`, else
   `systemctl status -n 40 <unit>`. `-b`: a tail that mixes two boots is not a
   cause (§13 finding 3).
6. File-based fallback when `systemctl` is absent: parse unit files under
   `/etc/systemd/system`, `/lib/systemd/system`, `/usr/lib/systemd/system`
   and enabled symlinks in `*.wants/` — gives installed/enabled state only,
   runtime state → `partial`.

**"Should run but doesn't" rule** (explicit to avoid false positives):

- candidate = `UnitFileState ∈ {enabled, enabled-runtime, linked,
  linked-runtime}` **and** `ActiveState ∈ {inactive, failed}` **and**
  NOT (`Type = oneshot` AND `RemainAfterExit ≠ true`) — completed oneshots are
  legitimately inactive. The exception is deliberately written against both
  states: a oneshot that *ran and failed* is still excused from
  `should_run_violations`, and it is in `failed[]` with its cause — that array,
  not this one, is where a oneshot's verdict is read (§13 finding 8);
- `masked`, `static`, `indirect`, `alias`, `generated`, `transient` excluded;
- `enabled-runtime` and `linked-runtime` are candidates, not exclusions:
  `systemctl enable --runtime` writes into `/run/systemd/system`, a tree the
  next boot erases, so the enablement is real now and gone later. The rule
  judges "enabled and not running" for the boot the audit is looking at — the
  only window it can see — and the published `unit_file_state` keeps the
  difference between the four states verbatim for whoever needs it;
- a non-instantiated template (`getty@.service` — `@` with an empty instance) is
  never a candidate: it has no runtime state of its own, and systemd refuses it
  to `systemctl show` (systemd/systemd#19305). Its instances
  (`getty@tty1.service`) are the units, and they are judged from `list-units`.
  The template stays in the service list — it is installed — and its exclusion
  is announced in a note rather than passed over in silence;
- a run-once service declared `notify` or `idle` rather than `oneshot` *is*
  reported: on the reference host `cloud-init-main.service` (notify) and
  `dmesg.service` (idle) sit `enabled + inactive` after succeeding at boot
  (`Result=success`, `ExecMainStatus=0`, `status=0/SUCCESS`). Kept as findings
  on purpose: the finding carries those fields and the status tail, so the
  success sits on the same line and takes seconds to dismiss, while excusing
  `Result=success` would equally excuse a `Type=simple` that exits 0 instead of
  working — the defect this rule exists to catch;
- `ConditionResult = false` reported separately as "intentionally not started
  (condition unmet)", not as a failure;
- a unit in `SubState=auto-restart` is a violation whatever its unit-file
  state says: the manager itself is reporting that it is restarting a unit
  that failed. That is the most common real failure, and it is neither
  `inactive` nor `failed`, so the rule above misses it (§13 finding 1).
  `NRestarts` is published, not gated on — `SubState` already is the
  manager's own statement;
- an inactive candidate whose `.timer`, `.socket` or `.path` is active is
  healthy: activation, not a stopped daemon (§13 finding 2). When the
  activation listing did not answer, the unit is counted as unjudged, never
  assumed healthy — an unknown excuse is not an absent excuse (AGENTS.md
  rule 8);
- every `failed` unit is always reported with its cause, enabled or not.

Data: full service list (name, load, active, sub, unit-file state, `main_pid`,
`control_group`), the `should_run_violations[]` array with cause fields,
`failed[]` with cause, `triggers[]` (below), journal tail when readable (else
cause fields only + note).

**The inventory half (v0.8).** The rule above consumed facts the collector was
already reading and then discarding; the local phase needs them published:

- `services[].main_pid` and `services[].control_group` — see source 4. This is
  the edge, and the only reason a container's `cgroup` has something to match.
- `triggers[]` publishes the activation units the rule already reads: one entry
  per `.timer`, `.socket` and `.path`, whatever its state, with `name`, `kind`,
  `active_state`, `sub_state`, `unit_file_state`, `control_group` and — for a
  `.socket` — `listens[]` decoded from its `Listen` property. This is not
  cosmetic: on the reference host `ssh.service` is `disabled` and `active` on
  the same line, the port is held by PID 1, and `ssh.socket` is the unit that
  owns both. An inventory that cannot show that line carries a false
  `disabled`, and the report quoting it is wrong in a way nobody notices.
- **`ExecStart` is deliberately not published.** It is a declaration, and a
  `Type=forking` unit's declaration is not the process that runs; `main_pid`
  plus the process table (§6.17) gives the running truth for the price of a
  read that collector already does. Publishing both would publish a
  disagreement and leave the local phase to arbitrate it (§3.1).
- **Scopes are not published either.** `docker-<id>.scope` appears in
  `list-units --type=scope`, and the container (§6.18) already carries the same
  cgroup path. Publishing two hundred scopes to restate it is noise, and the
  scope name is reconstructible from the container id when anyone wants it.
- A timer's next elapse is a clock, and a clock is not a fact about the host's
  state: `triggers[]` carries `SubState`, never a timestamp.

```jsonc
{
  "services": [                                  // sorted by name
    { "name": "docker.service", "load_state": "loaded",
      "active_state": "active", "sub_state": "running",
      "unit_file_state": "enabled",
      "main_pid": 1184,
      "control_group": "/system.slice/docker.service" }
  ],
  "triggers": [                                  // sorted by (kind, name)
    { "name": "ssh.socket", "kind": "socket",    // socket | timer | path
      "active_state": "active", "sub_state": "listening",
      "unit_file_state": "enabled",
      "control_group": "/system.slice/ssh.socket",
      "listens": [ { "address": "[::]:22", "proto": "stream" } ] }
  ]
}
```

- `listens[]` is the decoded `Listen` property, not a re-read of `/proc/net`:
  systemd states what it will accept (`[::]:22 (Stream)`) and the decode keeps
  `address` verbatim plus `proto` (`stream|dgram|seqpacket`), so an
  unrecognised spelling degrades to a null `proto` and never to a dropped
  entry. The same port also appears in `network` (§6.9) with `pid: 1`; that
  disagreement is the point, and §6.9 says why.

Non-root: `list-units` / `show` work unprivileged, and so does the `Listen`
property; journal access is usually denied → `partial` with
`error: "journal unreadable without root"`.

### 6.2 OpenRC (`openrc`) — Alpine

Detection via `init`. Arch Linux runs systemd (since 2012): no separate
collector; the systemd collector covers it.

- Should-run: symlinks in `/etc/runlevels/<runlevel>/*` (runlevels: `boot`,
  `sysinit`, `default` — files are the source of truth, no exec needed).
- Running state: `rc-status -a -C` (exec; works unprivileged; OpenRC has no
  `--no-color` long option, `-C` is `--nocolor`; `-a` covers every runlevel and
  the unassigned services in one call), fallback
  `/run/openrc/` state files → else `partial`. The file fallback is only trusted
  when `softlevel` plus at least one state directory prove OpenRC actually ran.
- Cause: `rc-service <unit> status` output tail.
- Legacy `busybox` init without OpenRC: report `skipped` (future sysvinit
  support).

### 6.3 Distribution (`distribution`)

Fallback chain, first hit wins, record which source answered:

1. `/etc/os-release` (freedesktop standard; may be an **absolute** symlink to
   `/usr/lib/os-release`, which the root resolver re-anchors inside the audited
   tree), parsed by the in-tree parser (~120 lines, no dependency):
   `ID`, `ID_LIKE`, `VERSION_ID`, `VERSION_CODENAME`, `PRETTY_NAME`,
   `VARIANT_ID`
2. `/etc/lsb-release`
3. Corroboration files: `/etc/debian_version`, `/etc/alpine-release`,
   `/etc/redhat-release`, `/etc/SuSE-release`
4. `uname -r` as last resort → `partial`

No exec. Non-root: complete.

### 6.4 CPU (`cpu`)

Read `/proc/cpuinfo` (may be absent in some containers → `partial`), plus
`/sys/devices/system/cpu/{online,present}` and topology dirs.

Parsing rules (lessons from py-cpuinfo):

- keys are architecture-dependent: `model name` (x86) vs `Processor`/`Model`
  (ARM); flags key is `flags` (x86) vs `Features` (ARM); never assume;
- distinguish "summary block" vs "per-core blocks" layouts; deduplicate;
- missing fields → `null`, never `0`;
- x86: vendor/family/model/stepping, microcode; ARM: implementer/part;
- logical CPU count cross-checked against `/sys` (mismatch → note);
- flags: full list + derived hints (`hypervisor`, virtualization flags).

Non-root: complete.

### 6.5 Load & steal (`load`)

Answers "state of the machine at audit time", cheapest reads first:

- `/proc/uptime` → uptime seconds.
- `/proc/loadavg` → 1/5/15 load averages. **These are kernel exponentially
  decaying averages, not since-boot totals** (this is what `uptime` displays);
  a direct read, effectively free — the primary load signal.
- `/proc/pressure/{cpu,io,memory}` (PSI, kernel ≥ 4.20) → `some`/`full`
  avg10/60/300. Absent on old kernels → field `null` + note, status stays `ok`.
- `/proc/stat` (aggregate `cpu ` line): two reads separated by
  `--sample` window (default 1 minute, `0` disables) →
  `window_pct` (current user/system/iowait/**steal**/…) **and**
  `since_boot_pct` for context. Steal is field 8 (index 7); kernels lacking it
  → `null` + note. Sampling cost: two file reads + one sleep, and the window
  is added to the collector's deadline rather than counted against it — a
  sampler that waits on purpose must not report a timeout at the default
  settings (`internal/engine`, `deadline`).

Non-root: complete.

### 6.6 AppArmor (`apparmor`) — /sys only, per decision

- `/sys/module/apparmor/parameters/enabled` → loaded+enabled (Y/N).
- `/sys/kernel/security/apparmor/profiles` when readable → the loaded set, one
  row per entry, with the mode **as the kernel printed it**:
  `aa_profile_mode_names[]` carries `enforce`, `complain`, `kill`,
  `unconfined` and `user` (which `aa-status` presents as `prompt`), so a word
  this build has never seen is published verbatim, never dropped. The shape
  `<name> (<mode>)` is the only grammar this collector enforces.
  `lines` is the number of non-empty lines the kernel printed; `unparsed`
  counts the lines that are not that shape, and they are missing from
  `total`, `enforce`, `complain` and `list` — so `total + unparsed == lines`,
  every counter is a lower bound while `unparsed` is non-zero, and the first
  unparsed lines are published verbatim (bounded) because a count no rule can
  read is not a report. Any unparsed line makes the result
  `partial`/`parse_error`, ranked above a budget cut. A read stopped by our
  own budget drops the tail fragment of the last line — a fragment is not a
  line the host printed — and reports `budget_exceeded`.
  (may be root-only → omit + note).
- `/proc/self/attr/current` → our own confinement context.
- `/etc/apparmor.d/` bounded listing → installed profile count.
- Exec fallbacks (only if present): `systemctl is-active|is-enabled apparmor`,
  `aa-status` (root; usually absent → ignored silently). Every
  `<N> profiles are in <mode> mode.` line is counted, the modes
  `enforce`/`complain` do not name going to `other_modes`, so
  `enforce + complain + other_modes` sums to `loaded`.

Non-root: `ok` (profile list may be missing → still `ok`, field `null` + note).

### 6.7 SELinux (`selinux`) — simple, file-based, no tools

- `/sys/fs/selinux/` mounted → SELinux active; else disabled/not booted
  (cross-check `/etc/selinux/config` for `SELINUX=disabled` vs "not booted").
- `/sys/fs/selinux/enforce` → `enforcing|permissive`.
- `/etc/selinux/config` → `SELINUX=`, `SELINUXTYPE=` (e.g. targeted).
- `/proc/cmdline` → `selinux=0|1`, `security=` flags.
- `/sys/fs/selinux/policyvers` → policy version.
- `/proc/self/attr/current` → our context.
- Boolean/policy enumeration needs `semanage`/`getsebool` → out of scope v1.

Non-root: complete (selinuxfs is world-readable).

### 6.8 Kernel modules (`kernelmodules`)

- `/proc/modules` → name, size, refcount, used-by, state.
- `/sys/module/*` → loaded **and built-in** modules; a name present in
  `/sys/module` but absent from `/proc/modules` is built-in (explicitly
  reported as such).
- `/sys/module/*/parameters/` → readable parameter values (bounded: skip
  params whose value exceeds 4 KB). A path that cannot be read is reported by
  name (`module/parameter` below `/sys/module`, never an absolute host path),
  and the error code follows the evidence: `permission_denied` only when every
  failure was one, `incomplete_data` with the errno otherwise — "not readable
  by this user" is a claim about the cause, and a mode-0200 parameter is
  unreadable for root too.

**When `/proc/modules` is not there.** A kernel built without loadable-module
support does not create the file: `proc_modules_init` is gated on
`CONFIG_MODULES`, so such a kernel has no `/proc/modules` at all, while a kernel
*with* module support and nothing loaded has an **empty** one. A hardened procfs
can also hide the file. The three trees are not the same fact, and the collector
publishes three different answers:

- `/proc/modules` unreadable and `/sys/module` unreadable too → `skipped`/
  `not_found`, both paths named. There is no module view on this host; that is a
  skip, never an `error` — an error says the probe failed, and here it answered
  "there is nothing to read". The module-less kernel is what produced this
  paragraph: the first live host with one (a kubeadm node, 2026-12-06) got
  `error/not_found` for a legitimate absence.
- `/proc/modules` unreadable, `/sys/module` readable → `partial`/
  `incomplete_data`: `loaded_count`, `built_in_count` and every `built_in` are
  `null`, the sysfs rows and their parameters are still published, and the
  loaded modules' `size_bytes`, `refcount`, `state` and `used_by` stay null. The
  sysfs tree names the modules the kernel exposes; which of them are loaded is
  exactly what the loader view answers, and it did not answer.
- present and empty → `ok` with `loaded_count: 0`: module support is compiled
  in and nothing is loaded. The difference between this and the case above is
  the whole point, and a fixture pins each.

**The `coresize` temptation, refused.** sysfs gives a loadable module
`coresize`, `initsize`, `initstate`, `sections` and `holders`, while a built-in
module gets `uevent` and `version`; a Debian 12 container on 2026-12-07 showed
the two sets cleanly. So `coresize` *would* let the collector rebuild the split
when `/proc/modules` is hidden. It is refused: an attribute's presence is a file
layout, not a statement that the module is loaded, and the error it would
introduce runs in the dangerous direction — a loaded module published as
compiled-in. §6.24's rule applies unchanged: only the source that states a fact
may publish it.

Non-root: complete.

### 6.9 Ports & services (`network`)

- Primary, no exec: parse `/proc/net/{tcp,tcp6,udp,udp6}` — listening
  (`st = 0A`) TCP and bound UDP sockets; hex IP/port decoding, IPv4/IPv6.
- Process mapping: socket inode → `/proc/<pid>/fd/*` scan (time-boxed 5 s,
  root only for other users' processes; unprivileged maps own processes only).
- Exec fallback when `/proc/net` is unreadable (unusual): `ss -lntup`
  (availability checked first).
- Service name guess: reverse lookup in `/etc/services` + well-known ports
  from `keywords.yaml`.
- Output per entry: proto, local addr/port, state, pid/comm/exe when known,
  service guess, source (`proc|ss`).
- **`cgroup` of the owning process (v0.8)**: one more read of the
  `/proc/<pid>` the inode scan already opened, and the field that decides what
  a listener *is*. Without it, the reference host's inventory says nine
  listeners where there are six containers: `docker-proxy` holds one socket per
  published port, in the container's own `docker-<id>.scope`. The Docker API's
  `Ports` map (§6.18) answers the same question from the daemon's side;
  publishing both is deliberate — the kernel and the daemon disagree exactly
  when somebody has been editing iptables by hand, and that disagreement is a
  finding, not a duplicate.
  It is **one path, in the host's spelling**: the unified path on a v2 host,
  the `name=systemd` line on a v1 one, because the join target (a unit's
  `control_group`, a container's `cgroup`) is spelled the same way on the same
  host. `processes` (§6.17) publishes both spellings because it is the
  reference fact; this field is the edge. It is read by the scan that already
  opened `/proc/<pid>` rather than left to a join, and that is the whole point:
  a consumer holding `--only network` has no process table to join against, and
  a pid with no cgroup is an attribution it cannot finish.
- A socket activated by systemd belongs to a `.socket` unit, not to the process
  holding the fd: on the reference host port 22 is open, owned by PID 1, while
  `ssh.service` is `disabled`. Phase 2 resolves that through
  `systemd.triggers[].listens` (§6.1), which is the reason that array exists.

Non-root: `partial` — ports complete, foreign process mapping missing. The
`cgroup` inherits that limit: unprivileged, only our own sockets can be placed,
and the note says so rather than publishing a listener with no owner and no
reason.

The addresses behind these sockets are §6.16's (`ip`); joining the two is
Phase 2's job on two `results` entries, not a second read of `/proc/net/*`
here.

### 6.10 Packages (`packages`) — replaces the syft SBOM

**Scope decision (v0.3): the probe produces no SBOM document.** Enumerating
packages and turning them into a standards-conformant SBOM are two different
jobs, and only the first one has to run on the target. The probe emits a
normalized *package inventory*; the local phase (§12) builds the SPDX/CycloneDX
document when it needs one — on a machine where binary size, dependency closure
and CGO do not matter, and where syft and Grype can run at full weight. That is
already the workflow described in `TODO.md:86-95` (copy the package DB, rebuild
a fake root locally, run syft).

**Why.** syft as a library cost 50–150 MB of binary, ~150 transitive modules,
MPL-2.0 obligations, network-capable code in the closure and an unpinned Go API
— to read four text files and one database. The trade was never worth it;
`DEPENDENCIES.md` records the analysis.

**Sources** — file reads only, no exec, no walk:

| Manager | Paths | Format | Parser |
|---|---|---|---|
| dpkg | `/var/lib/dpkg/status` | control stanzas (RFC822-like) | in-tree, ~60 lines |
| apk | `/lib/apk/db/installed` | single-letter keys, one per line | in-tree, ~40 lines |
| pacman | `/var/lib/pacman/local/<pkg>/desc` | `%SECTION%` INI-ish | in-tree, ~50 lines |
| rpm | `/var/lib/rpm/{rpmdb.sqlite,Packages.db,Packages}`, `/usr/lib/sysimage/rpm/*` | sqlite3, NDB, BDB | `github.com/anchore/go-rpmdb` |
| gentoo | `/var/db/pkg/*/*/` | key/value text | in-tree, ~20 lines |

- **rpm** is the only format that is not plain text, and the only dependency this
  collector pulls. `anchore/go-rpmdb` (MIT, pure Go) sniffs sqlite3/NDB/BDB from
  a single path inside `Open()`, so one call covers RHEL 7 (BDB) through
  Fedora 33+/RHEL 9 (sqlite). It also exposes per-package file lists and
  digests. It opens the DB in place, read-only: no scratch copy, no lock file
  (§1.2). Closure: `glebarez/go-sqlite` → `modernc.org/sqlite`/`libc` (BSD-3,
  pure Go, no cgo). Measured cost, once linked: **+7.0 MB of binary** (11.0 MB
  stripped with rpm, 7.5 MB with `-tags norpm`, against 4.0 MB for the rest)
  and **137 MB of vendored source**
  (§8 is where that hurts, not here).
- Paths are tried in order per manager; a manager whose DB is absent is simply
  "not this distro" (one note, not an error). Container images may have none
  (distroless) → `skipped: "no package database"`.

**Normalized record** — one array, `manager` discriminates:

```jsonc
{ "manager": "dpkg", "name": "openssl", "version": "3.0.11-1~deb12u2",
  "arch": "amd64", "source": "openssl", "source_version": "3.0.11-1~deb12u2",
  "status": "install ok installed", // dpkg keeps its own triple · apk: present · rpm: installed
  "epoch": null, "release": null,   // rpm fields, null elsewhere
  "container": null,                // the full container id (§6.18) when the
                                    // record was read inside a merged root
  "db": "/var/lib/dpkg/status" }
```

`version` may be null for an entry that exists: dpkg keeps stanzas for packages
it never unpacked (`install ok not-installed`) and writes no `Version:` for
them — 974 `Status:` fences, 974 records, 2 of them `version: null` on the
reference host. Dropping those entries is what made the tally disagree with a
database dpkg itself considers sound; `""` is never substituted, because an
empty string reads like a value (§1.3).

`container` is the daemon's **full** id, byte for byte the string §6.18
publishes as `containers[].id` — never a truncated prefix. That is the join
between the two results, and it is the only spelling that can be one: a
consumer matching a 12-character id finds no package at all, or, when two
containers share that prefix, the wrong container's packages.

- No PURL, no CPE, no SPDX ID: building those needs the distro→vendor mapping
  table, which is the same knowledge base as EOL (§12). The probe reports
  `ID`/`VERSION_ID` (§6.3) and the local phase does the mapping.
- Arrays sorted by `(manager, name, version)`. Counts are cross-checked against
  the manager's own tally when one exists (dpkg's `Status:` fence, apk's line
  count): a parser that silently drops half the file is a security lie, so a
  mismatch is `partial` with a note. The tally counts stanzas, not versions: a
  versionless stanza counts on both sides of the comparison.

**Fidelity insurance** (`--collect-raw-pkgdb`, off by default): embed the raw DB
contents so the local phase can re-parse them with syft and catch the bugs of
our own parsers. A text parser that silently drops half of `status` is a
security lie, and ours have no mileage next to syft's.

- Shape: `data.raw_dbs: { "<absolute path>": "<base64>" }`, paths unmodified, so
  the local tool rebuilds a fakeroot and points syft at it (`TODO.md:86-95`).
- Coverage: dpkg `status`, apk `installed`, pacman `local/<pkg>/desc` (one entry
  per package directory), gentoo `/var/db/pkg/*/*/{PF,SLOT,…}`. Text files only.
- **rpm is deliberately excluded**: its DB is 10–80 MB (sqlite) or a multi-file
  BDB, and re-parsing it locally buys little — `go-rpmdb` is the parser we would
  defer to anyway. What we insure is *our own* four text parsers.
- Budgets: per-file cap 8 MB, total cap 32 MB; anything over is omitted with a
  note in `raw_dbs_skipped`, never silently dropped. The +33 % of base64 on a
  few MB is acceptable and far below the §4 ceiling.
- Reads only: §1.2 is untouched.

**Containers**: this collector still dials the Docker API, because it needs the
one field no other collector can read — `GraphDriver.Data.MergedDir`, the only
place a container's package databases live. But as of v0.8 it publishes **no
container inventory**: the container is a fact of `containers` (§6.18), which
publishes it with the fields the daemon was sending in the same response and
this collector was discarding, and two
lists of containers with different membership (this one Docker-only, that one
every runtime) is the two-truths bug the project exists to avoid. What stays
here is `packages[].container`, the full id that attributes a package record to
a container (the same string as §6.18's `containers[].id`); what leaves is
`containers[]` (§6.18, envelope consequence).

`/var/run/docker.sock` (fallback `/run/docker.sock`), plain HTTP client with a
unix `DialContext`, **no docker CLI, no jq**:

1. `GET /containers/json?all=true` → the id list, and nothing else: this
   collector needs to know *which* merged roots to open, not what the container
   is called;
2. `GET /containers/{id}/json` → `GraphDriver.Data.MergedDir`;
3. `MergedDir` readable (root or docker group) → read the package DBs *by known
   path* under it, same parsers, same normalized records, attributed to the
   container through `packages[].container`;
4. no `MergedDir` (btrfs/zfs/containerd-only) → no packages for that container,
   `skipped: "no readable merged dir"`, and the container itself is still
   published by §6.18 with `interior.outcome` naming the same cause.

This needs no directory walk at all: we open a handful of known paths inside
the merged root instead of indexing it. That is precisely why the syft approach
was overkill.

**The container's os-release is no longer read here** (v0.8): it was published
as `containers[].distro`, and that record is now §6.18's, which reads the same
file through `interior` — merged dir when there is one, `/proc/<pid>/root`
otherwise, which also covers the btrfs/zfs case this collector cannot open. One
reader, two sources, no third path that drifts.

Podman and the other runtimes are §6.18's business now: the socket list moves
to `keywords.containers.sockets` and this collector reads that same block — a
path list duplicated in two blocks would be two truths about one host. This
collector keeps dialing the Docker socket only because the merged directory is a
Docker API field.

**Status note.** The container package scan can be `partial` or `skipped` — a
denied socket, a container without a DB — and that says nothing about whether
containers exist. `containers[]` no longer lives here precisely so that this
status is about packages and only about packages (§6.18 says the rest).

**Explicitly out of scope v1**: language ecosystems (`node_modules`,
virtualenvs, gems, `.jar`), file-level SBOM (a digest for every file), and
registry/OCI image inspection. If language ecosystems become a requirement, the
cheap high-value subset is *Go binaries*: `debug/buildinfo.ReadFile` (stdlib,
one read per binary, no exec) returns the embedded module list of any Go
program — exactly the "out-of-distro service" case of `TODO.md:137`.
**Shipped**: it lives in §6.21 as `paths[].go`, on the surface `provenance`
already walks, and it reads through the audited root instead of `ReadFile`'s
host path (§1.2).

**Costs**: ~50 ms and a few MB of text on a normal host; the 15 s budget is
generous. Non-root: host package DBs are world-readable → complete; container
packages need docker group/root.

### 6.11 sudo (`sudo`)

- Root: parse `/etc/sudoers` + `#include`/`@include` + `/etc/sudoers.d/*`
  (0440) → extract subjects (user/group/%group) carrying `NOPASSWD: ALL`
  (and `NOPASSWD:` + `ALL` command variants), plus `Defaults !authenticate`
  and `Defaults:!authenticate`. Each hit: `{subject, tag, command, file:line}`.
- A `NOPASSWD` rule pinned to a specific command is not a full grant, but it is
  not nothing either: `NOPASSWD: /bin/bash` is a root shell without a password.
  Those are published in `nopasswd_commands[]` as
  `{subject, command, file:line}`, without degrading the status — the local
  phase judges root-equivalence, the probe reports the fact. Commands reached
  through a `Cmnd_Alias` stay in `unresolved_aliases[]` instead: expanding them
  would be certifying what this collector cannot certify (§13, finding 6).
- Non-root: attempt `sudo -n -l` (passwordless list, no prompt thanks to `-n`);
  parse output best-effort. If refused → `skipped: "requires root to read
  /etc/sudoers"` (never `ok` with empty data — absence of evidence ≠ evidence
  of absence).

### 6.12 ansible (`ansible`)

Multi-signal heuristic with confidence score — **absence of the marker is not
proof of absence** (documented in output as `confidence`):

| Signal | Weight |
|---|---|
| marker `# This file is managed by Ansible - DO NOT EDIT MANUALLY` (and `ansible_managed` variants) in a file under `/etc` | high |
| `/etc/ansible/`, `/etc/ansible/ansible.cfg`, `/etc/ansible/hosts` | high |
| `/etc/ansible/facts.d/*.fact` (persisted custom facts) | high |
| `/root/.ansible/` (root only), `/home/*/.ansible/`, `*.retry` files | medium |
| any `ansible.cfg` under bounded roots | medium |

Budgets: walk `/etc` only (max depth 6, max 10 000 files, skip
`/etc/ssl`, `/etc/pki`, `/etc/alternatives`, `/etc/terminfo`, `/etc/zoneinfo`,
`/etc/fonts`), scan text files < 1 MB, max 100 matches. `/root` and `/home`
checked by direct stat, not walked.

Output: `signals[]` (type, path, evidence), `confidence: high|medium|low|none`,
`scan_budget` (files scanned, skipped).

Non-root: `partial` (root-owned trees invisible).

### 6.13 Machine type (`machine`)

**Goal** (per user): is this box bare metal or a VM, and which hypervisor or
platform runs it — on a machine whose state is **unknown ahead of time**.
Read-only, and it must not disturb the host (§1.2): `/sys` and `/proc` reads
only, no write, no sleep, no sampling window, no outbound connection (§8).
A source that could not answer is never passed over in silence (§1.3): every
consulted artifact publishes its outcome.

**Sources and fallback ladder.** Files first (§1.1). Every source consulted
lands in `sources[]` with a closed outcome vocabulary — `read`, `absent`,
`denied`, `unparsable`, `not_attempted`, `failed` — plus `value` when it
answered and `detail` when it did not:

1. **DMI**, `/sys/class/dmi/id/{sys_vendor,product_name,product_version,board_vendor,
   bios_vendor,chassis_vendor,product_serial,product_uuid}` — string → verdict
   tables in a new `machine:` block of `keywords.yaml`. VM markers: `QEMU`,
   `VMware, Inc.`, Xen/`HVM domU`, Microsoft Corporation + Virtual Machine,
   `innotek`/VirtualBox, `BHYVE`, Parallels. Platform stamps: `Amazon EC2`,
   `Google Compute Engine`, `OpenStack`/`Nova`, Azure. Hardware vendors
   (`Dell`, `Hewlett-Packard`, `Lenovo`, `Supermicro`, …) ⇒ physical machine.
   Every raw value lands in `dmi` whatever it maps to: an unmapped `OVH` is
   published as evidence, not silently dropped. `product_serial`/
   `product_uuid` are mode 0400 → `null` + note without root (§6.6
   precedent), status unaffected.
2. **Structured kernel evidence**, pure Go: the `hypervisor` flag in
   `/proc/cpuinfo` (`flags` on x86, `Features` on ARM — architecture-dependent
   keys, §6.4), `/sys/hypervisor/type` (Xen), `/sys/firmware/qemu_fw_cfg/`
   (QEMU), `/sys/block/{vda,xvda,…}` + `/sys/bus/virtio/devices` (virtio ⇒
   VM), and the OUI of NIC MACs in `/sys/class/net/*/address` (`52:54:00`
   QEMU, `00:16:3e` Xen, `00:0c:29` VMware, `00:15:5d` Hyper-V, `08:00:27`
   VirtualBox — prefix table in `keywords.yaml`; only the OUI is published,
   never the full MAC).
3. **Exec fallback** (§1.1): `systemd-detect-virt` — capability-checked,
   runner timeout, one word on stdout; exit 1 is *an answer* ("no
   virtualization"), not a failure. Consulted when tiers 1–2 are
   inconclusive, and specifically to separate KVM from plain QEMU emulation,
   which the file sources cannot (see the candidate below). A container word
   (`docker`, `lxc`, …) is recorded in `sources[]` and never mapped into
   `hypervisor`: the container verdict is `audit.container` (§5), and the
   machine underneath is tier 1's business.
4. **Last resort, back to pure Go (simple)**: when tier 3 is unavailable —
   the normal state of an unknown machine — the verdict is synthesized from
   whatever tiers 1–2 did gather: the `hypervisor` flag alone gives
   `type: vm`, `hypervisor: unknown`, `confidence: low`; nothing gathered
   gives `type: unknown`, `confidence: none`, and `sources[]` explains exactly
   which artifact was missing or unreadable. Silence is never an answer.

**Verdict rules** (corroboration, §6.12 discipline):

- `baremetal` is a **positive** claim: hardware-vendor DMI **and** the
  `hypervisor` flag absent **and** no VM-shaped sysfs signal. The flag absent
  alone is not enough — absence of virtualization signals reads `unknown`,
  never `baremetal`.
- A VM marker (tier 1 or 2) or the `hypervisor` flag ⇒ `type: vm`. One source
  alone: `confidence: medium`; two independent sources or the exec tier
  (which reads the CPUID hypervisor leaf properly): `high`.
- Sources that disagree — hardware-vendor DMI *with* the `hypervisor` flag —
  ⇒ `type: unknown` plus a note carrying both values. The conflict is the
  finding; averaging it away would pick one of the two lies (§1.3).
- `hypervisor` stays `unknown` rather than guessed when no tier names it, and
  is `null` only when `type: baremetal`.

**Candidate, deliberately not in this lot — CPUID brand leaf.** Reading CPUID
leaf `0x40000000` needs a ~30-line in-tree amd64 assembly stub (no dependency,
no cgo; CPUID is a read-only instruction): it would return `KVMKVMKVM`,
`XenVMMXenVMM`, `VMwareVMware`, `Microsoft Hv`, `VBoxVBoxVBox`,
`bhyve bhyve` — the one spoof-resistant source, and the one that separates KVM
from QEMU emulation without exec. Arm64 has no userspace equivalent, so the
stub would not make the ladder arch-independent anyway. **The first cut ships
without it**: tiers 1–3 answer, and the gap it leaves (`kvm` vs `qemu` when
`systemd-detect-virt` is absent) is reported as `hypervisor: unknown` + note,
never filled in with a guess.

**Rejected explicitly: the cloud metadata service** (`169.254.169.254`). It
would name AWS/GCE/Azure authoritatively, and it is precisely the outbound
connection §8 forbids — as well as the textbook SSRF target. Written down here
so nobody later "improves" this collector with it.

**Data**:

```jsonc
{
  "type": "baremetal | vm | unknown",   // the machine below us; containers stay audit.container (§5)
  "hypervisor": "kvm | qemu | xen | vmware | microsoft | oracle | bhyve | parallels | unknown", // null if baremetal
  "platform": "amazon-ec2 | google-compute-engine | microsoft-azure | openstack | null",
  "confidence": "high | medium | low | none",
  "sources": [ { "source": "dmi|proc|sysfs|exec",
                 "path": "class/dmi/id/sys_vendor",   // root-relative (§6.8), null for exec
                 "outcome": "read | absent | denied | unparsable | not_attempted | failed",
                 "value": "QEMU", "detail": null } ],
  "dmi": { "sys_vendor": "…", "product_name": "…", "product_version": null,
           "board_vendor": "…", "bios_vendor": "…", "chassis_vendor": "…",
           "product_serial": null, "product_uuid": null }
}
```

`sources[]` is sorted by `(source, path)` (§1.6) and records negative evidence
too — an absent `hypervisor` flag is `outcome: read` with a value saying so,
because that absence is what makes a `baremetal` verdict arguable at all.

- **Status**: `ok` when every consulted source has an outcome and no expected
  one failed; `partial` (`incomplete_data`) when a source that should have
  answered did not — a live host without a readable `/proc/cpuinfo` leaves
  nothing to evaluate the flag against, and that is our gap to report.
  `unknown` with all sources `read`/`absent` is still an answer, not a
  failure. `skipped` only in offline mode.
- **Budgets**: each DMI file ≤ 4 KB, `/proc/cpuinfo` ≤ 1 MiB with truncation
  reported as a note; no directory walk, no sleep: ~15 reads and at most one
  exec, nothing that perturbs the host.
- **Non-root**: complete except the 0400 DMI serials (`null` + note).
- **Offline (`--root`)**: every source is `/sys` or `/proc` → `skipped` with
  `offline_mode` (`Meta.RuntimeOnly: true`, engine-enforced, §4).
- **Meta**: `Priority` 10 (cheap identity), not exclusive, not prerequisite.
- **Costs**: no new error code, no engine change, no dependency; the DMI/OUI
  tables are the `machine:` block of `keywords.yaml` — the "add a tunable your
  collector needs" case of AGENTS.md.

### 6.14 Environment extras

Folded into the `audit` envelope, not separate collectors: hostname, kernel
release, arch (`syscall.Utsname`, no exec), uid/euid/groups, container hints
(from §5).

### 6.15 VPN technologies (`vpn`)

**Goal** (per user): which VPN technologies are configured on this host and
which are actually up, with their exposure (what they listen on, whom they talk
to) and their authentication mode. Read-only, no network, **no exec in the
first cut**.

**What is a VPN here, and why CNI plugins are not.** The criterion is not the
cipher — Cilium and Calico run WireGuard, and Flannel has a `wireguard`
backend. The criterion is the trust boundary a technology crosses:

| | VPN (this collector) | CNI overlay (out of scope) |
|---|---|---|
| Boundary crossed | between distinct administrative domains | a network the operator already owns |
| Who decides membership | a human, outside the cluster (tailnet ACL, client certificate, PSK) | the node's membership of the cluster |
| Who owns the peers | third parties | the same operator, on every node |
| Grants access to | **the host**: its ports, its shell | **pods**, behind the kube-proxy |
| Lifetime | independent of any workload | the cluster's |

The Phase 2 rule this collector feeds is "this host is reachable from outside
its trust boundary — by whom, authenticated how". A Cilium dataplane in
WireGuard mode creates none of those exposures, so folding CNIs in would fire
that rule on every node of every audited cluster, and a finding that fires
everywhere is a finding nobody reads. Detecting a CNI also needs its own ladder
(`/etc/cni/net.d`, `/var/lib/calico`, `/run/flannel`, BPF maps,
`/var/lib/kubelet`) and the package list, which `ctx.Facts` does not carry
(only `init` is published there). It is a `cluster` candidate in §12, not a
field of this collector.

**Products**: `wireguard`, `openvpn`, `ipsec`, `tailscale`. ZeroTier, Nebula,
NetBird, tinc, SoftEther, OpenConnect/ocserv, PPTP/L2TP and Headscale are in
§12 with the artefact that would detect them; each is a `vpn:` table entry in
`keywords.yaml`, not new Go.

**Sources and ladder.** Files first (§1.1), every read through `ctx.Root`, and
**no exec**: the interface name comes from the configuration, `/proc/net/dev`
says whether that device exists, `/sys/class/net/<if>/flags` says whether it is
administratively up.

- Binary presence is a `stat` of the candidate paths *inside the audited root*
  (`/usr/sbin/tailscaled`, `/usr/libexec/softether/…`), never
  `execx.LookPathIn`: that walks the **auditor's** host, and in `--root` mode it
  would report the operator's `tailscaled` on someone else's image.
- `state` in live mode: the device is listed in `/proc/net/dev` with
  `IFF_UP` (bit `0x1` of `flags`) → `up`; listed without it → `down`; absent →
  `down` when the configuration names the device (a configured tunnel with no
  device is a finding, not an error: status stays `ok`), `unknown` when it
  does not name one.

**WireGuard** (kernel module, no daemon):

- config: `/etc/wireguard/*.conf` (cap 32 files, 64 KiB each, no recursion).
  `[Interface]` → `ListenPort`, `Address`, presence of `PrivateKey`;
  `[Peer]` → `Endpoint`, `AllowedIPs`, `PublicKey` (prefix), presence of
  `PresharedKey`.
- runtime: the interface name is the configuration basename (`wg0.conf` →
  `wg0`), and it exists when `/proc/net/dev` lists it.
- installed without configuration: `/sys/module/wireguard/` →
  `installed: true`, `configured: false`, `instances: []`.
- role: `peer` when a `ListenPort` **and** at least one peer carrying an
  `Endpoint` are present, `unknown` otherwise. WireGuard is symmetric: no
  `server`/`client` is invented.
- auth: `public_key`, or `mixed` when a `[Peer]` carries a `PresharedKey`.
- trap: `/etc/wireguard` is 0700 on several distributions, and then it is the
  **directory** that is `denied` in `sources[]`, not the file.

**OpenVPN**:

- config: `/etc/openvpn/server.conf`, `/etc/openvpn/*.conf`,
  `/etc/openvpn/{server,client}/*.conf`; bounded walk (depth 2, 64 files,
  64 KiB). `config`/`include` directives are followed **one level** (cap 8,
  cycle guard by path, never outside the root).
- fields: `port`/`proto`, `dev`, `mode server`/`server`/`client`/`remote`, the
  *paths* of `ca`/`cert`/`key`/`tls-auth`/`tls-crypt`, presence of
  `auth-user-pass` (⇒ `password`), `client-config-dir` (file count only).
- runtime: `dev` is used as an interface name only when the configuration
  spells a full device name (`tun0`). `dev tun` means `interface: null` and
  `state: unknown`: `tun0` is OpenVPN's default, not a fact, and a `tunN`
  device proves nothing on its own — other tools create them.
- runtime: `/run/openvpn/*.pid` and `/run/openvpn-server/*.pid` →
  `pidfile_present: true`. The pid is never read: it is volatile.
- role: `server` on `mode server` or `server <net>`, `client` on `client` or
  `remote`, `unknown` otherwise, always with the directive in `role_evidence`.
- auth: `certificate` on a keypair reference (`cert`/`key`), `password` on
  `auth-user-pass`, `mixed` on both, `unknown` otherwise. `ca` alone is not a
  local certificate — it is the bundle this side uses to verify the peer — so it
  does not make the mode `certificate`.
- peers: a `remote` directive is the one endpoint the file names, and each
  becomes a `peers[]` entry (`host:port`, OpenVPN's 1194 default applied only to
  a peer the file explicitly dials). A server keeps its peers in the PKI, so
  `peer_count` is the file count of `client-config-dir` when one is declared and
  `null` when neither is present; **the ccd names are not published**, they are
  client identities.
- listen: from the configuration (`port`/`proto`), so Phase 2 can join it
  against `network.sockets` without this collector reading `/proc/net/*` again.

**IPsec** (strongSwan, Libreswan):

- config: `/etc/ipsec.conf`, `/etc/ipsec.d/*.conf` (same bounded walk and
  include rule). `/etc/ipsec.secrets` is **presence and mode only, never read**;
  `/etc/ipsec.d/private/` is never listed.
- `conn` sections: `left`, `right`, `leftsubnet`, `rightsubnet`, `auto`,
  `type`. `implementation` is `strongswan` only when strongSwan's own files
  exist (`/etc/strongswan.conf`, `/etc/strongswan.d/`); both daemons read the
  same `/etc/ipsec.conf`, so "not strongSwan" is **not** "Libreswan" and the
  field stays null rather than guessing (§1.7).
- role: `server` on `%any`/`0.0.0.0` with `auto=add`, `client` on `auto=start`
  with an explicit remote, `peer` on `auto=start` between two explicit subnets;
  `role_evidence` carries the directive. `%any` is published literally in
  `peers[]`: the raw fact is more useful than a normalised one.
- auth: `certificate` on `leftcert`/`rightcert`, `psk` on `authby=secret`,
  `eap` on `eap*`, else `unknown`. The material is never read.
- runtime: IPsec SAs are readable neither from a file nor without netlink, so
  `state` is `unknown` and the note says why — "IPsec SAs require
  `ip xfrm state` (exec) — deferred (§12)". One proc evidence is kept: a
  non-zero `/proc/net/xfrm_stat` lands in `sources[]` with `value: "nonzero"`;
  the counters themselves are volatile and are not published.

**Tailscale**:

- installed: `/usr/sbin/tailscaled`, `/usr/lib/tailscale/`,
  `/var/lib/tailscale/`, and `tailscale0` in `/proc/net/dev`.
- config: `/etc/default/tailscaled`, `/etc/sysconfig/tailscaled` → `FLAGS=`.
  `--login-server=<url>` ⇒ `login_server` non-null, i.e. a self-hosted control
  plane (Headscale) — a different finding from joining Tailscale's.
- state: `/var/lib/tailscale/tailscaled.state` — **existence and mode only,
  never the content**: it holds the node's private key. Its presence is what
  "enrolled" means, so it is published as `secrets: ["node_key"]`.
- role: `peer`. `peers: []` and `peer_count: null` plus a note: the peer list
  lives in the control plane and needs `tailscale status --json` on the daemon
  socket (root or operator mode) — §12.
- a `--login-server` that is not Tailscale's own is published in `login_server`
  and `implementation: headscale`: joining someone's Headscale is a different
  trust decision from joining the SaaS.
- non-root: `/var/lib/tailscale` is 0700, so the state file is `denied` and only
  the interface speaks. That is `partial`/`permission_denied` — whether the node
  is enrolled is unknown, not false — and the instance is published with an
  `unknown` identity, never as "no tailnet".
- when the state file is **absent** rather than denied, the note names both
  reasons instead of choosing: the node is not enrolled, or it runs with a
  non-default `--statedir`, which this collector does not read. Our blind spot
  is stated as ours.

**The accepted blind spot**, written down so that nobody fills it with a guess:
a tunnel whose configuration lives outside the paths above, on an interface with
an arbitrary name, is invisible. A `tunN`/`tapN` device is never evidence of a
VPN — too many tools create them — and no verdict is derived from an
interface name.

**Secret hygiene** — the audit file is archived and transmitted (§3):

- Publication is **allowlisted**: a directive that is not in
  `keywords.vpn.publish` is dropped. A denylist would be defeated by the first
  directive a vendor invents, and the cost of a leak here is the whole mesh.
- Never read, never publish: `PrivateKey`, `PresharedKey`/`psk`,
  `tailscaled.state`, `/etc/ipsec.secrets`, `identity.secret`, `ta.key`,
  `auth-user-pass` values. Presence is published in `secrets[]`
  (`private_key`, `psk`, `node_key`, `password`), never material.
- Public keys are published as an 11-character prefix: enough to correlate two
  artefacts (a config now, a runtime dump later), not a complete identifier.
- The allowlist covers **structure as well as values**: `config`/`include`
  (OpenVPN) and `conn` (ipsec) are keywords like any other, and dropping one
  hides an included file or yields zero connections — silently, because a
  parser that publishes nothing looks exactly like a file with nothing worth
  publishing, and zero connections is indistinguishable from "nothing found",
  which is a legitimate answer. This cost two debugging rounds while writing
  the ladders; §11 states the test that would have caught it.

**Data**:

```jsonc
{
  "technologies": [                      // sorted by product
    {
      "product": "wireguard",
      "implementation": null,            // "strongswan" | "libreswan" | null
      "installed": true,                 // an artefact exists
      "configured": true,                // at least one instance was parsed
      "instances": [                     // sorted by name
        {
          "name": "wg0",
          "config_paths": ["etc/wireguard/wg0.conf"],  // root-relative (§6.8)
          "interface": "wg0",            // null when the config names none
          "state": "up",                 // up | down | unknown
          "evidence": ["config", "proc"],// what produced this instance, sorted
          "listen": { "proto": "udp", "port": 51820 },  // null when absent
          "role": "peer",                // server | client | peer | unknown
          "role_evidence": "ListenPort and peer endpoints", // null when unknown
          "auth": "public_key",          // public_key | certificate | psk |
                                         // password | eap | mixed | unknown
          "secrets": ["private_key"],    // presence only: private_key | psk |
                                         // node_key | password
          "pidfile_present": true,       // null when the product has no pid convention
          "login_server": null,          // control-plane URL, null for the vendor's own
          "peer_count": 3,               // null when unknowable (tailnet)
          "peers_truncated": false,
          "peers": [                     // sorted by endpoint
            { "endpoint": "203.0.113.7:51820",
              "allowed_ips": ["10.8.0.0/24"],
              "public_key_prefix": "xTIBA5rboUv",
              "auth": "public_key" }
          ]
        }
      ]
    }
  ],
  "sources": [                           // sorted by (source, path) — §6.13
    { "source": "config",                // config | proc | sysfs
      "path": "etc/wireguard",           // the refused directory
      "outcome": "denied",               // read | absent | denied |
                                         // unparsable | not_attempted | failed
      "value": null,
      "detail": "mode 0700, root" }
  ]
}
```

- `sources[]` is at the top level, once, and every artefact consulted appears in
  it — including the directories that refused. That is what makes "I did not
  see" different from "there is nothing" (§6.13's discipline).
- `state` is derived from `IFF_UP`, **not** from `operstate`: a WireGuard device
  carries no carrier semantics and reports `operstate: unknown`, so a tunnel
  that is administratively up would read as unknown. `up` here means exactly
  "administratively up", not "a peer answers", and the data says so.
- `configured` means "we could read configuration that proves the product is
  set up": a parsed instance for WireGuard, OpenVPN and IPsec, and — for a mesh
  node — an enrolment we can see (a node key on disk, or a control plane named
  in the flags). A daemon binary and a flags file are `installed`, not
  `configured`, and claiming otherwise made one audit say `configured: true`
  beside its own "enrolment unknown" error.
- `peer_count: null` for Tailscale, never `0`: the peers are in the control
  plane, not on disk.
- No duration, PID or timestamp in `data` (AGENTS rule 5): no handshake age, and
  `pidfile_present` is a boolean because the pid file's content is volatile.

**What is listed**: only a product with at least one artefact gets an entry in
`technologies[]`. A product nobody installed is not published as a row of
`installed: false` — that list would age badly and read as an answer. Its
absence lives in `sources[]`, where the paths that were consulted say
`outcome: absent`. That is the difference between "there is nothing" and "I did
not look" (§1.3), and it is why the negative evidence has to survive.

**Status**: `ok` when every consulted artefact has an outcome, every instance
was derived and no budget was hit — including the case where nothing was found
at all: "this host has no VPN in the known paths" is a complete answer, and it
carries `technologies: []` with the `absent` outcomes in `sources[]`.
`partial` (`incomplete_data`) when a file or directory that should have
answered did not (`denied`, `unparsable`) or a cap was reached — and then the
note and the message name **our** budget, never a property of the host (AGENTS
rule 8). `partial` (`permission_denied`) also covers the shape where every
product path was refused and no interface speaks: the collector then cannot
claim absence at all, and must not pretend to. `skipped` is never the code for
"nothing found": that is an `ok` with an empty list and a populated
`sources[]`, the same line §6.13 draws between `type: unknown` and
`not_found`.

**Budgets** — `keywords.vpn.budget`: 32 config files per product, 64 KiB per
file, walk depth 2, 64 instances, 256 peers per instance, 8 includes, and 4096
directives per file for the parser. Chosen high so that `partial` stays rare,
and therefore informative.

**Non-root**: `partial` — `/etc/wireguard`, `/var/lib/tailscale` and
`/etc/ipsec.secrets` are `denied` with the path named in `sources[]`; the
interfaces, `/proc/net/dev` and the world-readable configs still answer.

**Offline (`--root`)**: `RuntimeOnly: false`. The configuration answers
unchanged; `state` becomes `unknown` with a note "offline mode: runtime data
unavailable". Status stays `ok` — **never `skipped`**: the config-level answer
is this collector's, and a future "fix" that turns it into `skipped` would
throw away the only facts an image can give.

**Meta**: `Priority` 50, `Privileged: true` (0700 configs, tailscaled state),
`RuntimeOnly: false`, not prerequisite, not exclusive, and no `Stub` from the
first commit.

**Costs**: no new error code, no engine change, no dependency; the products,
paths, allowlist and budgets are the `vpn:` block of `keywords.yaml` (§2).

### 6.16 Interfaces, addresses and routes (`ip`)

**Goal** (per user): what this host's IP configuration actually is — the facts
`ip address list` and `ip route list` show — on a machine whose toolset is
**unknown ahead of time** (no `ip`, no `ifconfig`, possibly neither). Read-only,
no write, no outbound connection (§1.2). Every source that could not answer
publishes its outcome, and a limit of ours is never dressed as a property of
the host (§1.3, AGENTS rule 8).

**Why a separate collector and not a field of `network` (§6.9).** Two
structural reasons. Status is per collector, not per field: `network` is
`partial` on every non-root run because foreign socket owners need root, and
folding a complete address inventory into that envelope would report it as
incomplete. And extending §6.9's `data` changes a published shape for every
consumer, to answer a question §6.9 never asked. The join Phase 2 wants — which
listener is reachable on which prefix — is a join across two `results` entries,
which is exactly what the envelope is for.

**The gap that shapes this collector: no file maps an IPv4 address to an
interface.** IPv6 has one; IPv4 does not, and this is a missing fact, not a
missing path:

| question | IPv6 | IPv4 |
|---|---|---|
| address + prefix + interface | `/proc/net/if_inet6` (kernel scope and `IFA_F_*` flags included) | **no file** |
| addresses, unattributed | — | `/proc/net/fib_trie` (leaves `/32 host LOCAL`) |
| interface of a prefix | — | `/proc/net/route` |
| interface attributes | `/sys/class/net/<if>/` | same |

Crossing the last two IPv4 lines — "address X is inside prefix P, P is on eth0,
therefore X is on eth0" — is an inference that is silently wrong with two
interfaces on the same prefix, an address alias, or a VRF. It is rejected here
for the reason §1.3 exists: a wrong positive sends someone to a server at 3
a.m. Consequences: three tiers, one honest hole, and a **flat address list with
a nullable `dev`** — never an address nested under the interface it
"belongs" to, because nesting has nowhere to put the answer when attribution is
unknown.

**Sources, per fact.** Files first (§1.1); the ladder is per fact, because the
sources do not cover the same ground:

| fact | tier 1 | tier 2 | tier 3 |
|---|---|---|---|
| interface set | `/sys/class/net/*` | netlink | `ip link` |
| MAC, MTU, `type`, operstate, carrier, master, peer | `/sys/class/net/<if>/` | — | `ifconfig -a` |
| IPv6 address, prefix, scope, flags | `/proc/net/if_inet6` | netlink | `ip` |
| IPv4 address **with** `dev` | netlink | `ip -j addr` → `ip -o addr` → `ip addr` (busybox) | `ifconfig -a` |
| IPv4 address without `dev` | `/proc/net/fib_trie` | — | — |
| routes, both families | `/proc/net/route`, `/proc/net/ipv6_route` | `ip -j route show table all` → `ip -o …` → `ip route …` | `route -n` |

The sysfs tier reads exactly ten attributes per interface — `address`,
`addr_len`, `mtu`, `type`, `operstate`, `carrier`, `flags`, `iflink`, `master`,
`device` — and nothing else: no counters, no speed, no duplex, so a driver that
blocks on a link negotiation is never poked.

Sources are complementary, never averaged: `/sys` owns the link attributes,
`/proc` owns the routes, netlink owns IPv4 attribution. Where two sources
report the same field and disagree (§6.13 discipline), the conflict is
published: both entries keep their `source`, and a note names the field.

**Tier 2, netlink, and why it is not an exec.** `net.Interfaces()` and
`net.Interface.Addrs()` from the standard library speak `AF_NETLINK`
(`RTM_GETLINK`/`RTM_GETADDR`) to the running kernel: no dependency, no cgo, no
external binary, no root, and the attribution is the kernel's own. It is a
file-source equivalent, not a command, so it ranks above exec. Three
constraints keep it honest:

- **Linux only**, in `interfaces_linux.go` under `//go:build linux`, with an
  `interfaces_other.go` stub in the spirit of `engine/kernel_darwin.go` — so
  `go test` on a developer's machine exercises the file tiers against fixtures
  instead of reading the host's interfaces.
- **Gated on `ctx.Root.Live()`.** Netlink describes the *running* kernel, so it
  is consulted only when the audited root is the live host; otherwise the
  source publishes `outcome: not_attempted` with the reason. This is also what
  makes the collector testable: `enginetest` roots are never live, so the
  netlink tier can never leak the host's addresses into a fixture assertion.
- **Contract.** An `AF_NETLINK` socket is local IPC with the kernel, the
  category the Docker unix socket already occupies (§1.2). The CI gate traces
  `socket()` and allows only `AF_UNIX` and `AF_NETLINK` (§11).

`net` returns IPv4 addresses in 4- or 16-byte form with a mask in the matching
form; `Mask.Size()` on a 16-byte mask for a 4-byte address yields `120` where
the truth is `24`. Normalize with `To4()` **and** the mask's last four bytes
before reading the prefix, and test both forms: a plausible wrong prefix is
worse than a missing one.

**Tier 3, exec, last resort.** Capability check first (`ctx.Exec.LookPath`),
then the runner's timeout and output cap (§1.1). The order is decided by
evidence, not by version number: `ip -j …` (JSON), and when the output is not
JSON — an older iproute2 that rejects `-j`, or a busybox applet — `ip -o …`
(one record per line), then plain `ip …` text, which busybox does produce.
`ip` does not fall back to `ifconfig` for *attributes*: `/sys` already answered
them. `ifconfig -a` and `route -n` are the final tier, for hosts where neither
netlink nor `/proc` answered, and it is the tier that must be reported lossy:

- `ifconfig` reads `SIOCGIFADDR` and shows **one address per family per
  interface**: secondary addresses are invisible. A run whose IPv4 addresses
  come from `ifconfig` is `partial` and says so; it can never be `ok`.
- Two dialects must both parse: net-tools (`inet 10.0.0.2 netmask
  255.255.255.0 broadcast …`) and busybox (`inet addr:10.0.0.2 Bcast:…
  Mask:…`, `UP BROADCAST RUNNING MULTICAST MTU:1500`). This tier is not
  academic: busybox's `CONFIG_IP` defaults to `n`, so embedded images and
  appliances routinely ship `ifconfig` and `route` with no `ip` at all, and a
  stripped container or a hand-built image does the same. It is a fallback for
  a toolset nobody chose, not for a distro era — mainstream distributions have
  installed iproute2 since well before the hosts this probe is likely to
  audit.
- `route -n` and `netstat -rn` read the main table only, like
  `/proc/net/route`: no gain over the file tier, kept for the case where
  `/proc` is unreadable and `ifconfig` still answered.

**Route decoding traps**, both in tier 1, each producing a plausible wrong
answer:

- `/proc/net/route`: `Iface Destination Gateway Flags RefCnt Use Metric Mask
  MTU Window IRTT`; destination, gateway and mask are 32-bit hex in **host
  (little-endian) byte order**. `0000FFFF` is `255.255.0.0`, never
  `0.0.255.255`.
- `/proc/net/ipv6_route`: 32-hex-digit addresses in network order —
  `dest dest_plen src src_plen gateway metric refcnt use flags iface`, every
  field hex.
- Both files dump the **main table only** (ID 254): policy routing, the `local`
  table and `ip rule` are invisible. That is a limit of the source, published
  as the `tables_visible` field — see the verdict rules for why it is not a
  `partial`.

**Data**:

```jsonc
{
  "interfaces": [
    { "name": "eth0", "index": 2, "type": 1, "kind": "ether",
      "mac": "52:54:00:12:34:56", "mtu": 1500,
      "operstate": "up", "carrier": true,
      "flags": ["up", "broadcast", "multicast"], "flags_raw": "0x1003",
      "master": null, "peer_index": null, "physical": true }
  ],
  "addresses": [
    { "dev": "eth0", "family": "inet", "address": "192.168.1.10", "prefixlen": 24,
      "class": "private", "scope": null, "flags": null, "source": "netlink" }
  ],
  "routes": [
    { "family": "inet", "table": "main", "destination": "0.0.0.0", "prefixlen": 0,
      "gateway": "192.168.1.1", "dev": "eth0", "metric": 100,
      "flags": ["up", "gateway"], "flags_raw": "0x0003", "type": null,
      "source": "proc" }
  ],
  "tables_visible": ["main"],   // ["all"] when an `ip … table all` exec answered
  "sources": [ { "source": "sysfs|proc|netlink|exec",
                 "path": "class/net/eth0/operstate", "outcome": "read",
                 "value": "up", "detail": null } ]
}
```

- `type` is the raw `ARPHRD_*` number; `kind` is its decoded name (`ether`,
  `loopback`, `none` for `tun`, `ppp`, `tunnel`, `unknown`). The raw number is
  always published, so an unmapped kind is evidence rather than a hole. `kind`
  is how Phase 2 joins `vpn.instances[].interface` (§6.15) to its addresses.
  `physical` is the presence of the `/sys/class/net/<if>/device` symlink,
  `master` the bridge or bond that enslaves the interface (the symlink's
  basename), and `peer_index` the `iflink` of a veth or tunnel whose peer lives
  in another namespace: three sysfs facts, `null` when the attribute or the
  symlink is absent.
- `class` is **derived** from the address (loopback, link-local, private,
  unique-local, global, multicast) and always present; `scope` is the kernel's
  `RT_SCOPE`, present only when a source reports it (`null` for IPv4 from
  `/proc`, which has no such column). Two fields on purpose: averaging a
  derivation into a measurement is the `selinux` mistake (§6.7).
- `flags` names only the bits the collector knows; `flags_raw` is what the
  source printed, so an unknown bit is never dropped in silence — including
  the `RTF_*` mask of a route. `flags: null` means "this source cannot express
  it" (netlink has no address-flag word), `[]` means "looked, none".
- `destination` is the network address in canonical form (`0.0.0.0`, `::`) and
  the default route is `prefixlen: 0`: one vocabulary, no `default` string
  mixed into an address column. `gateway` is `null` for a connected route, and
  `type` (route type: `unicast`, `blackhole`, `unreachable`, …) is `null` when
  the source cannot express it — `/proc` cannot.
- `carrier` is `null` with a count in the note when the attribute returns
  `EINVAL`/`EOPNOTSUPP`, which virtual devices do: "down" would be a claim
  about the host (§1.3).
- Arrays are sorted (§1.6): `interfaces` by `index`; `addresses` by
  `(dev, family, address, prefixlen)` with a null `dev` first; `routes` by
  `(family, prefixlen descending, destination, metric, dev)`; `sources` by
  `(source, path)`. No lifetime, no counter, no timestamp anywhere: two runs on
  an idle host must produce identical bytes.
- `sources[]` uses §6.13's closed vocabulary — `read`, `absent`, `denied`,
  `unparsable`, `not_attempted`, `failed` — with the path root-relative (§6.8)
  and `null` for netlink and exec. `absent` for a file that was not there
  (no IPv6 on this kernel), `not_attempted` for a tier skipped by a condition
  (netlink in a fixture root or offline). One entry per consulted artifact, so
  the sysfs tier makes the list grow linearly with the interface count — that
  is what publishing negative evidence costs, and the 512-interface cap bounds
  it.

**Verdict rules.**

- `ok` when every consulted source has an outcome and no expected one failed:
  interfaces from `/sys`, IPv6 from `/proc/net/if_inet6` or netlink, IPv4
  attributed, routes from `/proc` or `ip`. An `absent` artifact that means
  "this kernel does not do that" is an answer, not a gap — no
  `/proc/net/if_inet6` is "no IPv6 here", `outcome: absent`, still `ok`
  (§6.13's line between `unknown` and `not_found`).
- `partial` (`incomplete_data`) when an IPv4 address carries `dev: null` — the
  attribution hole, named as ours — and when the `ifconfig` tier answered,
  because its secondary addresses are invisible by construction.
- `partial` (`permission_denied`, `budget_exceeded`) when a file that should
  have answered was refused, or a cap was hit; the note names the path or
  **our** budget, never the host (AGENTS rule 8).
- `error` (`not_found`) only when nothing answered at all — the empty-root case
  of the conformance suite: no `/sys/class/net`, no `/proc/net/route`, no `ip`.
- **`tables_visible` is not a degradation.** A host whose policy tables we
  cannot see is `ok` with `tables_visible: ["main"]`; turning that into
  `partial` would fire on every host that never configured policy routing,
  which is the finding nobody reads (§6.15's argument about CNIs). The field is
  the disclosure, Phase 2 reads it, and the collector does not guess whether a
  second table exists.
- **Never `permission_denied` for a missing `dev`**: no privilege makes
  `/proc/net/fib_trie` name an interface, and naming root as the remedy would
  send the operator after the wrong thing.

**Deliberately not collected.** Address lifetimes (`valid_lft`,
`preferred_lft`) and interface counters change between two reads of the same
host and would break §1.6; `qdisc`, `txqlen` and `altname` are not addressing;
`ip neigh` is a volatile cache; `ip rule` is a separate fact set (§12); other
network namespaces are invisible from the probe's namespace by construction and
are not a gap to fill.

**Budgets**: ≤ 512 interfaces, 4096 addresses, 4096 routes (over-cap is
`partial`/`budget_exceeded` with the cap named); `/proc/net/fib_trie` ≤ 8 MiB,
each route table ≤ 4 MiB, `/proc/net/if_inet6` ≤ 1 MiB, each `/sys` file ≤
4 KiB, exec output capped by the runner. No walk beyond `/sys/class/net/*`, no
sleep, no sampling.

**Non-root**: complete. Nothing here needs root, and the matrix (§7) says so.
The two failure modes are a masked `/proc` (container hardening) and a sandbox
that refuses `AF_NETLINK`; both land on the file tiers.

**Offline (`--root`)**: `skipped` with `offline_mode` (`Meta.RuntimeOnly: true`,
engine-enforced, §4) — every source is the running kernel.

**Meta**: `Name: "ip"`, `Summary: "Interfaces, addresses and routes"`,
`RuntimeOnly: true`, `Privileged: false`, `Priority: 10` (cheap identity: a few
hundred short reads and at most one netlink dump), not exclusive, not
prerequisite, no `Stub`.

**Costs and delivery**: no new error code, no engine change (`ctx.Root.Live()`
already exists), **no dependency** — `net` is the standard library, so a new
line in `go.mod` is the signal that something went wrong — and no
`keywords.yaml` block: `ARPHRD_*`, `IFF_*` and `RTF_*` are closed kernel enums,
so they live in code beside the parser, exactly like the socket-state table of
§6.9. Three commits, each green alone: (1) the file tiers, `all/all.go`, the
DATA-CHANGELOG row for the version this first ships in; (2) the netlink tier
plus its non-Linux stub and the `socket()` gate of §11; (3) the exec tiers.
§11 lists the fixtures.

### 6.17 Processes (`processes`)

**Goal** (per user): list what runs on the host, grouped by what supervises it,
cascades included. Every other collector publishes one half of that answer —
`systemd` says a unit exists and is enabled, `containers` says a container
exists, `supervisors` says a program is declared — and none of them published
*which process belongs to what*. This collector publishes that edge, plus the
identity a service inventory needs anyway: who, as whom, and since which tick.

**Why `/proc` and not `ps`.** `ps` is an exec, its output format is
version-dependent, and the audited host may not have it (§1.1). Five reads per
process — `stat`, `status`, `cgroup`, `comm`, `cmdline` — give more than
`ps aux` does, with no binary and no parsing dialect.

**The facts, and the three that took thought.**

- `cgroup` is the join key (§3.1), read from `/proc/<pid>/cgroup`, which is
  world-readable: **the graph is buildable without root**, unlike the socket
  attribution of §6.9. A v1 host publishes `cgroup_v1` (the `name=systemd`
  line) because a legacy server is this tool's audience; a unified host
  publishes `cgroup` and leaves `cgroup_v1` null. `cgroup_version` says which
  kind of host it is, once, for the whole audit.
- `ns_pids` is the second. `/proc/<pid>/status` reports `NSpid: 4812 1` — the
  host PID then the PID inside each nested namespace, innermost last — and that
  is the only way to say "this process is a container's init" without joining a
  namespace. Without it, a container's interior (§6.18) needs either `nsenter`
  (exec, root) or a guess from the lowest PID in a cgroup, and the guess is
  wrong after every `docker restart`, because the old PID can still be a zombie
  in the same cgroup.
- `cmdline` publishes **argv0 only** by default. A command line is the one
  place a password arrives on a legacy server (`-p hunter2`, `--token=…`,
  `--mysql-password=…`), the audit is archived and transmitted (§3), and no
  allowlist can be written for arbitrary argv — a denylist would be defeated by
  the first vendor inventing a flag, which is exactly the argument §6.15 makes
  about VPN directives. The service inventory needs the edge, not the flags:
  `argv0` names the program, `cgroup` places it, `comm` matches it, `exe`
  resolves it. Full argv is available under `--collect-argv`, off by default —
  the same bargain as `--collect-raw-pkgdb`: the operator who needs to re-parse
  takes the risk knowingly, and the default audit carries none of it.

**Data**:

```jsonc
{
  "cgroup_version": 2,                 // 1 | 2 | 0 (no cgroup filesystem)
  "clock_ticks": 100,                  // USER_HZ, so start_ticks can be seconds
  "boot_time_unix": 1762000000,        // /proc/stat btime; constant for the boot
  "kernel_threads": 48,                // rows with no exe and no argv
  "truncated": false,
  "processes": [                       // sorted by pid
    { "pid": 1, "ppid": 0, "pgid": 1, "sid": 1,
      "comm": "systemd", "exe": "/usr/lib/systemd/systemd",
      "state": "S",                    // the kernel's letter, verbatim
      "uid": 0, "euid": 0,
      "cgroup": "/init.scope",         // unified path; null on a v1 host
      "cgroup_v1": null,               // name=systemd line on a v1 host
      "ns_pids": [1],                  // host pid, then inner pids
      "start_ticks": 1,                // /proc/<pid>/stat field 22
      "cmdline": ["/sbin/init"] }      // argv0 only, unless --collect-argv
  ]
}
```

- `state` is the letter from `stat` field 3 and is not translated: `D` is
  uninterruptible sleep and `Z` is a zombie, and calling both "running" hides
  an NFS hang.
- A kernel thread has no `exe` (the link does not resolve), no argv, and a
  `comm` in brackets. It is published like any other row with `exe: null` and
  `cmdline: []`, and counted in `kernel_threads`, because a consumer that
  counts rows as services must be able to subtract them without guessing from
  the name.
- **`boot_time_unix` is a timestamp in `data`**, against the letter of §1.6 and
  with its reason: it is constant for the life of a boot, `audit.boot_id` says
  which boot, and `start_ticks` without it is an unintelligible number. Age is
  `now − (boot_time_unix + start_ticks/clock_ticks)`, computed by the consumer
  and never published as a duration (§6.15's rule about handshake age).
- `clock_ticks` exists so nobody hardcodes `100`: `USER_HZ` is 100 on every
  Linux the probe supports, and a field that says so costs four bytes and one
  wrong assumption less.

**Budgets**: 8192 processes, 512 bytes read from each `cmdline`, each
`/proc/<pid>/status` capped at 64 KiB. Over budget →
`partial`/`budget_exceeded`, the subset sorted by pid (so two runs truncate
identically, §1.6) and the note naming *our* cap (AGENTS rule 8). `truncated`
describes the process list; under `--collect-argv` a row whose argv was cut
carries `argv_truncated: true` rather than a silently shortened vector — a
half-published command line reads like the whole one.

**Non-root**: the graph is complete — `stat`, `status`, `cgroup`, `comm` and
`cmdline` are world-readable — and `exe` is not: reading
`/proc/<foreign-uid>/exe` needs `CAP_SYS_PTRACE`. So the result is
`partial`/`incomplete_data` with a note carrying how many `exe` values are
missing **and stating that the join is intact**; without that second half the
local phase reads `partial` as "no tree" and rebuilds the name-matching
heuristic this collector exists to abolish. `hidepid=` on `/proc` degrades
everything at once: `skipped`/`permission_denied`, named as such.

**Offline (`--root`)**: `RuntimeOnly: true` → `skipped`/`offline_mode`. An image
has no processes, and a container's interior is §6.18's business.

**Meta**: `Priority` 20 (after `init` and the cheap identity collectors, before
the ones that only declare), `RuntimeOnly: true`, `Privileged: false`, not
prerequisite, not exclusive.

**Costs**: no new error code, no dependency, no exec. The one engine change is
a `ctx.CollectArgv` boolean beside `ctx.RawPkgDB` — a shared-contract addition
that lands on its own `engine/<topic>` branch in its own commit (AGENTS.md),
not inside the collector's. Otherwise ~40 lines of Go and the fixtures of §11.
The table is a few hundred KB on a busy host.

### 6.18 Containers (`containers`)

**Goal** (per user): which containers run, under which runtime, with what
lifecycle promise, what is declared *inside* them, **what they wrote where no
mount took it** (`writable` — the one place a container can leak), and **what
they are allowed to do** — how far their reach into the host goes (`mounts`),
which host namespace they share (`namespaces`), whom they run as (`user`),
which permissions they were granted (`security`), and what the daemon itself was
configured to allow (`runtimes[].daemon`). This is the middle of
the cascade: `systemd` starts `docker.service`, docker starts the client's
containers, and the ones that ship an init run services of their own inside.
Without this node the graph has a hole exactly where the client's workload
lives — and the inventory half of this section answers "what exists", which
is the question nobody gets breached by.

**Why it is no longer a field of `packages`.** `packages` enumerates containers
because it must — a container's package DB lives in its merged directory — and
it published that enumeration as a side effect. That was wrong in four ways,
and only the first is cosmetic: the status of a container inventory was the
status of a package scan (`partial` because one container had no dpkg, `skipped`
because the socket was denied — neither is a fact about containers); the
inventory was Docker-only, so a `containerd` or rootless `podman` host published
an empty list with `ok`, which is silent absence, the failure §1.3 exists to
forbid; the shape carried `id`, `name`, `image` and `state` — four fields out of
the response it had already parsed — and dropped everything that answers "under
what, and will it come back"; and two collectors
would have published two container lists with different membership the moment a
second runtime was added. **One owner per fact.**

**Silent absence is the bug this section is built around.** If a runtime is
present and we could not ask it, the answer is `partial` with the reason, never
`containers: []` with `ok`. "No containers on this host" and "I could not see
the containers on this host" are different reports, and the second one is how a
host gets breached by an audit that looked clean. Detecting presence is
deliberately independent of the answer: a binary under the configured paths, a
`docker-proxy`/`containerd-shim`/`conmon` process, or a `docker`/`containerd`
cgroup scope proves that a runtime exists — and therefore that an empty list is
a gap, not an answer.

**Runtimes, and the honest limit of each.**

| Runtime | Source | What we get | Cost |
|---|---|---|---|
| docker | `GET /containers/json?all=true` + `GET /containers/{id}/json` + `GET /version` + `GET /info` | everything below | the HTTP client of §6.10, already written |
| podman (rootful, rootless) | the same API surface (`/v1.40/libpod` compatible) on the system or the per-user socket | the same fields, minus whatever that socket refuses | the same client; socket paths in `keywords.containers.sockets` |
| containerd / CRI / k3s / cri-o | **no protocol in v1** | the cgroup subtree, its processes, and the shim that owns them | zero: §6.17 already read it |
| LXC / `systemd-nspawn` | `/var/lib/lxc/*/config`, `/etc/systemd/nspawn/*.nspawn` | declared, never observed | a §12 candidate, not v1 |

containerd is the one place where the *right* answer needs a decision this
version refuses to make quietly: its API is gRPC, `net/http` speaks h2c only
with `golang.org/x/net/http2`, `ctr` and `crictl` are execs whose output is
version-dependent and whose binary is not installed by construction. So the
facts we can publish without lying are the ones the kernel carries: a
`containerd-shim-runc-v2` process, its children, and a `/kubepods/...` cgroup
path. That row is published with `source: "cgroup"`, `name: null`,
`image: null`, and a note saying the interior of a CRI container is invisible to
this version. A name guessed from a cgroup path is the wrong positive that sends
someone to a server at 3 a.m. (AGENTS rule 7).

**Data**:

```jsonc
{
  "containers": [                       // sorted by (runtime, id)
    { "id": "7f4174e3f2fb…",            // the daemon's id; a cgroup's basename when cgroup-only
      "name": "forgejo",                // null when the source cannot name it
      "runtime": "docker",              // docker | podman | containerd | crio |
                                        // lxc | systemd-nspawn | unknown
      "source": "docker_api",           // docker_api | podman_api | cgroup | config
      "image": "codeberg.org/forgejo/forgejo:16",   // null for cgroup-only
      "distro": { "id": "alpine", "version_id": "3.23.6" },  // the container's own
                                        // os-release, read inside its root; null when
                                        // the image carries none (distroless) — never
                                        // the host's identity (§6.10 used to read it)
      "created_at": "2026-11-10T12:02:22Z",         // creation, not uptime
      "state": "running",               // created | running | paused | restarting |
                                        // exited | dead | unknown
      "health": "healthy",              // healthy | unhealthy | starting | none | unknown
      "exit_code": null,                // null while running, not 0
      "oom_killed": false,
      "restart_count": 0,
      "restart_policy": "unless-stopped",  // the runtime's own name, null if unaskable
      "restart_max_retries": 0,
      "pid": 2779351,                   // the container's init, host side; null if stopped
      "cgroup": "/system.slice/docker-7f4174e3f2fb….scope",
      "ports": [                        // the daemon's published map, sorted
        { "host_ip": "0.0.0.0", "host_port": 3000,
          "container_port": 3000, "proto": "tcp" }
      ],
      "user": {                         // Config.User, and what it resolves to
        "raw": "",                      // "" = the image declares none = uid 0,
                                        // an answer, never unknown (OCI default)
        "uid": 0, "gid": 0              // read from the container's own
                                        // /etc/passwd through `interior`;
                                        // null when that root was unreadable
      },
      "mounts": [                       // sorted by (destination, source)
        { "type": "bind", "source": "/srv/forgejo", "destination": "/data",
          "rw": true, "propagation": "rprivate",
          "driver": null, "options": [] }
      ],
      "writable": {                     // what it wrote where no mount took it
        "bytes": 1097728,               // SizeRw of its write layer; null when not
                                        // measured (our budget, a cgroup-only row);
                                        // a number only when the daemon counted it
        "paths": [                      // /changes, sorted by (path, kind)
          { "path": "/var/lib/app/db.sqlite", "kind": "added" }
        ],
        "truncated": false,             // our cap cut paths[]: a lower bound
        "outcome": "read"               // read | absent | denied | failed |
                                        // unparsable | not_attempted — the change
                                        // list's outcome, not the byte count's
      },
      "namespaces": {                   // HostConfig's own modes, verbatim;
                                        // "" or an absent field → null = "this
                                        // container declares nothing"
        "network": "forgejo_default",   // <network name> | bridge | default |
                                        // host | none | container:<id> | null
        "pid": null,                    // no explicit mode declared
        "ipc": null, "uts": null, "cgroup": null,
        "userns": null                  // "" here means the *daemon* decides;
                                        // runtimes[].daemon answers that one
      },
      "security": {                     // the permission set, verbatim
        "privileged": false,
        "cap_add": [], "cap_drop": [],  // sorted; the runtime's own names
        "devices": [                    // sorted by path
          { "path": "/dev/kmsg", "permissions": "rw" }
        ],
        "security_opt": [],             // apparmor=unconfined, seccomp=unconfined,
                                        // no-new-privileges, label=disable — verbatim
        "apparmor_profile": "docker-default",  // the response's own field
        "seccomp_profile": null,        // same; null when the response has none,
                                        // and never read as "unconfined": that
                                        // spelling lives in security_opt
        "readonly_rootfs": false
      },
      "labels": {                       // allowlist: keywords.containers.publish_labels
        "com.docker.compose.project": "forgejo",
        "com.docker.compose.service": "server"
      },
      "interior": {                     // below
        "source": "proc_root",          // proc_root | merged_dir | none
        "outcome": "read",              // read | absent | denied | unparsable
        "init_system": "openrc",
        "pid1_exe": "/sbin/init",
        "declared": [ { "name": "sshd", "kind": "openrc", "expected": true } ],
        "truncated": false
      }
    }
  ],
  "runtimes": [                         // sorted by runtime; presence, not inventory
    { "runtime": "docker", "detected": true, "answered": true,
      "socket": "var/run/docker.sock", "version": "28.4.0", "containers_seen": 6,
      "daemon": {                       // GET /info, one call per runtime; null
                                        // when it did not answer (see sources[])
        "security_options": ["name=apparmor", "name=seccomp,profile=builtin",
                             "name=cgroupns"],
                                        // verbatim, in the daemon's order. The
                                        // four that carry posture are
                                        // name=userns (remap effective), name=rootless,
                                        // name=selinux, name=no-new-privileges —
                                        // and the sample has none of them: this
                                        // container's uid 0 above is this
                                        // host's uid 0, which is why the two
                                        // blocks are read together
        "ipv4_forwarding": true,
        "live_restore": false,
        "logging_driver": "json-file",
        "warnings": [                   // the daemon's own words; budget 16
          "DEPRECATED: The \"api-cors-header\" config parameter …"
        ]
      } }
  ],
  "sources": [                          // sorted by (source, path) — §6.13's discipline
    { "source": "socket", "path": "run/containerd/containerd.sock",
      "outcome": "not_attempted",
      "detail": "gRPC API, no client in this version (§12)" }
  ]
}
```

- **`restart_policy` is the container's `UnitFileState`.** Without it, "should
  run and does not" is uncomputable for the only part of the host that holds
  the client's actual workload. `no` means someone started it by hand and it
  will not come back after a reboot; `always`, `unless-stopped` and
  `on-failure` are three different promises, and collapsing them into a boolean
  loses the one that matters (`unless-stopped` survives a daemon restart, `no`
  does not).
- **`labels` is an allowlist, not a dump.** `com.docker.compose.*` (project,
  service, working_dir, version) and `org.opencontainers.image.*` (source,
  revision, version). Container labels routinely carry secrets —
  `traefik.http.middlewares.*.basicauth.users` is a bcrypt hash per user,
  `com.docker.compose.project.config_files` carries paths, label-schema blobs
  carry build metadata — and an archived audit is not the place. Adding a key
  to `keywords.containers.publish_labels` is a reviewed change like any other
  tunable (§2).
- **`pid` is the container's init as the host sees it**, and what
  `/proc/<pid>/root` resolves to; the whole interior below depends on it. `null`
  for a stopped container is a fact, not a gap.
- **`created_at` is published, `started_at` is not.** Creation is an image fact
  and stable; uptime is a clock. Age comes from `processes[].start_ticks` when
  it is wanted (§6.17), which is also the field that makes a PID's identity
  survive reuse.
- **`distro` is the container's own, never the host's.** Read inside the
  container's root — merged dir when the graph driver has one,
  `/proc/<pid>/root` otherwise — because a consumer building an SBOM must
  namespace the packages against the distribution that *shipped* them. A
  distroless image answers `null`, which is an answer; substituting the host's
  os-release is the mistake §6.3 re-anchoring exists to prevent, and it is
  invisible in the final document.
- `exit_code` is `null` while running, never `0`: a running container has not
  exited, and a `0` there reads as a clean run in every consumer's grouping.
- **`user` is a declaration and `uid` a resolution; neither is a verdict.**
  `raw` is `Config.User` verbatim, and `""` means the image declares none —
  which is uid 0 in the specification, so an empty `raw` is *root*, not
  *unknown*. It is the one place this collector reads a default as a fact, and
  the reason is that the default is written in the format's specification, not
  left to the daemon's mood. `uid`/`gid` are resolved against **the container's
  own** `/etc/passwd`, read through `interior` (`merged_dir` when the graph
  driver has one, `proc_root` otherwise), so an unreadable root gives `null`
  with `interior.outcome` naming the cause — never `0`, never guessed. What
  that uid means *on this host* (root; an account with a login shell; an
  account nobody ever created) is the join with `accounts` (§6.20) and it is
  made by the consumer: `shell` belongs to §6.20, and a copy of it here would
  be a second owner of one fact.
- **`mounts[]` is the container's reach into the host, not a list of paths.**
  `Mounts[]` and `HostConfig.Binds` merged into one record shape, sorted by
  `(destination, source)`, budgeted at 64 entries per container. `type` is the
  runtime's own word (`bind`, `volume`, `tmpfs`, `npipe`); `source` is a host
  path for a bind and a volume name for a volume; `driver` is a volume's
  driver. A *local* volume whose driver options carry `device=/` and `o=bind`
  is published as `type: "volume"` with those `options[]` — it is a volume and
  it is a host path, and the collector publishes both halves instead of
  reclassifying one into the other: the consumer that wants "equivalent to a
  bind mount" has every word it needs, and the one that wants the daemon's
  account of it gets that. Over budget → `partial`/`budget_exceeded` with our
  cap in the note (AGENTS rule 8), never a silently short list that reads as
  "the container has 64 mounts".
- **`writable` is the leak metric, and it is not `GraphDriver.Data.WorkDir`.**
  `bytes` is `SizeRw`, which the daemon computes only for
  `GET /containers/{id}/json?size=1`: the size of the container's write layer.
  A mount is **not** part of that layer, so the number is exactly the writes no
  volume and no bind took — state that disappears the next time the container
  is recreated. `paths[]` is `GET /containers/{id}/changes`, sorted by
  `(path, kind)`, `kind` spelled `modified`/`added`/`deleted` (a `deleted` entry
  is an overlay whiteout — an image file masked, not a write) and `unknown` for
  a value the API did not define. The two halves answer one question together:
  the size ranks the containers, the path names the culprit, and neither
  answers it alone.
  **`WorkDir` answers none of it.** It is overlayfs' own scratch directory —
  copy-up staging, a few kilobytes, never the container's writes. The layer is
  `UpperDir`, and on a containerd-snapshotter host (Docker 29's default)
  `GraphDriver.Data` is `null` altogether: a measurement indexed on the graph
  driver reports "no leak" on a growing share of hosts, which is the silent
  absence §1.3 forbids. Two API calls serve every driver instead, and neither
  needs the layer's path on disk, a root, or a walk of our own.
  Both calls make the daemon walk the layer, so the measurement is budgeted
  (`keywords.containers.budget.max_writable_scans`, 64 per audit, taken in
  sorted id order so two runs measure the same subset): past it `bytes` stays
  `null` and the cut is named in a note as ours. `max_writable_paths` (256)
  cuts `paths[]` with `truncated: true` and `partial`/`budget_exceeded`; the
  byte count is unaffected, because it is the daemon's count and not ours.
  `bytes: null` means *not measured* — a cgroup-only row (`outcome: absent`), a
  container past our budget, or a daemon that answered the inspect without the
  size — while a number, `0` included, is a count the daemon made (the
  reference daemon reports one block, 4096 bytes, for a layer that holds
  nothing, which is why the field is a pointer and not an int). `outcome` describes
  `paths[]`, not `bytes`: a measured size whose listing the daemon refused is
  `denied` with a non-null `bytes`, and the result degrades the way a denied
  `interior` does, because half an answer is a gap and not an empty layer.
- **`namespaces` is what the container shares with the host, in the runtime's
  own words.** `network`, `pid`, `ipc`, `uts`, `cgroup`, `userns`, each the
  verbatim `HostConfig` mode (`host`, `bridge`, `default`, `none`,
  `container:<id>`, a network name). `null` is the empty or absent field —
  "this container declares nothing" — and what that means depends on the field:
  for `pid`, `ipc`, `uts` and `cgroup` it is the container's own namespace
  (the empty mode is the API's default); for `network` it is the daemon's
  default network; for `userns` it is the daemon's `userns-remap` decision,
  which `runtimes[].daemon` answers because only the daemon knows it. A
  `host` here is where every namespace-escape review starts, and
  `container:<id>` is the fact that two containers are one for the purpose of
  isolation — the shape compose's `network_mode`/`ipc` sharing arrives in.
- **`security` is the permission set, and nothing in it is collapsed.**
  `privileged`, `cap_add`/`cap_drop` (sorted, the runtime's own names),
  `devices` (sorted by path, with `permissions`), `security_opt` (sorted
  verbatim strings: `apparmor=unconfined`, `seccomp=unconfined`,
  `no-new-privileges`, `label=disable` are all this one field), the profile
  names the response carries (`apparmor_profile`, `seccomp_profile`, `null`
  when it carries none), and `readonly_rootfs`. `cap_add` containing `ALL` is
  not re-spelled `full-privileges`: the consumer that wants the collapsed
  verdict can collapse it, and the one that wants to know *which* capability
  was granted cannot recover it from a verdict.
- **`daemon` is the one fact no container can carry.** `GET /info`, one call
  per runtime on the client §6.10 already wrote, and it publishes verbatim:
  `security_options[]` in the daemon's own order (`name=apparmor`,
  `name=seccomp,profile=…`, `name=selinux`, `name=userns`, `name=rootless`,
  `name=cgroupns`, `name=no-new-privileges` — the complete list of v28.4.0's
  `fillSecurityOptions`, not a guess about it), `ipv4_forwarding`,
  `live_restore`, `logging_driver` and `warnings[]`. It is the only source
  that answers `userns` on a host where the flag sits in the systemd unit's
  `ExecStart` and no `daemon.json` exists to read: the declaration lives in a
  file, the effect lives in the daemon, and a collector that read only the file
  would publish "no user namespace" about a host that has one. Note what is
  *not* there: the response has no `rootless` field — that answer is
  `name=rootless` inside `security_options`, which is why nothing in this
  block is parsed into a friendlier shape. The remap range itself is not
  published either: it needs file parsing, and no verdict needs it, because
  `name=userns` present (or `name=rootless`), read next to the same container's
  `namespaces.userns`, already answers whether that container's uid 0 is the
  host's uid 0. `warnings[]` is published because the daemon writes its own
  misconfigurations there — an API bound to `tcp://` without TLS is announced
  by the daemon itself, and a collector that discarded that string would be
  filtering what the daemon was trying to say; budget 16 entries, verbatim, no
  interpretation. `logging_driver` is a name and stays a name: the driver's
  *options* (`max-size`) are in neither this response nor any file that is
  guaranteed to exist, so "unbounded logs" is a rule that must answer
  `not_evaluable` rather than read a default as a configuration. When the call
  refuses, `daemon` is `null` and `sources[]` names `GET /info` with its
  outcome: the gap is published, and the report's posture rules become
  `not_evaluable` instead of answering a question nobody asked the daemon.

**The interior — reading a container's root without entering it.** `/proc/<pid>/root`
is the container's mount-namespace root, readable by this process (root, or
`CAP_SYS_PTRACE` for a foreign uid), and structurally identical to the directory
`--root` accepts. Three things come out of it, all config-level, no exec, no
write:

- the container's `init_system`, by the same detection `init` (§5) applies to
  PID 1: `proc/1/comm` inside that root is the container's init, and
  `/etc/runlevels`, `/run/openrc`, `/etc/systemd/system`, `/etc/service`,
  `/etc/s6-overlay` say which one;
- `declared[]`: what that init says should run — OpenRC runlevel symlinks,
  enabled systemd unit files, s6/runit service directories, supervisord
  `[program:*]`. Bounded at 256 names per container, sorted by `(kind, name)`;
- `outcome`, in §6.13's vocabulary, so that "this container is distroless and
  declares nothing" stays distinguishable from "I could not look".

The same detection runs on the host for `openrc` (§6.2), `systemd` (§6.1) and
`supervisors` (§6.19), so it lives once, in `internal/svc/` — the `internal/pkgdb`
precedent, and the same reason: a second implementation of "what does this root
declare" drifts from the first, and the drifting one is the one nobody reviews.
The cost is that the refactor lands *before* the third caller, in its own
commit, with `openrc`'s and `systemd`'s fixtures proving the extraction changed
nothing.

**What the interior cannot say, and v1 does not pretend to.** A container's
runtime state — unit X active, `rc-status` output, service Y stopped — lives in
that container's `/run` and behind its init's socket. Reading
`/proc/<pid>/root/run/openrc/*` or `/run/systemd/*` gives files, not a
manager's verdict, and `systemctl --root=` reads unit files only. So `declared[]`
is a declaration and `init_system` is a fact, while **"is it running" is not
published here**. Two ways to get it, both refused in v1 and both written down
in §12: `--root /proc/<pid>/root` plus a live-mode flag (the engine currently
forces `RuntimeOnly` collectors to `skipped` in `--root`, and
`/proc/<pid>/root/proc` *is* a live procfs — promising, and an engine decision,
not a collector's), or `docker exec` (an exec with a write-shaped plumbing
problem: the binary has to get in, and §1.2 does not bend for convenience).

**Status**: `ok` when every detected runtime answered and every container got an
id; `partial`/`permission_denied` when a socket exists and refuses (the classic
non-root case: `/var/run/docker.sock` is 0660 `root:docker`);
`partial`/`incomplete_data` when a merged dir or a proc root refused, with the
container named; `partial`/`incomplete_data` **and the runtime named** when a
runtime is detected and did not answer — the silent-absence rule; the same
`partial` with the runtime named when `GET /info` refused: the inventory is
intact, the `daemon` posture facts are not, and `ok` here would let a report
present an unanswered `userns` question as a configured one; `ok` with
`containers: []` only when no runtime is detected at all, and then `sources[]`
names every path that was consulted and came back absent.

**Non-root**: root or the runtime's group for the sockets. A rootless podman
socket is per-user and unreadable from another account: `denied`, with the path
and the uid named. The cgroup-only tier works unprivileged for reading, which is
why a `containerd` host degrades to *anonymous containers* rather than to
nothing.

**Offline (`--root`)**: `RuntimeOnly: false`, and this is the odd case worth
writing down — a mounted image has no socket, so `containers: []`, `runtimes: []`
and `ok`, with a note that an image carries no *running* container. The interior
of an image is audited by pointing the probe at that root directly, which is the
config-level audit §4 describes; the container inventory is a live-host fact by
nature.

**Meta**: `Priority` 60, `RuntimeOnly: false`, `Privileged: true`, not
prerequisite, not exclusive.

**Envelope consequence.** `packages.containers[]` is removed (§6.10) and
`packages[].container` keeps the id, so no package record loses its container
and the audit as a whole loses nothing: one fact changes owner, gains a dozen
fields and stops being reported under a status that was never about it. The
container's `distro` moves with it and gains a second source (§6.10 no longer
reads os-release), so a btrfs/zfs host keeps a distro it used to lose.
`schema_version` stays `1.0.0` — the envelope's structure is unchanged and this
`data` payload is outside the schema by design. `probe.version` moves with it
(pre-1.0, so a removal rides the minor) and the seven `DATA-CHANGELOG.md`
rows each name the version their change first ships in; two of them are this
section's — this collector new, `packages` `containers[]` removed. The other
five: §6.17, §6.19 and §6.20 new, §6.1's inventory half, §6.9's `cgroup`. A
consumer that needs both during a transition gates on `probe.version`, which is
the only thing that keeps that promise true.

**Costs**: no dependency, no exec, one `keywords.containers` block (sockets,
`publish_labels`, budgets: 1000 containers, 64 labels, 64 ports, 64 mounts,
256 declared names, 16 daemon warnings, 8 MiB per API response, 10 s per
request), and one more call per runtime on a client that already exists —
`GET /info`, same dial, same budget, `daemon: null` when it refuses. The shared
detection package of `internal/svc/` is the real cost, and it is paid before
the third caller rather than after.

### 6.19 Supervisors (`supervisors`)

**Goal** (per user): the supervision layers that are not the init system —
`supervisord`, `s6` (including s6-overlay), `runit`, `dinit`, `tmux`, `screen`
and `@reboot` cron — with what each one *declares*. This collector publishes the
declaration and the presence markers; the process table (§6.17) publishes the
observation; §3.1 forbids the join here, and the split is the whole value of the
section.

**Why the split matters.** A supervisor has two truths: the names it says it
will run, and the processes it actually runs. Publishing the first here and the
second there is what makes "declared and absent" computable — which is the only
interesting finding of this collector. A collector that reported `state: up`
from a pidfile would report it about a supervisor whose every program is
crash-looping, and it would be right about the pidfile.

**The ladders**, in `keywords.supervisors`:

| Kind | Declaration | Presence markers | Should-run evidence |
|---|---|---|---|
| supervisord | `/etc/supervisor/supervisord.conf` + `conf.d/*.ini`, `/etc/supervisord.conf` + `/etc/supervisord.d/*.ini` (RHEL packaging), `[include]` one level (cap 8), `[program:x]` → `command`, `autostart`, `autorestart`, `user`, `numprocs` | `/run/supervisord.pid` (pidfile), `/run/supervisor.sock`, `/var/run/supervisord.sock` (socket) | `autostart=true` |
| s6 / s6-overlay | `/etc/service/*/` and `/etc/s6-overlay/s6-rc.d/*/` — a `run` script, or `type: oneshot` (published with `oneshot: true`) | `/run/s6/`, `/run/service/` (rundir) | no `down` file; a oneshot's own `type: oneshot` |
| runit | `/etc/service/*/run`, `/etc/sv/*/run` | `/run/runit/`, `/etc/runit/runsvdir` (rundir) | no `down` file |
| dinit | `/etc/dinit.d/*` | `/run/dinit` (rundir) | service enabled in `boot` |
| tmux | — (a tmux server declares nothing on disk) | `/tmp/tmux-<uid>/<socket>` (socket) | n/a |
| screen | — | `/run/screen/S-<user>/<pid>.<tty>`, `/var/run/screen/…` (session) | n/a |
| cron `@reboot` | `@reboot` lines in `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*` and `…/tabs/*` (root) — `atjobs/` and `atspool/` sit beside them on any host with `at` installed and are not crontabs: they are pruned before the walk looks, not read and then discarded | `/run/crond.pid` (pidfile) | `@reboot` present |

**Every path in the markers column is configuration, not code.** It lives in
`keywords.supervisors.markers`: `paths[]` pairs a `supervisor`, an absolute
`path` and the `kind` it publishes as; `tmux` and `screen` carry the `dirs`,
the `dir_prefix` (`tmux-`, `S-`) and the `max_entries` of the two enumeration
ladders. The marker vocabulary is closed — `pidfile`, `socket`, `rundir`,
`session` — because Phase 2 branches on these words exactly as it branches on
the error codes of §3, and because "rundir" is what `/run/s6` is: calling a
directory a pidfile would be a lie no consumer could undo. A marker path that
is absent is a `sources[]` row like any other; the absence of a marker is only
*publishable* because the path was configured, which is why the list is
configuration and not a constant in the binary.

**Data**:

```jsonc
{
  "supervisors": [                      // sorted by (kind, instance)
    { "kind": "supervisord",
      "instance": "default",
      "config_paths": ["etc/supervisor/supervisord.conf",
                       "etc/supervisor/conf.d/app.conf"],
      "outcome": "read",                // read | absent | denied | unparsable
      "declared": [                     // sorted by name
        { "name": "app", "command_exe": "/usr/local/bin/app",
          "expected": true, "evidence": "autostart=true",
          "user": "www-data", "processes": 2 }
      ],
      "markers": [                      // sorted by (kind, path)
        { "kind": "pidfile", "path": "run/supervisord.pid", "detail": null },
        { "kind": "socket",  "path": "var/run/supervisord.sock", "detail": null }
      ],
      "observed": "up",                 // up | down | unknown
      "sessions": null },               // screen only: an integer; null elsewhere
    { "kind": "screen", "instance": "alice",
      "config_paths": [], "outcome": "read", "declared": [],
      "markers": [ { "kind": "session",
                     "path": "run/screen/S-alice/1234.pts-0.host",
                     "detail": "pts-0" } ],
      "observed": "up", "sessions": 1 },
    { "kind": "tmux", "instance": "default",
      "config_paths": [], "outcome": "read", "declared": [],
      "markers": [ { "kind": "socket", "path": "tmp/tmux-1000/default",
                     "detail": null } ],
      "observed": "up", "sessions": null }
  ],
  "sources": [                          // sorted by (source, path); §6.13's discipline
    { "source": "config", "path": "etc/supervisor", "outcome": "absent",
      "detail": null },                 // consulted, absent: not the same as unread
    { "source": "runtime", "path": "run/screen", "outcome": "denied",
      "detail": "mode 0700, the owner's uid only" }
  ]
}
```

- **`observed: up` means a marker of that supervisor exists, and nothing more.**
  The word is deliberately weaker than "running": a pidfile outlives its daemon
  on every distribution whose `/run` is not cleaned, and `up` is read next to
  `markers[]` so nobody can quote it as a verdict.
- **`down` is only publishable when every configured marker answered `absent`.**
  Three values, one rule: `up` if at least one marker resolved, `down` if every
  marker path was consulted and none resolved, `unknown` otherwise. The two
  cases that land in `unknown` are exactly the two where a boolean would lie —
  a marker that refused us (a refusal is not an absence, `AGENTS.md` rule 8) and
  `--root`, where no marker is consulted at all. A kind whose `markers` block an
  auditor emptied answers `unknown` with a note rather than `down`: "I was not
  given a path to look at" is our fact, not the host's.
- **A manager that runs without a declaration we can read is a row, not an
  omission.** When markers exist for a kind and no config answered — a
  supervisord started with `-c /opt/supervisord.conf`, a crond with its spool
  unreadable — the row is published with `config_paths: []`,
  `outcome: "absent"` and `observed: "up"`. That row is the collector's most
  useful finding: *something is supervised on this host and we cannot say
  what*. Publishing nothing instead would report the marker's own existence as
  "no supervisor here".
- **`sessions` is `null` for tmux, never `0`, and never a count of children.**
  Counting the process tree under a tmux server counts panes, not sessions, and
  a detached session with no pane alive is exactly the thing an operator wants
  found. `tmux ls` is an exec against a socket owned by another uid — a §12
  candidate and a root decision, not a field. Screen is the opposite case:
  `/run/screen/S-<user>/<pid>.<tty>` names one session per file, so `sessions`
  is a count of files we read, with the tty in `detail`.
- **`tmux-` is a shape, not a prefix.** A directory under the configured roots
  counts only when its suffix is a uid, and an entry inside it only when it *is*
  a socket. The first live run carried `/tmp/tmux-powerline_mlecarme/` holding a
  regular file, and publishing that cache as a tmux server would have been a
  finding about our prefix, not about the host. The same rule names a refused
  directory: `tmux-<uid>` is the entry, so it is published as the instance.
- **A refused session directory still names a supervisor, and `sessions` becomes
  `null` there.** The `S-<user>` entry is the marker: an unprivileged run lists
  `/run/screen` and is denied inside every directory but its own, so the row for
  that user is published with `sessions: null`, its `sources[]` entry in
  `denied`, and a `markers[]` row with a `null` detail — the count is unknown,
  the supervisor is not. The same rule names a tmux server whose socket
  directory refuses us: `instance` is `tmux-<uid>` (the only identity the entry
  carries) instead of the socket name, because inventing `default` would be
  naming a socket we never read.
- **`command_exe` is argv0 from `command=`, never the full command line.** It
  exists so that Phase 2 can join declaration to process without a naming
  heuristic, and it stops there for the reason §6.17 keeps `cmdline` to argv0:
  the rest of that line is where the database password is.
- **`expected` is the supervisor's own "would you start this by itself"**,
  published with the token that says so in `evidence` — `autostart=true` for
  supervisord, the absence of a `down` file for runit and s6, the `boot`
  runlevel for dinit. Flattening them to a boolean without the evidence would
  hide that s6's `down` and supervisord's `autostart=false` mean different
  things to different managers.
- **`oneshot` marks the s6-rc declaration that runs once and exits**, `true`
  there and omitted everywhere else — never `false`. The flag exists because
  `run` is not a reliable longrun marker: s6-overlay v3 images that keep a v2
  layout carry a `run` script on their oneshots too (every linuxserver.io
  baseimage does), so a consumer joining `declared[]` to the process table
  would read seven healthy `init-*` scripts as seven missing services.
  `expected` still says the manager starts it at boot; `oneshot` says not to
  expect it still running.

  ```jsonc
  { "name": "init-adduser", "command_exe": null, "expected": true,
    "evidence": "type=oneshot", "oneshot": true, "user": null, "processes": null }
  ```
- **`instance` names the manager, not the manager's kind**: the config file's
  basename for supervisord (`default` for `/etc/supervisor/supervisord.conf`),
  the socket name for tmux, and the owning user for screen — a screen session
  belongs to a uid, and that uid is the only identity its files carry. Two tmux
  servers (`default` and a `-L work` one) are two rows, which is the whole point
  of the field.
- **A host-level marker set is attributed once.** Markers belong to a kind, not
  to an instance: a host carrying both supervisord packagings has one
  `/run/supervisord.pid`. The markers, and the `observed` they produce, attach
  to the instance whose name sorts first; every other instance of that kind
  publishes `observed: "unknown"` with a note saying why. Duplicating one socket
  onto two rows would make the evidence unreadable, and inventing a per-instance
  pidfile would make it false.
- `markers[]` is evidence, not a verdict, and it is sorted so that two runs
  agree; a marker whose directory was denied is not a marker that is absent
  (AGENTS rule 8).
- `sources[]` is §6.13's discipline applied here: every path consulted appears,
  including the ones that came back absent or refused, so "no supervisor on
  this host" is distinguishable from "I did not look at this host's `/etc`".

**Status**: `ok` when every configured path answered and every declaration
parsed; `ok` with `supervisors: []` when nothing was found **and** every path
was consulted — the same line §6.15 draws; `skipped` is never the code for
"nothing found". The ways the answer can be less than complete carry three
codes, because Phase 2 branches on them and two of them are routinely
confused:

- `partial`/`budget_exceeded` when a cap of ours fired: 16 config files per
  kind, 256 declared programs per instance, `max_entries` of a session
  directory, 8 `[include]` directives. A cut list is not "everything answered",
  and an `ok` over it would be the silently incomplete answer §1.3 forbids
  (`accounts`, §6.20, draws the same line for its row caps). This one outranks
  the other two: it is the one a reader can raise.
- `partial`/`permission_denied` when a consulted path refused us, in either
  half — `/var/spool/cron/crontabs` at 1730 `root:crontab`, a 0600
  `supervisord.conf`, another uid's `/run/screen/S-<user>`. One word per
  question: *may I look?* is a permission fact and *what I read made no sense*
  is a data fact; a refusal reported as `incomplete_data` makes an ordinary
  unprivileged run read like a corrupt host. The first draft of this section
  said `incomplete_data` for a denied config — a non-root audit settled it the
  other way, and the path list in the message is what tells the reader which
  half refused.
- `partial`/`incomplete_data` when a declaration did not parse (a `command`
  built from `${ENV}` is a real case, reported as unparsable rather than
  expanded), when its read failed, or when an s6 bundle's `contents.d/` could
  not be published (below).

**Non-root**: `/run/screen` and `/tmp/tmux-*` are per-user, `/var/spool/cron`
needs root. `partial`/`permission_denied` with the paths named in `outcome` and
in `sources[]`, and the declarations that answered published unchanged.

**Offline (`--root`)**: declarations answer (a merged dir contains
`/etc/supervisor`), `observed` becomes `unknown`, and the status stays `ok` —
the construction of §6.15, for the same reason: a config-level answer is this
collector's, and turning it into `skipped` would throw away the only facts an
image can give. No marker is consulted and no `runtime` row is published: an
image's `/run` is the build machine's, or nothing at all, and a `denied` there
would say more about our mount than about the image. A note says the runtime
half was left to the live host, and tmux/screen contribute no row — they have
no declaration to read and no marker this mode may trust.

**Meta**: `Priority` 70 (after `containers`: a container's interior is the same
code against a different root), `RuntimeOnly: false`, `Privileged: false`, not
prerequisite, not exclusive.

**Scope**: this collector reads the host root only. The same declarations
inside a container are `containers[].interior.declared` (§6.18) — same code,
different root, and the container is the only record where the two need to sit
together.

**Bundles are the one s6 shape this version does not read.** The s6 ladder
publishes a service directory that declares itself: a `run` script (a v2
longrun, or an s6-rc `longrun` judged by its `down` file), or an s6-rc
`type: oneshot`, published with `oneshot: true` because it runs at boot and
exits. A bundle is neither: it carries `type: bundle` with `contents.d/` and no
script, and it *groups* services instead of being one. Its members are the
directories beside it, read on their own; what stays unpublished is which
bundle starts which, the fact the local phase would need to turn "declared"
into "started at boot". `internal/svc` counts the bundle, names the shape in a
note that reaches the result, and marks the scan incomplete, so the row's
status is `partial`/`incomplete_data` on the same reading as an unparsable
config: a declaration we did not publish is a declaration we cannot certify.
Reading `contents.d/` is a §12 candidate.

The oneshot half is not deferred, and it was not a guess: an exported
`lscr.io/linuxserver/baseimage-alpine:3.20` carries fourteen `type: oneshot`
directories, seven of them **with** a `run` script. A ladder that keyed on
`run` alone published all seven as longruns — declarations that should be
running and had no process — which is the false positive this section exists to
avoid, on the most common baseimage of its kind.

**Costs**: no dependency, no exec, one `keywords.supervisors` block, and three
small parsers (ini with `[program:*]`, service directories, session/socket file
names). Budgets there: 16 config files per manager, 64 KiB per file, depth 2,
256 declared programs, 8 `[include]`, 256 entries per session directory —
high enough that `partial` stays rare and therefore informative, the argument
§6.15 makes for the same numbers. The shared `internal/svc/` extraction is paid
in §6.18, not twice.

### 6.20 Accounts (`accounts`)

**Goal**: which accounts this host's files declare, which of them may log in,
with which credential, and which of them hold a privileged group. Four questions,
four file reads — `/etc/passwd`, `/etc/group`, `/etc/shadow` when it is readable,
and one `authorized_keys` per home — and no collector has ever answered any of
them — `users: shells (/etc/passwd), locked accounts, sudo group membership` has
sat in §12's candidate list since the first draft.

**Why now**: `containers[].user` (§6.18) publishes the uid a container runs
as, and a uid is not a verdict. On a host where the daemon has no user
namespace (`runtimes[].daemon.security_options`), uid 0 in the container *is*
uid 0 on the host; on a host where it has one, uid 1000 is a subordinate uid
nobody logs in with. Between those two answers and "which account is that on
this host" sits this collector, and without it the rule the local phase most
needs — *does this container run as an account that may give someone a shell* —
has to answer `not_evaluable`. The `docker` group is the same story from the
other side: membership there is uid 0 on a default install, it is why
`/var/run/docker.sock` is 0660 `root:docker`, and `/etc/group` is where it
lives.

**Data**:

```jsonc
{
  "users": [                              // sorted by (uid, name)
    { "name": "root", "uid": 0, "gid": 0, "home": "/root",
      "shell": "/bin/bash",               // verbatim; the verdict is the consumer's
      "locked": null,                     // true | false | null — shadow was
                                           // refused (sources[]), so no row
                                           // claims a password state
      "authorized_keys": [                // [] = looked, none; null = could not look
        { "file": "root/.ssh/authorized_keys", "line": 2,
          "type": "ssh-ed25519",          // verbatim; never a closed list
          "fingerprint": "SHA256:…",      // recomputed over the public blob
          "comment": "backup@laptop",     // verbatim, bounded; null when absent
          "options": [ { "name": "from", "value": "10.0.0.0/8" },
                       { "name": "restrict", "value": null } ] } ] },
    { "name": "svc-forgejo", "uid": 991, "gid": 991, "home": "/nonexistent",
      "shell": "/usr/sbin/nologin", "locked": null,
      "authorized_keys": [] }             // home absent: looked, nothing there
  ],
  "groups": [                             // sorted by (gid, name)
    { "name": "docker", "gid": 999, "members": ["mlecarme", "ci"] }
  ],
  "sources": [                            // sorted by (source, path) — §6.13's discipline
    { "source": "file", "path": "etc/shadow", "outcome": "denied" }
  ]
}
```

- **`shell` is verbatim, never a `can_login` boolean.** `/usr/sbin/nologin`,
  `/bin/false`, `/usr/bin/nologin` and a site's own script are all "no login",
  and which strings belong on that list is knowledge about distributions that
  changes without a probe release. The consumer's collapsing copy is reviewed
  in the consumer's repository; a collapsing copy here would be enforced by
  nothing and read by everyone.
- **`locked` comes from `/etc/shadow`, and `null` is the honest third value.**
  `true` for a `!`/`*`-prefixed or empty field, `false` for a hash, `null` when
  the file was refused — `0640 root:shadow` on every distro this tool targets,
  so the unprivileged run always ends with `locked: null` for every row and a
  `sources[]` entry naming the path. `locked: false` is **never** inferred from
  a shadow that could not be read: reporting "I could not look" as "the
  password is set" is the same lie as its opposite, and it is the direction a
  lockout-hardening report happens to want.
- **`authorized_keys` is read where the documented default says, and nowhere
  else.** `.ssh/authorized_keys` and `.ssh/authorized_keys2`, resolved against
  the user's `home` from `/etc/passwd` — the two paths `AuthorizedKeysFile` names
  when nobody changed it. A host whose `sshd_config` points the lookup elsewhere
  is published there (§6.25's `authorizedkeysfile` row) and joined in Phase 2:
  reading that file here would give one fact two owners, and §3.1 forbids the
  join inside the probe. `AuthorizedKeysCommand` is the same boundary from the
  other side — what it *returns* is a runtime answer, and this collector
  publishes files.
- **A per-user `null` is the third value, and the one that matters.** `[]` means
  the home was looked at and holds no key file — including a `nologin` account
  whose home does not exist, which is a definite answer; `null` means it could
  not be looked at — a `0700` home belonging to another uid, a home this process
  cannot open. `[]` for "I could not look" would be the `locked` lie in a second
  column, and it is the direction a "no keys are authorized" report happens to
  want.
- **The options are parsed, not split on commas.** `authorized_keys` separates
  options with commas, but a quoted value may contain one (`command="a,b"`), so
  `strings.Split(line, ",")` invents options out of a command line. Names are
  published whole; `command` and `from` carry their value, because they decide
  *what runs* and *who may offer the key*; `environment=` is published by name
  only, because its value is by construction a variable some administrator
  believed was secret (§6.15's allowlist discipline). A line the parser cannot
  read is counted and its number published: `sshd` ignores such a line, but a
  parser bug that dropped a valid key would make an account look safer than it
  is, which is the asymmetry this collector refuses.
- **The fingerprint is recomputed, never copied.** SHA-256 over the decoded blob,
  base64 without padding, `SHA256:` prefix — the string `ssh-keygen -lf` prints,
  so an operator compares it with the host's own output without a second tool.
  The type stays verbatim (`ssh-rsa`, `ssh-ed25519`,
  `ssh-ed25519-cert-v01@openssh.com`): a type list here would be the closed
  vocabulary §6.8 warns about, and `ssh-dss` is a finding precisely because the
  consumer, not the probe, knows it is dead.
- **`comment` is verbatim and bounded.** It is attacker-influenced text on a host
  nobody has audited yet, it is the field a human uses to recognise whose key it
  is, and it is the reason a key row is readable at all.
- **`groups` is where root-equivalence is published.** `docker`, `lxd`,
  `podman`, `sudo`, `wheel` — a member of the runtime's group reaches uid 0
  without a single password. The list is published whole rather than filtered
  to "dangerous" group names: which groups are privileged is a judgment about a
  distribution and a daemon's configuration, made by the consumer that already
  knows which runtime this host runs (§6.18's `runtimes[]`).
- **These are the *files*, not the host's directory.** `nsswitch.conf` may
  answer from `sssd`, `LDAP` or `winbind`, and the probe does not `getent`: it
  is an exec (§1.1) and its answer depends on a daemon that may be down, so it
  would be a second, moodier source. A host whose accounts live in a directory
  answers `ok` about its local files and nothing about the directory — so the
  verdict this collector supports is stated as what it is: *as declared by
  `/etc/passwd` and `/etc/group`*. `sources[]` names every file consulted, and
  a consumer that needs the directory asks for it another way rather than
  reading `users[]` as exhaustive.
- **Budgets**: 4096 users, 1024 groups, 4096 members per group, 256 chars of
  shell path (truncated, named in a note), 2 key files per home, 64 KiB per key
  file, 4096 key rows, 4 MiB per file. Over →
  `partial`/`budget_exceeded`, the rows kept **after** sorting (§1.6, so two
  runs cut the same subset rather than whatever order the file happened to
  have), with our cap in the note (AGENTS rule 8). The row caps are
  deliberately high: `partial` has to stay rare enough to be worth reading,
  and an inventory that stops at 512 accounts on a host with two thousand is
  the truncation that lets "nobody in this list is in the `docker` group" read
  as clean — the failure §1.3 exists to prevent. The first draft said 512,
  for the same reason §6.15 chose high numbers there.

**Status**: `ok` when `/etc/passwd` was read; `ok` with `users: []` **only**
when it was consulted and is absent, with `sources[]` naming it — the line
§6.15 draws and §6.19 repeats, since `skipped` is never the code for "nothing
found"; `partial`/`not_found` when `/etc/passwd` was read but `/etc/group` was
absent, because a root that declares accounts and no group file is not a system
this tool knows; `partial`/`permission_denied` when `/etc/group`, `/etc/shadow`
or a home refused, with the path in `sources[]` — the first 64 refused homes by
path are named and the note carries the total, so a thousand `0700` homes do not
become a thousand rows. `gshadow` is never a fallback: the membership this
collector publishes is `/etc/group`'s.

**Non-root**: `/etc/passwd` and `/etc/group` are world-readable on every
supported distro, so the inventory and the `docker` group are complete
unprivileged; `locked` needs root, and so does `authorized_keys` for every home
that is not the probe's own — an unprivileged run publishes the invoking user's
keys and `null` for everybody else's. That is a `partial`, not a skip —
`Privileged: true` in Meta says the *full* answer needs root, which is what the
column in §7 is for.

**Offline (`--root`)**: `RuntimeOnly: false` — a mounted image carries its own
`/etc/passwd` and `/etc/group`, and "which accounts does this image ship" is a
config-level question of exactly §4's kind. Same paths, rooted at the image.

**Meta**: `Priority` 10 (cheap identity, before anything that may join on it),
`RuntimeOnly: false`, `Privileged: true`, not prerequisite, not exclusive.

**Envelope consequence**: a new collector key — `probe.version` moves and one
`DATA-CHANGELOG.md` row appears at the version that first ships it;
`schema_version` does not move (`results` is open in the schema). §12's `users`
candidate is spent by this section, and §6.18's `user` bullet is the reason it
was written now rather than later.

**Costs**: three file reads, two `stat`s per account, one bounded read per key
file that exists, no dependency, no exec, no walk — `/etc/passwd`, `/etc/group`,
`/etc/shadow` and `~/.ssh/authorized_keys*` when readable — and a few KiB of
`data` on a normal host.
### 6.21 Provenance (`provenance`)

§6.20 is `accounts` (the host's own uid→account table), specified in the
containers/posture draft of this same batch; the sections are independent and
the number is theirs, so this one starts at 6.21 rather than renumbering a
section that is already written elsewhere.

**Goal** (per user): for an application that is *running*, was it installed from
a distribution package, from a third-party repository, or by hand in `/home`,
`/opt`, `/usr/local`? Containers are covered elsewhere — §6.18 reads each
image's own databases — so this section is about the host's running surface and
about the one thing §6.10 cannot answer: an inventory says *this package is
installed*, never *this file came from a package*.

**It names paths, never processes.** The process table is §6.17's, and §3.1 is
explicit: a collector that publishes a pid without its `cgroup` leaves the local
phase unable to place it. So this collector walks `/proc/<pid>/exe` to learn
*which paths* to attribute, and publishes the *paths*: the join to §6.17 is
`paths[].path = processes[].exe`, which needs no identity and no second tree. The
counts it could not read stay in `coverage`, because they are why a path is
missing from the list (§1.3).

**Three questions, three sources, three different reliabilities.**

| Question | Source | Reliability |
|---|---|---|
| What is running? | `/proc/<pid>/exe` | complete with root; refused per process without it |
| Who owns that file? | the managers' file lists | a *negative* claim: degrades when a database cannot be read |
| Where did it come from? | configured repositories + install logs | partial by nature: not recorded by dpkg, apk, pacman, gentoo |

**Surface.** `/proc/<pid>/exe`, pids ascending, 3 s budget. The kernel appends
`" (deleted)"` when the running inode is no longer at that path: that is the
upgrade-without-restart case, published as `state: "deleted"` with `target`
naming what is at the path *now* (null when the replacement was removed too).
ENOENT means a kernel thread and is counted, not reported as a gap. A refusal
means "no path to attribute": it is counted in `coverage.processes_denied` and
degrades the result, never invented as an unreadable row.

**Ownership is a reverse index.** The lookup walks each database once and tests
every recorded path against the set of wanted paths, so the cost follows the
host and not the number of processes: a per-path query would be O(paths ×
packages) on dpkg, which has no index at all. Five managers, five sources:

| Manager | File list | Cost |
|---|---|---|
| dpkg | `/var/lib/dpkg/info/<pkg>.list`, one per package | thousands of small reads |
| apk | `F:` + `R:` lines of `/lib/apk/db/installed` | free (the DB is read anyway) |
| pacman | `/var/lib/pacman/local/<pkg>/files` | one file per package |
| gentoo | `/var/db/pkg/<cat>/<pkg>/CONTENTS` | one file per package |
| rpm | the header's file list, through `go-rpmdb` | one DB open, filtered |

The dpkg status file is the authority on *what is installed*, and dpkg keeps the
`.list` of a removed package forever, so reading the lists without reading the
status would attribute a hand-installed binary to a package removed months ago.
The install test is the tri-state field: desire `install` **or** `hold`, flag
`ok`, state `installed` or one of `unpacked`/`half-configured`/triggers (an
interrupted upgrade leaves files behind); `config-files` and `not-installed` do
not. A `hold`-prefixed check on the desire field would silently drop every held
package, which is a package whose files are on disk.

Two managers claiming one path (an `alien` host) is published as a conflict
note with both names, never averaged (§6.13's rule). A build with `-tags norpm`
must report an rpm database present-but-unreadable as `partial` (`unsupported`),
not as "no rpm host": a missing backend is a coverage gap, not a property of the
host.

**Resolution.** The owner is the owner of the *target*, not of the path: on
Debian `/usr/bin/awk`, `cc` and `java` are `update-alternatives` symlinks that
belong to **no** package, while their targets do. The chain is published
(`symlink_chain`, `managed_by_alternatives`), bounded at 12 hops; a chain that
does not terminate is `unreadable`, never a guessed hop.

A **directory** symlink is a hop that chain cannot see, and every merged-usr
host has two of them: `/bin` → `usr/bin` and `/sbin` → `usr/sbin`. The target is
therefore canonicalised inside the audited root, so a process that execs
`/bin/dockerd` is attributed the owner of `/usr/bin/dockerd`, which is the name
dpkg records. Without it the reference host published eighteen packaged binaries
as belonging to no package — the "installed by hand" claim this collector exists
to avoid, produced by a spelling.

**Location is orthogonal to ownership.** `owner` (package or null) and
`location` (closed vocabulary: `distro`, `usr_local`, `opt`, `home`, `srv`,
`snap`, `flatpak`, `nix`, `container_overlay`, `tmp`, `var`, `other`) are two
facts; averaging them loses both, the way averaging config and runtime did in
§6.7. A path under a container's merged root is `container_overlay` and is *not*
attributed against the host's databases — its owner is the image's database,
which §6.18 publishes.

**A live host does not show the merged path.** The kernel renders
`/proc/<pid>/exe` in the *process's own mount namespace*, so a containerized
process appears as the path the image has — `/bin/bash`, `/app/...` — never as
`/var/lib/docker/overlay2/<id>/merged/...`; that shape appears only when a
merged root is reached from the host's namespace (an offline `--root`, or a
process that mounted it). The string therefore names the host's file only if the
process shares PID 1's mount namespace, and that is what the collector reads:
`/proc/<pid>/ns/mnt` against `/proc/1/ns/mnt`, whose `mnt:[…]` inode *is* the
identity. The executable's own inode cannot answer it: `fsx` re-anchors
`/proc/<pid>/exe` at the audited root (§1.2), so it resolves to the host's file
by construction.

A path named only by foreign-namespace processes is published with
`location: container_overlay`, `owner: null`, no `target` (the chain would be
the host's) and no `shadowed[]`, and a note counts them. Its `state` describes
the host's view of the *name* — the only fact available — which is why it can be
`ok` while `owner` is null: the host does have a file there, it is just not the
one that runs. A path named by a host process *and* by a container process is
the host's file: it keeps its owner, and the run is announced in a note, because
the image's file at that name is not attributable here. A namespace that cannot
be read is not evidence of sharing — without root most `/proc/<pid>/ns` entries
are refused — so such a path is treated as the host's, exactly as before, and
the coverage limits of a non-root surface are the ones already stated above.

**A binary says what it is.** A path no package owns is still *something*, and
a Go program states it: `debug/buildinfo` reads the main module, the toolchain
version, the `-buildvcs` stamp and the linked module list out of the file
itself, published as `paths[].go`. It is read through the audited root — never
by host path — so an offline audit reads the image's binary and never the
operator's (§1.2). Four kinds of path are never read: one no process ran (an
offline walk, or a shadow candidate — the pass is about an application that
*runs*, and reading a whole image's `/opt` would turn it into a tree scan), a
foreign-namespace row (a container's binary is not at that name on the host), a
row whose `state` is not `ok` (there is nothing at it), and anything past the
pass's budget (256 binaries, 2 s), which is named with its count. A file we were
not allowed to open is named too, because `go: null` means both "a C binary" and
"a file we could not open", and a note is what keeps those apart. `deps[]` is
sorted and is always an array; a `"(devel)"` module version is published as the
binary states it, never tidied into something plausible.

**Shadowing.** For every attributed path, the same basename in the other
configured `PATH` directories is attributed too (`shadowed[]` both ways). The
finding is the classic one: `/usr/local/bin/foo` runs, the packaged
`/usr/bin/foo` does not, and the versions differ. Bounded by the probe's own
`exec.path` (never the operator's inherited `PATH`) and 16 directories.

A candidate that resolves to the **same file** as its subject is not a shadow.
On a merged-usr host `/sbin/nginx` and `/usr/sbin/nginx` are one file, so the
alias shadows nothing: it was published as an unowned duplicate of every
packaged binary, and the `shadowed[]` list named the path itself under another
spelling. The comparison is canonical-target equality, so a genuine second copy
in `/usr/local/bin` still counts.

**Origin is evidence, not a verdict.** Published:

- `repos[]`: apt one-line and deb822 (`signed-by` as key *paths*, never bytes;
  `trusted=yes` becomes `gpg_check: false`), dnf/yum/zypper `.repo` sections
  (`enabled`, `gpgcheck`, baseurl or metalink as written),
  `/etc/apk/repositories`, `/etc/pacman.conf` with a one-level `Include` into a
  mirrorlist (`$repo` and `$arch` kept verbatim: substituting them certifies an
  expansion we did not check). A commented-out source is not published — an
  operator's `#` is not a fact about a repository;
- `history[]`: `/var/log/apt/history.log` and its `.gz` rotations (stdlib gzip,
  decompression bounded) with `Commandline:` — the only record that separates
  `apt install nginx` from `apt install ./nginx.deb`, i.e. a repository install
  from a hand-installed package that dpkg still calls owned — and
  `/var/log/zypp/history`, the one log that records the repository id.

Deliberately **not** done here: matching an installed version against each
repository's index. That match is how the Debian family would answer "this exact
version came from that URL", but apt lists are usually lz4-compressed (a
decompressor is a new dependency; `DEPENDENCIES.md` closes the list at two) and
the filename→URL mapping is heuristic. dnf's `history.sqlite` records the
repository per transaction and would need the sqlite engine under *both* build
tags; that is a dependency decision, so the gap is announced in a note instead
of hidden. A log that rotated is an absence that proves nothing, which is why
`history[]` is evidence with its file and line, not an `origin` field.

**Data**:

```jsonc
{
  "paths": [                            // sorted by path
    { "path": "/usr/bin/awk",           // as the process references it
      "target": "/usr/bin/mawk",        // what actually runs, after symlinks;
                                        // null when the path was named by
                                        // another mount namespace
      "symlink_chain": ["/usr/bin/awk", "/etc/alternatives/awk"],
      "managed_by_alternatives": true,
      "state": "ok",                    // ok | deleted | missing | unreadable
      "owner": { "manager": "dpkg", "name": "mawk", "version": "1.3.4-3",
                 "arch": "amd64", "source": "mawk",
                 "db": "/var/lib/dpkg/status" },   // null when no package claims it
      "location": "distro",
      "shadowed": ["/usr/local/bin/awk"],       // omitted when none
      "go": {                          // Go programs only; omitted otherwise
        "module": "github.com/athoune/perquisition",
        "version": "(devel)",
        "go_version": "go1.27.4",
        "vcs_revision": "…",           // omitted when the build is not stamped
        "vcs_modified": false,         // omitted likewise
        "deps": [ { "path": "golang.org/x/sys", "version": "v0.31.0" } ] } },
  ],
  "repos":   [ { "manager": "apt", "file": "…/docker.list", "line": 1,
                 "id": null, "url": "https://download.docker.com/linux/debian",
                 "suite": "bookworm", "components": ["stable"],
                 "signed_by": ["/etc/apt/keyrings/docker.gpg"],
                 "enabled": true, "gpg_check": null } ],
  "history": [ { "manager": "apt", "at": "2026-11-21  08:00:00",
                 "command": "apt install ./local-tool.deb",
                 "repo": null,
                 "packages": ["local-tool:amd64 (0.1)"] } ],
  "coverage": { "surface": "proc",     // proc | walk
                "processes_scanned": 214, "processes_denied": 0,
                "kernel_threads": 48,
                "paths": 96, "owned": 88, "container_overlay": 6, "unowned": 2,
                "managers": [ { "manager": "dpkg", "db": "/var/lib/dpkg/status",
                                "read": true, "files": 1840, "note": null } ] }
}
```

`unowned` is what is left once the container rows are set aside, and the three
parts add up: `paths = owned + container_overlay + unowned`. A path named by a
process in another mount namespace is not a fact about the host (§6.21 above),
so counting it as hand-installed made a claim the collector could not make — on
the reference host, 33 of 52 "unowned" paths were one of its six containers'
binaries.

**Status.** `ok` when every existing database was read and the surface was not
truncated; otherwise `partial` with the first cause as `error.code` —
`permission_denied` (refused processes), `budget_exceeded` (a named budget),
`incomplete_data` (a database that exists and could not be read: the reason
"unowned" must never be believed), `parse_error`, `unsupported` (the `norpm`
build on an rpm host). An audit with no package database at all stays `ok` with
a note: "every path is unowned by construction, which proves nothing".

**Budgets**: 3 s for `/proc`; 20 000 dpkg `.list` files, 4 MiB each, 96 MiB
total; 50 000 pacman directories; 200 000 gentoo package directories;
2 000 000 rpm file entries and 5 s, whichever comes first; 5 000 files and depth
4 for the offline walk (with the cache/build directories pruned); 2 000 repos,
500 files per configuration directory, 1 MiB per file, 200 history entries.
Every hit is named in a note.

**Non-root**: the surface is read, foreign `/proc/<pid>/exe` is refused →
`partial`/`permission_denied` with the count; the file lists are world-readable,
so the ownership index is complete. **Offline (`--root`)**: not skipped — there
is no process tree in an image, so the surface becomes a bounded walk of the
out-of-distro roots (`/usr/local/{bin,sbin,libexec}`, `/opt`, `/srv`, `/home`,
`/root`; FHS 3.0 ch. 4) and a note says that "running" is unknown. That is the
container-image half of the question: which files of this image did no package
manager install.

**Meta**: `Name: "provenance"`, `Summary: "Running executables: package owner,
location class, configured repositories"`, `RuntimeOnly: false` (the ownership
half answers on an image), `Privileged: true` (foreign `/proc/<pid>/exe`),
`Priority: 55` (between the cheap identity wave and the heavy inventory: the rpm
lookup opens the database `packages` also opens, so they must not share a wave),
not exclusive, not prerequisite, no `Stub`.

**Costs**: no new dependency and no new error code; the one dependency touched
is `go-rpmdb`, already linked for §6.10. The rpm database is opened through
`Root.OSPath` (`fsx`, §4) — the same call `packages` makes, so an image whose
database is reached through an absolute symlink is read instead of refused, and
nothing outside the audited tree is ever handed to a parser. What stays local to
the collector is the four-line DSN guard ('?' or '#' would turn a read-only
sqlite open into something else) and the candidate list, both of which belong to
whoever calls `go-rpmdb` rather than to the root abstraction. No
`keywords.yaml` block either: the walk roots, the location classes and the
alternative directory are closed lists, and the shadow directories are
`exec.path`, which already exists.

### 6.22 Virtual hosts (`vhosts`)

**Goal** (per user): every *entry point* this host declares in a web server or a
reverse proxy — `nginx`, `apache`, `haproxy`, `caddy`, `traefik` — with the names
it answers for, the sockets it claims, where it forwards traffic, and whether the
declaration is actually in force. HTTP **and** L4: a haproxy `frontend` in
`mode tcp` and an nginx `stream` server are virtual hosts with no hostname, and
`names: []` is their normal shape, not a parse failure.

**Why one collector and not five.** Five `results` keys for one question is the
defect §6.18 paid to undo: five statuses where one verdict is wanted, and five
vocabularies for the same three fields (`listen`, `names`, `backends`) that the
local phase would have to reconcile before it could compare anything at all. One
owner per fact — and the fact *this host answers for that name on that port* is
one fact whatever parsed it. The five engines are five parser packages behind one
model; the collector is the model.

**Why declarations and not observation.** A vhost is a promise: the file says the
host will answer for `forgejo.example.com` on `:443`; the kernel says whether a
socket is listening on that port and which pid holds it (`network` §6.9, with the
`cgroup` that names the unit or container, and `processes` §6.17). §3.1 forbids
the join here. The split is the whole value: **declared and not listening** is
the finding, and a collector that published `state: up` because the configuration
file exists would publish it about a server that has been crash-looping since
Tuesday. `supervisors` (§6.19) draws the same line for the same reason.

**The payoff, in one join — and one that is not available yet.**
`virtual_hosts[].listen[]` ⋈ `network.ports[]` answers *which process serves this
name*, hence *which unit or container it is*. The other question a reader asks —
*did a package install this vhost file, or did somebody edit it at 3 a.m.?* — is
the drift finding, and this audit cannot answer it: `provenance` (§6.21) indexes
the paths of **running executables**, never a configuration file, and no
collector publishes a path→package index. `origin.path` is root-relative, so it
compares to `sources[].path` directly; the ownership join is a §12 candidate and
is not advertised here. A collector that published a guessed package name would
be the wrong positive rule 7 forbids.

**The five ladders**, entry points in `keywords.vhosts`, the rest derived from
the layout:

| Engine | Declaration | Disabled tree | `enabled` evidence |
|---|---|---|---|
| nginx | `/etc/nginx/nginx.conf`, `conf.d/*.conf`, `sites-enabled/*`; `include` is followed, with globs, depth 8 | `sites-available/` | reached through an `include` |
| apache | `/etc/apache2/apache2.conf`, `ports.conf`, `conf.d/*.conf`, `sites-enabled/*` (Debian); `/etc/httpd/conf/httpd.conf`, `conf.d/*.conf` (RHEL); `Include`/`IncludeOptional` followed | `sites-available/` (Debian) | reached through an `include`; on Debian, a symlink |
| haproxy | `/etc/haproxy/haproxy.cfg`, `conf.d/*.cfg` | — | `null`: the `-f` list lives in `ExecStart`, which §6.1 refuses |
| caddy | `autosave.json` (the loaded configuration), `Caddyfile` (declared only) | — | `true` from autosave; `null` for the Caddyfile |
| traefik | `traefik.{yml,yaml,toml}` (static: which providers), the `file` provider's `directory`/`filename` | — | `true` from the file provider; `null` when the static config was not found |

**`enabled` is tri-state, and the third value is the honest one.** `true` means
we read this declaration through the path the engine actually loads (`include`,
symlink, autosave, provider directory); `false` means it exists in a disabled tree
and nothing loads it; `null` means **we cannot tell**, because the engine's
activation path is not a file this collector may read — haproxy's `-f` and
traefik's command-line providers live in `ExecStart`, which §6.1 refuses to
publish. A `false` inferred from a missing symlink where no include exists would
be a wrong positive in the cheap direction; a `null` never is.

**Disabled trees are read on purpose.** `a2dissite` leaves a complete
`<VirtualHost>` in `sites-available`, and Debian's nginx packaging copied the
layout; publishing only what is included would publish the *absence* of a
declaration somebody wrote. So the disabled tree is walked under the same budget
and its declarations are published with `enabled: false`, deduplicated by
`realpath`: `sites-enabled/app` and `sites-available/app` are one declaration, and
the enabled row wins (`origin.path` is the path we read through,
`origin.realpath` the other one).

**Data**:

```jsonc
{
  "servers": [                          // sorted by (engine, instance)
    { "id": "nginx:system",             // <engine>:<instance>, the FK used below
      "engine": "nginx",                // nginx|apache|haproxy|caddy|traefik
      "instance": "system",             // config root, unit name or container id
      "layout": "debian",               // nginx|apache: debian|rhel|upstream|unknown;
                                        // null for the other three
      "config_paths": [                 // sorted; every file this instance was read from
        "etc/nginx/nginx.conf", "etc/nginx/conf.d/upstream.conf" ],
      "outcome": "read",                // §6.13 vocabulary for the instance as a whole
      "declarations": 4                 // rows published for this instance
    }
  ],
  "virtual_hosts": [                    // sorted by (server, order, origin.path, origin.line)
    { "server": "nginx:system",
      "kind": "server",                 // the engine's own word: server|virtualhost|
                                        // frontend|listen|site|router
      "layer": "http",                  // http|tcp|udp
      "names": [                        // [] is normal: catch-all default, or an L4 frontend
        { "value": "*.example.com", "kind": "wildcard_start" } ],
      "listen": [                       // sorted by (address, port, proto, socket)
        { "address": "*", "port": 443, "proto": "tcp", "tls": true,
          "default": true,              // default_server, or the first vhost of the port
          "socket": null,               // "unix:/run/x.sock", "abns@x", "fd@12"
          "name": null,                 // haproxy bind name, traefik entryPoint
          "raw": "*:443 ssl http2" } ],
      "tls": { "mode": "termination",   // termination|passthrough
               "certificate": "/etc/ssl/private/app.pem",
               "key_present": true,     // a Stat on the path, never a read
               "min_version": "TLSv1.2",
               "managed_by": null },    // acme|internal|null: who renews it
      "backends": [                     // sorted by target
        { "target": "http://127.0.0.1:3000",
          "target_kind": "static",      // static|hostname|upstream|dynamic|template|unknown
          "conditions": [ "location /app" ],        // verbatim matchers in force
          "credentials": false,         // user:pass in the target, never its value
          "verbatim": "proxy_pass http://127.0.0.1:3000" } ],
      "root": "/var/www/html",          // document root; null for a proxy or an L4 entry
      "rules": [                        // sorted by (kind, verbatim); never evaluated
        { "kind": "acl", "name": "is_app",
          "verbatim": "acl is_app hdr(host) -i app.example.com" } ],
      "order": 2,                       // declaration index within its listen group
      "enabled": true,                  // true|false|null, see above
      "condition": null,                // "IfModule mod_ssl.c", "If" — published, not evaluated
      "origin": { "path": "etc/nginx/sites-enabled/app",
                  "realpath": "etc/nginx/sites-available/app",
                  "line": 4 } }
  ],
  "providers": [                        // traefik only; [] for every other engine
    { "server": "traefik:system",
      "type": "etcd",                   // file|docker|swarm|podman|etcd|consul|redis|
                                        // zookeeper|nomad|kubernetes|ecs
      "observable": false,
      "endpoints": [ "http://127.0.0.1:2379" ],
      "detail": "no client in this version; the probe opens no network connection (§12)" }
  ],
  "sources": [                          // sorted by (source, path); §6.13's discipline
    { "source": "config", "path": "etc/caddy/Caddyfile", "outcome": "read",
      "detail": "declared view only: the adapted JSON needs `caddy adapt` (§12)" },
    { "source": "config", "path": "etc/systemd/system/traefik.service",
      "outcome": "not_attempted",
      "detail": "static config may live in ExecStart; §6.1 refuses to publish it" }
  ]
}
```

- **`names[].kind` is not decoration.** `*.example.com` (wildcard in the first
  label), `mail.*` (in the last), `~^www\d+\.` (a regex), `_` (nginx's discard
  name) and an empty list do not match the same requests, and every engine spells
  the difference its own way. A consumer that had to re-parse the string would be
  re-implementing five matchers to answer one question, so the parse happens here,
  once, per engine.
- **`order` is a fact, not a precedence.** It is the declaration index within a
  listen group, in inclusion and parse order. Which vhost actually answers is a
  rule of each engine — nginx: exact, then longest leading wildcard, then longest
  trailing wildcard, then the first matching regex in file order, then
  `default_server`; apache: the first `<VirtualHost>` of a port is the default;
  haproxy: `use_backend` conditions in file order; caddy: the first matching route
  of a group; traefik: `priority`, else the rule's length. Publishing `order`
  gives Phase 2 the input; publishing a winner would be publishing a judgment
  (§1, §3.1).
- **`layer` and `tls.mode` keep L4 honest.** A haproxy `mode tcp` frontend with
  `ssl` and an nginx `ssl_preread` block route on SNI **without terminating**:
  `tls.mode: "passthrough"` says the certificate is not on this host, and a reader
  looking for a key file would otherwise conclude the audit missed one. `names[]`
  carries the SNI name when the engine declares a one-to-one matcher; anything
  richer (`map $ssl_preread_server_name`, `req_ssl_sni` inside a compound
  condition) stays in `rules[]` verbatim.
- **`backends[]` is where traffic goes, `rules[]` is what decides.** A
  `use_backend app if is_app` produces one backend entry
  (`{target: "app", target_kind: "upstream", conditions: ["is_app"]}`) and the ACL
  **definition** appears once in `rules[]`, under its name. One line, one home:
  publishing it in both arrays would give Phase 2 two rows for one rule and no way
  to tell which is authoritative.
- **No hostname is ever resolved.** `server app:8080` and `proxy_pass http://app`
  stay as written, with `target_kind: "hostname"`. There is no DNS in the probe
  (§8), and a resolver would make the output depend on when it ran.
- **`condition` is published, never folded.** An apache `<VirtualHost>` inside
  `<IfModule mod_ssl.c>` is active only if the module is; that state is a file
  fact (`mods-enabled/*.load` symlinks on Debian, `LoadModule` lines under
  `conf.modules.d` on RHEL), so the condition and the module's state are both
  published and neither is collapsed into `enabled`.
- **`origin.line` is the line of the declaration's opening** (`server {`,
  `<VirtualHost`, `frontend`), because a human reviewing the audit has to open the
  file and the offset is the only stable pointer.
- **Every path in this collector's `data` is root-relative**, without a leading
  slash: `sources[].path`, `config_paths[]`, `origin.path` and
  `origin.realpath`. They are paths *inside the audited tree*, and the one
  spelling is §6.8's, which the rest of the audit already uses (`machine`'s
  `sources[]`, `supervisors`' `config_paths[]` and `markers[]`, `containers`'
  socket). A leading slash here would invite a consumer to treat the string as a
  host path and open the operator's machine — the exact confusion `--root`
  exists to avoid. `provenance.paths[]` is the other convention and stays the
  other convention: it is an absolute *host* path, read from `/proc/<pid>/exe`,
  in a collector about executables (§6.21). Two collectors, two spellings, each
  named by what it describes; within this collector there is one.
- **There is no `version` field and no `binary`.** A version readable from a
  configuration file does not exist for four of the five engines; the binary's
  version is §6.10's business and the file's owner §6.21's. Inventing the join
  here would mean guessing a package name — the local phase has both sides.
- **`sources[]`** is §6.13's discipline: every path consulted appears, every one
  that refused keeps its outcome, so "no web server on this host" is
  distinguishable from "I did not look at this host's `/etc`". An engine whose
  parser does not exist yet contributes two different answers, and the
  difference is the point: its ladder records every entry point it looked for,
  `absent` when the path does not exist; and when one does exist, it publishes
  one `not_attempted` row per entry point, with `source: "config"`. A host with
  no web server therefore stays `ok`; a host whose apache configuration this
  build cannot read is `partial`, and the reason travels in `sources[]` as well
  as in the status message.

**Traefik: the provider is the subject, not an afterthought.** It is the one
engine whose declaration usually is not a file, and the section is built so the
fact cannot be faked:

| Provider | Observable | What is published |
|---|---|---|
| `file` | yes | routers, services, entry points and TLS — the same fields as every other engine |
| `docker`, `swarm`, `podman` | partly | the container labels, verbatim, with the container they belong to, through the same socket client as §6.18 — **not** normalized rows |
| `etcd`, `consul`, `redis`, `zookeeper`, `nomad`, `kubernetes`, `ecs` | **no** | one `providers[]` row: `observable: false`, the configured endpoints, and the reason |

Three refusals, spelled out because each one is a temptation:

- **The API is out.** `GET 127.0.0.1:8080/api/rawdata` would be the effective
  dynamic configuration — the best answer available — and it is forbidden:
  `scripts/write-contract.sh` allows `AF_UNIX` and `AF_NETLINK` and never
  `AF_INET`, so a loopback HTTP client fails the gate on every host. Traefik
  exposes its API on an entry point (TCP), not on a unix socket, so the obstacle
  is the project's contract; §12 carries the condition for reopening it.
- **The etcd store is out.** `/var/lib/etcd/member/snap/db` is a bbolt file inside
  a Raft cluster's journal, version-encoded, holding a few traefik keys among
  thousands. A parser for it would be a wrong-positive machine, and rule 7
  (`AGENTS.md`) is about not sending someone to a server at 3 a.m.
- **The labels are not normalized.** Turning
  ``Host(`app.example.com`) && PathPrefix(`/api`)`` plus middlewares plus priority
  into `names[]`/`listen[]` is re-implementing traefik's router, and a partial
  reimplementation fails silently on the cases it does not recognise. The labels
  are published as labels; the local phase owns the semantics.

**A declared provider that cannot be read forces `partial`**, even when the
`file` provider answered completely: a host whose virtual hosts live in etcd must
not present as a host without virtual hosts. That is §6.18's absence-of-evidence
rule, applied to a configuration source instead of a runtime.

**Secrets.** The audit file is archived and transmitted (§3), so the rule is the
one §6.15 wrote for VPN material: a *path* is a fact, a *byte* is not.

- never the content of `ssl_certificate_key`, haproxy `crt`, `SSLCertificateKeyFile`,
  `acme.json`, `auth_basic_user_file`, `AuthUserFile`, `htpasswd`;
- `key_present` is a `Stat` on the path, not a read;
- a credential embedded in a target (`http://user:pass@host`, which `ProxyPass`
  accepts) is redacted and its presence published as `credentials: true` — its
  absence, not its value, is the fact;
- a target that is a `unix:` socket publishes the socket path, never a query
  string that may accompany it.

**Status**: `ok` when every configured path answered and every declaration
parsed; `partial`/`incomplete_data` when a file was `denied` or `unparsable` (an
`Include` built from a `Define`d variable, or a template expansion, is
`unparsable` and is never expanded); `ok` with `virtual_hosts: []` when no engine
was found **and** every path in the ladder was consulted — the line §6.15 and
§6.19 draw. `skipped` is never the code for "nothing found".

**Non-root**: the configuration files are world-readable on a default
installation, so the answer is complete; `autosave.json` is `0600` under
`/var/lib/caddy`, haproxy's directory is sometimes `0750 root:haproxy`, and a
config referencing a certificate in `/etc/ssl/private` only publishes the path.
`partial`, with the refused path named in `sources[]` and in the instance's
`outcome`.

**Offline (`--root`)**: complete. This is the rare collector whose whole answer is
a file read — the reason it carries no `exec` — so a mounted image answers
everything, `enabled` included wherever activation is a file in the tree, and the
status stays `ok`.

**Meta**: `Name: "vhosts"`, `Summary: "Web servers and proxies: declared virtual
hosts, listeners, backends, TLS"`, `RuntimeOnly: false`, `Privileged: true`
(caddy's `autosave.json`, hardened haproxy directories), `Priority: 50`, not
prerequisite, not exclusive, and **never `Stub`**. `Stub` means "`Collect` only
returns `NotImplemented`", and that is false from the skeleton on: it publishes
five engines as `not_attempted` rows in `sources[]` with `partial`, which is a
gap named rather than an answer withheld. Flipping the flag per engine branch
would be five edits to one shared line for an intermediate state nobody reads.
`Priority` 50 is the
default wave because there is nothing to order it against: no `Facts`
dependency, no `exec`, no database to contend with.

**Scope**: the host root only. The same declarations inside a container are the
container's business — §6.18 publishes its `interior`, and reading another root is
the same code against a different `ctx.Root`. That is a §12 candidate, because it
needs the container inventory to name what it found.

**Costs**: no dependency, no `exec`, no new error code, one `keywords.vhosts`
block, and five parsers — one package each under `internal/vhosts/`, behind a
model and a `Parser` interface frozen before the first of them (§2). Nothing in
`internal/collect/vhosts/` changes when an engine is added, which is what lets
five branches land without a conflict. The skeleton therefore lands more than
the model: one package per engine holding a parser that reports
`not_attempted`, the five `keywords.vhosts.<engine>` sub-blocks (budgets are the
platform's, a sub-block belongs to its engine's owner), and the blank imports in
`internal/collect/all`. Written in that order, an engine branch edits exactly
one Go package, one YAML sub-block and its own fixtures.

```yaml
vhosts:
  budget:                        # every value positive: a zero cap reads nothing (vpn, supervisors)
    max_config_files: 32         # Debian reads nginx.conf, modules-enabled/*, conf.d/*, sites-enabled/*, mime.types
    max_config_bytes: 65536      # ReadFileLimited; a truncated read is published as such
    max_include_depth: 8         # a cycle is detected on realpath, not by running out of depth
    max_declarations: 512
    max_glob_matches: 64         # one include pattern never expands past this
  nginx:
    main: [ /etc/nginx/nginx.conf ]
    disabled: [ /etc/nginx/sites-available ]
  apache:
    main: [ /etc/apache2/apache2.conf, /etc/httpd/conf/httpd.conf ]
    disabled: [ /etc/apache2/sites-available ]
  haproxy:
    main: [ /etc/haproxy/haproxy.cfg ]
  caddy:
    autosave: [ /var/lib/caddy/.config/caddy/autosave.json, /root/.config/caddy/autosave.json ]
    caddyfile: [ /etc/caddy/Caddyfile ]
  traefik:
    static: [ /etc/traefik/traefik.yml, /etc/traefik/traefik.yaml, /etc/traefik/traefik.toml ]
```

The parsers, in the order they are worth writing: **nginx** (a real tokenizer —
`;`, `{}`, `#`, quoted strings with escapes, `$variables`; `stream{}` is L4),
**apache** (no terminator, `<VirtualHost *:80 [::]:80>`, `Include`/
`IncludeOptional` globs, `Define`/`${VAR}`, `Listen` in `ports.conf`, where a
vhost declared on a port nothing listens on is a published gap and not a verdict),
**haproxy** (a line grammar plus `defaults` inheritance: an absent directive is
not `false`, it is whatever the section inherits, so an inherited value is
published with the section it came from), **caddy** (the autosave JSON's
`apps.http.servers.*.routes[]`, `match[].host[]`, `handle[].routes[]` upstreams;
the Caddyfile is a declaration view and `adapted` is not claimed), **traefik** (the
static file, the `file` provider, and the provider table above).

**What this collector deliberately does not claim**: a vhost whose configuration
is generated at runtime and never written to disk; the effective route for a
request after regex, rewrite and middleware evaluation; which certificate is
*served* (only which one is configured); the content of any secret; and the
running state of any of it — which is `network`'s, `processes`'s and `systemd`'s,
joined in Phase 2.

### 6.23 PAM (`pam`)

**Goal** (per user): what governs authentication and the opening of a session on
this host — the `/etc/pam.d` stacks, a legacy `/etc/pam.conf`, and the files
their modules read at login time. Declarations only: the configuration, never
what an authentication did.

**Why now**: §6.20 says which accounts exist and whether one is locked, §6.11
says who reaches root without a password, and nothing says *by which mechanism*
anyone authenticates. Without this section "may this account open a session?"
stays `not_evaluable`, and a `pam_permit` in `sufficient` position, or a
`pam_unix` carrying `nullok`, has no surface at all. The login path is also the
surface a legacy host is most likely to have hand-edited and least likely to
match its distribution's default.

**What it does not claim.** Each line is a verdict this collector refuses to
make, and the reason it publishes a token rather than a boolean:

- **that a service uses PAM.** `UsePAM` lives in `sshd_config` (§6.25). A service
  file with no caller is dead configuration, and the probe cannot see the caller.
- **that the stack is the effective one.** `include` and `substack` are
  published as edges with their target's outcome, never expanded (§3.1).
  Type-filtered inclusion and a substack's jump semantics are exactly where a
  wrong answer costs a login; the local phase resolves them once, with tests.
- **that a module is installed.** The module directory is a build-time choice of
  the distribution (`/lib/security`, `/lib64/security`, Debian's multiarch
  `/usr/lib/<triplet>/security`), so resolving a name would be a guess, and a
  wrong "missing" reads as a broken login.
- **that an account may log in.** The shell and the lock state are §6.20's.
- **that a present `/etc/pam.conf` has an effect.** Linux-PAM ignores it as soon
  as `/etc/pam.d` exists. That is published as `ignored: true`, not omitted: an
  administrator who edits `pam.conf` on such a host changed nothing, and the
  nothing is the finding.
- **that an authentication happened.** Counters, `lastlog`, `wtmp` and the
  journal are runtime, root-only and volatile — a `logins` collector's surface
  (§12).

**Data**:

```jsonc
{
  "dirs": [                        // sorted by path; the precedence order is etc < lib < share
    {"path": "etc/pam.d", "outcome": "read", "files": 42, "truncated": false},
    {"path": "usr/lib/pam.d", "outcome": "absent", "files": 0, "truncated": false}
  ],
  "files": [                       // sorted by (service, tier)
    {"service": "sshd", "tier": "etc", "path": "etc/pam.d/sshd",
     "outcome": "read", "truncated": false,
     "entries": [                  // FILE ORDER — the stack is ordered, and so is this list
       {"line": 1, "type": "auth", "control": "required", "control_flags": null,
        "module": "pam_env.so", "args": []},
       {"line": 2, "type": null, "control": "@include", "control_flags": null,
        "module": "common-auth", "args": [], "include_outcome": "read"}
     ]}
  ],
  "legacy": {"path": "etc/pam.conf", "outcome": "absent", "ignored": false, "entries": []},
  "policies": {
    "nologin":   {"path": "etc/nologin", "outcome": "absent"},
    "securetty": {"path": "etc/securetty", "outcome": "read",
                  "entries": ["tty1"], "truncated": false},
    "access":    {"path": "etc/security/access.conf", "outcome": "read",
                  "rules": [{"line": 12, "permission": "-", "users": "root", "origins": "tty1"}]},
    "time":      {"path": "etc/security/time.conf", "outcome": "absent", "rules": []},
    "faillock":  {"path": "etc/security/faillock.conf", "outcome": "read",
                  "settings": {"deny": "5", "unlock_time": "600"}, "unparsed": []},
    "pwquality": {"path": "etc/security/pwquality.conf", "outcome": "read",
                  "settings": {"minlen": "12"}, "unparsed": []}
  }
}
```

- **Two include arities, because two spellings exist.** Upstream's control form is
  four tokens (`auth include system-auth`) and takes only the included file's
  lines of that type. Debian's libpam patch writes two (`@include common-auth`),
  with no type, and splices the file's lines as they are. A parser fixed on four
  fields loses half the Debian hosts this tool is aimed at; `type` is therefore
  `null` on an `@include` row.
- **`include_outcome` is a stat of the edge, not an expansion of it.** The target
  is resolved the way PAM resolves a service name: each configuration directory
  in precedence order, first match wins — which is why an include from
  `/usr/lib/pam.d/systemd-user` to `system-login` lands on
  `/etc/pam.d/system-login` on an Arch host — or as itself when the token is
  absolute. A target no directory carries is published `absent`. A stack that
  points at a file nobody installed fails every authentication for that service,
  and that fact has nowhere else to live.
- **`control_flags` is the bracketed control, parsed.** `[success=1
  default=ignore]` becomes an object; `null` says "simple keyword". The actions
  themselves are never interpreted: `1` is a jump count, and which way it jumps
  depends on the PAM function being called.
- **Arguments are tokenised, not split.** The man page allows an argument to carry
  spaces when it is bracketed (`[query=select … ]`), with `\]` as its escape, and
  the control field uses the same brackets. `args[]` keeps them whole and in
  order.
- **The `-` is published verbatim**, on whichever field carries it. Its position
  varies by distribution convention, and interpreting it would be the guess this
  section refuses.
- **Precedence is the sort order.** `/etc/pam.d` overrides `/usr/lib/pam.d`,
  which overrides `/usr/share/pam/pam.d`; `files[]` is sorted by `(service,
  tier)` and `"etc" < "lib" < "share"` alphabetically, so the shadowed file is
  the next row rather than a field a consumer must be taught. A file whose name
  is not lowercase is published with a note: PAM never loads it, and the filename
  is the service name.
- **`entries[]` and `args[]` are the one place AGENTS rule 5 does not apply.**
  Sorting a PAM stack destroys the fact it carries. The arrays are ordered by the
  file and therefore deterministic, which is the rule's intent; the exception is
  stated here as §3.1 stated its own for PIDs.
- **There is no `sources[]`.** Every path consulted is either a `dirs[]` row, a
  `files[]` row or a `policies` block, and each carries its own `outcome` — the
  vocabulary of §6.13, plus `present` for `/etc/nologin`, which is a message and
  not a policy. A second list would be a second truth about the same reads.
- **`policies` are read from a fixed path list, which is also a secret boundary.**
  `access.conf` and `time.conf` are published as three and four verbatim tokens:
  matching origins (`(group)`, `@netgroup`, CIDR, tty globs) is a judgment.
  `faillock.conf` and `pwquality.conf` share one `key = value` parser, because
  publishing "`pam_faillock` is in the stack" while `deny = 0` disables it would
  be a lockout rule reporting clean. The bare-flag form those files use —
  `faillock.conf(5)`'s own example writes `silent` with no value — is published
  as a setting with an empty value: the key's presence is the fact, and writing
  `1` would be a value the file never wrote. Nothing outside the list is opened:
  `/etc/raddb/server` (a RADIUS shared secret) and `/etc/security/opasswd` (old
  hashes) are module configuration the audit does not need.
- **Budgets**: 256 files per directory, 64 KiB per file, 2048 entries per file,
  256 KiB per policy file, 512 `securetty` entries. Over → `partial`/
  `budget_exceeded` with our cap in the note (AGENTS rule 8). The listing skips
  what PAM skips — a name starting with `.` or ending in `~` — and counts them.
- **Directory absence is not file absence.** `skipped`/`not_found` only when none
  of the three directories and no `pam.conf` exists (an Alpine host without
  linux-pam), and the message names all four paths; a directory that was
  enumerated and is empty is `ok` with `files: []`.

**Status**: `ok` when every consulted path answered; `partial`/`permission_denied`
when a file or directory refused, named in its own row; `partial`/`parse_error`
when a line is not one of the two forms, with the count and the first line number
— and the consequence, because Linux-PAM treats an unparsable line as a failure
of that service rather than as a comment.

**Non-root**: complete. `/etc/pam.d` and `/etc/security/*.conf` are world-readable
on the distributions this tool targets; a hardened tree degrades per file, which
is a `partial` naming the path, never a skip. `Privileged: false`.

**Offline (`--root`)**: `RuntimeOnly: false`. A mounted image carries its own
login stack, and "how would this image authenticate" is a config-level question
of exactly §4's kind.

**Meta**: `Priority` 50 (nothing joins on it inside the probe), `RuntimeOnly:
false`, `Privileged: false`, not prerequisite, not exclusive.

**Envelope consequence**: a new collector key — `probe.version` moves and one
`DATA-CHANGELOG.md` row appears at the version that first ships it;
`schema_version` does not move (`results` is open in the schema). §7 gains its
row with the collector, not with this section.

**Costs**: four directory consultations and ~30–80 small file reads, no exec, no
dependency, no walk, about 20–60 KiB of `data` on a Debian host.

### 6.24 Linux audit (`auditd`)

**Goal** (per user): what this host *records about itself* — the rules the kernel
audit subsystem was given, the daemon configuration that decides what happens to
those records when something goes wrong, and the kernel's own answer on whether
any of it is switched on. The name is the daemon's because it is the word an
operator types; the subject is the **policy**, and a policy can be configured for
a host whose daemon never read it.

**Why now**: `systemd` (§6.1) says whether `auditd.service` is active,
`processes` (§6.17) says whether the process exists, `packages` (§6.10) says
whether the package is installed, and not one of them can answer the question
that matters — *is this host auditing, and what*. Four facts have nowhere else to
live:

- A running daemon with `-e 0` audits nothing, and `systemd` still reports the
  unit active.
- A kernel with auditing enabled and no registered reader fills its queue and
  drops records; `lost` counts them, and only the kernel holds the number.
- A host can carry forty watches **and** `-a never,task`, which makes every new
  process skip every rule. Upstream ships it as `10-no-audit.rules`; auditctl(8)
  documents it under "DISABLED BY DEFAULT" and tells the administrator to look
  for it by hand when rules "are not matching when they should". That is the
  auditd form of the defect §6.23 names: configuration that looks like a policy
  and is not one.
- `auditd.service` declares `Wants=audit-rules.service` — a weak dependency, with
  the upstream comment that a rules failure "will not fail starting the main
  service". A host whose rules never loaded is a supported state, not a broken
  one, and nothing in the audit can see it.

**What it does not claim.** Each line is a verdict this section refuses to make.

- **that the daemon runs.** `systemd` owns the unit, `processes` owns the
  process. `kernel.daemon_pid` is a different fact, published because it is the
  *reader the kernel registered*: `0` means nobody drains the queue, whatever the
  service manager believes.
- **that a declared rule was loaded.** The declared stream is what a file asks
  for; the kernel's rule count is what it got. `auditctl -R` executes a stream
  line by line and stops at the first error unless `-c` or `-i` says otherwise,
  so one bad line unloads everything after it — which is why an unparsable line
  is a `parse_error` with a consequence, not a warning.
- **that `-e 2` is in force.** Immutability is kernel state, only clearable by a
  reboot (auditctl(8)). The file records that somebody asked for it; `state` is
  the kernel's answer and nothing else.
- **that a watch is effective.** Watch resolution, `-W`/`-d` removals and the
  resolved set are deferred (§12): a removal deletes a rule only when it matches
  "exactly", in auditctl(8)'s own words — every field name and value — and
  reimplementing that comparison is not a field of this collector. The stream is
  published; the resolved set is not invented.
- **that a record is kept.** `max_log_file_action`, `space_left_action`,
  `disk_full_action` and `flush` are promises about a disk nobody measures here
  (§12).
- **that a plugin forwards anything.** `plugins.d` and `audisp` are a second
  process contract, deferred (§12).
- **that two counts are comparable.** `AUDIT_LIST_RULES` counts what the kernel
  holds *after* auditctl's own expansion — `-w /etc/shadow -p wa` becomes one
  rule per matching syscall — so `kernel.loaded_rules` is published as a number
  and compared to nothing. `0` with `enabled != 0` is the finding; 37 against 37
  would be a coincidence.

**The declared policy is not the file order.** `auditd` does not read
`/etc/audit/rules.d`; the service runs `augenrules`, which builds
`/etc/audit/audit.rules` from it, and augenrules is not `cat`:

- files are sorted with **`sort -zV`** (version order), not lexicographically:
  `2-early.rules` precedes `10-base.rules` although a plain sort inverts them;
- blank lines, comments and a trailing `\r` are dropped;
- the **last** bare `-D` is emitted first, then the last `-b`, then the last
  `-f`, and the last `-e` **last**; a `-D` carrying options stays where it is.

Two consequences, and both correct the obvious implementation. A `-e 2` in
`11-immutable.rules` followed by watches in `99-site.rules` is hoisted *behind*
those watches, so the site's rules do load and the host then locks; a replay in
file order would publish "the rules after the lock never loaded" and be wrong.
And because the hoist puts the last bare `-D` on the first line, no
`-a never,task` in the stream can be deleted by it — `never_task` is a presence
test over the hoisted stream, not a replay.

`basis` names the file `stream[]` was built from: `rules.d`, or `audit.rules` on a
host with no fragment directory. When both exist and `audit.rules` does not carry
augenrules' `## This file is automatically generated` header, the two files claim
the policy and we cannot tell which one the init script loaded — that choice lives
in `ExecStart`, which §6.1 refuses to publish. `artifact.generated: false` is
published as the disagreement; `in_sync` compares our own recomputation against
the artifact's stream, and is `null` on a hand-maintained file.

**The kernel half is one socket and three refusals.** `AUDIT_GET` and
`AUDIT_LIST_RULES` are `AF_NETLINK`/`NETLINK_AUDIT` messages — the family `ip`
(§6.16) already uses, and the write-and-socket contract of §11 admits by name.
They are not available to everyone, and the three refusals are three facts:

| errno | cause | published as |
|---|---|---|
| `EPROTONOSUPPORT` | the kernel was built without `CONFIG_AUDIT` | `unsupported`; the only evidence that audit is *absent* |
| `ECONNREFUSED` | not the initial **user** namespace (a container) | `unsupported`, note naming the namespace |
| `EPERM` | not the initial **pid** namespace, or no `CAP_AUDIT_CONTROL` | `denied`, note naming both candidates |

The kernel answers `ECONNREFUSED` in a container deliberately — so that PAM stacks
do not reject logins on a host without audit — and `auditctl` turns that into "The
audit system is disabled". A collector that copied the sentence would publish a
disabled host it never saw; `state: "disabled"` requires `enabled: 0` from the
kernel and nothing else.

There is no exec tier. `auditctl -s` asks the same socket with the same
capability and answers in a human format: one more grammar to parse and one more
binary to miss, for a subset of what the socket already returns.

**Data**:

```jsonc
{
  "state": "locked",                 // locked|enabled|disabled|unknown — kernel only
  "kernel": {                        // always present: `outcome` carries the refusal
    "outcome": "read",               // read|denied|unsupported|offline|failed
    "enabled": 2,                    // 0 off | 1 on | 2 locked — the primitive `state` derives from
    "failure": 1,                    // 0 silent | 1 printk | 2 panic
    "daemon_pid": 812,               // the reader the kernel registered; 0 = nobody drains the queue
    "rate_limit": 0,                 // records/second, 0 = no limit
    "backlog_limit": 8192,
    "backlog": 0,                    // records queued right now
    "lost": 0,                       // records the kernel dropped since boot
    "backlog_wait_time": 6000,
    "loaded_rules": 37               // AUDIT_LIST_RULES count, compared to nothing
  },
  "declared": {                      // always present: `source`/`artifact` carry the outcomes
    "basis": "rules.d",              // rules.d|audit.rules|null: where `stream[]` came from
    "source": {"path": "etc/audit/rules.d", "outcome": "read", "files": 4,
               "truncated": false},
    "artifact": {"path": "etc/audit/audit.rules", "outcome": "read",
                 "generated": true, "in_sync": true},
    "enabled": 2,                    // the last `-e` after the hoist
    "failure": 1,
    "backlog": 8192,
    "rate_limit": 0,
    "loginuid_immutable": false,     // a line in the stream asks for it, or none does
    "never_task": true,              // `-a never,task` in the hoisted stream
    "count": 37,                     // rows in `stream[]`; `unparsed[]` is counted apart
    "truncated": false,              // our budget cut the stream (AGENTS rule 8)
    "stream": [                      // FILE ORDER after the hoist: the sequence is the fact
      {"file": "etc/audit/rules.d/10-base-config.rules", "line": 8,
       "kind": "watch", "op": "add",
       "text": "-w /etc/shadow -p wa -k identity",
       "path": "etc/shadow", "perm": "wa", "keys": ["identity"]},
      {"file": "etc/audit/rules.d/10-base-config.rules", "line": 12,
       "kind": "control", "op": null, "text": "-D",
       "control": {"option": "-D", "value": null}},
      {"file": "etc/audit/rules.d/30-exec.rules", "line": 3,
       "kind": "syscall", "op": "add",
       "text": "-a always,exit -F arch=b64 -S execve -k exec",
       "action": "always", "list": "exit", "syscalls": ["execve"], "keys": ["exec"]}
    ],
    "keys": ["exec", "identity"],    // sorted, distinct
    "unparsed": [                    // file order, never dropped
      {"file": "etc/audit/rules.d/50-site.rules", "line": 9,
       "text": "-F nonsense",
       "reason": "no recognised option before the first field"}
    ]
  },
  "config": {
    "path": "etc/audit/auditd.conf",
    "outcome": "read",               // read|absent|denied|failed — a bad line is
                                     // in `unparsed[]`, not an unparsable file
    "settings": {                    // local keys only; typed where the grammar is closed
      "local_events": true, "write_logs": true, "log_file": "/var/log/audit/audit.log",
      "log_format": "ENRICHED", "log_group": "root", "flush": "INCREMENTAL_ASYNC",
      "freq": 50, "num_logs": 5, "max_log_file": 8, "max_log_file_action": "ROTATE",
      "space_left": "75", "space_left_action": "SYSLOG",
      "admin_space_left": "50", "admin_space_left_action": "SINGLE",
      "disk_full_action": "SUSPEND", "disk_error_action": "SUSPEND",
      "q_depth": 2000, "overflow_action": "SYSLOG"
    },
    "unparsed": [{"line": 7, "reason": "longer than 160 characters: auditd skips the line"}]
  },
  "boot": {"path": "proc/cmdline", "outcome": "read", "audit": null}
}
```

- **`state` is one word because Phase 2 branches on it**, and it has one source.
  `locked` is `-e 2`, `enabled` is `1`, `disabled` is `0`; anything else is
  `unknown`. When the kernel is readable and disagrees with a known
  `declared.enabled`, a note carries both — the kernel is the truth, the file is
  the intent, and §6.7's rule applies unchanged.
- **Paths are root-relative**, like every other section (§6.22), and `text` is the
  rule as written: that is the string an administrator will search for.
- **`kind` is the auditctl family**, and `op` says what the line does to it:
  `control` for the options that configure the subsystem (`-D`, `-e`, `-f`, `-b`,
  `-r`), `watch` for `-w`/`-W`, `syscall` for `-a`/`-A`/`-d`/`-S`/`-F`. `op` is
  `add` (`-a`, `-w`), `prepend` (`-A`) or `remove` (`-W`, `-d`), because `-A` and
  `-a` differ in evaluation order and `-W` removes rather than adds. A row that
  cannot be placed goes to `unparsed[]` with its line, and the status follows.
- **A row carries `keys[]`, not a `key`.** auditctl(8): "You may have more than
  one key on a rule", so a single field would publish one and drop the rest. Out
  of `-F` the typed fields are `path`, `dir`, `perm` and `key` — the modern watch
  spelling is `-a always,exit -F path=… -F perm=wa`, and those four are what an
  audit branches on; the other fields stay in `text`, verbatim.
- **Every published array is an array.** `stream[]`, `keys[]`, `unparsed[]` and
  `config.unparsed[]` are `[]` on a host where nothing was read, never `null` —
  the 0.9.1 lesson, learned on `coverage.managers`, restated here because a
  refused tree is exactly the host that would publish nulls.
- **`enabled`, `failure`, `backlog` and `rate_limit` are the last assignment of
  that option in the hoisted stream** — which is what auditctl does with them,
  and what the hoist exists to guarantee. The row that set each one is in
  `stream[]` with its `file` and `line`; a second `_origin` field would be a
  second truth about the same line. `loginuid_immutable` and `never_task` are
  presence switches: `false` means no line asks for it, never that the kernel
  lacks it.
- **`settings` is a closed allowlist of local keys.** The remote half
  (`tcp_listen_port`, `transport`, `tls_*`, `krb5_*`, `distribute_network`,
  `action_mail_acct`) is not read: it is a different question, and `network` and
  `vpn` own the transport facts (§12). Keys outside the list are ignored by name.
- **`yes`/`no` becomes a boolean and a decimal becomes a number**; `space_left`
  and `admin_space_left` stay strings because auditd accepts `5%` there, and
  turning that into a number would invent a partition size.
- **The 160-column rule is the daemon's**, not ours: auditd.conf(5) says a longer
  line "will be skipped", so publishing it as configuration would publish
  something the daemon never read. It goes to `unparsed[]`.
- **The union in the kernel's reply is one field, not two.** `struct audit_status`
  overlays the deprecated `version` with `feature_bitmap`; on any kernel that sets
  the bitmap, publishing `version` would publish it under a name that means
  something else. Only the bitmap is read, and it is not published: no consumer
  asks.
- **`mask` is not a reply field.** It names the fields a *request* sets
  (`AUDIT_SET`); the reply zeroes the structure and fills every member, so there
  is no absent-field logic on the way in: a zero `backlog` is a zero.
- **`boot.audit` is the kernel command line's `audit=` value, verbatim**, because
  `audit=0` makes `auditd.service` unschedulable — the unit carries
  `ConditionKernelCommandLine=!audit=0` — so the daemon is not even attempted.
  `null` means the parameter is absent, which is the default boot, not a disabled
  host.

**Status**: `ok` when every consulted path answered and the kernel either answered
or did not exist to be asked; `partial`/`permission_denied` when `/etc/audit` or
`auditd.conf` refused — the outcomes carry the refusal and the typed fields stay
`null`, because "there are no audit rules" and "I could not look" are the two
answers this collector must never confuse (AGENTS rule 8); `partial` with
`unsupported` or `permission_denied` when the socket refused, the declared half
being complete; `partial`/`parse_error` when a line matched no form, with the
count, the first `file:line`, and the consequence above; `partial`/
`budget_exceeded` when one of our caps fired, the cap named in the message;
`skipped`/`not_found` when `/etc/audit` is absent **and** the kernel answered
`EPROTONOSUPPORT` — or when an image carries no audit at all, the same evidence
rule as §6.23's, with the three paths named in the message. A missing tree plus
a refusal is not absence of audit.

**Budgets**: 64 fragments, 64 KiB per file, 4096 stream rows, 32 unparsed rows
kept with the dropped count in the message, 256 keys sorted then cut, 4096
counted rules from the kernel. Over any of them → `partial`/`budget_exceeded`
with our cap in the note (AGENTS rule 8).

**Non-root**: `Privileged: true`. RHEL's packaging gives `/etc/audit` mode 0750
`root:root`, `auditd.conf` 0640 and the seeded `rules.d/audit.rules` 0600
(audit.spec), so an unprivileged probe cannot traverse the directory at all. A
directory shipped 0755 lets the listing through and refuses the reads per file —
a different row (`denied` on `config`, not on `source`), and both are published
as they are. `Stat`/`ReadDir` and their errno, never `Exists()`: it returns
`false` on `EACCES`, which would publish "auditd is not installed" about a host
that refused us.

**Offline (`--root`)**: `RuntimeOnly: false`. `kernel` carries
`outcome: "offline"`, `state` is `unknown`, `boot.outcome` is `offline`, and
`declared` and `config` are complete: an image's audit policy is a config-level
question of §4's kind, and "this image would audit nothing until somebody starts
the daemon" is the answer it supports.

**Meta**: `Priority` 50, `RuntimeOnly: false`, `Privileged: true`, not
prerequisite, not exclusive.

**Coverage, stated before the code exists.** No golden case can exercise the
success path of the kernel half: `AUDIT_GET` is answered only in the initial user
and pid namespaces with `CAP_AUDIT_CONTROL`, and every container baseline runs
outside both. What every golden *does* exercise is the refusal — `ECONNREFUSED`
in a container — which is why the refusal is a closed outcome rather than an
error string. The success path is one decoder over `struct audit_status` and one
`AUDIT_LIST_RULES` count; the decoder is unit-tested against a hand-built reply,
and the round-trip is named as owed in §11.1 with the collector, not claimed
here.

**Envelope consequence**: a new collector key — `probe.version` moves and one
`DATA-CHANGELOG.md` row appears at the version that first ships it;
`schema_version` does not move (`results` is open in the schema). §7 gains its
row with the collector, not with this section.

**Costs**: five to eight path consultations, ~4–70 small file reads, two netlink
round-trips, no exec, no dependency, no walk, a few KiB of `data` except on a host
with a very large rule set.

### 6.25 SSH server (`ssh`)

**Goal** (per user): the SSH policy this host *declares* — which server implements
it, which files are in force, which of their lines are dead, and whether the host
keys would let the daemon start. OpenSSH is parsed; a dropbear server is detected
and published, not parsed.

**Why this is not a `grep`.** `sshd_config(5)` opens with the rule that decides
every other one: *"for each keyword, the first obtained value will be used"*, and
`Include` is expanded **in place**, glob matches in lexical order, relative paths
resolved against `/etc/ssh`. Debian, Ubuntu, Fedora **and Alpine** ship
`Include /etc/ssh/sshd_config.d/*.conf` *before* the directives of the main file;
Alpine's `include-config-dir.patch` says so in the comment it adds: "to allow the
snippets to override directives set in this file". A reader that appends includes
at the end inverts the effective policy on those distributions and reports the
dead `PasswordAuthentication yes` as the live one. That is the fact this section
exists for: `grep` cannot tell a live line from a dead one, and the dead one is
what a 3 a.m. reader trusts.

**Why one collector and not two.** *Who may log in over SSH, under which policy*
is one fact whatever implements it; two `results` keys would publish two statuses
for one question, which is the split §6.22 spent a section undoing. OpenSSH is
parsed. Dropbear has no configuration file — `/etc/conf.d/dropbear` and
`/usr/sbin/dropbear ${DROPBEAR_OPTS}` are an argv grammar with server-side
defaults of its own — so it is published as a `servers[]` row with `outcome:
"not_parsed"` that forces `partial`, never as an empty list and never as a silent
absence. That is §6.22's traefik-provider rule, applied to a server instead of a
provider.

**The grammar, and the rules a naive reader gets wrong.**

| Rule | Consequence for the collector |
|---|---|
| first obtained value wins; `Include` expanded in place, lexical glob order, relative paths under `/etc/ssh` | the winner is decided by *read order*, so `config_paths` is published in that order rather than sorted |
| `Match` opens a block whose keywords apply only to matching connections | published as `matches[]`; every setting carries `scope: global` or `scope: match:<id>` |
| a keyword already obtained earlier cannot be overridden inside `Match` | `status: "shadowed"` **only when the file can prove it** — the earlier occurrence is global, or is in the same block. Two different `Match` blocks may overlap (`User` × `Address`), and no file can say which wins: `status: "ambiguous"`, published without a verdict (the `unresolved_aliases` discipline of §6.11) |
| no line continuation; `#` is a comment **only** at the start of a line; keywords are case-insensitive, arguments are case-sensitive | `PasswordAuthentication no # why` is a broken line whose argument is `no # why`, and is published as such rather than silently repaired |

**Arity is modelled for a closed list, and the list is closed in this build.**
`Port`, `ListenAddress`, `HostKey`, `AcceptEnv`, `Subsystem`, `AllowUsers`,
`AllowGroups`, `DenyUsers` and `DenyGroups` accumulate (`status:
"accumulated"`); for every other keyword in the table, first-obtained applies,
and that judgment is only made for a keyword whose man page entry describes a
single value. A keyword outside the table — or one whose arity the man page
leaves to the implementation, which is `AuthorizedKeysFile`'s case — is
published verbatim with `status: "unmodelled"`, never dropped. An unknown keyword
is our limit, not a fact about the host (§6.8's lesson, applied to a vocabulary
upstream keeps growing).

**`Match` is published, not evaluated.** Criteria need the account list and the
client addresses, and the answer is combinatorial. What is decidable from the
file is published; what is not is published without a verdict. The question "may
this keyword appear inside `Match`?" is not judged either: that list grows between
releases (`RefuseConnection` is recent), so a 2026 list applied to an older binary
would be a wrong positive. *`sshd` refuses its own configuration* is a fact only
the binary can state, and that is §12's.

**Defaults are not invented.** Nothing here says `PasswordAuthentication` is `yes`
because this year's man page says so. A keyword the host never sets is absent from
`settings[]`, and that absence is the truth; the mapping version ↔ defaults needs
the packaged version and belongs to the local phase, for the same reason the EOL
base does (§12). A hard-coded defaults table would be the stale table
`/etc/services` already is.

**Host keys: `stat`, and the `.pub` only.** `ssh_host_*_key` is stat'ed for mode
and ownership and **never opened**; `ssh_host_*_key.pub` is read for its one line,
which yields the type and the SHA-256 fingerprint. `sshd(8)` states that the daemon
does not start when a private host key is group- or world-accessible, so
`permissions_ok` is published; ownership is published as `owned_by_root` and not
judged, because the man page says such files "should" be root-owned, not that the
daemon refuses otherwise. A `HostKey` directive is authoritative over the
conventional name, so `named_by` says which of the two named the key: a key in
force that the directory listing would not have found is the finding.

**Alpine, and any `conf.d` that can move the configuration.** The Alpine packaging
reads `/etc/conf.d/sshd`, whose `cfgfile=` and `command_args=` can point the daemon
at another file or add `-o` overrides. That file is shell, and §6.1 already refuses
`ExecStart` for the same reason: this collector publishes the declaration
(`overrides[]`, `in_force: null`) and never evaluates it. A declared override
forces `partial`, because the file we read may not be the file in force. Alpine
also ships `AllowTcpForwarding no`, `GatewayPorts no` and `X11Forwarding no`
uncommented; nothing is coded for that — the resolver reports them as declared,
and the fixture pins it.

**Declared, not observed, and never "running".** `Port`/`ListenAddress` are
settings; whether a socket listens is §6.9's, and whether the service is enabled
or up is §6.1's, §6.2's or §6.19's — whichever manager would start it.
`/etc/ssh/ssh_config` is the *client* configuration and is not a fact about this
host's SSH server.

**Data**:

```jsonc
{
  "servers": [                          // sorted by (engine, instance)
    { "id": "openssh:system",           // <engine>:<instance>
      "engine": "openssh",              // openssh|dropbear
      "instance": "system",             // one daemon per host in this cut
      "binary": "usr/sbin/sshd",        // null when the path does not exist
      "config_paths": [                 // READ ORDER, not sorted: the order is the fact
        "etc/ssh/sshd_config.d/50-hardening.conf",
        "etc/ssh/sshd_config" ],
      "outcome": "read",                // read|denied|absent|not_parsed
      "detected_by": [ "binary", "config" ],   // sorted; what proves the server is there
      "host_keys": [                    // sorted by path
        { "path": "etc/ssh/ssh_host_ed25519_key",
          "type": "ed25519",            // from the file name; an unknown type is published verbatim
          "named_by": "default_path",   // directive|default_path|not_loaded — how sshd
                                        // comes to load it, or does not: a HostKey
                                        // directive is authoritative, so a key it
                                        // does not name is not loaded
          "public": true,               // the .pub exists (a stat, not a parse)
          "fingerprint": "SHA256:…",    // over the public blob; null when .pub is absent or unreadable
          "mode": "0600",               // 4-digit octal string, never a number
          "owned_by_root": true,        // null when the stat is refused
          "permissions_ok": true } ] } ],   // false when group/world-accessible (sshd(8))
  "settings": [                         // sorted by (keyword, scope, origin.path, origin.line)
    { "keyword": "permitrootlogin",     // lowercased: the keyword is case-insensitive
      "verbatim": "PermitRootLogin no", // the line as read, trimmed
      "args": ["no"],                   // tokenised, quotes stripped
      "scope": "global",                // global|match:<id>
      "status": "shadowed",             // effective|shadowed|accumulated|ambiguous|unmodelled
      "shadowed_by": { "path": "etc/ssh/sshd_config.d/50-hardening.conf",
                       "realpath": "etc/ssh/sshd_config.d/50-hardening.conf",
                       "line": 3 },
      "origin": { "path": "etc/ssh/sshd_config",
                  "realpath": "etc/ssh/sshd_config", "line": 41 } } ],
  "matches": [                          // sorted by id; id is the read-order index
    { "id": 1, "criteria": "User alice", "args": ["User", "alice"],
      "origin": { "path": "etc/ssh/sshd_config",
                  "realpath": "etc/ssh/sshd_config", "line": 55 } } ],
  "overrides": [                        // /etc/conf.d declarations; [] where none
    { "path": "etc/conf.d/sshd", "line": 4, "kind": "cfgfile",   // cfgfile|args|binary
      "variable": "cfgfile", "args": ["/etc/ssh/other.conf"],
      "in_force": null } ],             // never true/false in this cut: that needs a shell
  "sources": [                          // sorted by (source, path) — files opened or refused
    { "source": "openssh", "path": "etc/conf.d/sshd", "outcome": "read" },
    { "source": "openssh", "path": "etc/ssh/sshd_config.d", "outcome": "read",
      "detail": "directory present; the Include glob matched no file" } ]
}
```

- **`config_paths` is in read order, and that is the one list this collector does
  not sort.** Which occurrence wins is decided by that order; a sorted list would
  be the same information with its meaning removed. It is deterministic on the
  same tree, which is what §1.6 asks of an array.
- **Paths we open are root-relative; a path inside a directive's value is
  verbatim.** `etc/ssh/sshd_config` is the §6.22 spelling of an artefact; the
  `cfgfile` argument above keeps its leading slash because it is data read from
  the file, not a path this collector opened.
- **`sources[]` is the files opened or refused**, not every path touched: a host
  key the collector only stat'ed lives in `host_keys[]`, a binary in
  `servers[].binary`, and the proof that a server is there in `detected_by`. One
  fact in two places is how a reader learns to distrust both.
- **`keyword` is lowercased, `verbatim` is not.** Keywords are case-insensitive
  and arguments are not, so the key a consumer filters on has one spelling and
  the line keeps its own.
- **`args[]` is tokenised, not split.** A double-quoted argument carries spaces;
  `strings.Fields` truncates `AuthorizedKeysCommand` arguments, and silent
  truncation in a security policy is the wrong kind of cheap.
- **`shadowed_by` points at the winner**, not merely at its keyword: a consumer
  that wants to say "this line is dead because of that one" has both origins and
  nothing to re-derive.
- **`host_keys[].type` is not a closed list.** It is read from the file name, and
  a name this build has never heard of (`ssh_host_mldsa44_ed25519_key` is already
  in `sshd(8)`) is published verbatim rather than dropped.
- **A `HostKey` directive outside the conventional directory is published twice**:
  once as the setting that names it, once as the key it proves exists. The second
  row exists only because the first does, and both carry their own origin.
- **Budgets**: 64 configuration files, 1 MiB per file, include depth 16, 64 host
  keys, 2048 settings, 256 Match blocks — the last one a cap the settings budget
  cannot imply, because a `Match` line adds a row to `matches[]` without one in
  `settings[]`. Over → `partial`/`budget_exceeded` with our cap in the note
  (AGENTS rule 8). A file cut by the cap is `failed` in `sources[]`, the cap named,
  and is **not parsed**: half a policy file can invent a grant the host never made
  (the §6.11 rule for a truncated sudoers).
- **A glob this build cannot expand is named, not swallowed.** `Include` takes
  `glob(7)` patterns; the subset implemented is the one the shipped files use
  (`*`, `?`, bracket expressions — no `**`). A pattern outside it is published
  `not_attempted` with the pattern and forces `partial`: the alternative is an
  include that silently matched nothing, which reads exactly like a host that never
  wrote one.
- **A directory that exists and holds no drop-in is `ok`, not `absent`.** The
  `sources[]` row distinguishes "the packaging created `sshd_config.d` and nothing
  is in it" from "this host has no such directory", which is how a reader tells a
  distribution default from a local change.

**Status**: `ok` when every consulted path answered and every detected server was
parsed; `partial`/`permission_denied` when a config, an include or a host key was
refused, named in `sources[]`; `partial`/`budget_exceeded` when a cap or an
unexpandable glob cut the scan, the limit named; `partial`/`incomplete_data` when
`/etc/conf.d/sshd` declares an override; `partial`/`not_implemented` when a
dropbear server is detected; `skipped`/`not_found` only when no configuration, no
binary and no key directory exists for either server — "nothing here" and "I did
not look" stay two different findings (§1.3).

**Non-root**: the file tier is complete on a default install — `sshd_config` is
world-readable on Debian and Alpine, `/etc/ssh` is 0755, and a host key's mode is
a `stat`, not a read. Some hardened packagings ship the file readable only by
root; that is a `partial` naming the path, never a skip. `Privileged: true` says
the *full* answer needs root, which is what the §7 column is for.

**Offline (`--root`)**: `RuntimeOnly: false`. The whole answer is file reads, so a
mounted image answers it completely — "what would this image's SSH policy be" is a
config-level question of exactly §4's kind, and one of the few this tool can ask of
an image that never booted.

**Meta**: `Priority` 50 (nothing joins on it inside the probe), `RuntimeOnly:
false`, `Privileged: true`, not prerequisite, not exclusive.

**Envelope consequence**: a new collector key — `probe.version` moves and one
`DATA-CHANGELOG.md` row appears at the version that first ships it;
`schema_version` does not move (`results` is open in the schema). §7 gains its row
with the collector, not with this section.

**The credential half is §6.20's.** `authorized_keys` is not published here: the
account is the row and the key is its credential, and §6.20 already owns the
account. What §6.25 owes that join is the `authorizedkeysfile` row, verbatim, so
the local phase can tell a host whose file lookup was moved from one whose keys
were never found. Reading the key files here would give one fact two owners.

**Costs**: one main config, its includes, one directory listing, one `stat` per
host key, optionally two `stat`s of `conf.d` — a few milliseconds, no exec, no
dependency, no walk.

### 6.26 etcd (`etcd`)

**Goal** (per user): the standalone etcd member this host *declares* — which
configuration file is in force, which cluster and member names it claims, which
endpoints and TLS material it would use, and whether a member's data directory
says this host holds state. **The Kubernetes control plane is not this
section's.** A kubeadm etcd is a static pod whose declaration lives in
`/etc/kubernetes/manifests/etcd.yaml`, an artefact of the `cluster` candidate
(§12); this collector detects it, publishes it as `not_parsed` and forces
`partial`, and never parses it. One fact, one owner — the same line §6.25 draws
for §6.20's credentials.

**Three refusals, spelled out because each is a temptation.**

- **The store is out.** `/var/lib/etcd/member/snap/db` is a bbolt file inside a
  Raft cluster's journal, version-encoded, and §6.22 already refused it by name.
  What is published is the *shape* of the data directory: the backend's size,
  how many WAL segments and snapshots are beside it. A parser there would be a
  wrong-positive machine (AGENTS rule 7), while "this member has 0 snapshots"
  is a fact a consumer can act on.
- **The flags are out.** A unit's `ExecStart` is not read (§6.1), and that is
  the whole story of the Debian and Ubuntu `etcd-server` package: its file list
  carries the two binaries, the unit, `sysusers`/`tmpfiles` and documentation —
  **no configuration file at all**. Its declaration is argv, so on that host
  this collector publishes `evidence[]` and a note naming our own limit. It
  never reports "no etcd here".
- **The API is out.** `etcdctl endpoint status` is an exec and an `AF_INET`
  connection (§1.2, §8). Quorum, leader, revision and alarms are the local
  phase's, and only a body that never boots could not answer them anyway.

**Two file grammars, and the mapping between them.** The RHEL-family packaging
ships `/etc/etcd/etcd.conf` as an `EnvironmentFile`: one `ETCD_<FLAG>` per line,
with the flag's dashes turned into underscores and its letters upper-cased
(`ETCD_INITIAL_CLUSTER_STATE` is `--initial-cluster-state`). The flag spelling is
also what a `--config-file` YAML carries as a key — etcd unmarshals both into the
same flag set, so `log-outputs` is a list in YAML because the flag became one in
3.4. One allowlist serves both, which is why the mapping is written once.

That mapping is coherent only because etcd itself refuses to start when a flag
and its environment variable are both set (`CHANGELOG-3.4`: *"exit on shadowed
environment variables"*, `ETCD_NAME=abc etcd --name=def`). So a declared env
file is the declaration *unless* the unit passes the same flag — which is
exactly what a body cannot see. Every value here is `declared`, never
`effective`, and the difference is not a footnote: it is the field's meaning.

**No default is invented.** An instance that declares no `data_dir` gets
`data_dir: null` and a note: the default is `${name}.etcd` relative to the
daemon's working directory, and a working directory is a process property
(§6.17), not a file property. `/var/lib/etcd` is published as an `evidence[]`
row — "something keeps state here" — and never as a member's data directory,
because a directory we guessed is not a fact about this instance.

A `--config-file` path can be anywhere; the ladder is a set of conventions, not
a discovery mechanism. A host that keeps its configuration elsewhere shows an
absent ladder, which `sources[]` makes distinguishable from "we did not look".

**Data**:

```jsonc
{
  "instances": [                        // sorted by (kind, id); one row per declaration file
    { "id": "packaged:/etc/etcd/etcd.conf",
      "kind": "packaged",               // packaged|static_pod
      "role": "member",                 // member|proxy|unknown — from proxy=
      "format": "env",                  // env|yaml|kubernetes
      "outcome": "read",                // read|denied|unparsable|not_parsed|absent
      "config_paths": [ "/etc/etcd/etcd.conf" ],     // read order
      "declared": {
        "name": "default",
        "data_dir": "/var/lib/etcd/default.etcd",       // null when the file is silent
        "listen_client_urls": [ "http://localhost:2379" ],
        "advertise_client_urls": [ "http://localhost:2379" ],
        "listen_peer_urls": [ "http://localhost:2380" ],
        "initial_advertise_peer_urls": [ "http://localhost:2380" ],
        "initial_cluster": [ { "name": "default",
                               "peer_url": "http://localhost:2380" } ],  // sorted by name
        "initial_cluster_token": "etcd-cluster",
        "initial_cluster_state": "new",
        "client_cert_auth": true,       // null when the file is silent, never false
        "trusted_ca_file": "/etc/etcd/ca.crt",
        "cert_file": "/etc/etcd/server.crt",
        "key_file": "/etc/etcd/server.key",
        "key_present": true,            // a Stat on key_file; the bytes are never read
        "peer_client_cert_auth": true,
        "peer_trusted_ca_file": "/etc/etcd/ca.crt",
        "peer_cert_file": "/etc/etcd/peer.crt",
        "peer_key_file": "/etc/etcd/peer.key",
        "peer_key_present": true,
        "quota_backend_bytes": 8589934592,
        "auto_compaction_mode": "periodic",
        "auto_compaction_retention": "24h",
        "snapshot_count": 10000,
        "max_snapshots": 5,
        "max_wals": 5,
        "listen_metrics_urls": [ "http://localhost:2381" ],
        "proxy": "off" },
      "unmapped": [ "log-level" ],      // the flag, whichever grammar spelled it
      "data_dir": {                     // omitted when declared.data_dir is null
        "path": "/var/lib/etcd/default.etcd",
        "present": true,
        "db_present": true,
        "db_bytes": 245760,             // member/snap/db, a Stat
        "wal_segments": 1,              // member/wal entries
        "snapshots": 0,                 // member/snap/*.snap entries
        "truncated": false } },         // our listing cap, not the host's
    { "id": "static_pod:/etc/kubernetes/manifests/etcd.yaml",
      "kind": "static_pod",
      "format": "kubernetes",
      "outcome": "not_parsed",
      "config_paths": [ "/etc/kubernetes/manifests/etcd.yaml" ] } ],
  "sources": [                          // sorted by (source, path): the ladder, every entry
    { "source": "etcd", "path": "/etc/etcd/etcd.conf", "outcome": "read" },
    { "source": "etcd", "path": "/etc/default/etcd", "outcome": "absent" } ],
  "evidence": [                         // sorted by (kind, path): why we say etcd is here
    { "kind": "binary", "path": "/usr/bin/etcd", "outcome": "present" },
    { "kind": "data_dir", "path": "/var/lib/etcd", "outcome": "present" } ]
}
```

- **`declared` is omitted on a `not_parsed` row**, and `data_dir` is omitted when
  null: the omission says "there is no declaration here", where a `null`
  declaration would say "we looked and it was empty" (§3, the dropbear row's
  rule). `unmapped` stays `[]` — there is nothing to name.
- **`key_present` is a `Stat`, and the key is never opened.** Same line as
  §6.15 and §6.22: a path is a fact, a byte is not, and the audit is archived.
- **`unmapped[]` carries names, never values, and the name is the flag's.**
  `ETCD_LOG_OUTPUTS` and `log-outputs` are one key, so the list is written in
  the spelling that exists in both grammars; a flag this build does not model
  may hold a path to material or a token, and its name is enough to say "there
  is more configuration here than we read".
- **`initial_cluster` parses or the instance is `unparsable`.** The flag is a
  comma-separated list of `name=peer_url`; a token without `=` makes the daemon
  refuse the configuration, so publishing the remaining tokens would describe a
  member that cannot start. The whole instance is `unparsable`, with the token
  named, and the other keys are not published either: half a declaration reads
  like the whole one.
- **`role` follows the documented default of `proxy`, which is `off`.** Silence
  means a member: etcd documents `--proxy 'off'`, and this is the one default in
  this section that does not depend on the daemon's working directory. A value
  this build does not know (`on`, `readonly`) is a `proxy`, and anything else is
  `unknown` rather than a member — calling a proxy a member puts a host in a
  quorum it never joined. A `not_parsed` row publishes `unknown`
  unconditionally: a manifest this build refuses to read says nothing about
  `proxy`, and the difference between "the file was silent" and "the file was
  not read" is the whole point of the row.
- **`data_dir` is a listing, not a walk.** `member/wal` and `member/snap` are
  read with a cap; `db_bytes` is one `Stat`. A cap that fires sets
  `truncated: true` and is named in a note (AGENTS rule 8). The counts are
  null when the directory is not there or refused us, and `0` is reserved for a
  directory we listed and found empty: a member we never saw is not an empty
  one.
- **No modification time, in this cut.** Staleness — a member whose backend has
  not changed in weeks — is the one fact a timestamp would buy; it costs a
  normalisation rule in the golden harness (no collector publishes one today
  except `boot_time_unix`, which §6.17 justifies by boot identity) and §12
  records it as a candidate rather than a gap.

**Status**: `ok` when every path in the ladder answered and every declaration it
found parsed; `partial`/`permission_denied` when a file was refused — RHEL ships
`/etc/etcd/etcd.conf` as `0640 root:etcd`, which is the common case and is named
in `sources[]`; `partial`/`parse_error` when a file was read and not understood;
`partial`/`budget_exceeded` when a file or a member listing hit our cap, the cap
named; `partial`/`incomplete_data` when two declaration files exist, because
which one the unit passes is `ExecStart`, and when the files declare a relative
`data_dir` or a `wal-dir` — two facts a file cannot decide, with the WAL count
null rather than taken from a directory we know is the wrong one;
`partial`/`not_implemented` when a static pod manifest is detected;
`skipped`/`not_found` only when no ladder path, no binary and no data directory
exist. Evidence without a declaration is `ok` **with a
note**: the host runs etcd and the declaration is argv — our limit, not a
property of the host (AGENTS rule 8), and the note says so in those words.

**Non-root**: `0644` on a sample YAML, `0640 root:etcd` on the RHEL env file,
`0700 etcd:etcd` on the data directory. The full answer therefore needs root;
unprivileged, the refusal is `partial` with the path named and `evidence[]` is
still published.

**Offline (`--root`)**: `RuntimeOnly: false`. Every read goes through `ctx.Root`,
so an image answers it completely — including a data directory that was captured
with the image.

**Meta**: `Priority` 50 (declaration only, nothing joins on it inside the
probe), `RuntimeOnly: false`, `Privileged: true`, not prerequisite, not
exclusive.

**Envelope consequence**: a new `etcd` key under `results`; `schema_version`
does not move (`results` is open in the schema), `probe.version` moves, and one
`DATA-CHANGELOG.md` row appears at the version that first ships it.

**The neighbours.** The binary's version is §6.10's, the file's owner §6.21's,
the unit §6.1's, the listening ports §6.9's, the upgrade history §6.21's. This
section owns one thing: what etcd would do if it started from these files, and
that the host holds member state.

**Costs**: at most four configuration paths consulted, one small read each, two
directory listings and four `Stat`s — a few milliseconds, no exec, no walk. No
dependency: the YAML parser is already the second entry of the allowlist.

### 6.27 Consul (`consul`)

**Goal** (per user): the Consul agent this host *declares* — datacenter, node,
server or client, bootstrap expectation, join targets, addresses, ports, TLS
material, ACL *names* — plus the services and checks it registers. Same shape as
§6.26: a declaration, never a runtime fact, and never the catalogue the cluster
actually holds.

**The merge order is the grammar, and it is documented.** Consul states the
precedence in one sentence — *"Command line arguments, configuration files"* —
and the file rule in another: the agent *"loads the configuration from files and
directories in lexical order… Configurations specified later are merged into
configuration specified earlier. In most cases, 'merge' means that the later
version overrides the earlier one. In some cases, such as event handlers,
merging appends."* Three consequences, and each one shapes the data:

1. `config_paths[]` is in **read order**, not sorted — the second list in this
   spec exempted from AGENTS rule 5, for the reason §6.25 gives: a sorted list
   is the same names with the winner's identity removed.
2. A scalar declared in two files of one directory has a **decidable winner**
   (the later file), so `conflicts[]` publishes both paths and the winner. It is
   a finding, not an error: two files disagreeing about `server` is how a
   half-migrated host looks.
3. A key whose documented merge **appends** is accumulated, never deduplicated,
   and never reported as a conflict — this build does not keep a per-key table
   upstream is free to change, so list keys (`retry_join`, `services`, `checks`)
   are published as the union of what the files declare, with their sources.

Across two ladder directories the precedence is **not** decidable: which
`-config-dir` the agent is given, and in which order, is argv. So a host where
two directories contribute gets `conflicts[]` rows with `winner_path: null`, and
`partial`/`incomplete_data` — the §6.11 `unresolved_aliases` discipline, applied
to a merge instead of an alias.

**Both formats, and one bounded HCL reader.** The agent accepts HCL and JSON for
the same keys. JSON goes through `encoding/json`. HCL is read by a subset parser
whose supported constructs are exactly these: `#`/`//`/`/* */` comments; `key =
value`; `key { … }` blocks, repeated occurrences accumulating into a list;
`key "label" { … }` labelled blocks, the labels recorded with the block (added
in v0.25 for §6.28 and §6.29 — Nomad and Vault write them, and refusing a
construct the daemon decodes is our limit, not the host's; a Consul file that
carries one used to be `unparsable` and now parses with its block in
`unmapped[]`, which no fixture exercises); `key = { … }`; lists; quoted strings
with escapes; numbers; booleans; `null`; dotted keys
(`tls.defaults.ca_file = "…"`, kept as **one** key — the collector's dotted-path
walk is what renders the nesting); heredocs (`<<EOF`, `<<-EOF`) read as opaque
strings. Anything else — a function call, a `%{ if }` template directive, an
unquoted value with a space, HCL2 `for` — makes the **whole file** `unparsable`
with the line named. A partial parse of a policy file is how a collector invents
a service the host never registered.

The reader is a shared package (`internal/hclconf`), not this collector's private
file: §6.28 and §6.29 read the same grammar, and two copies of a parser are two
contracts that drift. What is **not** shared is the merge — each daemon decides
what a later file means, and the sections that own them show how far that goes
(Consul overrides and appends, §6.27; Nomad discards an empty value and a bool's
empty value is `false`, §6.28; Vault has no documented order at all, §6.29) — so
the merge stays in the collector that owns the daemon.

`${…}` interpolation is kept verbatim and never expanded: a two-file
configuration whose values are computed needs the template and its variables, and
a probe that expanded them would publish a guess with the confidence of a fact.

**Secrets: names, never bytes.** `encrypt` (the gossip key) and every
`acl.tokens.*` entry (`initial_management`, `agent`, `agent_recovery`, `default`,
`replication`, `dns`, `config_file_service_registration`) are published in
`secrets[]` as **field names**. This is §6.15's allowlist rule, and the reason
the parser cannot dump the file as read: a whole-file dump would archive the
gossip key and the management token.

The persisted token store is a fourth case: with `acl.enable_token_persistence`
on, `<data_dir>/acl-tokens.json` holds agent tokens and **outranks the
configuration** (upstream: a token in both places logs a warning and the
persisted one is used). The collector publishes `persisted_acl_tokens` as a
`Stat` and never opens the file — the one artefact in this section whose entire
content is secret.

**Checks are published by shape, not by body.** A check's `http` URL is published
with userinfo redacted (§6.22's rule for `ProxyPass`); its `header` block
publishes the header **names** only, because a check header is where a bearer
token lives in practice; a `script` check publishes the program (its first
token) and `args_count`, never the argv, which is arbitrary code and carries
credentials more often than not. `kind` is a closed vocabulary —
`http`|`tcp`|`grpc`|`script`|`docker`|`alias`|`ttl`|`unknown` — derived from the
keys the block sets, and `unknown` when it sets none of them, rather than a
guess from the check's name.

**Data**:

```jsonc
{
  "agent": {                            // null when no ladder path exists
    "config_paths": [                   // READ ORDER: lexical within a directory
      "/etc/consul.d/10-common.hcl", "/etc/consul.d/20-server.hcl" ],
    "outcome": "read",                  // read|denied|unparsable|absent
    "role": "server",                   // server|client|unknown
    "declared": {                       // null when no file could be read
      "datacenter": "dc1",
      "node_name": "web-01",
      "node_id": "6f1c…",               // null when the files are silent
      "server": true,
      "bootstrap": null,
      "bootstrap_expect": 3,
      "retry_join": [ "10.0.0.1", "10.0.0.2" ],       // union across files, sorted
      "retry_join_wan": [],
      "bind_addr": "0.0.0.0",
      "advertise_addr": "10.0.0.5",
      "client_addr": "127.0.0.1",
      "domain": "consul",
      "data_dir": "/opt/consul",
      "ports": { "dns": 8600, "http": 8500, "https": null, "grpc": 8502,
                 "serf_lan": 8301, "serf_wan": 8302, "server": 8300 },
      "enable_script_checks": false,    // null when the files are silent
      "enable_local_script_checks": null,
      "acl": { "enabled": true, "default_policy": "deny", "down_policy": null,
               "enable_token_persistence": true, "tokens_declared": [ "agent" ] },
      "tls": { "defaults": { "ca_file": "/etc/consul.d/ca.crt",
                             "cert_file": "/etc/consul.d/server.crt",
                             "key_file": "/etc/consul.d/server.key",
                             "key_present": true,
                             "verify_incoming": true,
                             "verify_outgoing": true },
               "https": { "enabled": true, "ca_file": null, "cert_file": null,
                          "key_file": null, "key_present": null,
                          "verify_incoming": null, "verify_outgoing": null } } },
    "unmapped": [ "telemetry.prometheus_retention_time" ],  // sorted; names only
    "secrets": [ "acl.tokens.agent", "encrypt" ],           // names only
    "data_dir": {                       // omitted when declared.data_dir is null
      "path": "/opt/consul", "present": true,
      "raft_db_present": true, "raft_db_bytes": 32768,   // server state
      "serf_dir_present": true,
      "persisted_acl_tokens": false } }, // a Stat; the file is never opened
  "services": [                         // sorted by (name, id, source_path)
    { "name": "web", "id": "web-1",     // both null-able: we do not re-judge the agent
      "source_path": "/etc/consul.d/web.hcl",
      "address": "10.0.0.5", "port": 8080,
      "tags": [ "http", "v1" ], "meta_keys": [ "team" ],
      "checks": [ { "name": "web health", "service_name": "web",
                    "kind": "http",
                    "target": "http://127.0.0.1:8080/health",  // userinfo redacted
                    "header_keys": [ "Authorization" ],        // names only
                    "interval": "10s", "timeout": "3s",
                    "tls_skip_verify": null, "notes": null },
                  { "name": "restart web", "service_name": "web",
                    "kind": "script",
                    "target": null, "header_keys": [],
                    "program": "/usr/local/bin/check-web",     // first token only
                    "args_count": 2,                           // the count, never the argv
                    "interval": "30s", "timeout": "5s" } ] } ],
  "checks": [                           // node-level: declared outside any service
    { "name": "disk", "kind": "script", "source_path": "/etc/consul.d/node.hcl",
      "target": null, "header_keys": [], "program": "/usr/local/bin/df-check",
      "args_count": 2, "interval": "60s", "timeout": null,
      "tls_skip_verify": null, "notes": null } ],
  "conflicts": [                        // scalar keys declared twice, with the winner they have
    { "key": "server",
      "values": [ { "path": "/etc/consul.d/10-common.hcl", "value": "false" },
                  { "path": "/etc/consul.d/20-server.hcl", "value": "true" } ],
      "winner_path": "/etc/consul.d/20-server.hcl" } ],   // null when argv decides
  "sources": [ { "source": "consul", "path": "/etc/consul.d", "outcome": "read",
                 "detail": "3 file(s)" } ],
  "evidence": [                         // sorted by (kind, path): why we say consul is here
    { "kind": "binary", "path": "/usr/bin/consul", "outcome": "present" } ]
}
```

- **A node-level check is not a service's.** `check`/`checks` declared outside
  any `service` block are real declarations (a disk check, a leader check), so
  they are published in `checks[]` with their own `source_path` and no
  `service_name`; a service's checks stay in `services[].checks[]` and carry the
  service's name. Dropping the node-level half would be a silent gap in the one
  place the section promises a catalogue.
- **`agent.declared` is null when no file could be read**, and the outcome says
  why: a refused tree and an agent with an empty configuration are different
  facts, and a `declared` full of nulls would blur them.
- **`conflicts[].values[].value` is the value as the file spelled it**, a string.
  Two files disagreeing about `ports.http` and about `server` are one row shape,
  and a per-key JSON type would be a second schema for no reader.
- **`tls.defaults` has no `enabled`.** The switch lives on the listener blocks,
  and inventing one in `defaults` would publish a field the file cannot set.
  `tls.https` carries it because consul does.
- **`services[]` is a declaration, not the catalogue.** A service registered
  through the HTTP API or the catalogue's `catalog` table is not a file, and
  this collector cannot see it. What it sees is what the agent would register
  from this host's configuration at start; the difference is the local phase's
  to draw, and the field is named for the declaration side only.
- **`conflicts[]` publishes values for allowlisted, non-secret keys only.** A
  conflict about a key in `secrets[]` is published as the key with both paths and
  no value — the awkward case, and the only one where a conflict row is less
  informative than the two files would be to their owner.
- **`header_keys` and `meta_keys` are names.** Service `meta` is an arbitrary bag
  and a check header is a credential slot; the name of the field is the audit
  fact, its value is the operator's.
- **A `service` block with no `name` is published with `name: null`.** The agent
  is the one that validates service definitions, and a collector that refused the
  file would be running a second, staler validator — the §6.24 rule for a policy
  the daemon owns.
- **`data_dir` is a listing of two `Stat`s and one `ReadDir`.** `raft/raft.db` is
  server state and its size is worth publishing; `serf/` says whether a node
  identity exists. Neither is parsed.
- **`unmapped[]` is dotted paths of keys we saw and do not model**, sorted, names
  only: telemetry and UI blocks are large, versioned and irrelevant to "what is
  this host", and their *presence* is the fact.
- **`acl.tokens_declared[]` names which token slots the files set** — a name list,
  so a consumer can say "this agent carries a management token in its config"
  without the probe ever archiving it.

**Status**: `ok` when every ladder path answered and every file parsed; `partial`/
`permission_denied` when a file or directory was refused — Consul's packaging
keeps `/etc/consul.d` `0750 consul:consul` on some distributions, named in
`sources[]`; `partial`/`parse_error` when a file is outside the HCL subset,
invalid JSON, a `service` key that is not a block (a file the agent would refuse
too), or a value that is not the type its key requires — a boolean manufactured
from a string is the kind of guess a reader acts on; `partial`/`incomplete_data`
when two ladder directories contribute (the inter-directory order is argv). `skipped`/`not_found` only when no ladder
path exists at all — and a binary at `/usr/bin/consul` with no configuration is
`ok` with a note, because a `-config-dir` we do not know about is our limit.

**Non-root**: `0750 consul:consul` on `/etc/consul.d` is common and is a
refusal, not an absence; `0644` is the documentation's example. `Privileged:
true`; unprivileged gives `partial` with the path named.

**Offline (`--root`)**: `RuntimeOnly: false` — the whole answer is file reads,
and an image's `data_dir` stats answer as they do live.

**Meta**: `Priority` 50, `RuntimeOnly: false`, `Privileged: true`, not
prerequisite, not exclusive.

**Envelope consequence**: a new `consul` key under `results`; `schema_version`
does not move, `probe.version` moves, one `DATA-CHANGELOG.md` row at the version
that first ships it.

**Costs**: three ladder paths, at most 64 files, 64 KiB each, one HCL/JSON parse
per file, three `Stat`s. No dependency: the HCL reader is ours (shared with
§6.28), and the JSON path is stdlib. The parser is the risk this section carries,
and its refusals are tested per construct rather than assumed.

### 6.28 Nomad (`nomad`)

**Goal** (per user): the Nomad agent this host *declares* — region, datacenter,
node name and class, server or client, bootstrap expectation, join targets,
addresses, ports, TLS material, the ACL switch, the Vault and Consul
integrations, the Enterprise audit sinks, the plugin switches that decide what may
run here, and the host volumes that hand host paths to tasks. Same shape as §6.26
and §6.27: a declaration, never a runtime fact.

**No catalogue, and that is not the same omission as Consul's.** Consul's
services and checks are *files*, which is why §6.27 can publish them. Nomad's jobs
are not: a job enters through the CLI or the API and lives in the replicated log,
and §1.2 refuses the API that would list it, while §6.22 already refused the raft
store by name. So this section publishes no `jobs[]` — inventing one would mean
reading a database with a parser, which is the one thing this tree has never done.
The single artefact that hints at workload history is the client's allocation
directory, and it is published as a bounded count (`data_dir.alloc`), never as an
inventory.

**Two modes, and silence is neither.** Consul's `server` is one boolean whose
silence means client. Nomad has two independent blocks — `server { enabled }` and
`client { enabled }` — and an agent may be both (supported, discouraged) or
neither (a configuration the agent refuses to start with). `role` is derived from
the two switches into a closed vocabulary `server`|`client`|`both`|`none`|
`unknown`, and `none` is a fact about the files, not a verdict on the host: the
collector does not judge whether the daemon would start, the daemon does that.

**The ladder is one directory, on purpose.** HashiCorp's package and the
`nomad.service` its distribution ships both pass `-config /etc/nomad.d`, and that
is the only path this build consults. A second conventional path would not be
discovered but guessed — a hand-written unit and a `-config-file` are argv, and
§6.1 refuses `ExecStart` — and two contributing directories would make every
disagreeing key an argv question, which §6.27 pays for with a nullable winner and
a `partial` on every such host. A host configured elsewhere is `ok` with
`evidence[]` and a note naming the limit, never a host without Nomad.

**The merge order is documented; the empty value is the trap.** Nomad states the
file rule in one sentence: the agent loads `.hcl` and `.json` from a directory *"in
lexicographical order… any non-empty values from the latest config file will
append or replace parameters in the current configuration. An empty value means
`""` for strings, `0` for integer or float values, and `false` for booleans. Since
empty values are ignored you cannot disable a parameter like `server` mode once
you've enabled it."* Three consequences, and each one shapes the data:

1. `config_paths[]` is in **read order**, the third list in this spec exempted
   from AGENTS rule 5 after §6.25's and §6.27's: a sorted list is the same names
   with the winner's identity removed.
2. **The type of a field decides what "empty" means, and the types differ on
   purpose.** `log_json` is a plain bool, so a later `log_json = false` is
   discarded; `disable_update_check` is a pointer in the daemon's own struct, so
   a later `false` **wins**. `bootstrap_expect` is an int, so `0` is discarded;
   a duration (`token_ttl = "0s"`) parses to zero and is discarded the same way.
   This build carries the type of every key it models — a table of the keys it
   publishes, not of the daemon's hundred — because without it `winner_path`
   would be a guess, and this section's whole value is telling an operator which
   of their two files took effect. A key this build cannot type is published by
   name in `unmapped[]` instead; a *block* is not merged at all (below), so its
   fields' types never decide a winner here.
3. **Lists have two rules, both read from the daemon's merge and not from the
   prose.** `client.servers` and `client.host_networks` are *appended*, so they
   are published as the union across files, sorted, and never as a conflict.
   `server.server_join.retry_join` and `start_join` are *replaced* by the next
   non-empty list, so the effective list is published and the file whose list was
   discarded is named in `ignored[]`.

A scalar declared twice with the same value is not a row; two declarations that
both took effect and disagree are a `conflicts[]` row; a declaration the daemon
**discarded** is an `ignored[]` row, and that second list is this section's
distinctive finding. Both are computed for modelled keys only, and both carry the
file each declaration came from.

**`conflicts[]` has a decidable winner here, so the field is a string.** §6.27
made `winner_path` nullable because two `-config-dir` flags are ordered by argv.
Nomad's ladder is one directory, and the order inside it is documented lexical, so
the later *participating* file always wins and `winner_path` is never null. If a
day comes when a second directory is consulted, the field becomes nullable and
this paragraph is the thing to change.

**`ignored[]` publishes what did not take effect.** Two reasons, and no third:
`empty` — a declaration in a file that is not the first to set the key, whose
value fails its field's empty test, so the daemon dropped it (`server { enabled =
false }` under a `10-base.hcl` that already enabled it is the canonical case, and
upstream says so in one sentence); `replaced` — a `server_join` list that a later
non-empty list replaced wholesale, published with `value: null` because a list is
not a scalar and this build does not stringify one. A host whose
`10-base.hcl` enables `server` and whose `20-server.hcl` "disables" it is not a
half-migrated cluster: it is an operator who wrote a line that does nothing, and
no other collector in this tree would ever show them.

**Named blocks are published per declaration, never composed.** Nomad writes
`plugin "docker" {…}`, `host_volume "certs" {…}`, `audit { sink "audit" {…} }`
— labelled blocks, and the shared reader now records the labels (§6.27). Each
declaration is published as its own row with `source_path`, and two files
declaring the same name yield two rows: `plugins[]`, `host_volumes[]`,
`audit.sinks[]`, `audit.filters[]`, `consul[]`, `vault[]`. Composing them is not
this collector's job, because the daemon's block merge differs per block —
`plugin` replaces a non-empty `config` *map* as a whole while keeping the other
fields, Consul and Vault blocks merge by `name` — and a probe that reimplemented
three block merges would be a second configuration engine with a second set of
bugs. The reader gets both declarations and the file that wrote each.

**Secrets: names, never bytes.** `server.encrypt` (the gossip key),
`acl.replication_token`, `consul.token`, `consul.auth` (a `user:password` pair in
one string) and the `vault.token` a pre-workload-identity file may still carry are
published in `secrets[]` as **field names**. `tls.key_file`, `vault.key_file` and
`consul.key_file` are paths whose presence is a `Stat` (`key_present`), never a
read. A `plugin` block's `config` map is free-form, per-driver, and the Docker
driver's `auth.config` is a credentials file: `plugins[].config_keys[]` publishes
the top-level keys and nothing under them, plus the two values this build knows
the meaning of — `enabled` and `allow_privileged` — because "this client will run
a privileged container" is exactly what an audit is looking for.

**`nomad.env` is a source, not a configuration file.** HashiCorp's package ships
`/etc/nomad.d/nomad.env` and its unit reads it as `EnvironmentFile=`. Nomad
documents no environment override for agent settings — the one it names is the
Enterprise licence, `NOMAD_LICENSE`/`NOMAD_LICENSE_PATH` — so those variables are
the agent process's environment, consumed by drivers and credential helpers, and
the file is where an operator puts `AWS_*` and friends. `agent.environment`
publishes the path, an outcome, and the variable **names**; its refusal is a row
with `outcome: denied` and a note, **not** a `partial`: the agent's declaration is
complete without it.

**Two integrations carry defaults nobody wrote.** Nomad merges a default `consul`
block and a default `ui` block into every configuration, so an empty `consul[]`
means "this host wrote nothing", not "the integration is off": the defaults turn
service advertising and auto-join on. Publishing those defaults as declarations
would be inventing fields the files never set — §6.25's rule for a default the
host never wrote — so the collector publishes only what is declared and says the
rest in one note.
`vault[]` and `consul[]` are arrays because Enterprise allows several clusters,
merged by `name` (`default` when a file is silent); a Community host has one or
none.

**Data**:

```jsonc
{
  "agent": {                            // null when the ladder path does not exist
    "config_paths": [                   // READ ORDER: lexical within the directory
      "/etc/nomad.d/10-base.hcl", "/etc/nomad.d/nomad.hcl" ],
    "outcome": "read",                  // read|denied|unparsable|absent
    "role": "server",                   // server|client|both|none|unknown
    "declared": {                       // null when no file could be read
      "region": "global",
      "datacenter": "dc1",
      "name": "web-01",                 // Nomad's `name`, which defaults to the hostname
      "data_dir": "/var/lib/nomad",     // required by the daemon; null when silent
      "plugin_dir": null,
      "bind_addr": "0.0.0.0",
      "addresses": { "http": null, "rpc": null, "serf": null },
      "advertise": { "http": "10.0.0.5", "rpc": null, "serf": null },
      "ports": { "http": 4646, "rpc": 4647, "serf": 4648 },
      "log_level": "INFO", "log_json": null, "log_file": null,
      "enable_debug": null, "enable_syslog": null,
      "disable_update_check": null,     // a pointer in the daemon: false DOES override
      "leave_on_interrupt": null, "leave_on_terminate": null,
      "server": {
        "enabled": true,
        "bootstrap_expect": 3,
        "authoritative_region": null,
        "non_voting_server": null,
        "raft_protocol": null,
        "raft_logstore_backend": "boltdb",   // boltdb|wal as declared; null when silent
        "data_dir": null,                    // server.data_dir, a default under data_dir
        "license_path": "/etc/nomad.d/license.hclic",
        "license_present": true,             // a Stat; the licence is never read
        "server_join": { "retry_join": [ "10.0.0.1", "10.0.0.2" ],
                         "retry_max": 3, "retry_interval": "15s",
                         "start_join": [] } },
      "client": {
        "enabled": false,
        "servers": [],                       // union + sorted: the daemon appends
        "server_join": { "retry_join": [], "retry_max": null,
                         "retry_interval": null },   // no start_join: server-only
        "node_class": null, "node_pool": null,
        "meta_keys": [], "options_keys": [ "driver.allowlist" ],
        "driver_allowlist": [ "docker" ], "driver_denylist": [],
        "disable_remote_exec": null,
        "chroot_env_keys": [ "/etc/passwd" ],
        "reserved": { "cpu": null, "memory": null, "disk": null,
                      "reserved_ports": null },
        "state_dir": null, "alloc_dir": null,
        "host_networks": [],
        "host_volumes": [ { "name": "certs", "path": "/etc/ssl/certs",
                            "read_only": true,
                            "source_path": "/etc/nomad.d/client.hcl" } ] },
      "acl": { "enabled": true, "token_ttl": "30s", "policy_ttl": null,
               "role_ttl": null, "token_min_expiration_ttl": null,
               "token_max_expiration_ttl": null },
      "tls": { "http": true, "rpc": true,
               "ca_file": "/etc/nomad.d/ca.crt", "cert_file": "/etc/nomad.d/nomad.crt",
               "key_file": "/etc/nomad.d/nomad.key", "key_present": true,
               "verify_server_hostname": true, "verify_https_client": true,
               "tls_min_version": null, "rpc_upgrade_mode": null },
      "vault": [ { "name": null, "enabled": true, "address": null, "namespace": null,
                   "create_from_role": null, "jwt_auth_backend_path": null,
                   "ca_file": null, "ca_path": null, "cert_file": null,
                   "key_file": null, "key_present": null,
                   "tls_server_name": null, "tls_skip_verify": null,
                   "default_identity": { "aud": [ "vault.io" ], "ttl": "1h",
                                         "env": null, "file": null, "filepath": null,
                                         "extra_claim_keys": [] },
                   "source_path": "/etc/nomad.d/vault.hcl" } ],
      "consul": [ { "name": null, "address": "127.0.0.1:8500", "namespace": null,
                    "auto_advertise": true, "server_auto_join": null,
                    "client_auto_join": null, "checks_use_advertise": null,
                    "server_service_name": null, "client_service_name": null,
                    "ssl": null, "verify_ssl": null, "ca_file": null,
                    "cert_file": null, "key_file": null, "key_present": null,
                    "grpc_address": null,
                    "source_path": "/etc/nomad.d/consul.hcl" } ],
      "ui": { "enabled": null, "show_cli_hints": null, "consul_ui_url": null,
              "vault_ui_url": null, "label_text": null },
      "audit": { "enabled": null,
                 "sinks": [ { "name": "audit", "type": "file",
                              "delivery_guarantee": "best-effort", "format": "json",
                              "mode": null, "path": "/var/lib/nomad/audit/audit.log",
                              "rotate_bytes": null, "rotate_duration": null,
                              "rotate_max_files": null,
                              "source_path": "/etc/nomad.d/audit.hcl" } ],
                 "filters": [ { "name": "metrics", "type": "HTTPEvent",
                                "endpoints": [ "/v1/metrics" ], "stages": [ "*" ],
                                "operations": [ "*" ],
                                "source_path": "/etc/nomad.d/audit.hcl" } ] },
      "plugins": [ { "name": "docker", "enabled": null, "allow_privileged": true,
                     "args_count": 0, "config_keys": [ "auth", "volumes" ],
                     "source_path": "/etc/nomad.d/nomad.hcl" } ] },
    "unmapped": [ "telemetry.prometheus_metrics" ],   // sorted; names only
    "secrets": [ "acl.replication_token", "consul.token", "server.encrypt" ],
    "environment": { "path": "/etc/nomad.d/nomad.env", "outcome": "read",
                     "names": [ "AWS_ACCESS_KEY_ID" ] },   // NAMES only
    "data_dir": {                       // omitted when declared.data_dir is null
      "path": "/var/lib/nomad", "present": true,
      "server": { "path": "/var/lib/nomad/server", "present": true,
                  "raft_dir_present": true, "raft_db_present": true,
                  "raft_db_bytes": 32768, "serf_dir_present": true },
      "client": { "path": "/var/lib/nomad/client", "present": true },
      "alloc": { "path": "/var/lib/nomad/alloc", "present": true,
                 "entries": 12, "truncated": false },   // entries null when refused
      "keystore": { "path": "/var/lib/nomad/server/keystore", "present": true } } },
  "conflicts": [                        // declarations that took effect and disagree
    { "key": "server.bootstrap_expect",
      "values": [ { "path": "/etc/nomad.d/10-base.hcl", "value": "3" },
                  { "path": "/etc/nomad.d/nomad.hcl", "value": "5" } ],
      "winner_path": "/etc/nomad.d/nomad.hcl" } ],
  "ignored": [                          // declarations the daemon discarded
    { "path": "/etc/nomad.d/nomad.hcl", "key": "server.enabled",
      "value": "false", "reason": "empty" },
    { "path": "/etc/nomad.d/10-join.hcl", "key": "server.server_join.retry_join",
      "value": null, "reason": "replaced" } ],
  "sources": [ { "source": "nomad", "path": "/etc/nomad.d", "outcome": "read",
                 "detail": "2 file(s)" } ],
  "evidence": [ { "kind": "binary", "path": "/usr/bin/nomad",
                  "outcome": "present" } ]
}
```

- **`role` is derived from two switches, and `none` is a fact.** Nomad refuses to
  start an agent that enables neither mode, and publishing `role: none` says
  exactly that about the files: it is not a claim that the process is down.
  `unknown` is reserved for an agent whose declaration is absent or unreadable —
  no file at all, or a file we could not open — because "the files enable
  neither" is a claim about files, and there are none to make it about.
- **`declared` is null when no file could be read**, and `outcome` says why: a
  refused directory and an agent with an empty configuration are different facts,
  and a `declared` full of nulls would blur them.
- **A declaration the daemon discarded is published, not silently resolved.**
  `ignored[]` is the difference between "two files disagree" (a `conflict`, which
  the daemon settles) and "one file's line has no effect" (which no amount of
  reading the merged result would reveal). It is the one row a Nomad operator
  cannot get from `nomad operator debug` without knowing the merge rule.
- **Only modelled keys produce rows.** A `telemetry` or `autopilot` key is a name
  in `unmapped[]`, never an `ignored[]` row: the collector refuses to explain a
  merge rule for a field it does not model, because explaining is a claim.
- **`conflicts[].values[].value` is the value as the file spelled it, a string**,
  and `null` when the key is in `secrets[]` — the §6.27 shape, with the same
  exception written down: a conflict about the gossip key is published as the key
  and both paths, and the value stays the operator's.
- **`plugins[]` publishes the two switches whose meaning is documented and the
  config keys, never the config.** `allow_privileged` on the Docker driver and
  `enabled` on `raw_exec`/`exec` are the difference between "this client runs
  containers" and "this client runs anything, as root"; every other config key is
  a name.
- **`host_volumes[]` is the client's host-path surface**, published as the
  declaration: `name`, `path`, `read_only`, `source_path`. Nothing under the path
  is read: §1.4 bounds every walk, and the volume's content is the operator's.
- **`data_dir` is Stats and two bounds.** `server/raft/raft.db` is the BoltDB log
  store and its size is worth publishing; a server on the experimental WAL backend
  (`server.raft_logstore_backend`) publishes `raft_dir_present: true` with
  `raft_db_present: false`, and the collector does not infer the backend from a
  directory it does not parse — the declaration it already published says which.
  `serf/` says a gossip identity exists. `alloc` is a `Stat` for its presence and
  a bounded `ReadDir` for its count, never a listing of allocation ids:
  `present: true` with `entries: null` is a directory that exists and refused the
  listing (a 0711 allocation directory does exactly that), and a `present: false`
  there would blame the host for a limit of ours (rule 8). `keystore` is a `Stat`
  on `<server data dir>/keystore`, which is where the daemon joins its own
  directory and "keystore" — **not** `<data_dir>/keystore`, a path a live 2.1.1
  host does not create; a `false` says that path is absent, not that the host
  holds no key.
- **`server.data_dir`, `client.state_dir` and `client.alloc_dir` are read when the
  files declare them** and default to `<data_dir>/server`, `<data_dir>/client` and
  `<data_dir>/alloc`, which is the daemon's documented default. The default is a
  *path*, not a setting: it decides which Stats answer, and publishing it is not
  inventing a field. A `data_dir` that is not absolute is published and **not
  inspected**: the daemon requires an absolute path, and a `Stat` against a
  relative one would resolve against the probe's working directory, which is the
  operator's host audited by accident.
- **`nomad.env` names only.** An `AWS_SECRET_ACCESS_KEY` in that file is why the
  field is a name list, and why the file is not published as a source with a
  value.
- **`consul[]` and `ui` are declarations; Nomad merges its own defaults.** The
  note is emitted when the agent is readable, so "the files said nothing" is never
  read as "the integration is off".
- **`audit` is Enterprise, and `delivery_guarantee: best-effort` is the finding**:
  upstream states it means a request can go unaudited. A sink's `path` is
  published; the log is never read.
- **`vault[].default_identity.extra_claim_keys[]` is a name list** — the claims
  are job-derived strings (`${job.region}`…) and this build never expands an
  interpolation (§6.27).
- **`unmapped[]` is dotted paths of keys we saw and do not model**, sorted, names
  only: telemetry, autopilot, sentinel, RPC tuning and license-adjacent blocks are
  large, versioned, and irrelevant to "what is this host"; their *presence* is the
  fact.
- **`evidence[]` proves installation; a data directory proves use.** A binary is
  `kind: "binary"`; a conventional data directory (`/var/lib/nomad`,
  `/opt/nomad`) is `kind: "data_dir"` and is never read as a member's data
  directory, because the configured one is the declaration's.
- **`start_join` is a server key.** The daemon documents it as server-only and
  does not start clients from it, so `client.server_join` has no such field: a
  client block that writes one gets `client.server_join.start_join` in
  `unmapped[]` — the key's presence with its name, not a value this build would
  have to pretend the daemon reads.

**Status**: `ok` when the ladder answered and every file parsed; `partial`/
`permission_denied` when the directory or a file was refused — a configuration
carrying `server.encrypt`, `consul.token` or `acl.replication_token` invites a
`0600` mode, and the refusal is named in `sources[]`;
`partial`/`parse_error` when a file is outside the HCL subset, invalid JSON, or a
value that is not the type its key requires — a boolean manufactured from a
string is the kind of guess a reader acts on; `partial`/`budget_exceeded` when the
file count or a file's size hit our caps, because a declaration cut by our limit
is ours (rule 8). `skipped`/`not_found` only when the ladder path does not exist
and `evidence[]` is empty; a binary with no readable configuration is `ok` with a
note, because `-config` is argv (§6.1 refuses `ExecStart`) — and so is `-dev`,
which enables both modes from the command line, so a dev-mode host reads as
`role: none` in `declared` and says so in the note rather than in a field.

**Non-root**: the answer needs root only when the operator has protected the file,
which is what a configuration holding the gossip key or a token invites; an
unprivileged run publishes what it can, names every refusal, and still answers
from `evidence[]`. `Privileged: true` records which of the two cases a hardened
host gives you, and the `nomad.env` refusal stays a row, never a `partial`.

**Offline (`--root`)**: `RuntimeOnly: false` — the whole answer is file reads, and
an image's `data_dir` Stats answer as they do live.

**Meta**: `Priority` 50, `RuntimeOnly: false`, `Privileged: true`, not
prerequisite, not exclusive.

**Envelope consequence**: a new `nomad` key under `results`; `schema_version`
does not move (`results` is open), `probe.version` moves, one `DATA-CHANGELOG.md`
row at the version that first ships it.

**Costs**: one directory listing, at most 32 files, 64 KiB each, one HCL/JSON
parse per file, about ten `Stat`s, one bounded allocation listing. No exec and no
network. No dependency: the reader is the shared `internal/hclconf` and the JSON
path is stdlib. The grammar grew one construct for this section — labelled blocks
— and that is stated in §6.27 rather than here, because the reader is one contract
for three collectors.

### 6.29 Vault (`vault`)

**Goal** (per user): what this host *declares* about Vault — the server's
configuration (which backend and which local path, which listeners and which TLS
material, which seal and where its credentials come from, the addresses it
advertises), and each agent's (which server it talks to and whether it verifies
it, which auth method, where the tokens it obtains are written). Never the
cluster's state, never a secret's bytes, and never a verdict.

**One collector, two daemons, and the file says which.** `vault server` and
`vault agent` share the binary, the HCL grammar and the `-config` flag, and share
almost no stanza: `storage`, `ha_storage`, `seal`, `service_registration`, `ui`,
`cluster_addr`, `api_addr`, `disable_mlock`, `plugin_directory` and the lease
TTLs are the server's; `auto_auth`, `cache`, `api_proxy`, `template`,
`template_config`, `exec`, `env_template` and the top-level `vault {}` are the
agent's. `listener`, `pid_file`, `log_level`, `log_format`, `log_file` and
`telemetry` are both, so they do not decide. Each file is therefore classified
`server`, `agent`, `mixed` or `unknown`, and the classification is published:

- a `mixed` file (both families) forces `partial`/`incomplete_data` and its
  declaration is **not** published: Vault would refuse that file for either
  daemon, and picking one half would invent a daemon the file never configured;
- an `unknown` file (only shared stanzas) does the same. A file that says
  `pid_file` and nothing else is a file whose owner we cannot name, and the note
  says so instead of guessing from the path.

**`server` is a singleton — and that is an assumption, not a consequence.** One
host gets one `server` row: a daemon that owns a host-wide identity is the §6.25
rule, and Vault itself refuses two `storage` stanzas, so the shape has one row to
give. A host running **two** servers this way — two `-config` files, two data
directories, two ports — is therefore not representable, and the collector does
not pretend otherwise: their singletons collide, so `conflicts[]` names both
paths, the contested block is null and the result is
`partial`/`incomplete_data`. That is the signal that the assumption was wrong on
this host, and it is preferred to a silent average of two clusters. Representing
them would take `instances[]` of §6.26's shape and an indirection through every
field here, which is a decision to take when a host shows up with one — not
before, on a guess.

**The ladder, and the third absence of an order.** `-config` names a file **or a
directory** — *"if the path is a directory, all files which end in .hcl or .json
are loaded"* — and it can be repeated, which is why the same three problems
Consul has (§6.27) reappear here with different answers:

1. **`config_paths[]` is sorted.** Vault documents no lexical order and no
   "later wins". Sorted, because a list whose order means nothing is a list whose
   order invents a winner. This is deliberately *not* a new exemption to AGENTS
   rule 5: §6.25 and §6.27 are exempt because their order is a documented fact,
   and this one is not.
2. **`conflicts[]` has no `winner_path` field at all**, in either direction. A
   scalar declared twice with two different values is a finding; which value the
   daemon would use is not decidable from the files, and Consul's nullable winner
   would here be a field that is always null.
3. **Accumulating stanzas accumulate.** `listener`, `template`, `method`,
   `sink` and `retry_join` may repeat by design, across files as well as within
   one, and repetition is never a conflict.

Composition across files is legitimate — Vault merges the loaded files — so a
server split between `10-common.hcl` and `20-storage.hcl` is one declaration, not
two. What is not legitimate is a **singleton stanza declared twice**
(`storage`, `ha_storage`, `seal`, `service_registration`, `vault`, `cache`,
`api_proxy`, `exec`, `template_config`, `auto_auth`): Vault refuses two `storage`
stanzas, and this build publishes the duplicate in `conflicts[]` with both paths
and the block `null`. Two files disagreeing about `disable_mlock` is how a
half-migrated host looks, and it is published as that, never averaged.

**Four refusals, each a temptation.**

- **The API is out.** `/v1/sys/seal-status`, `vault status`, the mount table,
  policies, auth methods, leases: an `AF_INET` connection with a token (§1.2,
  §8). Sealed/active/standby, quota headroom and the token's own TTL are the
  local phase's.
- **The store is out.** `vault.db` is the bolt FSM and `raft/raft.db` is the raft
  log (or `raft/wal/` under the WAL store). Both are bbolt/journal formats §6.22
  and §6.26 already refused by name. What is published is the *shape*: sizes, the
  presence of the WAL directory and of `node-id`, and for the `file` backend a
  capped count of top-level entries.
- **`ExecStart` is out** (§6.1), and with it `-dev`, `-dev-root-token-id` and
  *which* `-config` was passed. A binary with no file declaration is
  `evidence[]` plus a note, never "no Vault here".
- **The audit devices are out, and this one is not a preference.** `vault audit
  enable` writes to the store; there is no configuration stanza that enables an
  audit device. A file-only collector therefore **cannot say whether this server
  audits anything**, which is the first question an auditor asks about a secrets
  server. §12 records it as a gap with the reason, and the collector publishes the
  one adjacent key it can see (`allow_audit_log_prefixing`) rather than letting an
  empty result imply silence.

Enterprise stanzas (`kms_library`, `replication`, `sentinel`,
`adaptive_overload_protection`, `license-entitlement`, `reporting`) are published
as names in `unmapped[]`. `license_path` is the exception: it is a path, and
`license_present` is a `Stat` on it — "this host runs an Enterprise licence from
this file" is a fact, while the licence itself is never opened.

**Secrets: the form and the reference, never the bytes.** Two grammars make this
section's secrets more than a name list, and both are documented upstream:

- The `seal` stanza accepts `env://name`, `file://path` and `string://data` in a
  sensitive value's place. So `seal.pin` has a *form* — and the three forms are
  three different audit facts: the PIN is in an environment variable we cannot
  see, it is in a file we can name, or **it is written in clear in the
  configuration file**, which is a finding an operator wants and a byte we must
  not archive.
- A `retry_join` block's `auto_join` is a go-discover string, and it carries
  `access_key_id=` and `secret_access_key=` in practice. It is published as the
  **parameter names** it contains plus the provider value, never as the string.

Every other modelled scalar is published through an allowlist. A key this build
does not model is named in `unmapped[]` — never valued — so an unmodelled
credential cannot leak by being forgotten. `secret_refs[]` is belt and braces for
the keys whose *names* the allowlist recognises as sensitive
(`pin`, `token`, `password`, `secret_key`, `access_key`, `secret_id`,
`client_secret`, `api_key`, `hmac_key`, `passphrase`), wherever they appear.

**Data**:

```jsonc
{
  "server": {                            // null when no server-kind file parsed
    "config_paths": [ "/etc/vault.d/vault.hcl" ],   // sorted: Vault documents no order
    "format": "hcl",                     // hcl|json|mixed
    "declared": {                        // null when the files declared nothing we model
      "cluster_name": "vault-prod",
      "api_addr": "https://10.0.0.5:8200",
      "cluster_addr": "https://10.0.0.5:8201",
      "ui": true,
      "disable_mlock": false,            // null when the files are silent
      "default_lease_ttl": "768h",
      "max_lease_ttl": "768h",
      "log_level": "info", "log_format": "json", "log_file": null,
      "pid_file": null,
      "plugin_directory": "/usr/local/libexec/vault",
      "plugin_directory_present": true,
      "raw_storage_endpoint": null,
      "introspection_endpoint": null,
      "allow_audit_log_prefixing": null,
      "license_path": null, "license_present": null,
      "storage": {                       // null when the file declares none
        "type": "raft", "path": "/opt/vault/data", "node_id": "raft_node_1",
        "retry_join": [ { "leader_api_addr": "https://10.0.0.6:8200",
                          "auto_join_provider": null, "auto_join_keys": [],
                          "ca_file": "/etc/vault/ca.pem",
                          "client_cert_file": null, "client_key_file": null,
                          "client_key_present": null } ] },
      "ha_storage": { "type": "consul", "path": null },   // null when absent
      "listeners": [ { "type": "tcp", "address": "0.0.0.0:8200",
                       "cluster_address": null,
                       "tls_disabled": false,      // tls_disable, spelled as a string or a bool
                       "tls_min_version": "tls12", "tls_max_version": null,
                       "cert_file": "/etc/vault.d/tls/vault.crt", "cert_present": true,
                       "key_file": "/etc/vault.d/tls/vault.key",  "key_present": true,
                       "client_ca_file": null, "require_client_cert": null,
                       "disable_client_certs": null,
                       "proxy_protocol_behavior": null,
                       "x_forwarded_for_authorized_addrs": [],
                       "unauthenticated_metrics_access": null } ],
      "seal": {                          // null = Shamir, and null is a fact
        "type": "awskms",
        "settings": { "kms_key_id": "alias/vault-unseal",        // names as Vault spells them
                      "region": "eu-west-3" } },
      "service_registration": { "type": "consul", "address": "127.0.0.1:8500" } },
    "unmapped": [ "telemetry.statsd_address" ],   // dotted names, never values
    "secret_refs": [                              // the form and the reference
      { "key": "seal.pin", "source": "file", "ref": "/etc/vault/seal-pin" } ],
    "data_dir": {                                 // omitted when nothing is local
      "path": "/opt/vault/data", "present": true,
      "vault_db_bytes": 18874368, "raft_db_bytes": 4096,
      "wal_present": false, "node_id_present": true,
      "node_id_effective": "6f1c…",                // null when the file is absent
      "entries": null, "truncated": false } },
  "agent": {                             // null when no agent-kind file parsed
    "config_paths": [ "/etc/vault/agent-config.hcl" ],
    "format": "hcl",
    "declared": {                        // null when the files declared nothing we model
      "vault": { "address": "https://vault-fqdn:8200", "namespace": null,
                 "ca_cert": "/etc/vault/ca.pem", "ca_path": null,
                 "client_cert": null, "client_key": null,
                 "tls_skip_verify": null, "tls_server_name": null,
                 "retry_num_retries": 5 },
      "exit_after_auth": null, "pid_file": null,
      "log_level": null, "log_format": null, "log_file": null,
      "disable_keep_alives": [], "disable_idle_connections": [] },
    "auto_auth": {                       // null when absent
      "methods": [ { "type": "aws", "mount_path": "auth/aws-subaccount",
                     "namespace": null, "wrap_ttl": null,
                     "config_keys": [ "role", "type" ] } ],
      "sinks": [ { "type": "file", "path": "/tmp/file-foo", "mode": null,
                   "wrap_ttl": "5m", "dh_type": "curve25519", "dh_path": "…",
                   "aad_env_var": "TEST_AAD_ENV" } ] },
    "templates": [ { "source": "/etc/vault/server.key.ctmpl", "source_present": true,
                     "inline": false, "contents_bytes": null,
                     "destination": "/etc/vault/server.key",
                     "destination_present": true, "perms": null } ],
    "exec": { "program": "/usr/local/bin/app", "args_count": 2 },   // never the argv
    "cache": { "use_auto_auth_token": "force" },   // null when absent; the file's spelling
  "api_proxy": null,
    "unmapped": [ "template_config.static_secret_render_interval" ],
    "secret_refs": [ { "key": "auto_auth.method.config.secret_id", "source": "literal" } ] },
  "conflicts": [ { "key": "disable_mlock",
                   "paths": [ "/etc/vault.d/a.hcl", "/etc/vault.d/b.hcl" ] } ],
  "sources": [ { "source": "vault", "path": "/etc/vault.d", "outcome": "read",
                 "detail": "1 file(s)" },
               { "source": "vault", "path": "/etc/vault.d/vault.hcl", "outcome": "read",
                 "detail": "server" } ],
  "evidence": [                          // why we say Vault is here
    { "kind": "binary", "path": "/usr/bin/vault", "outcome": "present" } ]
}
```

- **A row exists only when a file of that kind parsed.** An unreadable file has
  no kind — classification needs the stanza set — so it lives in `sources[]` with
  its refusal, and the result's status carries the reason. That is why neither
  row has an `outcome` field whose only possible value would be `read`. A
  `declared` of null then means the files parsed and declared nothing this build
  models, which is a different fact from a row that is not there.
- **A null block is a fact, and the only one this section invents nothing for.**
  `seal: null` means Shamir, which Vault documents as the default when no seal is
  configured; `ha_storage: null` means HA rides on `storage`, which Vault also
  documents. Every other null means the files were silent, and the field is a
  pointer for exactly that reason.
- **`tls_disable` is published from both spellings.** Vault's listener
  documentation types it `(string: "false")` while `ui` and `disable_mlock` are
  booleans, and a host writes both forms. `true`/`false` in either spelling is a
  fact; `"1"`, `"yes"` or an empty value is **not coerced** — the field stays
  `null` and a note names the spelling. A manufactured boolean is the kind of
  guess a reader acts on.
- **`data_dir` exists only when the store is local.** For `raft` and `file` the
  path is a file property; for `consul`, `s3`, `mysql`, `inmem` or any other
  remote backend, `data_dir` is omitted and that absence *is* the answer: this
  host holds no Vault state. The declared path is never defaulted — Vault's own
  defaults for a raft path are not documented as a fixed directory, so a silent
  `storage` gets `path: null` and a note rather than a guessed `/opt/vault/data`,
  which is published as an `evidence[]` row instead ("something keeps state
  here"), never as this instance's path.
- **`node_id_effective` is the `node-id` file, and the two identities stay
  apart.** A declared `node_id` is the declaration; the file is the GUID Vault
  generated when the configuration was silent, written at initialization. Both
  are published, named for what they are, and a disagreement between them is not
  reconciled.
- **Counts are null when the path is not there or refused, and `0` only for a
  directory we listed and found empty.** Same rule as §6.26's member listing: a
  store we never saw is not an empty one. `truncated` is our cap, and a note names
  it (AGENTS rule 8).
- **`entries` is the `file` backend's top-level count**, capped, and null for
  every other backend: the file backend's object layout has no name we could
  publish, and a count says "this store is not empty" without claiming a parse.
- **Templates publish a destination and no contents.** A rendered template file
  holds secrets; `destination` + `destination_present` + `perms` say where they
  land and under which mode, `contents_bytes` says a heredoc's size, and the body
  is never published — it is arbitrary text, and the audit is archived. `perms:
  null` carries a note, because an agent writing a secret file with an undeclared
  mode is not the same fact as one declaring `0600`.
- **A sink's `path` is published and its token never is.** `sink "file"` is
  where a live Vault token lands on this disk; `path`, `mode`, `wrap_ttl`,
  `dh_type` and `dh_path` are the facts, and the token is not in the file — it is
  in the sink's output, which this collector does not open.
- **`exec.command` publishes the program and the argument count.** Same line as
  §6.27's script check: the argv is arbitrary code and carries credentials more
  often than not.
- **`auto_auth.method.config` is published as key names**, because `role_id` and
  `secret_id` are what it holds, and `secret_id_file_path` is a reference the
  operator can act on, not a byte.
- **`unmapped[]` is dotted names of keys this build saw and does not model**,
  sorted: telemetry, `template_config`, `tpm_cert` and `pki_external_ca` are
  large, versioned and irrelevant to "what is this host", and their *presence* is
  the fact. So is every seal parameter this build neither publishes nor records
  as a secret — `tls_client_key` among them, which may be an inline PEM: a
  parameter nobody named would be the wrong kind of quiet.

**Status**: `ok` when every ladder path answered and every file of a known kind
parsed; `partial`/`permission_denied` when a file or a directory was refused —
`/etc/vault.d` is commonly `0750 root:vault` and `vault.hcl` `0640`, which is the
packaging case and named in `sources[]`; `partial`/`parse_error` when a file is
outside the HCL subset or is invalid JSON; `partial`/`budget_exceeded` when a
file, a listing or the unmapped list hit our cap, the cap named;
`partial`/`incomplete_data` when a `mixed` or `unknown` file exists, when a
singleton stanza is declared twice, or when a scalar has two values — each with a
note. Two ladder entries contributing is **not** a degrade: Vault loads every
file it is given, so the declarations are published and a note says that which
`-config` the daemon receives is argv — the files are a set, not provably one
daemon's. That is the one place §6.27's rule does not transfer, and the reason is
that Consul's files have a precedence while these have none. `skipped`/`not_found` only when no ladder path exists at
all **and** no binary and no data directory exist. A binary with no declaration is
`ok` **with a note**: the host runs Vault and the declaration is argv — our limit,
not a property of the host (AGENTS rule 8), said in those words.

**Non-root**: the answer needs *a uid that can read the tree*, and which one is the
packaging's choice. HashiCorp's package gives root: `0750 root:vault` on
`/etc/vault.d`, `0640` on `vault.hcl`, `0700 vault:vault` on `/opt/vault/data`. The
official image gives the daemon's own user: its entrypoint writes
`/vault/config/local.json` `0644 vault:vault`, and the raft store it creates is
`0755 vault:vault` with `raft/` at `0700` and `node-id`/`vault.db` at `0600` — both
measured, §11.1. An unprivileged run **as that user** answers `ok` there; a
foreign uid is refused on the store and gets `partial` with the path named, and
`evidence[]` is still published so that "installed and unreadable" never reads as
"not installed". `Privileged: true` records the package case, which is the one a
`sudo -less audit hits.

**Offline (`--root`)**: `RuntimeOnly: false`. Every read goes through `ctx.Root`,
so a capture answers completely — and *capture* is the condition, not a figure of
speech. The official image declares `/vault/file` and `/vault/logs` as VOLUMEs,
and `docker export` drops a volume's contents: an exported Vault container answers
`data_dir.present: true` with every size `null`, because the store was not in the
tree it handed us. A capture that carries the volume (`docker cp`, a tarball of
`/`, a mounted disk) answers byte-identically to the live run **read by the same
uid** — §11.1 records both halves, because the difference is the capture's and not
the collector's, and a uid change is a different question (the store is `0600`, so
a capture re-owned to `root` read as the daemon's user publishes the same refusals
a foreign uid would get live). Nothing
here executes the `vault` binary: `vault status` would be the API under another
name, and `vault -version` belongs to §6.10.

**Meta**: `Priority` 50 (declaration only, nothing joins on it inside the probe),
`RuntimeOnly: false`, `Privileged: true`, not prerequisite, not exclusive.

**Envelope consequence**: a new `vault` key under `results`; `schema_version`
does not move (`results` is open in the schema), `probe.version` moves, and one
`DATA-CHANGELOG.md` row appears at the version that first ships it.

**The neighbours.** The binary's version and package are §6.10's and §6.21's, the
unit is §6.1's, the listening ports §6.9's, the `service_registration "consul"`
target §6.27's (that agent's own declaration, not inferred here), the
`storage "consul"` dependency §6.27's, and the seal's KMS endpoints are nowhere:
they are a remote dependency this probe does not reach. This section owns one
thing: what Vault would be if it started from these files, and whether the state
it points at is on this disk.

**Costs**: three directories and three file conventions consulted, at most 64
files, 64 KiB each, one HCL/JSON parse per file, four `Stat`s and two small
listings per local backend, one 64-byte read for `node-id`. No exec, no walk, no
dependency: the reader is `internal/hclconf` and the JSON path is stdlib.

## 7. Root / non-root coverage matrix

| Collector | Root required? | Without root |
|---|---|---|
| distribution, cpu, load | no | complete |
| kernelmodules | no | complete on a kernel with loadable-module support (an empty `/proc/modules` is a fact); a kernel without it has no `/proc/modules` and answers `partial` with the loaded/built-in split `null` |
| init | no | complete |
| systemd | no* | complete except journal cause (`partial`) |
| openrc | no | complete (`rc-status` runs unprivileged) |
| apparmor | no | complete (profile list may be `null` + note) |
| selinux | no | complete |
| machine | no | complete (root-only DMI serials `null` + note) |
| network | no* | ports complete, foreign pid mapping missing (`partial`) |
| ip | no | complete (routing tables beyond `main` only with an `ip` exec — see `tables_visible`) |
| processes | no | complete except a foreign uid's `exe` (`null` + note, `partial`; the join is intact) |
| containers (docker, podman) | root or the runtime's group | `partial`: sockets denied, the cgroup tier still names the containers |
| containers (containerd, CRI, k3s) | no | anonymous containers — cgroup only, `name`/`image` null, named as a gap |
| supervisors | no | `/var/spool/cron` and per-user `/run/screen`, `/tmp/tmux-*` `denied` (`partial`) |
| accounts | no* | `/etc/passwd` + `/etc/group` complete (world-readable); `locked` `null` and, for every home that is not the probe's own, `authorized_keys` `null` too (`partial`, the first 64 refused paths by path in `sources[]`) |
| packages (host) | no | complete (package DBs world-readable) |
| packages (containers) | root or docker group | that container's packages only; the inventory is `containers` (§6.18) |
| provenance | no* | ownership complete (file lists are world-readable); a foreign `/proc/<pid>/exe` is refused → `partial` with the count, and those paths are absent rather than guessed |
| sudo | yes (0440 sudoers) | `sudo -n -l` best-effort, else `skipped` |
| ansible | no* | `/etc` scanned, root/home trees missing (`partial`) |
| vpn | yes (0700 configs, tailscaled state) | world-readable configs published, interfaces complete; a refused directory is `denied` and named in `sources[]` (`partial`) |
| vhosts | no* | configs complete (world-readable on a default install); caddy's `autosave.json` (0600) and a hardened haproxy directory refused → `partial`, named in `sources[]` |
| pam | no | complete (`/etc/pam.d` and `/etc/security/*.conf` are world-readable); a hardened tree degrades per file → `partial`, named in `files[]` |
| ssh | no* | `sshd_config` and its includes complete on default permissions (world-readable on Debian and Alpine; a host key's mode is a `stat`, never a read); a root-only config or a refused include → `partial`, named in `sources[]`; a `/etc/conf.d/sshd` declaration → `partial` (`incomplete_data`); dropbear installed → `partial` (`not_implemented`) |
| auditd | yes (0750 `/etc/audit`, `CAP_AUDIT_CONTROL` for the kernel half) | files `denied` per path → `partial`, every field `null` — never "not installed"; the kernel half `denied`/`unsupported` in a container → `partial` with the errno named; `skipped` only when the tree is absent *and* the kernel has no `CONFIG_AUDIT` |
| etcd | yes (`0640 root:etcd` env file, `0700 etcd` data dir) | `partial` with the refused path in `sources[]`; `evidence[]` (binary, conventional data dir) is still published, so "installed and unreadable" never reads as "not installed" |
| consul | yes (`0750 consul:consul` on `/etc/consul.d` on some distributions) | `partial` with the refused directory in `sources[]`; a directory that answered is published completely, and the binary is still named in `evidence[]` |
| vault | yes (`0750 root:vault` on `/etc/vault.d`, `0640` on a packaged `vault.hcl`, `0700 vault:vault` on the data directory) | `partial` with the refused path in `sources[]`; `evidence[]` (binary, conventional data directory) is still published, so an installed server whose declaration is argv never reads as "not installed" |
| nomad | yes (a configuration carrying `server.encrypt`, `consul.token` or `acl.replication_token` is `0600` in practice) | `partial` with the refused path in `sources[]`; a directory that answered is published completely, the binary and the conventional data directories are still named in `evidence[]`, and a refused `nomad.env` is a row in `environment`, not a `partial` — that file is not the declaration |

\* = works unprivileged on standard permissions, degrades with `partial`/
`skipped` + explicit reason on hardening. **Every degradation must carry a
machine-readable reason — the local analysis phase will surface these to the
operator.**

`--root` (offline mode, §4) does not change the *permissions* column but zeroes
the *runtime* column: every collector reading `/proc`, `/sys`, a socket or
invoking a binary reports `skipped: "offline mode: runtime data unavailable"`.
The matrix above is therefore the live-mode matrix.

## 8. Supply chain & auditability

The binary is pushed onto someone else's server: the owner must be able to
verify what it is.

- **Version locking**: `go.sum` + `vendor/modules.txt` carry the full transitive
  closure (go.mod lists requires under MVS, it is not the closure itself);
  `go.sum` holds SHA-256 of every module zip + `go.mod`, verified on each
  build, cross-checked against the `sum.golang.org` transparency log — a
  tampered proxy or repo fails the build.
- **Vendor**: `vendor/` committed, builds run with `GOFLAGS=-mod=vendor` →
  zero network at build time; the auditor reads the *exact* dependency source
  in the repo. Cost, measured when the `packages` collector landed:
  **137 MB of source** (`modernc.org/libc` alone is ~70 MB of per-architecture
  shims), ~26 MB in the packfile. That is the price of `go-rpmdb`, paid once
  and paid in the repository rather than in a build-time fetch — the binary is
  *not* what costs here: it gains 3.8 MB over the `-tags norpm` build (14.3 MB
  against 10.5 MB). `-tags norpm` does not shrink the vendor directory.
- **Toolchain pin**: `go.mod` declares `go 1.25.0` and CI installs the
  toolchain from that directive (`go-version-file`), so every runner builds
  with the same minor version. The patch release still varies with the runner
  image, which is why reproducibility is asserted per machine
  (`make repro-check`) and a published hash is only meaningful next to the Go
  version that produced it.
- **Reproducible build**: `CGO_ENABLED=0 -trimpath -buildvcs=false` + ldflags
  for version/commit/date → two builds of the same commit yield the same
  sha256. `-buildvcs` is deliberately off: it records `vcs.modified=true` on a
  dirty tree (different hash) and requires git at build time; the commit is
  carried by ldflags instead. CI builds twice and compares hashes.
- **Auditor-side checks**: `go version -m <binary>` prints every dependency
  version embedded in the binary → cross-check against `go.mod`/`go.sum`;
  `sha256sum` published next to each release.
- **CI gates**: `.github/workflows/ci.yml` runs the four groups `make ci`
  runs locally: `gofmt`/`vet`/`staticcheck`/`govulncheck`, then `go mod
  verify` and the vendor-sync check (`go mod vendor` must leave a clean diff),
  then the tests under `-race`, both release builds, the `norpm` variant and
  the double-build reproducibility check, and finally a full live audit under
  `strace` inside a pinned container with `CAP_SYS_PTRACE` and the tree mounted
  read-only (`scripts/write-contract-container.sh` → `scripts/write-contract.sh`)
  that asserts no write-capable syscall,
  no socket family besides `AF_UNIX`/`AF_NETLINK` and no shell executed (§4),
  and that an `AF_NETLINK` socket *and* an `execve` were seen so the gate
  cannot pass by measuring nothing. Actions
  are pinned by commit SHA,
  and the analysis tools are pinned by version in the `Makefile` and invoked
  through `go run` — so `staticcheck` and `govulncheck` never enter `go.mod`,
  `vendor/` or `go version -m`, and the allowlist keeps applying to what
  actually ships.
- **Dependency policy**: stdlib first, then a short, explicit allowlist where
  each entry is justified by a capability we cannot reasonably own. That is the
  whole list:

  | Module | Why we cannot own it | License |
  |---|---|---|
  | `github.com/anchore/go-rpmdb` | rpmdb in sqlite3/NDB/BDB form is the one package format that is genuinely hard; everything else is text | MIT |
  | `go.yaml.in/yaml/v3` | `keywords.yaml` is hand-edited; JSON cannot carry comments | MIT OR Apache-2.0 (we distribute under MIT) |

  Two entries. With `initrd` out of v1 (§12) the three compression modules went
  with it, and `/etc/os-release` parsing is ~120 lines in-tree rather than a
  module.

  Anything else is a design smell and needs a justification in
  `DEPENDENCIES.md`, not a `go get`. Corollaries: `CGO_ENABLED=0` is
  non-negotiable (so never `mattn/go-sqlite3`); no network-capable dependency
  in the closure (the previous syft closure carried registry clients, cloud
  SDKs and gRPC for code paths we never call). A server owner can read the
  whole dependency list in ten minutes — that, not the vendor directory, is
  what makes the binary auditable.
- **Licenses**: MIT / BSD-3 only → `THIRD_PARTY_NOTICES` in repo; optional
  `--licenses` flag printing third-party notices from the binary (nice-to-have).
  No MPL-2.0 obligation, no file-level copyleft review at release time.
- **No network**: the probe opens no outbound connection. This is asserted, not
  just reviewed: an integration test installs a `DialContext` that panics on
  any TCP dial and runs a full audit. The claim is now cheap to defend: two
  allowlist entries, thirteen modules in the closure, MIT and BSD-3 only, none
  of them network-capable, so there is nothing to hide behind. But it stays a
  test, because "we don't call it" is not a property, it is a promise.

## 9. Build & release

- Targets:
  - **v1 shipped and golden-tested**: `linux/amd64`, `linux/arm64`;
  - **candidate, not built in v1**: `linux/riscv64` — see below;
  - **dropped**: `linux/386`. A 32-bit address space buys nothing on the
    "legacy server" axis (amd64 has been the floor for anything still receiving
    updates) and costs a class of 64-bit atomic alignment bugs. Revisit only if
    a real target shows up.
- **riscv64** is cited as a *potential* target, not an implemented one. RISC-V
  servers exist commercially today (Scaleway Elastic Metal RV1,
  <https://labs.scaleway.com/en/em-rv1/>), so the port should not be closed
  off — it just does not earn a CI slot yet. With syft gone the port is cheap:
  the only arch-sensitive dependency left is `modernc.org/libc` (per-arch
  shims, pulled in by go-rpmdb's sqlite backend). Verify with one cross-build
  when the `packages` collector lands — it is the one that pulls the sqlite
  closure:
  `GOOS=linux GOARCH=riscv64 CGO_ENABLED=0 go build ./...`. With the sqlite
  closure linked it still builds (**9.8 MB** stripped, `modernc.org/libc`'s
  riscv64 shims included); keep it in the README as "builds, untested", and
  `-tags norpm` is the documented answer if a later dependency stops it. No
  entry in the release matrix until somebody actually runs it on hardware.
- Build tags: none required in v1. `-tags norpm` (§2) is the only candidate;
  the `containers_image_openpgp` / `exclude_graphdriver_btrfs` tags of the
  syft era are gone with syft — the Docker HTTP API needs neither.
- Makefile (or Taskfile): `build`, `build-norpm`, `test`, `lint`,
  `repro-check`, `release`.
- Size budget: **15 MB stripped** as the ceiling, `norpm` or not. Measured on
  2026-12-09 with every v1 collector linked: **14.3 MB** on amd64
  (14,262,432 bytes), 13.4 MB on arm64, 12.4 MB on riscv64, and 10.5 MB with
  `-tags norpm` (amd64). The earlier 15–40 MB estimate priced
  `modernc.org/sqlite` at 20–25 MB; measured, the rpm closure is 3.8 MB of the
  binary, and `-tags norpm` takes it back — which is the whole argument against
  the 150 MB syft variant. The headroom under the ceiling is now thin:
  re-measure before adding a dependency. Record the measured size in the
  README — a static binary you can `scp` over a slow link and audit with
  `go version -m`.
  `-ldflags="-s -w"` is acceptable for release builds.

## 10. Deployment

```sh
scp perquisition host:~/bin/            # not /tmp: often mounted noexec
ssh host '~/bin/perquisition --pretty' > audit-$(date +%F).json
# optional integrity check before running:
ssh host 'sha256sum ~/bin/perquisition'   # compare with release hash
```

- Pre-flight: `~/bin` may not exist and `/home` may be mounted `noexec` (a
  standard hardening item) — the operator gets an explicit message rather than
  an opaque `Permission denied`. `/tmp` is acceptable as a *staging* path for
  the file but is frequently `noexec` too, hence the `~/bin` default.
- The probe writes nothing at all (§1.2) — no temp directory, no state, no
  log; cleanup (deleting the binary) is the operator's decision, never
  automatic.
- SSH has no TTY → all output discipline (§3) is mandatory.
- `ssh` runs a login-ish shell with a minimal PATH — the probe only depends on
  its own binary plus the explicit PATH given to exec fallbacks.

## 11. Testing

- **Unit**: parsers against fixtures checked in under `testdata/` — cpuinfo
  (x86, ARM, summary vs per-core), os-release variants, unit files, sudoers,
  OpenRC runlevels, `/proc/stat` (with and without steal), and **one package DB
  per manager** (dpkg status, apk installed, pacman desc, gentoo PF, rpm in all
  three containers: BDB, NDB, sqlite3 — small binary fixtures, checked in).
  Collectors read through the injected root (§4), so most collection paths are
  testable from fixture trees (`testdata/roots/<case>/`) without a container.
- **Machine type** (§6.13): fixture trees covering a KVM guest (QEMU DMI +
  `hypervisor` flag + virtio), an EC2 instance (Amazon EC2 DMI + flag), a
  physical host (hardware-vendor DMI, no flag), a hardened host without
  `/sys/class/dmi` (flag-only verdict, `confidence: low`, exec tier
  unavailable), and the disagreement case (hardware-vendor DMI *with* the
  `hypervisor` flag → `unknown` + note, never `baremetal`). Assert that every
  `sources[]` entry carries an outcome, that an unreadable `/proc/cpuinfo` in
  live mode is `partial`, and that no fixture can produce a silent gap.
- **Package inventory**: per fixture, assert the exact package/version set
  against a golden list, and assert the count cross-check of §6.10 catches a
  truncated file (feed a truncated dpkg `status`, expect `partial` not `ok`).
- **Provenance** (§6.21): fixture trees for the cases that produce a wrong
  verdict rather than a missing one — a `hold ok installed` package (held is
  installed: a desire-field prefix check drops it), a `deinstall ok
  config-files` package whose `.list` still names a binary that now lives in
  `/opt` (must stay unowned), an `update-alternatives` chain (`/usr/bin/awk` →
  `/etc/alternatives/awk` → `/usr/bin/mawk`: owner of the *target*, chain
  published), a hand-installed `/usr/local/bin/nginx` shadowing the packaged
  `/usr/sbin/nginx` (both attributed, both sides of `shadowed[]`), a
  `" (deleted)"` exe with and without a replacement on disk, a container merged
  path (never attributed to the host's databases), an unreadable
  `/var/lib/dpkg/info` and a refused `/proc/<pid>/exe` (both `partial`, never a
  clean "unowned", and a refused path is absent rather than guessed), and an
  offline image whose surface is the out-of-distro walk. The parsers get their
  own fixtures: apt one-line and deb822 (including `trusted=yes` →
  `gpg_check: false` and `signed-by` as a path), `.repo` sections with
  `enabled=0`, apk tags, `pacman.conf` with an `Include` into a mirrorlist, apt
  `history.log` with a comma inside the version tuple and a rotated `.gz`, and
  zypper's repository column.
- **VPN** (§6.15): per product, the normal case and the degraded one — a 0700
  config directory and a 0700 `/var/lib/tailscale` (`partial`/
  `permission_denied`, with the directory named in `sources[]`), an absent
  `/proc/net/dev` (every state `unknown`, never `down`), `--root` (the
  configuration answers, the state is `unknown`, the status stays `ok`), and
  the peer budget (256 published, the declared count kept, the note naming
  *our* budget). The redaction test greps the **whole marshalled envelope** for
  a `PrivateKey`, a `PresharedKey` and an invented directive: a field-by-field
  assertion would let the next field leak. And every product gets a *positive*
  fixture, because an allowlist that silently drops a structural keyword
  (`conn`, `config`) produces an empty list rather than an error, which "no VPN
  on this host" also produces.
- **Addresses and routes** (§6.16): fixture roots for a bridged host (`lo`,
  `eth0` with a secondary IPv4 and a link-local plus a global IPv6, a `tun`
  device with `type 65534` and an `EINVAL` `carrier`), a kernel without IPv6
  (`if_inet6` absent → `ok` with `absent`, never a gap), a refused
  `/proc/net/route`, a truncated `fib_trie` (our budget, named in the note),
  and the attribution hole (IPv4 with `dev: null` → `partial`, never `ok`).
  The little-endian decode is asserted against a known table whose mask
  disambiguates the two byte orders, and both `ifconfig` dialects plus all
  three `ip` output shapes are parsed from fake binaries through `ctx.Exec.Path`
  (`openrc_test.go` pattern). The netlink tier is `not_attempted` in every
  fixture — roots are never live — so the assertions are deterministic on any
  host, including the developer's Mac.
- **Fuzz**: package DB parsers (`go test -fuzz`) — they read attacker-controlled
  files, and a panic there would take the whole audit down.
- **Golden integration**: run the real binary in containers
  (debian, ubuntu, alpine, arch, fedora, an old distro) as root and as
  unprivileged user; compare JSON against golden files with `volatile_paths`
  stripped; assert the §7 matrix (e.g. sudo is `skipped` non-root) and that
  the package count matches what the container itself reports
  (`dpkg-query -W | wc -l`, `rpm -qa | wc -l`, `apk info | wc -l`). The
  baselines are per architecture — a distro's amd64 and arm64 images do not
  ship the same package set — and every case is compared on **both**
  architectures, the foreign one through binfmt emulation, so an arm64 machine
  checks the amd64 set and an amd64 machine checks the arm64 one, with the
  translator's own facts dropped from both sides (`scripts/golden.py`,
  `EMULATED`). CI passes `NATIVE_ONLY=1` because a GitHub runner has no binfmt
  translator: it judges the architecture it runs on, which is amd64, and the
  other half is judged from this project's machine. A regression that only
  bites arm64 therefore waits for that host instead of failing a PR, and
  pretending otherwise would be a gate claimed rather than a gate run.
- **Offline mode**: the same container filesystem audited twice — live
  (`--root` unset) and mounted read-only into a second container with
  `--root /mnt/image` — must agree on every config-level collector and report
  `skipped: "offline mode"` on every runtime one.
- **Write contract** (§1.2): the gate is `scripts/write-contract.sh` (one CI
  job, `make write-contract`), run under `strace -f` with the trace set the
  script carries — `openat`/`openat2` plus the mutating syscalls (`creat`,
  `unlink`, `unlinkat`, `rmdir`, `mkdirat`, `rename`, `renameat`,
  `renameat2`, `symlinkat`, `linkat`, `truncate`, `ftruncate`), `socket`,
  `execve`, `execveat`. It asserts **zero** write-capable syscalls on the host
  filesystem. Run it inside a container with `CAP_SYS_PTRACE` and the audited
  tree mounted read-only: a write that escaped the tracer still fails with
  `EROFS`, and the container is the only environment where `strace` does not
  depend on the runner's own ptrace policy. The same run asserts two more
  properties: the only address families ever created are `AF_UNIX` (the
  container runtimes' sockets, §6.10 and §6.18) and `AF_NETLINK` (§6.16) — no
  `AF_INET`/`AF_INET6`, ever (without this trace the "no network" gate would
  pass on a collector that opened a netlink socket, which is why §8's
  `DialContext` check alone is not enough) — and **zero shells executed**
  anywhere in the traced tree, the §4 argv-only rule asserted from outside,
  matched on the execve path the kernel executes rather than on argv[0]: a
  caller-chosen string, and a string one judges is a string one guesses. A
  helper that is itself a script does not trip that check: the kernel loads
  the interpreter inside the same execve and strace never sees a second one.
  The gate also asserts its own measurements — at least one `AF_NETLINK`
  socket and at least one `execve` must appear in the trace — because a gate
  that passes by measuring nothing is the `VmHWM` defect one bullet down. The
  gate prints the sorted list of every distinct binary the run executed
  whatever the verdict — the evidence behind "no shell". The client-facing
  reading of all of this is `docs/verification.md`.
- **Memory budget** (§4): full audit inside `docker run --memory=256m`; assert
  `audit.peak_rss_bytes` stays under the limit and that the process is never
  OOM-killed. The gate also asserts that the measurement **exists**: a null is
  not "within budget". It was null on every Linux host until 2026-11-27,
  because `VmHWM` is printed as `12345 kB` and the unit suffix made the parse
  fail — a gate that passed by measuring nothing.
- **No network** (§8): `make no-network` runs the full audit under a seccomp
  profile that refuses `socket(AF_INET)`, `AF_INET6` and `AF_PACKET` — and a
  stdlib-only control proves the refusal bites in both directions: without the
  profile the same helper reports the socket was *allowed*, with it the call
  returns `EPERM`. A gate that could pass with an inert filter would be
  measuring nothing. The audit then has to be unchanged: exit 0, a parseable
  envelope, no collector in `error`. The `socket()` trace of the write contract
  stays, and the two do different jobs: that one proves no inet socket is ever
  *created*, this one proves the audit does not *need* one. (Amended
  2026-11-30: this bullet used to ask for a `DialContext` that panics on TCP
  dial. There is no dialer to install it into — the two socket users hold a
  constant unix path and a netlink call — and a hook invented for the test would
  only assert that the hook is not called. The claim moved one layer down, where
  the kernel applies it to the whole process tree, execs included.)
- **systemd in CI**: privileged container with systemd, or a VM — assert
  `should_run_violations` logic on a deliberately failed unit, plus a
  crash-looping unit (`Restart=always`, `NRestarts>0`) and a timer-triggered
  oneshot, which must **not** be reported as violations. The inventory half
  gets its own assertions: a socket-activated unit is `disabled` **and**
  `active` with `main_pid: null`; `control_group` is the unit's own slice
  path, not the service file's. (Amended 2026-11-30: this cell used to also
  assert its `.socket` entry in `triggers[]`. The field does not exist in the
  payload, so the cell waited on a promise — see §13; §6.1 still makes it.)
- **Processes** (§6.17): fixture roots for a unified host (a `system.slice`
  unit, a `docker-<id>.scope`, a `user@1000.service` subtree), a v1 host
  (multi-line `cgroup`, `name=systemd`), a container init carrying
  `NSpid: 4812 1`, a kernel thread, a zombie, a process whose `exe` link does
  not resolve, and a host over the 8192 budget (sorted truncation, `partial`,
  *our* cap in the note). Assert that `boot_time_unix` is copied from
  `/proc/stat` and never from the wall clock, and that two runs on the same
  fixture agree byte for byte after the harness's PID renumbering — the
  collector must not renumber anything itself (§3.1).
- **Containers** (§6.18): a fake docker socket serving the four endpoints
  (`/containers/json`, `/containers/{id}/json`, `/version`, `/info` — the
  `containers_test.go` pattern of §6.10), asserting every published field
  against the daemon's JSON — `RestartPolicy`, `Ports`, `Labels` after the
  allowlist, `State.Pid`, `State.Health`, `State.ExitCode`, then the posture
  blocks: `Config.User` (`"root"`, `""` and `"1000:1000"` — the empty one must
  read `uid: 0`, not `null`), `Mounts[]` including a local volume carrying
  `device=/`+`o=bind` (published as `type: "volume"` **with** its options),
  `HostConfig.{Privileged,CapAdd,CapDrop,PidMode,IpcMode,NetworkMode,ReadonlyRootfs,SecurityOpt}`,
  and `info.{SecurityOptions,IPv4Forwarding,LiveRestoreEnabled,LoggingDriver,Warnings}`
  copied verbatim into `runtimes[].daemon` (assert `SecurityOptions` keeps the
  daemon's order and that a `name=userns` answer is **not** re-spelled) — plus
  that a running container keeps `exit_code: null`. Then the five degraded
  cases: a socket that refuses (`partial`/`permission_denied`, socket named); a
  host
  with `containerd.sock` present and no docker (**must not** be `ok` with an
  empty list — this is the test that would have caught the silent absence);
  a merged dir whose `proc_root` is denied (`interior.outcome: denied`); a
  container whose `/etc/runlevels` names three services (three `declared[]`
  entries, `init_system: openrc`); and `/info` answering 404 or refusing
  (`daemon: null`, `sources[]` naming the call, status `partial`, **not** `ok`
  — the test that keeps an unanswered `userns` question from reading as a
  configured one). A redaction test greps the **whole
  marshalled envelope** for a label value outside the allowlist and for the
  string `--password`.
- **Accounts** (§6.20): a fixture root whose `/etc/passwd` carries `root`, a
  `nologin` service account and an account whose shell path does not exist
  (published verbatim, not "invalid"); `/etc/group` with `docker` holding two
  members, and one group over the member budget (`partial`, our cap named);
  no readable `/etc/shadow` (`locked: null` on **every** row, `sources[]`
  naming `etc/shadow`, status `partial` — assert it is never `false`); and a
  root fixture where a `!`-prefixed shadow entry reads `locked: true` while a
  hashed one reads `false`. Assert `users` is sorted by `(uid, name)` and that
  a uid appearing under two names keeps both rows rather than one silently
  winning. Assert that a `--root` fixture without `/etc/passwd` answers `ok`
  with `users: []` **and** a `sources[]` entry naming it as consulted-and-absent
  — never `ok` without that entry, and never `partial`: this is the §6.15 line,
  and the entry is what keeps it from being silent absence. Keep the pair
  distinguishable in the fixtures: that one, and a root whose `/etc/passwd`
  directory is `000` (`partial`/`permission_denied`, rows absent for a named
  reason) — "no accounts declared" and "the accounts were refused" are the same
  distinction §6.18 is built around, and a fixture set missing one of them lets
  a regression collapse them unnoticed.
- **Supervisors** (§6.19): a supervisord ini with an `[include]`, a program
  with `autostart=false`, one `command` built from `${ENV}` (unparsable, not
  expanded); s6 and runit service dirs with and without the `down` file
  (`expected` flips, `evidence` names the token); a screen socket directory
  naming two sessions; a tmux socket with no session list (`sessions: null`,
  never `0`); a `0600 /var/spool/cron` (`denied`). Assert that `observed` is
  `unknown`, not `down`, when the whole directory was denied (AGENTS rule 8).
  Then the join cases: a manager that marks without declaring (a marker and no
  config → a row with `config_paths: []`, `outcome: absent`, `observed: up`); a
  host carrying both supervisord packagings (the marker set is attributed to one
  row, the other answers `unknown` with a note); `/var/run` symlinked to `/run`
  (one marker, two `sources[]` rows); a real unix socket behind 300 unrelated
  `/tmp` entries (the entry cap counts what the ladder matched, not the
  directory); `atjobs/` and `atspool/` beside `crontabs/` (pruned before the
  walk, never published as consulted crontabs); a supervisord program list over
  `max_programs` (`partial`/`budget_exceeded`, our cap named); and `--root`
  (declarations answer, `observed: unknown`, no `runtime` row, status `ok`).
- **Virtual hosts** (§6.22): the deck is one fixture root per engine, each with
  the declaration that produces a wrong answer rather than a missing one. nginx:
  a `sites-enabled/app` symlink into `sites-available/app` (one row,
  `enabled: true`, both paths published, no duplicate), a sibling
  `sites-available/old` nobody includes (`enabled: false`, still published), an
  `include conf.d/*.conf` matching three files and one that does not parse
  (`partial`), a `include` cycle (detected on realpath, not by exhausting the
  depth), a `stream { server { listen 5432; proxy_pass db:5432; } }` (`layer:
  tcp`, `names: []`), and a `server_name ~^www\d+\.` next to `*.example.com`
  (two `names[].kind` values, neither re-spelled). apache: `<VirtualHost *:80
  [::]:80>` with `ServerAlias`, a vhost inside `<IfModule mod_ssl.c>` with the
  module enabled and with it absent (`condition` published both times, `enabled`
  unchanged), a `Define`d `Include` (unparsable, never expanded), and
  `ports.conf` missing the port a vhost declares (a published mismatch, not a
  verdict). haproxy: two `bind` lines with a comma list, a `mode tcp` frontend
  (`tls.mode: passthrough`), a `use_backend` whose ACL is also published once in
  `rules[]`, a `server-template`, and a `defaults` section supplying the `mode`
  a `listen` block does not repeat (inherited, with its origin). caddy: an
  `autosave.json` with two servers and a `reverse_proxy` upstream, and a
  Caddyfile-only root (`adapted` never claimed, the source detail naming
  `caddy adapt`). traefik: a static file declaring `providers.file` plus
  `providers.etcd` (**must** be `partial` with the provider named, never `ok`
  with the file provider's rows alone); a docker-provider label set published
  verbatim. Then the degradations: a refused `autosave.json` (`0600`,
  `partial`/`permission_denied`, path in `sources[]`), a truncated file
  (`budget_exceeded`, *our* cap in the note), and a `--root` fixture where every
  engine answers and the status stays `ok`. A redaction test greps the **whole
  marshalled envelope** for an invented password in a `proxy_pass` target and
  for the body of a `.pem` fixture — field by field would let the next upstream
  leak. Two runs on the same fixture must agree byte for byte: no map iteration,
  no DNS, no absolute host path in `data`.
- **The join** (§3.1): a golden fixture asserting the three edges *exist* —
  a `processes[].cgroup` equal to a `systemd.services[].control_group`, a
  `containers[].cgroup` equal to some process's cgroup, and a container's `pid`
  present in `processes[]` with `ns_pids[-1] == 1`. Not a test of a tree (the
  probe never builds one): a test that the tree can be built, which is the only
  promise §3.1 makes.
- **Reproducibility**: CI double-build hash comparison.

### 11.1 Live coverage — what a server has run, and what it has not

The bullets above say what the fixtures pin and what CI is meant to exercise.
They are not evidence about a host. This ledger is, and it is written as a
claim about evidence rather than about confidence: a row without a live mark is
a row whose first server may still surprise us, and a document that hid the
difference would be §1.3's silently incomplete answer, one level up from the
payload.

**The runs.** One host — Ubuntu 26.04.1 LTS, `arm64` (aarch64), a KVM guest with
`systemd`, cgroup v2, four vCPUs and six Docker containers — audited live six
times, five as root and once as an unprivileged user; and a second host once, as
root, on the first build that linked §6.26 and §6.27:

| Run | Probe | What it covers |
|---|---|---|
| 2026-11-29 18:22 and 18:31 | `28a6f7f`, then `b64ffa1` | `supervisors`, before and after the two fixes it produced (its table is below) |
| 2026-12-01 18:28 | 0.8.0, `f469576` | every collector, **as root**: 19 `ok`, 1 `partial` (`kernelmodules`: a write-only module parameter), 2 `skipped` (`openrc`: not the init system; `selinux`: absent) |
| 2026-12-04 11:08 | 0.9.1+6, `4084b20` | the same host and every collector, **as a user**: 8 `ok`, 11 `partial`, 3 `skipped` — what a refusal costs, named one row at a time below |
| 2026-12-06 15:53 | 0.10.0+25, `c06d2ac` | the same host, every collector, **as root**: 21 `ok`, 2 `partial` (`containers`: one write layer past our 256-path cap, named; `kernelmodules`: the write-only parameter), 2 `skipped` (`openrc`, `selinux`) — the first run with `pam`, `auditd` and `ssh` linked, and the one that observed `auditd`'s kernel half |
| 2026-12-06 17:51 | 0.10.0+55, `522f366` | the same host, every collector, **as root**, after #36 and #54: the same 21 `ok`, 2 `partial`, 2 `skipped` and the same two partials — the run whose `pam` and `ssh` rows are below |
| 2026-12-06 23:37 | 0.11.0+6, `c654744` | `k8s-dev`, every collector, **as root**: 19 `ok`, 3 `partial`, 4 `skipped`, 1 `error` (`kernelmodules`: `/proc/modules` absent, see below) — the first run with `etcd` linked, and the one that produced its `role: unknown` fix |
| 2026-12-07 12:16 | 0.12.1+4, `317c9f3` | `k8s-dev` again, as root, after #66: 19 `ok`, 4 `partial`, 4 `skipped` and **no `error`** — the same host, the same missing `/proc/modules`, and the run that turns the finding below into a table |
| 2026-12-08 22:33 | 0.12.1+43, `c29edd7` | `vault` in the official `hashicorp/vault` container, Vault 2.2.2, in the **amd64 guest** (`scripts/golden-vm`), live and through `--root`, as the image's own user (uid 100) and as root: `ok` four ways — the run that corrected §6.29's offline sentence (the store is a VOLUME) and measured which uid each packaging gives |

The audit files are not committed: §3 makes the envelope confidential and
`.gitignore` enforces it. The 11-29 rows are as those two runs recorded them; the
12-01, 12-04 and 12-06 numbers are read from the audits of those runs. The 12-01
run predates #25 and #26, and the one row where that matters says so.

The second host is `k8s-dev`: Debian 13 on `arm64`, kernel 6.18.56, a kubeadm
control plane running inside a systemd container (`/run/systemd/container` says
`docker`, and the root is an overlay, so `audit.container` is true and correct).
Its first run had one `error`: `kernelmodules` answering `error/not_found` where
`/proc/modules` is simply absent — a legitimate absence reported in the failure
vocabulary. That is the finding §6.8's third case is written from, and it is
closed by the second row of the table above: the same host, re-audited with the
fixed build, has four `partial` and no `error`.

**`systemd` (§6.1)** — 386 services, 65 triggers (37 `.socket`, 22 `.timer`, 6
`.path`) and 40 decoded listeners.

| Behaviour | Fixtures | Live |
|---|---|---|
| a `.socket`'s `listens[]` decoded from its `Listen` property | yes | **yes**: 40 listeners over 37 sockets |
| `ssh.service` `disabled` and `active` on one line, the port held by `ssh.socket` | yes | **yes**: `ssh.service` disabled and running, `ssh.socket` enabled with `0.0.0.0:22` and `[::]:22` — the case the section was written from |
| an enabled-but-inactive run-once unit reported, success fields on the line | yes | **yes**: `cloud-init-main.service` and `dmesg.service`, the two the rule names |
| a failed unit reported whatever its unit-file state | yes | **yes**: `logrotate.service` (`static`) in `failed[]`, and not in `should_run_violations[]` |
| `ConditionResult=false` reported as not started, never as a failure | yes | **yes**: 13 units |
| a unit in `SubState=auto-restart` (§13 finding 1) | yes | **no** |
| a non-instantiated template withheld with a note | yes | **no** |
| an unjudged unit when `systemctl show` did not answer | yes | **no** |

**`containers` (§6.18)** — six containers, one runtime that answered.

| Behaviour | Fixtures | Live |
|---|---|---|
| an inventory with runtime, lifecycle and the container's own interior | yes | **yes**: six, all `docker`; five interiors `sysvinit`, one `unknown` |
| one socket is one runtime | yes | **yes**: `run/docker.sock` and `var/run/docker.sock` — "same socket as an earlier entry once resolved: not dialed twice" (this host published twelve rows for six containers before that fix) |
| a detected runtime whose API is not spoken is a row, not silence | yes | **yes**: `containerd` `answered: false`, gRPC named and deferred (§12) |
| the container's own root read as a second `Root`, never the host's DB | yes | **yes**: six `overlay2/*/merged` roots |
| host bind mounts published with the source path | yes | **yes**: two host directories mounted into two containers |
| a privileged container, a shared host namespace | yes | **no**: all six unprivileged, cgroup and ipc private |
| a container uid resolved to a host account | yes | **no**: `984:978` is published; the join is Phase 2's |
| a container's own root refused → the container stays, its interior is unknown | yes | **yes**: 12-04, all six roots `denied`, six rows kept, each overlay path named in the problem |

**`supervisors` (§6.19)** — one row per behaviour it exists for: the 11-29 pair,
plus what the run as a user added.

| Behaviour | Fixtures | Live |
|---|---|---|
| `@reboot` parsed from `/etc/crontab`, `/etc/cron.d/*`, spool `crontabs/` | yes | paths read, **no `@reboot` line on that host**: `declared: []`, so the positive parse is fixture-only |
| a marker produces `observed: up` | yes | **yes**: `/run/crond.pid` (cron) and one real tmux socket |
| `observed: down` when every configured marker answered absent | yes | **no**: every manager whose config answered was running |
| `observed: unknown` for `--root` and for a refusal | yes | **yes** for a refusal: 12-04, the cron declaration was `denied` while its marker still answered `up`; `--root` is covered by the golden container runs, not on a host |
| `/var/run` resolving to `/run` → one marker, two `sources[]` rows | yes | **yes**: `var/run/screen` published as "same directory as run/screen, enumerated once" |
| screen sessions counted from `S-<user>/<pid>.<tty>` | yes | **no**: `/run/screen` exists on that host and holds no session |
| tmux rows, `sessions: null`, numeric-uid shape, socket check | yes (real unix sockets) | **yes**: one server, one row, a regular file beside it ignored |
| supervisord, s6, s6-overlay, runit, dinit declarations | yes | **no**: every configured path answered `absent` |
| a manager running with no readable declaration (marker-only row) | yes | **no** |
| host-level markers attributed to one instance (two packagings) | yes | **no** |
| unprivileged refusal (`partial`/`permission_denied`, `sessions: null`) | yes (`chmod 000`) | **yes**: 12-04, `var/spool/cron/crontabs` `denied`, the row `observed: up` with `outcome: denied` and `sessions: null` |
| `--root`: declarations answer, `observed: unknown`, status `ok` | yes | **no** |
| budget cut → `partial`/`budget_exceeded` | yes | **no** |
| s6-rc bundle → note and `partial`/`incomplete_data` | yes | **no** (no s6 on that host; an exported baseimage reproduced it) |
| `atjobs`/`atspool` pruned, never published as consulted crontabs | yes | **the defect was found live** (both appeared in `sources[]`); the 18:31 re-run on the same host no longer lists them, `crontabs/` still read |
| `max_entries` counts what the ladder matched, not the raw listing | yes (300 neighbours, one real socket) | **not observable on that host**: nothing was cut, so the filter/cap order is asserted by the test only |

**`accounts` (§6.20)** — three files, read as root.

| Behaviour | Fixtures | Live |
|---|---|---|
| `/etc/shadow` read, `locked` per row | yes | **yes**: 53 users |
| group membership for `docker`, `sudo`, `wheel` | yes | **yes**: `docker` has ten members, `sudo` none |
| a refused `/etc/shadow` → `locked: null`, never "unlocked" | yes (golden container, non-root) | **yes**: 12-04, `etc/shadow` `denied` and `locked: null` on all 53 rows |

**`provenance` (§6.21)** — the run that measured its own two defects.

| Behaviour | Fixtures | Live |
|---|---|---|
| dpkg read, the other managers named `absent` with their path | yes | **yes**: 974 dpkg packages; apk, pacman, gentoo and rpm `absent` |
| Go build information for the binaries this host runs | yes | **yes**: seven rows, from `dockerd` to the probe itself (containerd's dependency list alone is ~120 modules) |
| configured repositories and install history | yes | **yes**: 15 repositories, 16 history entries |
| `shadowed[]` where a hand-installed binary wins over the packaged one | yes | **yes**: 19 rows |
| coverage splits the host's surface from the container's | yes | **the 0.8.0 reading is the defect, live**: 52 unowned = 33 container paths + 18 `/bin`/`/sbin` aliases + the probe in `/tmp`. Applying #25 and #26 to the same file gives 59 paths / 25 owned / 33 container / 1 unowned — **derived from this audit, not re-run**: the corrected reading on this host is still owed |
| a `(deleted)` exe, a refused `/proc/<pid>/exe` | yes | a refused exe **yes** (12-04: 234 of 235, `processes_denied: 234`, the cgroup join intact); a `(deleted)` exe **no** |

**`vhosts` (§6.22)** — one engine, and the first production configuration this
ledger has seen.

| Behaviour | Fixtures | Live |
|---|---|---|
| a Caddyfile with `import`ed site files, plus the autosaved loaded config | yes | **yes**: 18 imports, 40 virtual hosts, one certificate read from a file |
| `enabled: true` from the loaded configuration | yes | **yes**: the 20 hosts the autosaved config carries |
| `enabled: null` where the declaration is not the loaded one | yes | **yes**: the 20 hosts declared by the Caddyfile |
| `tls.certificate` from a file, `null` where the config does not say which name it serves | yes | **yes**: one host names its certificate; the others carry the note rather than a guess |
| a refused site file → fewer declarations and `enabled` unknown | yes | **yes**: 12-04, 12 of 30 sources `denied`, 10 hosts instead of 40, `enabled: null` on every one |
| nginx, apache, haproxy, traefik on a real host | yes | **no**: all four answered `absent` — caddy is the only engine that has read a production file here |

**`pam` (§6.23)** — the include ladder, and the two arities one host carries.

| Behaviour | Fixtures | Live |
|---|---|---|
| the three directories, each with its own outcome | yes | **yes**: `etc/pam.d` read (23 files), `usr/lib/pam.d` read (2), `usr/share/pam/pam.d` `absent` |
| both include arities: Debian's two-token `@include` with `type: null`, upstream's four-token `include` with a type | yes | **yes**: 48 `@include` rows (`type: null`) against 6 `include` rows (`su-l`, `runuser-l`) |
| an include published as an edge carrying its target's state, never expanded | yes | **yes**: 54 edges, every one `read` |
| an include resolved across the ladder, not as the sibling | yes | **yes**: `usr/lib/pam.d/polkit-1` and `systemd-user` include `common-auth`, `common-account` and `common-session-noninteractive`, which live in `etc/pam.d` — the defect #54 fixed, on a host that has the layout |
| `/etc/pam.conf` read and published `ignored: true` once `/etc/pam.d` exists | yes | **yes**: read, `ignored: true`, no entries |
| a bracketed control published verbatim | yes | **yes**: 11 rows in four spellings, `[default=1]` to `[success=1 new_authtok_reqd=done default=ignore]` |
| the policy files, each with its own outcome | yes | **yes**: `access` and `time` read with no rules, `faillock` and `pwquality` read with no settings, `nologin` and `securetty` `absent` |
| a bare flag in a `key = value` file (`faillock.conf`'s `silent`) | yes | **no**: both files are read and hold no key at all, so the form is still fixture-only |
| a hardened tree degrading per file | yes (mode 0000) | **no**: the reference host is audited as root |
| an unparsable line counted, its first location published | yes | **no**: no line failed to parse on this host |

**`ssh` (§6.25)** — one OpenSSH server, three host keys, and no dead line to find.

| Behaviour | Fixtures | Live |
|---|---|---|
| `Include` expanded at the line that names it, `config_paths` in read order | yes | **yes**: `Include /etc/ssh/sshd_config.d/*.conf` read, the directory present and its glob matching no file, so one path is in force and `sources[]` says why |
| a dead line the file can prove (`shadowed`) | yes | **no**: no keyword is set twice on this host |
| host keys: the `.pub` line read for the fingerprint, the private key `stat`ed and never opened | yes | **yes**: three keys (`ecdsa`, `ed25519`, `rsa`), all `default_path` and `permissions_ok`; `sources[]` names the three `.pub` files and none of the private ones |
| `HostKey` authoritative over the conventional name (`named_by: directive`) | yes | **no**: every key is loaded from its default path |
| a keyword outside the arity table published verbatim, `unmodelled` | yes | **yes**: `PrintMotd no`, and the `Include` line itself |
| accumulating keywords | yes | **yes**: `AcceptEnv LANG LC_* COLORTERM NO_COLOR`, `Subsystem sftp /usr/lib/openssh/sftp-server` |
| `Match` blocks, `shadowed` and `ambiguous` | yes | **no**: no `Match` on this host |
| `/etc/conf.d/sshd` declarations (`in_force: null`, forcing `partial`) | yes | **no**: Alpine's packaging only |
| dropbear detected and published `not_parsed`, forcing `partial` | yes | **no**: OpenSSH is the only server here |

**The rest of the host**, one row each.

| Behaviour | Fixtures | Live |
|---|---|---|
| `ip`: the netlink tier, above sysfs and `/proc` | yes | **yes**: two netlink sources, 15 interfaces, 26 addresses, 63 routes |
| `ip`: the exec tier | yes | **no**: `ip`/`ss` never attempted, the kernel answered |
| `network`: sockets with owning pid, comm, exe and cgroup | yes | as root **yes** (43 sockets, all attributed); as a user the 43 survive and **none** carries an owner — 233 `/proc/<pid>/fd` refused, and the message says so |
| `sudo`: unprivileged → `skipped`/`permission_denied`, sudo's own sentence kept | yes | **yes**: 12-04, "sudo: Sorry, user … may not run sudo on …" |
| `vpn`: a state file refused → enrolment `unknown`, never `false` | yes | **yes**: 12-04, `tailscaled.state` `denied` |
| the root-only set is narrower than "everything": `systemd`, `ip`, `load`, `cpu`, `machine`, `distribution`, `init`, `apparmor` answer `ok` as a user | — | **yes**: 12-04, 8 of 22 `ok` |
| `packages`: the manager's own tally cross-checks the parse | yes | **yes**: dpkg 974/974, plus 1101 apk records from container roots |
| `packages`: rpm, in its three container formats | yes | **no**: no rpm host audited |
| `load`: sampled window and PSI | yes | **yes**: four CPUs, `cpu.some` at 67% `avg10` |
| `machine`: a KVM guest | yes | **yes**: `vm`/`kvm`, `confidence: high` |
| `machine`: bare metal, EC2, two sources disagreeing | yes | **no** |
| `kernelmodules`: a parameter we may not read | yes | **yes**: `md_mod/new_array` is write-only — `permission_denied` and `partial`, which is our limit reported as ours, not as a host defect |
| `auditd`: the augenrules hoist (version sort, the last bare `-D`/`-b`/`-f` first, the last `-e` last) and the artifact comparison | yes | **yes**: one fragment, four control lines, `artifact.generated: true` and `in_sync: true` |
| `auditd`: a refused `/etc/audit` published as `denied` with every field null, never "not installed" | a mode-0000 directory | **no**: the reference host is audited as root, where 0750 is traversable |
| `auditd`: the audit netlink answered — `state`, `lost`, the reader the kernel registered | the decoder, against a hand-built reply | **yes**: `enabled: 1`, `failure: 1`, `daemon_pid` non-zero (a reader is registered), `lost: 0`, `backlog: 0/8192`, `backlog_wait_time: 60000`, `loaded_rules: 0` |
| `auditd`: three declared control values matching three kernel fields — evidence that the decoder is right, not only that it ran | no | **yes**: `-f 1`→`failure`, `-b 8192`→`backlog_limit`, `--backlog_wait_time 60000`→`backlog_wait_time` |
| `auditd`: `declared.count` and `kernel.loaded_rules` published as two facts, never compared | yes | **yes**: 4 declared lines against 0 loaded rules — a stock control-only policy, where a comparison would have looked like a divergence and was not |

Six consequences worth stating instead of leaving to the reader:

- **A re-run can confirm one fix and not the other.** The 18:31 audit is the
  same host as the 18:22 one and shows the spool fix by absence — but a host
  that never reaches the entry cap cannot confirm where the cap was applied,
  and pretending otherwise is the mistake this ledger exists to prevent. The
  ordering fix still rests on the synthetic `/tmp`; what would retire that is a
  host with more `tmux-*` entries than the budget, which is not a host anyone
  should build.
- **No host with a non-init supervisor has been audited.** supervisord, s6,
  s6-overlay, runit and dinit are the whole point of §6.19 and have only ever
  been seen in fixture trees; so has a screen holding sessions. The golden
  containers of this section cover package databases, not service managers, and
  none of them ships one. Until a host or an image carrying one is audited, the
  declaration half is asserted by tests, not observed on a machine — which is
  the distinction `sources[]` exists to make readable, applied to this document.
- **Four of the five vhost grammars have never read a production file.** Caddy
  is the exception, and it is the engine with the least layout ambiguity: nginx
  and apache declare a site in one place and enable it in another (a symlink, an
  `Include`), haproxy's activation lives in `ExecStart` (§6.1), and traefik has
  two configuration formats and a provider nobody here runs. A host running
  nginx and a host running haproxy would move four rows; no fixture can.
- **One host, one shape — though the non-root run has now been taken.** Every
  live mark above is `arm64`, `systemd`, Docker and KVM: no amd64 host, no
  openrc, no podman, no bare metal. The 12-04 run turned most of the remaining
  `no`s on `accounts`, `provenance`, `supervisors`, `sudo`, `containers`,
  `vhosts` and `vpn` into observed rows — and it cannot replace a root run: the
  surface it can attribute collapses to the probe itself (`paths: 1`,
  `processes_denied: 234`), so the corrected
  59/25/33/1 reading above still needs a **root** audit on a build after
  #25/#26.
- **`partial` is the majority once you drop root, and the status alone does not
  say why.** 11 of 22 collectors were `partial` on the 12-04 run, for three
  different reasons: a field reserved to root (`locked`, sudoers, another user's
  `/proc/<pid>/exe`, module parameters), root-owned configuration (caddy's site
  files, a tailscale state file, Ansible's markers), and root-owned container
  roots. Two codes carry all of it — `permission_denied` and
  `incomplete_data` — so a consumer that reads `status` learns "something is
  missing" and nothing more. Grouping by cause is a Phase 2 concern: the
  envelope could say it (§3), and until it does, `status` stays a bare signal.
- **A container cannot buy this coverage at any price.** `auditd`'s kernel half
  needs the initial user and pid namespaces plus `CAP_AUDIT_CONTROL`, and every
  golden case runs in a fresh pid namespace: the suite can exercise the
  refusal — and does, on every case, which is why the refusal is a closed
  outcome rather than an error string — but never the answer. The other
  host-readers are host-shaped (a different CPU, a different uptime); this one
  is a category. §6.24 priced it in advance: the decoder is unit-tested
  against the structure it reads, the round-trip is the ledger row above, and
  the first root host either turns it into a `yes` or finds the bug the
  fixtures could not. It did both, on the same audit: the reference host's
  2026-12-06 run turned the kernel row into a `yes` — and published
  `keys: null` on a policy with no `-k`, the second array initialization that
  depended on which early path a host took (#50). "Either" was the wrong word
  in this bullet when it was written; a live run is worth both.

**`etcd` (§6.26)** — a control plane, and no packaged configuration to read.

| Behaviour | Fixtures | Live |
|---|---|---|
| the Kubernetes static pod detected and published `not_parsed`, forcing `partial` | yes | **yes**: `/etc/kubernetes/manifests/etcd.yaml`; the row is what produced the `role: unknown` fix — a declaration nobody read no longer claims a member |
| the ladder consulted and published `absent` | yes | **yes**: the four paths, none present on a kubeadm node — "this distribution ships no configuration file" observed, not assumed |
| a member's data directory named as `evidence` and never entered | yes | **yes**: `/var/lib/etcd` present; the backend and the WAL stay unread |
| a packaged `EnvironmentFile` or a `--config-file` YAML parsed | yes | **no**: this host has neither, and Debian's `etcd-server` ships none |
| an installed member whose declaration is argv (`ok` plus a note) | yes | **no** |
| a `proxy=` declaration read, and `role` following it | yes | **no** |

What the run also settled is where the rest of the answer lives, and it is not
here: the process (`pid 702`, `exe /usr/local/bin/etcd`, the pod's cgroup), the
two client sockets and the peer socket are §6.17's and §6.9's, and the version is
inside the image, so §6.18's cgroup tier names the pod and §6.10 has no package to
join. The manifest therefore buys the probe nothing it does not already hold,
which is the argument for `cluster` owning it (§12) and against this section
growing a parser.

**`kernelmodules` (§6.8)** — one host, and the tree the section's third case was
written for. `/proc/modules` is absent on it — checked twice, once by the probe
and once over `ssh`: `ls` says no such file — while `/sys/module` answers with
72 modules and their parameters.

| Behaviour | Fixtures | Live |
|---|---|---|
| the loader view absent, sysfs answering → `partial`, `built_in` and both counts `null`, parameters still published | yes | **yes**: 72 rows, `built_in: null` on every one, 66 of them with readable parameters |
| a write-only parameter is unreadable for root too | yes | **yes**: `/sys/module/cifs/parameters/drop_dir_cache` is `--w-------` and `cat` returns EACCES as root, so the status code is `permission_denied` |
| both sources absent → `skipped` | yes | **no**: sysfs answers here, which is why this host is the middle tree and not the skip |
| the split rebuilt from `coresize`/`sections` | **no**, refused | — |

The ranking deserves one sentence, because a reader who stops at `status` misses
it: the parameter permission outranks the missing loader view (§6.8's ranks put
"a subsystem that is simply absent" last), so the code names the parameter, the
note names `/proc/modules`, and `loaded_count: null` is the machine-readable
half. Three statements of one audit, and none of them is wrong.

**`consul` (§6.27)** has no live row yet. The run above used a build in which it
was still a stub, and the first host to register a service will be the first row:
every behaviour in its section — the lexical merge, a `conflicts[]` winner, the
HCL subset, the token-name allowlist — is fixture-only until then, and this is
the sentence that says so rather than letting the fixtures speak for a host.

**`nomad` (§6.28)** — the packaged agent, in the amd64 guest the harness now
provisions (`scripts/golden-vm`), Nomad **2.1.1** from HashiCorp's apt repository.

| Behaviour | Fixtures | Live |
|---|---|---|
| the packaged ladder: `/etc/nomad.d` `0755 nomad:nomad`, `nomad.hcl` `0644`, `nomad.env` empty `0644`, unit `-config /etc/nomad.d` + `EnvironmentFile=-…` | yes | **yes**: the four are as §6.28 assumes, and the empty `nomad.env` publishes `outcome: read` with no names |
| the packaged file declares **both** modes | yes | **yes**: `role: both`, `server.bootstrap_expect: 1`, `data_dir: /opt/nomad/data` |
| a later file discarding an empty value, and `ignored[]` saying so | yes | **yes**: `zz-server-off.hcl` sets `server { enabled = false }`, the daemon **stays a server** (`nomad server members` lists it alive), and the row is `reason: empty` |
| a later non-empty scalar winning | yes | **yes**: `datacenter = "dc2"` in a file sorting before `nomad.hcl` is the DC the node registered under |
| the data directory the daemon actually creates | partly | **yes**: `server/{raft/raft.db,serf,keystore,node-id}`, `client/state.db`, `alloc` at `0711 root` — and the keystore row was **wrong** before this run, so the section changed |
| a `0600` configuration carrying the gossip key, audited unprivileged | yes | **yes**: `partial`/`permission_denied` with the path in `sources[]`, the other files still published, and the key absent from the audit (searched) |
| `-dev` with no configuration | yes | **yes**: `ok`, `outcome: absent`, `role: unknown`, the argv note, `evidence[]` naming the binary and the two data directories |
| an Enterprise `audit` block | no | **no**: it needs a licence. The sink's `delivery_guarantee` remains fixture-only |
| a multi-server cluster's `raft.db` growth | no | **no**: one node, one bootstrap |

What the run cost, and what it bought: one guest (provisioned once, the disk kept
outside the worktree), and two field shapes corrected — a `<data_dir>/keystore`
that never exists, and an `alloc.present: false` that read as "no allocations"
when the listing was what we lost. Both are in the branch that added this row.
The committed fixture `testdata/roots/nomad/package/` reproduces the packaged
layout, including the trap file, so the shape stays pinned without a VM.

**`vault` (§6.29)** — Vault **2.2.2** in the official `hashicorp/vault` container,
in the amd64 guest (`scripts/golden-vm`: x86_64, kernel 6.8.0-147, Docker 29.1.3),
audited live and through `--root`, as the image's own user (`vault`, uid 100) and as
root.

| Behaviour | Fixtures | Live |
|---|---|---|
| the image's ladder: `/vault/config/local.json`, written by the entrypoint from `VAULT_LOCAL_CONFIG` | yes | **yes**: classified `server`, `format: json`, read through the `/vault/config` directory entry |
| the JSON form of a labelled block (`{"storage": {"raft": …}}`) | yes | **yes**: `storage.type: raft`, `listener.type: tcp` — the label is the nesting level, and the collector normalises it to the HCL spelling |
| the store an initialized raft node creates | partly | **yes**: `<path>/vault.db` (16 801 792 B), `raft/raft.db`, `raft/snapshots/`, `node-id` (36 B, `0600`) → `node_id_effective` is the GUID the daemon wrote. `raft/snapshots/` exists **immediately after `operator init`**, so its presence is not evidence that a snapshot was taken: seen, and deliberately not published |
| "the full answer needs root" | — | **no**: no distribution package was involved. The image's modes are `0644` on the config, `0755` on the store, `0700` on `raft/`, `0600` on `node-id`/`vault.db`, all owned by `vault` — the unprivileged run **as that user** answers `ok`, and the sentence became "a uid that can read" |
| a capture answers as the live run does | yes | **yes, if it carries the volume — and is read by the same uid**: `/vault/file` and `/vault/logs` are VOLUMEs, so `docker export` dropped the store (`data_dir.present: true`, every size `null`, `node_id_present: false`), while `docker cp` + `--root` as root answered **byte-identically** to the live root run. The uid is part of it: `docker cp` re-owns the files to `root` and Vault's store is `0600`, so the same tree read as uid 100 answers `ok` with every size `null` — the refusal a foreign uid gets on the live host, reproduced, not a truncated copy |
| the agent half next to the server's file | yes | **yes, on a declaration written by hand**: the image ships no agent configuration, so `/etc/vault/agent-config.hcl` (the documented example path) was written on the host. It published `method "approle"`'s `config_keys` names only, the sink's `path`/`mode`/`wrap_ttl`, `exec` as a program and an argument count, `retry { num_retries = 5 }` as `retry_num_retries: 5`, and a `string://` `secret_id` as `source: literal` with **no byte in the audit** (searched). Two ladder entries contributing produced the note that says so |
| a sealed/active server, audit devices, the mount table | no | **no**, by design: they are the API's (§1.2), and the run confirms there is nothing file-shaped to miss |

What the run cost, and what it bought: one container, an `operator init`, and four
audits in the guest the harness already provisions. It bought one corrected claim
(a *capture that carries the volume*, not an image and not a capture re-owned to
another uid, is what answers as the host does) and one honest rewording (a uid that
can read, not root). The fixtures stay in code
(`internal/collect/vault/vault_test.go`): every case needs a `Stat` tree and a
config body, not a large layout.

## 12. Candidate collectors (future — explicitly out of scope v1)

From this spec's discussion:

- memory/swap (`/proc/meminfo`, `/proc/swaps`)
- filesystems: usage + inodes via `statfs` syscall (no `du` exec), mount
  options audit (`noexec`,`nosuid`,`nodev`), `/proc/mounts`
- pending reboot: `/var/run/reboot-required(.pkgs)`, `/etc/needs-restarting`,
  running kernel vs newest `/boot` kernel
- ~~users: shells (`/etc/passwd`), locked accounts, sudo group membership~~
  **promoted to §6.20** (`accounts`: `/etc/passwd` for shells and `locked`,
  the whole `/etc/group` for `docker`/`sudo`/`wheel` membership — the
  membership is the same fact read from the file where it lives). Nothing of
  this line is left outside that section.
- ~~sshd configuration (`/etc/ssh/sshd_config`, root for full `Include` scan):
  `PermitRootLogin`, `PasswordAuthentication`~~ **promoted to §6.25** (`ssh`: the
  file tier — `Include` expanded in place, first-obtained resolution, `Match`
  shadowing, host-key permissions, and dropbear detection). Two things the
  candidate line had wrong are worth keeping visible: `Include` needs no root,
  and `PermitRootLogin`/`PasswordAuthentication` are two rows of a table rather
  than the question. What §6.25 leaves open is named in *SSH tiers deferred from
  §6.25*.
- TLS certificate expiry: scan PEM/DER under `/etc/ssl`, `/etc/letsencrypt`,
  web server configs with `crypto/x509`
- time sync: chrony/ntpd/timesyncd units + drift evidence
- cron: `/etc/cron*`, `/var/spool/cron` (root) — the `@reboot` subset is
  already published by `supervisors` (§6.19); what remains here is the
  schedule itself, which is a different question and a bigger parser
- unix sockets (`/proc/net/unix`)
- pending package updates (needs exec `apt`/`dnf` — availability unknown,
  exec-optional by design)
- ~~processes snapshot~~ **promoted to §6.17** (`/proc` reads, no gopsutil:
  a dependency for four fields is not a trade worth making)
- out-of-distro root services (from `TODO.md`): units/binaries outside `/usr`,
  `/opt` services. Half-answered now — the *binary* half is §6.21
  (`provenance`: file lists say whether a package installed it), and a unit's
  own binary is visible through §6.1's `main_pid` + §6.17's `exe`. What stays
  open is "a root-owned binary nothing supervises", which needs the process
  table *and* a judgment; the unit half (`ExecStart` of §6.1's fragments) is
  still unparsed
- osquery integration, sift-based search, external recon (TLS, favicon —
  `TODO.md` §Outside): backlog, not probe material
- machine platform corroboration: cloud-init's own record
  (`/run/cloud-init/instance-data.json`, `cloud_name`/`ds`) names the
  provisioning source with no network — candidate evidence for §6.13's
  `platform`
- hoster identification: origin ASN of the public address (DNS/whois) —
  network-bound by nature, so it belongs to the local phase under the same
  argument as the EOL base below; the probe gains no outbound connection for
  it (§8)
- `cluster` dataplane (why it is not `vpn`, §6.15): `/etc/cni/net.d/*.conflist`,
  `/var/lib/calico`, `/run/flannel`, `/var/lib/kubelet/kubeconfig`, BPF maps
  under `/sys/fs/bpf`, the kubelet unit — "is this a cluster node, and what
  carries its pod traffic" is a different question from "who can reach this
  host", and the two must not share a risk rule
- **Nomad's job inventory** (why §6.28 has no `jobs[]`): a job enters through the
  CLI or the API and lives in the replicated log, so there is no file to read —
  §1.2 refuses the API that would list it and §6.22 refused the raft store by
  name, and §6.28 publishes the agent's declaration only. What remains is "what
  does this node actually run", and it is a *cluster* fact, not a host one: the
  local agent's own `/v1/jobs` answers it, at the price of the probe's first
  outbound request on a machine it is supposed to be reading — the same trade the
  tailnet exec tier (§6.15) and hoster identification are waiting on.
  The client's allocation directory (§6.28's `data_dir.alloc`) is the file-side
  shadow of that answer, and it is a count on purpose.
- policy routing rules (`ip rule show`) and the non-main tables that §6.16's
  `tables_visible` names without reading: a rule set is its own fact
  (`fwmark`, priorities, `from`/`to` selectors), the exec output is
  version-dependent, and its tables are named in
  `/etc/iproute2/rt_tables` — §6.16 publishes the tables it could see rather
  than grow half a policy engine
- interfaces of other network namespaces (`/var/run/netns`, `RTM_GETNSID`):
  invisible from the probe's own namespace by construction; the question
  belongs with the container/cluster surface, not with the host's addressing
- VPN exec tiers, deliberately not in the first cut (§6.15): `wg show all dump`
  (needs root and the `wg` binary; peer handshake is volatile and the
  configuration already implies the peer set), `ip xfrm state` (the only way to
  see IPsec SAs, and its text output is version-dependent), `tailscale status
  --json` (the only way to name a tailnet and its peers; needs the daemon
  socket, root or operator mode). Each is a documented resumption, never a gap
  to fill with a guess

### The service graph: what is deliberately still missing

Each of these closes a hole §6.17–§6.19 leaves open, and each is a decision
rather than a parser — which is why it is written here and not implemented in
passing:

- **runtime state inside a container.** `containers[].interior.declared[]`
  (§6.18) says what a container's init would start; whether it *is* running is
  a manager's verdict, not a file. The promising path is `--root
  /proc/<pid>/root`: that root's `/proc` is a live procfs, so `openrc`'s
  `rc-status` fallback and every `/run` state file would answer as they do on
  a host. It needs one engine decision — `--root` currently forces
  `RuntimeOnly` collectors to `skipped` — and one safety check, that the path
  is a namespace root and not an arbitrary directory. The other path,
  `docker exec`, is refused: the binary has to get in, and that is a write.
- **containerd / CRI introspection.** Names, images and labels live behind
  gRPC. Doing it without an exec means `golang.org/x/net/http2` plus a
  protobuf codec — two dependencies for one runtime family, against an
  allowlist of two entries (`DEPENDENCIES.md`). The cheap subset worth
  considering first is the on-disk half: `/var/lib/containerd/…` metadata is
  a bolt database, which is a parser, not an API. Until then, §6.18's cgroup
  tier publishes the containers and says it cannot name them.
- **tmux sessions.** `tmux ls` is an exec against a socket owned by another
  uid, and its output is fine but its availability is not: the operator's tmux
  may be a different build from the target's, or absent while the server runs
  a static binary. A read-only protocol client is out of proportion for a
  session list. `sessions: null` stays (§6.19), and the process table still
  says a tmux server exists, as which uid, and since when.
- **LXC and `systemd-nspawn`.** Their containers have config directories and
  no HTTP API, so they are a config-level ladder (`/var/lib/lxc/*/config`,
  `/etc/systemd/nspawn/*.nspawn`, `/run/systemd/machines/*`) with `source:
  "config"` and `state: unknown`. Cheap, and worth doing when a host shows up
  with one — not before, because a container inventory built on a guess about
  whose config format is current is worse than an empty one.
- **`ctx.Facts` for containers.** `packages` and `containers` now dial the same
  socket twice (§6.10, §6.18), for different fields. That is transport
  duplication, not truth duplication, and it was chosen because `ctx.Facts`
  carries `init` only and a second entry is an engine decision with a wide
  blast radius. If a third consumer appears, the decision is due; here it is
  recorded so the next agent does not discover it twice.

### VPN products deferred from §6.15

Each is a `vpn:` table entry in `keywords.yaml` plus, sometimes, a small
parser — not a new collector. Listed with the artefact that would detect it:

| Product | Detection artefact | Cost |
|---|---|---|
| ZeroTier | `/var/lib/zerotier-one/` (never read `identity.secret`), `zt*` interfaces | one table entry |
| Nebula | `/etc/nebula/*.yml`, `/usr/local/bin/nebula` | one table entry |
| NetBird | `/etc/netbird/`, `wt0` interface | one table entry |
| tinc | `/etc/tinc/<net>/` (`tinc.conf`, `hosts/`) | a small parser |
| SoftEther | `/usr/libexec/softether/vpnserver/`, `/etc/vpnserver/` | one table entry |
| OpenConnect client / ocserv | `/etc/ocserv/ocserv.conf`, the binaries | one table entry |
| PPTP / L2TP | `/etc/ppp/`, `/etc/xl2tpd/xl2tpd.conf` | a small parser |
| Headscale (self-hosted control plane) | `/etc/headscale/config.yaml` | **nearly free**: already visible through `login_server` in the Tailscale ladder |

Three things that look like VPNs and are not, for the same reason as the CNIs:
`sshuttle`, `socat` port forwards and `stunnel` own no peers and no membership,
and their exposure is an ordinary listening socket — which `network` (§6.9)
already reports.

### Web server declaration tiers deferred from §6.22

Each is a tier of `vhosts`, not a new collector, and each is refused in the
first cut for a stated reason rather than a missing afternoon:

| Tier | What it adds | Why not v1 |
|---|---|---|
| `caddy adapt` (exec) | the Caddyfile's *effective* JSON | the output is the whole config with secret material in it, unavailable in `--root`, and it re-parses the file rather than the loaded config; the autosave JSON already gives the loaded configuration when Caddy runs |
| haproxy admin socket (`show stat`, `show servers state`) | the running configuration — the only observation haproxy offers | `AF_UNIX`, so the write-contract allows it (the docker precedent), but the reply is a version-dependent text table, the socket is often `root:root 0600`, and §6.22's whole posture is that declarations are this collector's job |
| traefik `api@internal` | the effective dynamic configuration, whatever provider produced it | `AF_INET` only: upstream exposes the API on an entry point, never on a unix socket. Reopening it means the write-contract gate learns a loopback exception — a project decision, not a parser |
| `mod_macro` (apache) | `<Macro>`/`Use` expansions from `/etc/apache2/macro*` | a template language on top of the grammar; today the macro file and its uses are published as `unparsable` rather than expanded |
| Caddy v1 | `Caddyfile`-only installations | a second, differently shaped grammar for a product EOL since 2020 |
| `nginx -T` | include resolution as nginx itself sees it | it re-parses the files, not the master's loaded configuration, and it prints the config to stdout, secrets included: it buys an include walk we implement anyway and costs a redaction pass |
| other roots | a container's `/etc/nginx` | the same code against a different `ctx.Root`, but it needs `containers` to name the instance; `containers[].interior` is the record that already exists |

**Config-file ownership** is the join §6.22 cannot offer and therefore does not
claim. `provenance` (§6.21) answers "who installed this *executable*", over the
paths `/proc/<pid>/exe` names; nothing publishes a path→package index for
arbitrary files, so "this vhost file belongs to no package" is computable only in
the local phase, where the managers' file lists and `--collect-raw-pkgdb` are
already on the table. Shipping that index from the probe means shipping the
content of `/usr/share/doc` on every host — a size decision, not a parser, which
is why it is written here rather than folded into §6.22.

### PAM tiers deferred from §6.23

- **effective stacks.** Resolving `include`/`substack` into the queue a service
  actually runs needs type filtering, the jump semantics of the bracketed
  control, and cycle detection. It is a parser the local phase can own with
  tests, and it is the one place a probe bug would be published as a login
  policy.
- **module presence.** Whether `pam_u2f.so` exists on this host needs the module
  directory, which is a distribution build option (Debian's multiarch tree,
  RHEL's `/usr/lib64`). A candidate list of directories would be a guess with a
  fail-closed consequence.
- **the runtime of an authentication** (`logins`): `/var/run/faillock/<user>`,
  `/var/log/tallylog`, `lastlog2`, `btmp`, `wtmp`, the journal. Root-only,
  volatile, binary formats — and a different question from the declaration.
- **the remaining module grammars**: `limits.conf` (resource limits, session
  phase), `pam_env.conf`, `namespace.conf`, `sepermit.conf`, `group.conf`. Each
  is a grammar with its own semantics, not a stretch of the two §6.23 parses.

### Audit tiers deferred from §6.24

- **the resolved rule set.** A removal deletes a rule only when it matches
  "exactly", in auditctl(8)'s own words: every field name and value. A stream that
  adds the same watch twice, or clears a key with `-D -k`, therefore carries
  removals whose target is a comparison we would have to reimplement — and getting
  it wrong guesses in the direction of an audit that is not there. `stream[]` is
  published as it is; the local phase resolves it with tests.
- **the decoded loaded rules.** `AUDIT_LIST_RULES` returns `struct audit_rule_data`
  — syscall masks, field and value arrays, and a buffer of strings — and turning a
  mask back into `-S openat` needs the per-architecture syscall tables the kernel
  was built with. That is a data asset, not a parser, and a wrong table publishes
  a rule the host does not have. The count is published; the content is not.
- **the dispatcher.** `plugins.d/*.conf` and `audispd`: a plugin that is
  `active = yes` and whose binary is missing forwards nothing, silently. A small
  grammar and a second process contract, which is why it is a section of its own
  rather than a corner of this one.
- **remote aggregation.** `tcp_listen_port`, `transport` (`TCP`/`TLS`/`KRB5`),
  `tls_*`, `krb5_*`, `distribute_network`: a receiver is a network service, and
  `network` (§6.9) and `vpn` (§6.15) own the transport facts. Reading a TLS
  pre-shared-key path here would add a secret-bearing surface to a collector that
  needs none.
- **the audit partition's free space.** `space_left`, `admin_space_left` and
  `disk_full_action` are thresholds against a measurement: a `statvfs` of the
  `log_file` filesystem is live, cheap, and different between two runs of the same
  host — a sampled fact (§6.5's shape), not a declaration.
- **the audit log itself.** `ausearch`/`aureport` content, `lost` over time, the
  journal: the record of what happened, which is a log, not a policy.

### SSH tiers deferred from §6.25

- **`sshd -T` and `sshd -t`.** The effective configuration *including this
  binary's defaults*, and the daemon's own verdict on its file, are the two facts
  a file read cannot produce — and the only way to know that a configuration which
  parses is one `sshd` would accept. A documented resumption, not a gap to fill
  with a guess: the answer depends on the host's OpenSSH version, the helper is
  root-sensitive, and the file tier answers without it.
- **defaults, by version.** The value of a keyword the host never set is a
  property of the release, not of the host. It belongs to the local phase with the
  packaged version, next to the EOL base; a table in the probe would be wrong on
  every host older than the probe.
- **evaluating `Match`.** Resolving `User`/`Group`/`Address`/`LocalPort` against
  the account list and the client addresses is a per-connection queue, not a
  parse. It is the one place a probe bug would be published as an access policy.
- **`AuthorizedKeysCommand` and `AuthorizedPrincipalsCommand`.** What a command
  *returns* is a runtime answer; what the file declares is published, and that is
  the boundary. A dangling `AuthorizedKeysCommandUser` is a configuration `sshd`
  refuses to start with, and reading it needs the same binary §6.25 does not run.
- **the client side.** `/etc/ssh/ssh_config` and `~/.ssh/config` are how this host
  *connects out*: a different question with a different risk rule, and not a fact
  about this host's SSH server.

### Vault tiers deferred from §6.29

Each is a question about a *running* Vault, and each needs something §6.29
refuses on principle. They are recorded with their access path so the next agent
does not rediscover the boundary:

- **audit devices (`vault audit list`).** The single most important fact about a
  secrets server, and the one no file can carry: enabling a device is a write to
  the store. The probe's answer is a note, and the local phase's answer needs an
  operator-provided token. Never inferred from `allow_audit_log_prefixing`.
- **seal state, leader, raft index, quota headroom** (`/v1/sys/seal-status`,
  `/v1/sys/leader`, `/v1/sys/quotas`). An authenticated `AF_INET` call: §1.2 and
  §8 close it for the probe, and the local phase already holds the token story
  (that is what it is for). Publishing "sealed" from a socket would also make the
  probe's result depend on a moment, which §1.6 forbids.
- **the mounted secrets engines and auth methods** (`/v1/sys/mounts`,
  `/v1/sys/auth`). The catalogue the cluster holds, not the declaration this host
  makes — the same split §6.27 draws for Consul services.
- **policies and token TTLs.** Same transport, plus a redaction problem: a policy
  document is not secret, but a token's metadata is, and the two arrive in the
  same shape.
- **certificate expiry of the listener's PEM.** `crypto/x509` on `tls_cert_file`
  would answer it and is a §12 candidate of its own (TLS certificate expiry, all
  servers at once); doing it here would put the same parser in twelve collectors.
- **`vault-hsm`/PKCS#11 token labels**, and the mechanism behind a `seal "pkcs11"`
  that is really a remote HSM: the label is a file fact (published), the HSM's
  own state is not reachable without its vendor tooling.
- **Vault Agent's rendered outputs.** `destination` and `perms` are published;
  whether the file on disk still matches the template, and whether it is stale,
  needs a mtime and a diff — the §6.26 timestamp argument, and a normalisation
  rule the golden harness does not have.

### `initrd` (v2) — design kept, deferred

Out of v1 by decision: it was the worst complexity/benefit ratio in the spec (a
hand-rolled cpio reader plus a compression zoo for one signal), and removing
syft removed the modules that made it nearly free. The design is preserved here
so it is a resumption, not a restart.

- Locate: resolve `/boot/initrd.img` symlinks; match `uname -r` against
  `initrd.img-<ver>` / `initramfs-<ver>.img`; record the audited file, size and
  mtime. Unified Kernel Images (Fedora/Ubuntu new installs) embed the cpio in an
  EFI PE binary and would need a different entry point — a v2 problem, and a
  reason to keep the "which file did you audit" field honest.
- Split the uncompressed early-cpio member (microcode, ASCII `070701`) from the
  compressed payload with ~40 lines of magic sniffing, then decompress with
  gzip (stdlib) / zstd (`klauspost/compress`) / xz (`ulikunitz/xz`) — three
  small pure-Go modules, which is exactly why this left v1: they are now *paid
  for* rather than inherited.
- Parse cpio `newc`/`odc` in **streaming** mode: keep entry paths (20 000 cap),
  discard bodies with `io.CopyN(io.Discard, …)`, wrap the decompressed stream in
  an `io.LimitReader` (2 GiB) against decompression bombs.
- Report entry paths plus `keywords.yaml` matches (`clevis`, `luks`, `crypt`,
  `dropbear`, `systemd-cryptsetup`, `crypttab`). Semantics matter: a `clevis`
  binary proves an installed *capability*, not an active LUKS binding — report
  `initrd_contains_clevis: true` as a fact and let the local phase infer, or
  carry an explicit `confidence` like §6.12.

**Cheap subset if the Clevis question becomes urgent** — a 20-line collector,
no cpio, no compression: `/etc/crypttab` options (`_netdev`, `x-initrd.attach`,
`keyscript=`), the `luks-<uuid>` key files, presence of
`/etc/initramfs-tools/`, `/etc/dracut.conf.d/`, `/etc/mkinitcpio.conf`, and
`/etc/clevis/`. That answers "is this machine doing NBDE?" nearly as well as
reading the image, and it is all config-level, so it works in `--root` mode.

### Lightweight analyses that could replace what syft gave us

With the SBOM moved to Phase 2, here is the honest inventory of what a *local*
tool can reconstruct from the probe's data, and what it cannot. Each of these is
a candidate collector for the probe only if it is a cheap file read.

| Target | Cost in the probe | Value |
|---|---|---|
| Go binaries outside the distro (`/opt`, `/usr/local`, `/srv`) | `debug/buildinfo.Read` through `ctx.Root` — stdlib, one read per binary, no exec | **shipped** (§6.21, `paths[].go`): main module, toolchain, VCS stamp and linked modules for every host binary the surface names — the "out-of-distro root service" case of `TODO.md:137` |
| snap | `/snap/*/current/meta/snap.yaml` | medium: a parallel package universe, currently invisible |
| flatpak | `/var/lib/flatpak/app/*/*/*/metadata` | low on servers, medium on workstations |
| Nix store | names under `/nix/store` encode name-version | medium on Nix hosts only |
| Python `dist-info` dirs | bounded listing | medium, but mostly already covered by dpkg/rpm on non-venv installs |
| `.deb`/`.rpm` cache | file names only, versions unparsed | low |
| file-level SBOM (digest of every file) | full-disk read | **rejected**: incompatible with §1.4, and syft's `file` cataloger was already disabled |

Language ecosystems (`node_modules`, virtualenvs, gems, JARs) stay out of scope:
enumerating them properly is a different product, and it is where syft's 150
dependencies actually came from.

### The local phase (Phase 2) owns the standard and the matching

syft and Grype do not disappear — they move to the operator's machine, where
their weight is free: `packages` facts → CycloneDX/SPDX document → `grype
sbom:…`. This is the `TODO.md:86-95` workflow, automated. Two consequences for
the probe contract: the normalized record must carry enough to build a PURL
(name, version, arch, source, manager, and the distro `ID`/`VERSION_ID` from
§6.3), and nothing in the probe output may be shaped *for* a specific consumer.

### Distro lifecycle (EOL) knowledge base — separate tool, out of scope here

The probe stays dumb on purpose: a decision made at build time would be stale
within months. A **local** tool (never run on the audited server) builds and
refreshes the base, keyed on `(id, version_id)` with an `ID_LIKE` fallback
(`rocky` → `rhel`, `linuxmint` → `ubuntu`), snapshotted from a maintained
dataset (e.g. `endoflife.date`, pinned with a refresh script). Its two hard
requirements on the probe contract:

1. the fields of §6.3 are always present when `/etc/os-release` exists (no
   "best effort" parsing), because a missing `VERSION_ID` silently reads as
   "not EOL";
2. the audit carries a collection timestamp, so EOL is evaluated at audit time
   rather than at analysis time — an audit from eight months ago must not be
   re-judged against today's base.

Rolling distros (Arch) and container base images need a different rule than a
version table; that logic lives in the tool, not in the probe.

## 13. Decided, and still open

### Decided (2026-11-25)

- **syft is out of v1.** The probe emits a normalized *package inventory*
  (`packages`, §6.10); SPDX/CycloneDX documents are built by the local phase
  (§12), where syft and Grype can run at full weight. Rationale: 150 modules,
  50–150 MB of binary and MPL-2.0 obligations to read five text files and one
  database. The rpmdb is read with `anchore/go-rpmdb` (MIT, pure Go, sqlite3 +
  NDB + BDB); everything else is a hand-written text parser.
- **Read-only contract is strict again** (§1.2): syft's rpmdb scratch copy was
  the only reason to allow `/tmp`, and it is gone. Zero writes, asserted by
  strace.
- **Targets**: `linux/amd64` + `linux/arm64` shipped and tested; `linux/386`
  dropped; `linux/riscv64` cited as a **candidate** target (commercial RISC-V
  servers exist — Scaleway EM-RV1) but not built in v1 (§9).
- **Memory**: 200 MB ceiling kept as insurance (`debug.SetMemoryLimit`,
  `audit.peak_rss_bytes` published); the expected peak with no syft is in the
  tens of MB.
- **`--root` is v1** (§4): offline, config-level audit of a mounted image or a
  container `MergedDir`, with runtime collectors reported `skipped`.
- **EOL / lifecycle knowledge lives outside the probe** (§12): a separate
  local tool builds and maintains the base. The probe's only obligation is to
  always emit `ID`, `ID_LIKE`, `VERSION_ID`, `VERSION_CODENAME`, `PRETTY_NAME`
  plus the collection timestamp, so EOL is evaluated **at the audit date**, not
  at analysis date.
- **`keywords.yaml` stays YAML** (one dependency, comments allowed) and is
  hashed into the envelope as `probe.config_sha256` (§2, §3).
- **`--collect-raw-pkgdb` ships in v1**, off by default: base64 of the raw text
  DBs (dpkg, apk, pacman, gentoo) as fidelity insurance against our own parsers.
  **rpm is excluded** — 10–80 MB for a format where `go-rpmdb` is the reference
  parser anyway (§6.10).
- **`initrd` is out of v1.** It was the worst complexity/benefit ratio in the
  spec (hand-rolled cpio + a compression zoo for one Clevis signal), and
  dropping syft removed the only justification for the modules it needed. Its
  design is kept in §12 so the work is not thrown away.
- **The project is MIT.** The dependency closure is MIT / BSD-3 only, so MIT
  adds no obligation we are not already carrying, and it stays one paragraph
  that a server owner can read in a minute — the same argument as the
  two-entry allowlist. Apache-2.0's explicit patent grant was the alternative;
  it costs a longer file to read and buys nothing the closure requires.

Decided while implementing the skeleton, because they define the envelope that
Phase 2 is built on (the four former open questions 5–8):

- **`error` is structured**: `{code, message, detail}` with a closed code list.
  Free text is not something the local phase can branch on, and §7 already
  promised a machine-readable reason.
- **`notes[]` per collector**, because "field `null` + note" (§6.5, §6.6) had
  nowhere to put the note. Notes are human context and carry no code.
- **Envelope identity**: `audit.id` (random per run), `machine_id`, `boot_id`,
  and `requested[]` / `implicit[]` / `excluded[]` so a collector absent from
  `results` is never confused with one never asked for. `init` is a
  prerequisite and therefore always lands in `implicit` under `--only`.
- **`privileges.cap_eff`** plus decoded names: in a container `uid == 0` is not
  the answer, and the `network` collector's foreign-PID mapping depends on
  `CAP_SYS_PTRACE`, not on being root.

### Decided (2026-11-25, second pass)

- **The binary is `perquisition`.** Confirmed; it is the module name, the
  `--list-collectors` header and the `results` envelope's `probe.name`.
- **The default sample window is one minute.** The window is what buys
  `load`'s per-window percentages, and one second was too short to mean
  anything on a legacy host. Cost: a default audit now takes at least a
  minute, and `--sample 0` is the documented fast path (since-boot figures
  only). Consequence the engine had to absorb: an exclusive sampler's window
  is added to its per-collector deadline, otherwise the 15 s budget would
  report `load` as timed out on every default run.

### Decided (2026-11-27)

- **Collector `machine` is added to the spec (§6.13) and implemented.** It
  answers bare-metal vs VM, the hypervisor and the platform stamp, on a
  machine whose state is unknown ahead of time. The status line at the top of
  this file is the source of truth about what ships.
- **No CPUID assembly stub in the first cut.** The brand leaf `0x40000000` is
  documented as a candidate in §6.13; the first implementation runs on DMI +
  `/proc/cpuinfo` + sysfs, with `systemd-detect-virt` as the exec fallback and
  a pure-Go verdict synthesized from whatever the file tiers gathered as the
  last resort. The gap this leaves (`kvm` vs plain `qemu` when that binary is
  absent) is published as `hypervisor: unknown` + note.
- **No silent gaps in this collector.** Every consulted source publishes an
  outcome in `sources[]` (`read|absent|denied|unparsable|not_attempted|failed`);
  a value that could not be retrieved is `null` plus its reason, never an
  omitted field (§1.3).
- **Hoster/ASN identification is out of scope** (§12): it needs DNS/whois, the
  probe opens no outbound connection (§8), and the answer belongs to the local
  phase anyway.

### Decided (2026-11-29)

All of the following answers one question the spec did not have a section for:
the supervised service graph, and the one fact that makes it a graph. §3.1 is
the contract; these are the trade-offs behind it.

- **The tree is the local phase's, the edges are ours.** A probe that published
  a parent field would publish a judgment, and it would have to arbitrate
  between systemd's cgroup, the daemon's labels and a pidfile. It publishes
  `cgroup`, `control_group`, `pid`, `ns_pids` and declarations; §3.1 lists them
  once so the four collectors involved cannot each invent a shape.
- **`cgroup` beats the systemd dependency graph.** `After=`/`Requires=`/`PartOf=`
  is a larger, older, frequently wrong statement about intent, and it does not
  say where a process is. `ControlGroup` plus `/proc/<pid>/cgroup` says where a
  process *is*, which is the question. The dependency graph stays unread.
- **PIDs are published; `AGENTS.md` rule 5 is amended.** A process table without
  identifiers cannot be joined, and a PID paired with `start_ticks` and
  `audit.boot_id` is a stable identity rather than a per-run value. The
  golden-test harness renumbers, in one place. The rule's *intent* — no value
  that changes between two runs of the same input — is preserved and is now
  stated with its exception instead of contradicted in silence.
- **`argv0` by default, full argv behind `--collect-argv`.** A command line is
  where a legacy server keeps its passwords, and no allowlist can be written for
  arbitrary argv. The inventory needs the edge, not the flags; the operator who
  needs the flags takes that risk explicitly, the way `--collect-raw-pkgdb`
  already asks.
- **`containers` is a collector, `packages` loses the inventory.** The
  enumeration was published under a status that was never about containers,
  was Docker-only (a `containerd` host read as "no containers", silently), and
  would have diverged from a second list the moment a second runtime arrived.
  `packages[].container` keeps the attribution, `containers[]` gains the dozen
  fields the daemon was already sending. `schema_version` does not
  move — the envelope's structure is unchanged and `data` is outside the schema
  — and the break is carried by `probe.version` `0.4.0` plus
  `DATA-CHANGELOG.md`, which is what consumers actually gate on.
- **containerd is read through the kernel, not through gRPC.** One dependency
  family (`golang.org/x/net/http2` + protobuf) or one exec (`ctr`, `crictl`)
  for names and labels is not a trade this project makes; the cgroup tier
  publishes the containers anonymously and says so. §12 records what would
  reopen it.
- **Declarations here, observations there.** `supervisors` publishes what a
  manager says it will run and the markers proving it exists; §6.17 publishes
  the processes. `observed: up` therefore means "a marker exists", never "its
  programs work", because the second claim needs the join and the join is not
  the probe's.
- **The container interior is config-level in v1.** `/proc/<pid>/root` is a
  readable root, and the same `internal/svc/` detection answers `init_system`
  and `declared[]` for it. Running state is refused, and the two ways to get it
  are named in §12 rather than approximated.
- **Extraction before the third caller.** `openrc`, `systemd` and `supervisors`
  share one implementation of "what does this root declare", in
  `internal/svc/`, landed in its own commit with the existing fixtures proving
  it changed nothing. A second copy of that parser is the private-fork failure
  mode this project is structured to prevent, one directory down.
- **`vhosts` is one collector with five parsers** (§6.22). Five `results` keys
  for "which virtual hosts does this host serve" would give five statuses and
  five spellings of `listen`, `names` and `backends`; the local phase would
  reconcile them before it could compare anything. The engines live in five
  packages behind one model, and the model is written before the parsers so the
  five branches cannot invent five shapes.
- **`vhosts` carries no `exec`, so `--root` answers.** `nginx -T`,
  `apachectl -S` and `caddy adapt` all re-parse files rather than report the
  loaded configuration, and the first two print the config — secrets included —
  to stdout. Refusing them keeps the collector complete on a mounted image and
  keeps the redaction rule in one place. §12 carries the condition that would
  reopen the tier.
- **A declaration is not a serving state, and a remote provider is not an empty
  list.** `vhosts` publishes what the files say; the socket, the pid and the
  cgroup stay with `network`, `processes` and `systemd`, and Phase 2 joins them.
  A traefik host whose virtual hosts live in etcd or Consul reports `partial`
  with the provider named, never `ok` with an empty array — the absence-of-
  evidence rule of §6.18 applied to a configuration source.

### Decided (2026-11-30)

- **`triggers[]` leaves §11's socket cell; it does not leave §6.1.** Building
  the systemd gate found that no code publishes the array §6.1's inventory
  half promises (it greps for `"triggers"` and finds nothing), which meant one
  half of the test bullet checked a field nobody owes at runtime. The bullet
  was amended to assert what the payload carries — `disabled` + `active` +
  `main_pid: null`, and `control_group` as a slice — and §6.1's promise stands,
  paid the same day: `collect/systemd` publishes `triggers[]`, and the gate
  asserts the socket's row, its decoded listeners, and that a timer carries
  none. A test that cannot fail for a missing field does not test it, and
  saying so out loud is cheaper than a check that quietly skips.
- **`--pretty` is not the default on a TTY, in v1.** The binary's job is one
  JSON document on STDOUT, handed to a local phase that parses it; a default
  that changed the bytes depending on where they landed is the opposite of what
  §3 asks of an audit. `--pretty` stays opt-in, and an operator who wants it
  types it. Revisit only if a real workflow needs it — the audit is not a
  terminal UI, it is an input.

### Still open

Nothing. The last item — `--pretty` on a TTY — was decided on 2026-11-30 (see
"Decided (2026-11-30)" above).

### Collector findings — arbitrated

Raised in review and settled; the list stays as the record, each entry saying
what closed it. Each was a correctness gap in a v1 collector, not a feature.

1. ~~**`systemd` misses the most common real failure.**~~ **Resolved in the
   collector**: `SubState` and `NRestarts` are read, and `auto-restart` is a
   violation. The implementation gates on `SubState` alone and publishes
   `NRestarts`: the manager saying "I am restarting a failed unit" is the
   fact, and `NRestarts > 0` adds nothing to it.
2. ~~**`systemd` false positives on timer/socket activation.**~~ **Resolved in
   the collector**: one extra listing round covers `.timer`/`.socket`/`.path`,
   and a failed listing leaves the affected units *unjudged* rather than
   healthy.
3. ~~**`journalctl` without `-b` mixes boots.**~~ **Resolved in the
   collector**: `-b` is on the cause command. `--since` is not needed; `-b` is
   the same fact, expressed by systemd itself.
4. ~~**Exec exit codes.**~~ **Resolved in the skeleton**: `execx.Opts.AllowExit`
   is a per-call allowlist, so `systemctl is-active` returning 3 is an answer,
   not a failure.
5. ~~**`exec.LookPath` cannot take a PATH argument.**~~ **Resolved in the
   skeleton**: `execx.LookPathIn(dirs, name)` resolves against the explicit,
   configured PATH and never reads `os.Getenv("PATH")`.
6. ~~**`sudo` misses alias indirection.**~~ **Resolved in the collector**, by
   the second option: `User_Alias` and `Cmnd_Alias` are expanded against the
   definitions it can read, and anything it cannot certify — an undefined or
   cyclic alias, or one that expands to something other than `ALL` — lands in
   `unresolved_aliases[]` and makes the result `partial`, so the blind spot is
   published instead of hidden. The remaining gap is a *literal* command:
   `NOPASSWD: /bin/bash` is now in `nopasswd_commands[]`, and root-equivalence
   is a local judgment.
7. ~~**`load` measures the probe itself.**~~ **Resolved in the skeleton**:
   `Meta.Exclusive` gives the collector a wave of its own before the fan-out,
   so the window measures the host and not the audit. The scheduling mechanism
   is generic; `load` is currently its only user.
8. ~~**A failed oneshot is not a should-run violation.**~~ **Resolved by
   decision, in the documentation.** The exception stays as written —
   `ActiveState ∈ {inactive, failed}` — and §6.1 now says where the difference
   is read: `failed[]` carries the cause, `should_run_violations` carries the
   rule. Narrowing the exception to `inactive` would have moved a oneshot the
   operator has to look at into the second array *and* left the first one
   claiming something it had not checked; a reader who wants "ran and failed"
   has one place to look, and it is the array that names the cause.
9. ~~**Container detection is a 2016 heuristic.**~~ **Resolved as far as a
   non-pod host can settle it.** Two audits of the same machine — a KVM guest
   with an overlay rootfs, six Docker containers and cgroup v2 — answered
   `is_container: false` while `mount:overlay` was recorded as a signal: the
   false positive the heuristic was feared for does not happen, and the local
   phase may trust the *negative* verdict on a host of that shape.

   A pod is the case that remains unmeasured, and it is the one that would
   have to be trusted next. Nothing inside a pod writes `/.dockerenv`,
   `/run/.containerenv` or `/run/systemd/container`, and under cgroup v2
   `/proc/1/cgroup` reads `0::/` — so the verdict would rest on
   `/proc/1/sched` (the initial-namespace PID, the heuristic that survives
   v2) and, on a cgroup v1 node, on the `kubepods` spelling. Both branches
   are pinned by tests to their documented shapes; a fixture proves the
   parser, never the orchestrator, and no pod has been audited. The interior
   of a CRI container stays invisible by design (§12, "containerd / CRI
   introspection"), so this is the last question about the verdict, not about
   the inventory.
10. ~~**`systemd`'s `main_pid` would cover the units the rule judged, not the
    units that run.**~~ **Resolved in the collector, option (a)**: the batch is
    `candidates ∪ running services`, and `active`/`reloading` are the two
    states that put a unit in it. The reasoning, kept because the alternative
    is still the obvious one:

    §6.1's inventory half says `MainPID` and `ControlGroup` arrive "in the same
    call", and that was true of the batch the should-run rule builds — enabled
    candidates plus failed units, capped at 256 names. A `static` or `disabled`
    unit that is nonetheless active was not in that batch: `dbus.service` is
    `static` and running on the reference host, so its row published `null`
    where the manager held a pid.

    (a) widen the batch to `candidates ∪ running` — 69 rows on the reference
    host, no extra exec round (the call is already made), no new property, and
    `main_pid` then means what its name says. **Chosen.**
    (b) publish only what the rule judged, and document the coverage limit —
    cheap, honest, useless for an inventory;
    (c) drop `main_pid`/`control_group` and take the edge from `processes`
    (§6.17), where a cgroup is the kernel's fact rather than the manager's
    claim — spoof-resistant, but it moves the unit→process edge into the join,
    which is what §3.1 asked each collector to do for itself.

    The cost of (a) is one thing worth writing down: on a host with more than
    256 running units the batch now truncates *inventory* rather than only
    judgement, so the note that reports the cap names both consequences.
