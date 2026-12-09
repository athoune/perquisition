# SPECS changelog

The revision history of `SPECS.md`, newest first: the `v0.N` draft versions
of the specification itself. These are not `probe.version` and not
`schema_version`; the probe’s data changes are keyed on `probe.version` and
live in `DATA-CHANGELOG.md`.

Entries written before the 2026-12-09 split refer to `SPECS.md` §11.1, which
is now `COVERAGE.md`.

Changes in v0.31: §6.30 adds `observability` — the telemetry agents a host runs
(Vector, Fluent Bit, Telegraf, the OpenTelemetry Collector, Filebeat, the Datadog
Agent, the Splunk Universal Forwarder) — with what each one reads, where the data
leaves, and which endpoints it exposes. The section states two rules the rest of
this document now points back to: *declarations, not observation* (what the file
says, plus a `Stat`; the process and the sockets stay §6.17's and §6.9's), and
*on this host the path, off this host the shape* — `outputs[].target` names a
local file or socket and nothing else, so no third party's address reaches the
payload. `internal/tomlconf` lands with it (§8's allowlist does not move:
Vector and Telegraf are TOML by default). The first live host found a real
pipeline and three defects (#97); `COVERAGE.md` carries the run.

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
