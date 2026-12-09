# Live coverage

What a server has run, and what it has not. This was `SPECS.md` §11.1; it
moved here because it is a ledger of evidence, not a contract the probe has
to satisfy, and it grows one row per finding.

The testing bullets of `SPECS.md` §11 say what the fixtures pin and what CI
is meant to exercise.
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
| 2026-12-09 12:25 | 0.13.0+30, `42fbdd6` | `ungarmax`, every collector, **as root**: 23 `ok`, 1 `partial` (`containers`), 6 `skipped` — the first run with `observability` linked. It found a live Vector pipeline (`caddy_access` glob over 20 real files and `caddy_journal` → two ClickHouse sinks, `auth: literal`, `api` on `127.0.0.1:8686`) and Fluent Bit's packaged sample (`cpu` → `stdout`, `HTTP_Server` off). Its own finding: `vector.service` is `failed` while the pipeline is declared — the join §6.30 refuses to do, and the reason the split exists. Three defects came out of it: a `Parsers_File` published without its directory, a journal unit filter carried three ways, and a listed directory published as `read` (#97) |

The audit files are not committed: §3 makes the envelope confidential and
`.gitignore` enforces it. The 11-29 rows are as those two runs recorded them; the
12-01, 12-04 and 12-06 numbers are read from the audits of those runs. The 12-01
run predates #25 and #26, and the one row where that matters says so.

The second host is `k8s-dev`: Debian 13 on `arm64`, kernel 6.18.56, a kubeadm
control plane running inside a systemd container (`/run/systemd/container` says
`docker`, and the root is an overlay, so `audit.container` is true and correct).
**`observability` (§6.30)** — one host, **as root**, and five of the seven
engines have no host at all. `datadog`, `otelcol`, `filebeat`, `splunk-uf` and
`telegraf` are pinned by fixtures and by the twelve golden images, where all
seven are `absent` — the case worth pinning, and not the one that proves a
parser. The non-root degradation is unmeasured: that host's `/etc/vector` and
`/etc/fluent-bit` are world-readable, so a `nobody` run would exercise no
refusal. A container running one of the five would give them what §6.30 asks
for, the configuration a *package* installs, which is the one thing a fixture
cannot claim.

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
