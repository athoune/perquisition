# Data changelog

The envelope's **structure** is versioned by `schema_version` and published as a
JSON Schema (`schema/envelope.schema.json`). This file versions the part the
schema deliberately does not describe: the `data` payload of each collector
(`SPECS.md` §6).

Rule: if you change the shape of a collector's `data` — add a field, rename one,
change a type, change what a `null` means — add a row here and bump `VERSION`.
Consumers gate capabilities on `probe.version`; a field they cannot trace to a
row here is a field they must treat as absent, forever.

Versions are the `probe.version` string as consumers see it (strict semver, see
`ProbeVersion` in `internal/engine/version.go`), not the git tag: `v0.1` is
published as `0.1.0`.

| probe version | collector | change |
|---|---|---|
| 0.1.0 | all v1 collectors | initial published data shapes (`SPECS.md` §6) |
| 0.1.0 | machine | new collector: `type`, `hypervisor`, `platform`, `confidence`, `sources[]`, `dmi` (`SPECS.md` §6.13) |
| 0.1.0 | packages | `containers[].distro`: each container's own os-release as `{id, version_id}`, `null` when the image carries none — read inside the container's merged root, never the host's |
| 0.2.0 | vpn | new collector: `technologies[]` per product with `installed`/`configured`, and per-instance `state`, `role`, `auth`, `listen`, plus `secrets[]` naming the material an instance carries — never its bytes (`SPECS.md` §6.15) |
| 0.3.0 | ip | new collector: interfaces, addresses, routes and `tables_visible` (`SPECS.md` §6.16) |
| 0.4.0 | processes | new collector: the process table with `cgroup`, `cgroup_v1`, `ns_pids` and `start_ticks` — the join key every other collector's `pid` was missing — plus `comm`, `exe`, `state`, `uid`/`euid` and `cmdline` published as argv0 only (`SPECS.md` §6.17) |
| 0.4.0 | accounts | new collector: `users[]` (`name`, `uid`, `gid`, `home`, `shell`, `locked` — null when `/etc/shadow` could not answer for that row), `groups[]` (`name`, `gid`, `members[]`), `sources[]` (`SPECS.md` §6.20) |
| 0.4.0 | systemd | `services[].main_pid` and `services[].control_group`: the unit's process and cgroup, read from `MainPID`/`ControlGroup` in the `systemctl show` batch — which now covers every running unit, not only the candidates the rule judges, so an active `static` unit is no longer published with a null pid (`SPECS.md` §6.1, §13 finding 10) |
| 0.4.0 | network | `sockets[].cgroup`: the owning process's cgroup, in the host's spelling (unified on v2, `name=systemd` on v1) — what attributes a listener to a unit or a container without a process table to join against (`SPECS.md` §6.9) |
| 0.4.0 | provenance | new collector: `paths[]` (owner from the managers' file lists, `location` class, symlink chain, `shadowed[]`, `state`), `repos[]` (configured sources with key paths, never key bytes) and `history[]` (install events with the command line and, on SUSE, the repository) (`SPECS.md` §6.21) |
| 0.5.0 | supervisors | new collector: `supervisors[]` per manager — `kind`, `instance`, `config_paths`, `outcome`, `declared[]`, `markers[]` (`kind` is a closed vocabulary: `pidfile`, `socket`, `rundir`, `session`), `observed` (`up`/`down`/`unknown`, never "running") and `sessions` (screen count, `null` for tmux and for a directory we could not read) — plus `sources[]` naming every config and runtime path consulted, `config` and `runtime` kept apart (`SPECS.md` §6.19) |
| 0.6.0 | vhosts | new collector: `servers[]` (engine, instance, packaging `layout`, `config_paths[]`, `outcome`, `declarations`), `virtual_hosts[]` (`names[]` with a cross-engine matcher `kind`, `listen[]` with a tri-state `default`, `tls` as `termination`/`passthrough` with `key_present` by Stat and never a key read, `backends[]` with a target kind and redacted credentials, `rules[]`, tri-state `enabled`, `origin` as path+realpath+line), `providers[]` (traefik; `[]` elsewhere) and `sources[]` (`SPECS.md` §6.22). Ships with all five grammars (nginx, apache, haproxy, caddy, traefik); `names[].kind` is one of exact, wildcard_start, wildcard_end, leading_dot, regex, mask, discard or any |
| 0.7.0 | containers | new collector: `containers[]` (id, name, runtime, source, image, `distro` read inside the container's own root, `created_at`, `state`, `health`, `exit_code` null while running, `oom_killed`, `restart_count`, `restart_policy` and `restart_max_retries`, `pid`, `cgroup` from the kernel, `ports[]`, `user{raw,uid,gid}`, `mounts[]` merged from `Mounts[]`/`Binds`/`HostConfig.Mounts` with a volume's driver options kept, `namespaces{}`, `security{}` verbatim, `labels{}` through an allowlist and `interior{source,outcome,init_system,pid1_exe,declared[],truncated}`), `runtimes[]` (detected, answered, socket, version, `containers_seen`, `daemon{security_options,ipv4_forwarding,live_restore,logging_driver,warnings[]}` verbatim) and `sources[]` (`SPECS.md` §6.18) |
| 0.7.0 | systemd | `triggers[]`: one row per `.timer`, `.socket` and `.path` — `name`, `kind`, `active_state`, `sub_state`, `unit_file_state`, `control_group` and, for a socket, `listens[]` decoded from its `Listen` property (`address` verbatim, `proto` `stream`/`dgram`/`seqpacket`, null when the spelling is not one this decoder knows, never a dropped entry). The set is the union of the runtime and unit-file listings, the way `services[]` is, so an enabled timer nobody has started is still published (`SPECS.md` §6.1; §11's socket cell was amended on 2026-11-30 to stop waiting on it) |
| 0.7.0 | packages | `containers[]` removed: the container inventory is §6.18's, published there with the dozen fields the same response was already carrying. `packages[].container` keeps the id, so no package record loses its container (`SPECS.md` §6.10, §6.18) |
| 0.8.0 | provenance | `paths[].go`: the build information a Go binary carries about itself (`debug/buildinfo`, read through the audited root) — `module`, `version`, `go_version`, `vcs_revision`/`vcs_modified` when the build was stamped, and `deps[]` (sorted, always an array). Omitted for every other path, for a foreign-namespace path, and for a file we were not allowed to open, which is named in a note (`SPECS.md` §6.21) |
| 0.9.0 | provenance | `coverage.container_overlay`: the count of `paths[]` rows named by a container's mount namespace, separated out of `unowned` — the three parts now add up (`paths = owned + container_overlay + unowned`), so `unowned` means what its doc comment always said (the hand-installed surface) and no longer counts 33 container binaries as one on a Docker host (`SPECS.md` §6.21) |
| 0.9.1 | provenance | `coverage.managers` is `[]` and never `null`: an audit with nothing to attribute (an offline image, an empty surface) published `null` for a list the collector promises is always an array — the only array a consumer still had to special-case, and it was the one the published fixture shipped (`SPECS.md` §6.21) |
| 0.10.0 | packages | `packages[].container` is the container's **full** id — the same string §6.18 publishes as `containers[].id` — instead of a 12-character prefix. The truncated spelling joined with nothing: a consumer that scoped an SBOM to a container's id read zero package rows and reported the container as having nothing to scan, while its packages sat in `data` under the short form (`SPECS.md` §6.10) |
