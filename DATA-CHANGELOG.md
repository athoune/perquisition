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
| 0.4.0 | systemd | `services[].main_pid` and `services[].control_group`: the unit's process and cgroup, read from `MainPID`/`ControlGroup` in the `systemctl show` batch — which now covers every running unit, not only the candidates the rule judges, so an active `static` unit is no longer published with a null pid (`SPECS.md` §6.1, §13 finding 10) |
