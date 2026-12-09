# DEPENDENCIES.md — dependency decisions and the new surface

Companion to `SPECS.md` §8: the **policy** lives there (stdlib first, short
allowlist, one justification per entry), the **analysis** lives here.

Status: rewritten 2026-11-25 after removing syft from v1 (`SPECS.md` §6.11,
§9). The previous version — syft's closure, cgo traps, MPL-2.0 obligations,
"strip syft down" — is superseded; keep it in git history, not here.

## 1. Decision: no SBOM library on the target

The probe enumerates installed packages and stops there. A standards-conformant
SBOM is produced by the **local phase**, from the probe's normalized inventory
(`SPECS.md` §12). syft, Grype, SPDX and CycloneDX live on the operator's
machine.

Why this is the right shape:

| | syft as a library | own parsers + go-rpmdb |
|---|---|---|
| Binary | 50–150 MB (est.) | 11.0 MB measured (7.5 MB `norpm`) |
| Direct + indirect modules | ~150 | 13 (3 direct requires, two allowlist entries) |
| Licenses | Apache-2.0 + MPL-2.0 in the closure | MIT + BSD-3 |
| API stability | none promised, upgrades are events | ours |
| Network-capable code linked | registry, cloud SDKs, gRPC | none |
| cgo traps | `mattn/go-sqlite3`, `proglottis/gpgme` | none |
| What we give up | language ecosystems, file-level SBOM, registry image scan | — |

The last row is the real trade. It is accepted: none of those three is a
"legacy server over SSH" question, and all three can be recovered locally with
the raw data the probe already collects.

## 2. The allowlist

Two entries. Anything else needs a justification added to this file before a
`go get`.

### 2.1 `github.com/anchore/go-rpmdb` — MIT

The only package format that is not plain text. It reads rpmdb in its three
historical containers, sniffing the format from the file path:

- `bdb` — `/var/lib/rpm/Packages` (RHEL/CentOS 7, older Fedora);
- `ndb` — `/var/lib/rpm/Packages.db` (SUSE era);
- `sqlite3` — `/var/lib/rpm/rpmdb.sqlite` (Fedora 33+, RHEL 9+);
- openSUSE/SLE store them under `/usr/lib/sysimage/rpm/`.

`Open(path)` tries sqlite3, then NDB, then BDB and returns a uniform
`ListPackages()`. It also exposes per-package file lists and digests
(`file_digest.go`), which is free value if a later collector wants it.

Closure, measured from its `go.mod`:

```
github.com/glebarez/go-sqlite   (MIT)      → database/sql driver, pure Go
  modernc.org/sqlite            (BSD-3)    → the actual engine
  modernc.org/libc              (BSD-3)    → per-arch syscall shims (the bulk)
  modernc.org/memory, mathutil, remyoudompheng/bigfft
  golang.org/x/sys
  ncruces/go-strftime, mattn/go-isatty, google/uuid, dustin/go-humanize
```

No GORM (`glebarez/go-sqlite` is the driver, not the dialector), no cgo, no
network code.

Cost, measured once linked (2026-11-25) — the estimate in the first draft was
wrong by an order of magnitude, in both directions:

- **binary**: +7.0 MB with rpm, +3.5 MB without. 11.0 MB stripped with rpm,
  7.5 MB with `-tags norpm`, against 4.0 MB for the ten other collectors. The
  sqlite engine is not the weight people assume.
- **repository**: 137 MB of vendored source, ~26 MB in the packfile.
  `modernc.org/libc` alone is ~70 MB of generated per-architecture shims, and
  it is vendored whether or not `norpm` is set. This is the real price, and it
  is paid by the auditor who clones the repo, not by the operator who scp's
  the binary.

Risk to watch: `modernc.org/libc` is generated per architecture. That is why
`linux/riscv64` is a *candidate* target and not a shipped one — one
`GOOS=linux GOARCH=riscv64 go build ./...` answers it.

### 2.2 `go.yaml.in/yaml/v3` — MIT OR Apache-2.0 (dual; we distribute under MIT)

`keywords.yaml` is hand-edited by an auditor: it needs comments, and JSON has
none. About 400 KB of vendored source buys a file that documents itself.
Decided 2026-11-25 — the JSON alternative (zero dependencies) was rejected on
those grounds.

The module is dual-licensed; we rely on the MIT branch, so the binary's
effective notice stays MIT. `THIRD_PARTY_NOTICES` states both, because a scanner
reading the upstream LICENSE will see both.

## 3. Owned in-tree (deliberately not a dependency)

| Capability | Why we own it | Size |
|---|---|---|
| dpkg `status` parser | control-stanza text format, stable since 1995 | ~60 lines |
| apk `installed` parser | one `key:value` per line, single-letter keys | ~40 lines |
| pacman `local/*/desc` parser | `%SECTION%` delimited text | ~50 lines |
| gentoo `/var/db/pkg` walk | a directory of tiny key/value files | ~20 lines |
| `/etc/os-release` parsing | shell-like quoting, fixed key set, no escaping surprises | ~120 lines |
| TOML reader (`internal/tomlconf`) | Vector and Telegraf are TOML by default (§6.30), and traefik's static file too; a dependency (`BurntSushi/toml`, `pelletier/go-toml`, both MIT) was refused for two consumers, and `internal/hclconf` is the precedent | ~1 000 lines with a test per construct |
| JSON output, flags, logging | stdlib (`encoding/json`, `flag`, `log/slog`) | — |
| FS root indirection | `os.OpenRoot` (Go ≥ 1.25), `Root.FS()` | — |

Deferred with `initrd` (`SPECS.md` §12): the cpio `newc`/`odc` reader (~200
lines) and the six-magic-number compression sniffing. They come back only if
`initrd` does, and they bring `klauspost/compress` + `ulikunitz/xz` with them —
that is the cost that got them deferred.

Corollary: `go.mod` `toolchain` must be ≥ 1.25 for `os.Root.FS()`; go-rpmdb
already requires 1.25.

## 4. Never import

- **cgo** in any form (`mattn/go-sqlite3`, `proglottis/gpgme`, …):
  `CGO_ENABLED=0` is non-negotiable for a static binary.
- **Network-capable libraries**: registry/cloud SDKs, gRPC, any HTTP client used
  against something other than the Docker unix socket (`SPECS.md` §1.2).
- **TUI / color / progress / table** libraries: stdout is one JSON document.
- **File-type detection libraries** (`deitch/magic`, …): six magic numbers are
  enough (`SPECS.md` §6.6).
- **SBOM libraries** (syft, cdxgen, …): they belong to the local phase (§1).

## 5. Local phase (not shipped in the binary)

Free to be heavy, because it never runs on the audited server:

- `syft` — rebuilds a real SBOM from the probe's inventory, and from the raw
  package DBs when the probe was run with `--collect-raw-pkgdb` (the fidelity
  cross-check: syft's parse versus ours, differing means one of us is wrong);
- `grype` — vulnerability matching against the SBOM;
- an EOL/lifecycle dataset snapshot (`endoflife.date` or equivalent), pinned
  with a refresh script (`SPECS.md` §12).

Pinning these in the local tool is a separate problem: it is a normal Python
(or Go) project on the operator's machine, with normal dependency management.

## 6. Release-time checks

- License scan is now trivial (MIT/BSD-3 only, two modules) →
  `THIRD_PARTY_NOTICES` can be written by hand and reviewed in a minute.
- `govulncheck ./...` in CI — with a twelve-module closure, any finding is
  probably reachable, so the "triage reachability" policy of the syft era is no
  longer needed.
- Record the measured stripped binary size per build tag (`norpm` / default)
  in the README.

