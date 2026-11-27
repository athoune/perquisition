"""Build a CycloneDX SBOM from the packages loaded in the database (SPECS.md §12).

The probe enumerates; the local phase owns the standard. This module turns the
`package` table plus the `distribution` facts into the document Grype reads.

Three decisions, each a place where a plausible SBOM would have been wrong:

- **PURL by manager, namespace by distro, nothing where either is unknown.**
  The purl *type* comes from the manager that produced the record (dpkg -> deb,
  apk -> apk, rpm -> rpm), which is a fact; the namespace comes from the audit's
  own `distribution.id`. pacman and gentoo records get no purl: guessing a
  scheme Grype may not resolve is how a component silently drops out of every
  match. The gap is reported, not papered over.
- **The distro is also a CycloneDX `operating-system` component** (what syft
  writes), so an SBOM that leaves this tool still carries its distro for a
  consumer that runs Grype without `--distro`. Our own runs pass `--distro`
  explicitly: the flag has precedence and stamps every package.
- **`version: null` is kept, not invented.** dpkg entries that were never
  unpacked have no version; a component without a version cannot be matched
  against a vulnerability record, which is the honest outcome, and the record
  says so with a property instead of receiving a fabricated "0".
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import __version__

# Manager -> purl scheme (purl-spec "type"). Only what the probe's five
# parsers can produce; anything else is reported as an omitted purl.
PURL_SCHEMES = {"dpkg": "deb", "apk": "apk", "rpm": "rpm"}

SPEC_VERSION = "1.5"


class DistroError(RuntimeError):
    """The audit cannot answer which distro its packages belong to."""


def audit_distro(conn, audit_id: str) -> tuple[str, str]:
    """Return (id, version_id) from the distribution collector's facts.

    Refusing here is deliberate: Grype's OS matching is namespaced
    (debian:12), so scanning without the distro would return "no
    vulnerabilities" for every OS package — the false negative this whole
    phase exists to avoid.
    """
    row = conn.execute(
        "SELECT status, data FROM collector_result"
        " WHERE audit_id = ? AND collector = 'distribution'",
        (audit_id,),
    ).fetchone()
    if row is None or row["data"] is None:
        raise DistroError(
            f"audit {audit_id}: no distribution facts loaded; cannot namespace"
            " OS package matches (load the audit that contains the distribution"
            " collector, or pass --distro id:version if you know better)"
        )
    data = json.loads(row["data"])
    distro_id, version_id = data.get("id"), data.get("version_id")
    if not distro_id or not version_id:
        raise DistroError(
            f"audit {audit_id}: distribution facts are incomplete"
            f" (id={distro_id!r}, version_id={version_id!r}); a missing"
            " VERSION_ID would silently read as 'not this distro' downstream"
        )
    if row["status"] not in ("ok", "partial"):
        raise DistroError(
            f"audit {audit_id}: distribution collector status is"
            f" {row['status']!r}; its facts are not usable as distro context"
        )
    return str(distro_id), str(version_id)


def build_sbom(conn, audit_id: str, distro: tuple[str, str] | None = None) -> dict[str, Any]:
    """Return the CycloneDX document for one audit's packages.

    `distro` overrides the facts (the CLI does this for --distro); when it is
    None the audit's own distribution facts are read, or DistroError is raised.
    """
    if distro is None:
        distro = audit_distro(conn, audit_id)
    distro_id, version_id = distro

    rows = conn.execute(
        "SELECT * FROM package WHERE audit_id = ? ORDER BY position",
        (audit_id,),
    ).fetchall()

    components: list[dict[str, Any]] = []
    for row in rows:
        components.append(_component(dict(row), distro_id, version_id))
    # Deterministic document: same audit, same bytes, regardless of row order
    # accidents (SPECS.md's determinism rule, inherited).
    components.sort(key=lambda c: (c.get("purl") or "", c["name"], c.get("version") or ""))

    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "tools": [
                {
                    "vendor": "perquisition",
                    "name": "perquisition-analysis",
                    "version": __version__,
                }
            ],
            # What syft writes, so the document is self-describing even when
            # a downstream tool reads it without our --distro.
            "component": {
                "type": "operating-system",
                "name": distro_id,
                "version": version_id,
            },
        },
        "components": components,
    }
    return sbom


def purl_for(record: dict[str, Any], distro_id: str) -> str | None:
    """The purl for one normalized record, or None when it cannot be honest."""
    scheme = PURL_SCHEMES.get(record.get("manager") or "")
    if scheme is None:
        return None
    name = record.get("name")
    version = record.get("version")
    if not name or not version:
        # No version: nothing to pin, and a purl without one invites a
        # downstream equality check against "" that never matches anything.
        return None

    if record.get("manager") == "rpm":
        # rpm keys its records on [epoch:]version-release (SPECS.md §6.10
        # keeps them apart); combining them is the fact the DB stores.
        version = str(version)
        if record.get("release"):
            version = f"{version}-{record['release']}"
        if record.get("epoch") is not None:
            version = f"{record['epoch']}:{version}"

    purl = f"pkg:{scheme}/{quote(str(distro_id), safe='')}/{quote(str(name), safe='')}"
    purl += f"@{quote(version, safe='')}"
    arch = record.get("arch")
    if arch:
        purl += f"?arch={quote(str(arch), safe='')}"
    return purl


def _component(record: dict[str, Any], distro_id: str, version_id: str) -> dict[str, Any]:
    purl = purl_for(record, distro_id)
    component: dict[str, Any] = {
        "type": "library",
        "name": record["name"],
    }
    if record.get("version") is not None:
        component["version"] = record["version"]
    if purl is not None:
        component["purl"] = purl

    properties = [{"name": "perquisition:manager", "value": record.get("manager") or ""}]
    if record.get("status"):
        properties.append({"name": "perquisition:status", "value": record["status"]})
    if record.get("container"):
        properties.append({"name": "perquisition:container", "value": record["container"]})
    if purl is None:
        reason = (
            "no purl scheme for manager " + repr(record.get("manager"))
            if record.get("manager") not in PURL_SCHEMES
            else "no version: this record cannot be pinned"
        )
        properties.append({"name": "perquisition:purl_omitted", "value": reason})
    component["properties"] = properties
    return component


def write_sbom(sbom: dict[str, Any], path: str | Path) -> str:
    """Write the document as pretty JSON; returns the sha256 of the bytes."""
    return write_json(sbom, path)


def write_json(document: dict[str, Any], path: str | Path) -> str:
    """Write pretty JSON with a trailing newline; returns the sha256."""
    import hashlib

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (
        json.dumps(document, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    ).encode("utf-8")
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()
