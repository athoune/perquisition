"""The CycloneDX document: purls are facts or they are absent (SPECS.md §12)."""

from __future__ import annotations

import json

import pytest

from perquisition_analysis.sbom import (
    DistroError,
    audit_distro,
    build_sbom,
    purl_for,
    write_sbom,
)

AUDIT_ID = "00000000-0000-4000-8000-000000000001"


def _by_name(sbom: dict) -> dict[str, dict]:
    return {c["name"]: c for c in sbom["components"]}


def test_sbom_shape_and_distro_component(conn) -> None:
    sbom = build_sbom(conn, AUDIT_ID)
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["metadata"]["component"] == {
        "type": "operating-system",
        "name": "debian",
        "version": "12",
    }
    assert len(sbom["components"]) == 4


def test_purl_is_percent_encoded_and_arched(conn) -> None:
    base = _by_name(build_sbom(conn, AUDIT_ID))["base-files"]
    # '+' must survive the round trip through a purl: unencoded it ends the
    # version segment in some parsers and the package silently never matches.
    assert base["purl"] == "pkg:deb/debian/base-files@12.4%2Bdeb12u4?arch=amd64"


def test_versionless_record_has_no_purl_and_says_why(conn) -> None:
    docker_buildx = _by_name(build_sbom(conn, AUDIT_ID))["docker-buildx"]
    assert "version" not in docker_buildx
    assert "purl" not in docker_buildx
    reasons = {p["name"]: p["value"] for p in docker_buildx["properties"]}
    assert reasons["perquisition:purl_omitted"] == "no version: this record cannot be pinned"


def test_unknown_manager_gets_no_purl(conn) -> None:
    # A scheme Grype may not resolve would drop the component from every match
    # while looking like a complete SBOM: the gap is a property, not a guess.
    conn.execute(
        "INSERT INTO package (audit_id, position, manager, name, version, arch)"
        " VALUES (?, 99, 'pacman', 'glibc', '2.40-1', 'x86_64')",
        (AUDIT_ID,),
    )
    glibc = _by_name(build_sbom(conn, AUDIT_ID))["glibc"]
    assert "purl" not in glibc
    reasons = {p["name"]: p["value"] for p in glibc["properties"]}
    assert "no purl scheme for manager 'pacman'" == reasons["perquisition:purl_omitted"]


def test_rpm_purl_combines_epoch_and_release() -> None:
    purl = purl_for(
        {
            "manager": "rpm",
            "name": "zlib",
            "version": "1.2.3",
            "release": "4.el9",
            "epoch": 1,
            "arch": "x86_64",
        },
        "fedora",
    )
    assert purl == "pkg:rpm/fedora/zlib@1%3A1.2.3-4.el9?arch=x86_64"


def test_components_are_sorted_deterministically(conn) -> None:
    first = build_sbom(conn, AUDIT_ID)
    second = build_sbom(conn, AUDIT_ID)
    assert first == second
    names = [c["name"] for c in first["components"]]
    assert names == sorted(names, key=lambda n: (_by_name(first)[n].get("purl") or "", n))


def test_write_sbom_is_byte_stable(conn, tmp_path) -> None:
    sha1 = write_sbom(build_sbom(conn, AUDIT_ID), tmp_path / "a.json")
    sha2 = write_sbom(build_sbom(conn, AUDIT_ID), tmp_path / "b.json")
    assert sha1 == sha2


def test_audit_distro_reads_the_facts(conn) -> None:
    assert audit_distro(conn, AUDIT_ID) == ("debian", "12")


def test_missing_distribution_facts_are_refused(conn) -> None:
    conn.execute(
        "UPDATE collector_result SET data = NULL WHERE audit_id = ?"
        " AND collector = 'distribution'",
        (AUDIT_ID,),
    )
    with pytest.raises(DistroError, match="no distribution facts"):
        audit_distro(conn, AUDIT_ID)


def test_null_version_id_is_refused(conn) -> None:
    # A missing VERSION_ID would read as 'not this distro' downstream.
    row = conn.execute(
        "SELECT data FROM collector_result WHERE audit_id = ?"
        " AND collector = 'distribution'",
        (AUDIT_ID,),
    ).fetchone()
    data = json.loads(row["data"])
    data["version_id"] = None
    conn.execute(
        "UPDATE collector_result SET data = ? WHERE audit_id = ?"
        " AND collector = 'distribution'",
        (json.dumps(data), AUDIT_ID),
    )
    with pytest.raises(DistroError, match="incomplete"):
        audit_distro(conn, AUDIT_ID)


def test_unusable_distribution_status_is_refused(conn) -> None:
    conn.execute(
        "UPDATE collector_result SET status = 'skipped' WHERE audit_id = ?"
        " AND collector = 'distribution'",
        (AUDIT_ID,),
    )
    with pytest.raises(DistroError, match="not usable"):
        audit_distro(conn, AUDIT_ID)


def test_distro_override_reaches_the_document(conn) -> None:
    sbom = build_sbom(conn, AUDIT_ID, ("ubuntu", "24.04"))
    assert sbom["metadata"]["component"]["name"] == "ubuntu"
    ubuntu_components = [
        c for c in sbom["components"] if c.get("purl", "").startswith("pkg:deb/ubuntu/")
    ]
    assert len(ubuntu_components) == 3  # the versionless one still has no purl
