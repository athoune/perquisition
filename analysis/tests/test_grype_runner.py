"""How grype is invoked and what of its answers is trusted."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from perquisition_analysis.grype import (
    GrypeError,
    check_report_distro,
    config_fingerprint,
    db_status,
    grype_version,
    locate,
    packaged_config,
    require_valid_db,
    scan,
)


def test_locate_finds_the_fake_first(fake_grype: Path) -> None:
    assert locate() == str(fake_grype)


def test_locate_without_grype_is_an_actionable_error(monkeypatch) -> None:
    monkeypatch.setenv("PATH", "/nonexistent-dir-for-this-test")
    with pytest.raises(GrypeError, match="brew install grype"):
        locate()


def test_packaged_config_exists_and_is_yaml() -> None:
    text = packaged_config().read_text()
    assert "db:" in text and "auto-update" in text


def test_db_status_parses_the_document(fake_grype: Path) -> None:
    status = db_status(str(fake_grype))
    assert status["valid"] is True
    assert status["schemaVersion"] == "v6.1.10-fake"
    require_valid_db(status)  # no raise


def test_invalid_db_is_refused_before_any_scan(fake_grype: Path, monkeypatch, tmp_path) -> None:
    bad = tmp_path / "bad-db.json"
    bad.write_text(
        json.dumps({"valid": False, "error": "built 2 weeks ago (max allowed age is 5 days)"})
    )
    monkeypatch.setenv("FAKE_GRYPE_DB", str(bad))
    status = db_status(str(fake_grype))
    with pytest.raises(GrypeError, match="grype db update"):
        require_valid_db(status)


def test_db_status_without_json_is_an_error(fake_grype: Path, monkeypatch) -> None:
    monkeypatch.setenv("FAKE_GRYPE_MODE", "badjson-status")
    with pytest.raises(GrypeError, match="no JSON"):
        db_status(str(fake_grype))


def test_db_status_failure_is_an_error(fake_grype: Path, monkeypatch) -> None:
    monkeypatch.setenv("FAKE_GRYPE_MODE", "fail-status")
    with pytest.raises(GrypeError, match="exit 3"):
        db_status(str(fake_grype))


def test_scan_argv_is_explicit_and_shell_free(fake_grype: Path, tmp_path, grype_argv) -> None:
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    report, _stderr = scan(str(fake_grype), sbom, "debian:12")
    assert report["matches"]
    # Exactly the argv we stand behind (the fake sees everything after the
    # interpreter's argv[0]): the input prefix, the distro, the output format,
    # and our own config replacing discovery — no shell, no implicit flags,
    # no --fail-on (exit codes are not our contract).
    (argv,) = grype_argv()
    assert argv == [
        f"sbom:{sbom}",
        "--distro",
        "debian:12",
        "-o",
        "json",
        "-c",
        str(packaged_config()),
    ]


def test_scan_failure_carries_the_exit_code_and_stderr(
    fake_grype: Path, tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("FAKE_GRYPE_MODE", "fail-scan")
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    with pytest.raises(GrypeError, match="exit 3.*scan refused"):
        scan(str(fake_grype), sbom, "debian:12")


def test_stdout_that_is_not_a_report_is_an_error(
    fake_grype: Path, tmp_path, monkeypatch
) -> None:
    monkeypatch.setenv("FAKE_GRYPE_MODE", "badreport")
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    with pytest.raises(GrypeError, match="not a grype report"):
        scan(str(fake_grype), sbom, "debian:12")


def test_hung_grype_hits_the_timeout(fake_grype: Path, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("FAKE_GRYPE_MODE", "hang")
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    with pytest.raises(GrypeError, match="timed out after 1s"):
        scan(str(fake_grype), sbom, "debian:12", timeout=1)


def test_report_distro_cross_check(fake_grype: Path) -> None:
    report, _ = scan(str(fake_grype), "/does/not/matter.json", "debian:12")
    assert check_report_distro(report, "debian", "12") == "debian:12"


def test_report_distro_mismatch_is_refused() -> None:
    report = {
        "distro": {"name": "ubuntu", "version": "24.04"},
        "matches": [],
        "descriptor": {},
    }
    with pytest.raises(GrypeError, match="wrong distribution"):
        check_report_distro(report, "debian", "12")


def test_missing_distro_echo_is_refused() -> None:
    with pytest.raises(GrypeError, match="wrong distribution"):
        check_report_distro({"distro": {}, "matches": [], "descriptor": {}}, "debian", "12")


def test_config_fingerprint_is_stable_and_required() -> None:
    a = {"descriptor": {"configuration": {"b": 1, "a": 2}}}
    b = {"descriptor": {"configuration": {"a": 2, "b": 1}}}
    assert config_fingerprint(a) == config_fingerprint(b)  # key order is not content
    with pytest.raises(GrypeError, match="no descriptor.configuration"):
        config_fingerprint({"descriptor": {}})


def test_grype_version_comes_from_the_report() -> None:
    assert grype_version({"descriptor": {"version": "0.122.1"}}) == "0.122.1"
    with pytest.raises(GrypeError, match="descriptor.version"):
        grype_version({"descriptor": {}})
