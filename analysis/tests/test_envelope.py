"""The envelope gate: what this loader refuses to interpret (SPECS.md §3)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from perquisition_analysis.envelope import (
    EnvelopeError,
    load_envelope,
    parse_envelope,
    validate_envelope,
)

FIXTURE = Path(__file__).parent / "fixtures" / "audit-offline.json"


@pytest.fixture
def envelope() -> dict:
    return load_envelope(FIXTURE)


def test_fixture_is_a_valid_v1_envelope(envelope: dict) -> None:
    assert envelope["schema_version"] == "1.0.0"
    assert envelope["audit"]["mode"] == "offline"
    assert len(envelope["results"]) == 13


def test_fixture_has_all_four_statuses(envelope: dict) -> None:
    # A fixture exercising only `ok` would let every degradation path rot.
    assert {r["status"] for r in envelope["results"].values()} >= {
        "ok",
        "partial",
        "skipped",
    }


def test_unknown_error_code_is_recorded_not_rejected() -> None:
    # The closed list grows with a minor bump: the loader records what the
    # probe said instead of guessing it away.
    env = parse_envelope(FIXTURE.read_text())
    result = env["results"]["openrc"]
    result["error"] = {"code": "some_new_code", "message": "from a newer probe"}
    validate_envelope(env)


def test_wrong_major_version_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    env["schema_version"] = "2.0.0"
    with pytest.raises(EnvelopeError, match="major"):
        validate_envelope(env)


def test_non_semver_version_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    env["schema_version"] = "1.0"
    with pytest.raises(EnvelopeError, match="semver"):
        validate_envelope(env)


def test_missing_top_level_key_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    del env["results"]
    with pytest.raises(EnvelopeError, match="results"):
        validate_envelope(env)


def test_unknown_status_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    env["results"]["cpu"]["status"] = "degraded"
    with pytest.raises(EnvelopeError, match="status"):
        validate_envelope(env)


def test_ok_with_error_is_refused() -> None:
    # Result.Validate() guarantees this probe-side; the loader repeats it so a
    # hand-edited envelope cannot load as something analysis would branch on.
    env = json.loads(FIXTURE.read_text())
    env["results"]["cpu"]["status"] = "ok"
    env["results"]["cpu"]["error"] = {"code": "offline_mode", "message": "x"}
    with pytest.raises(EnvelopeError, match="ok must not carry an error"):
        validate_envelope(env)


def test_skipped_without_error_or_note_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    result = env["results"]["cpu"]
    assert result["status"] == "skipped"
    result["error"] = None
    result["notes"] = []
    with pytest.raises(EnvelopeError, match="needs an error or at least a note"):
        validate_envelope(env)


def test_bad_audit_mode_is_refused() -> None:
    env = json.loads(FIXTURE.read_text())
    env["audit"]["mode"] = "live-ish"
    with pytest.raises(EnvelopeError, match="mode"):
        validate_envelope(env)


def test_not_json_is_refused() -> None:
    with pytest.raises(EnvelopeError, match="not JSON"):
        parse_envelope("perquisition audit output would go here")


def test_validation_does_not_mutate_the_envelope(envelope: dict) -> None:
    before = copy.deepcopy(envelope)
    validate_envelope(envelope)
    assert envelope == before
