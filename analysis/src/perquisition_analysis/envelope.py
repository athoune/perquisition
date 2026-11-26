"""Parse and validate a perquisition envelope (SPECS.md §3).

Phase 2 reads `schema_version` before it reads anything else, so this module
fails loudly on a shape it does not understand instead of defaulting around
it: an audit loaded with the wrong assumptions is worse than an audit refused,
because the report it feeds will say "no problem" with confidence.

The envelope is *not* re-validated against every collector's `data` shape —
the Go conformance suite owns that. What is checked here is the shared
envelope: keys, statuses, and the structured-error invariants that
`Result.Validate()` guarantees probe-side.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

# The loader supports envelope major version 1. A major bump means a breaking
# field change (SPECS.md §3) and must land here in the same breath as the probe.
SUPPORTED_MAJOR = 1

# The closed status list of `internal/engine/status.go`.
STATUSES = frozenset({"ok", "partial", "error", "skipped"})

TOP_LEVEL_KEYS = ("schema_version", "probe", "audit", "results")
AUDIT_KEYS = ("id", "mode")
MODES = frozenset({"live", "offline"})

_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


class EnvelopeError(ValueError):
    """The payload is not an envelope this loader can honestly interpret."""


def load_envelope(path: str | Path) -> dict[str, Any]:
    """Read an audit file and return its validated envelope."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise EnvelopeError(f"cannot read audit {path}: {exc}") from exc
    return parse_envelope(text)


def parse_envelope(text: str) -> dict[str, Any]:
    """Parse an envelope from text and validate it."""
    try:
        env = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EnvelopeError(f"not JSON: {exc}") from exc
    validate_envelope(env)
    return env


def validate_envelope(env: Any) -> None:
    """Validate the shared envelope shape, or raise EnvelopeError."""
    if not isinstance(env, dict):
        raise EnvelopeError(f"envelope must be a JSON object, got {type(env).__name__}")

    # schema_version first: it is the field that says which *other* fields to
    # expect, so everything after it is only readable through it.
    if "schema_version" not in env:
        raise EnvelopeError("envelope is missing 'schema_version'")
    _check_schema_version(env["schema_version"])

    for key in TOP_LEVEL_KEYS:
        if key not in env:
            raise EnvelopeError(f"envelope is missing {key!r}")

    _check_probe(env["probe"])
    _check_audit(env["audit"])
    _check_results(env["results"])


def _check_schema_version(value: Any) -> None:
    if not isinstance(value, str) or not (m := _SEMVER.match(value)):
        raise EnvelopeError(f"schema_version must be semver, got {value!r}")
    major = int(m.group(1))
    if major != SUPPORTED_MAJOR:
        raise EnvelopeError(
            f"unsupported schema_version {value}: this loader supports major "
            f"{SUPPORTED_MAJOR} only; the probe and the local analysis must be "
            "upgraded together"
        )


def _check_probe(probe: Any) -> None:
    if not isinstance(probe, dict):
        raise EnvelopeError("probe must be an object")
    for key in ("name", "version", "config_sha256"):
        if not isinstance(probe.get(key), str):
            raise EnvelopeError(f"probe.{key} must be a string")


def _check_audit(audit: Any) -> None:
    if not isinstance(audit, dict):
        raise EnvelopeError("audit must be an object")
    for key in AUDIT_KEYS:
        if key not in audit:
            raise EnvelopeError(f"audit is missing {key!r}")
    if not isinstance(audit["id"], str) or not audit["id"]:
        raise EnvelopeError("audit.id must be a non-empty string")
    if audit["mode"] not in MODES:
        raise EnvelopeError(f"audit.mode must be one of {sorted(MODES)}, got {audit['mode']!r}")
    for key in ("requested", "implicit", "excluded"):
        value = audit.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise EnvelopeError(f"audit.{key} must be a list of strings")


def _check_results(results: Any) -> None:
    if not isinstance(results, dict):
        raise EnvelopeError("results must be an object keyed by collector name")
    for name, result in results.items():
        _check_result(name, result)


def _check_result(name: str, result: Any) -> None:
    where = f"results[{name!r}]"
    if not isinstance(result, dict):
        raise EnvelopeError(f"{where} must be an object")
    status = result.get("status")
    if status not in STATUSES:
        raise EnvelopeError(
            f"{where}.status must be one of {sorted(STATUSES)}, got {status!r}"
        )

    error = result.get("error")
    notes = result.get("notes", [])

    # The invariants of Result.Validate(), asserted probe-side on every result:
    # repeating them here keeps a hand-edited or foreign envelope from loading
    # as something the analysis would then branch on.
    if status == "ok" and error is not None:
        raise EnvelopeError(f"{where}: status ok must not carry an error")
    if status in ("skipped", "error") and error is None and not notes:
        raise EnvelopeError(
            f"{where}: status {status} needs an error or at least a note"
        )
    if error is not None:
        if not isinstance(error, dict):
            raise EnvelopeError(f"{where}.error must be an object or null")
        if not isinstance(error.get("code"), str) or not error["code"]:
            raise EnvelopeError(f"{where}.error.code must be a non-empty string")
        # An unknown code is *not* an error here: the closed list of
        # internal/engine/status.go grows with a minor bump, and the loader
        # records what the probe said rather than guessing it away.

    if not isinstance(notes, list):
        raise EnvelopeError(f"{where}.notes must be a list")
    for i, note in enumerate(notes):
        if not isinstance(note, dict) or not isinstance(note.get("message"), str):
            raise EnvelopeError(f"{where}.notes[{i}] must carry a message")

    if "data" not in result:
        raise EnvelopeError(f"{where} is missing 'data' (null when there is none)")
