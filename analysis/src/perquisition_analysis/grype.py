"""Run Grype as a subprocess and keep its raw answer.

Grype's vulnerability database schema (v6) is internal, not a public contract:
the CLI *is* the supported interface, which is why this module shells out
instead of binding anything. Rules inherited from the probe, kept here for the
same reasons:

- **argv lists, never a shell** — a package name is data, not syntax;
- **fail loudly** — a non-zero exit, a timeout, or a stdout that is not the
  documented JSON report are errors, never an empty result;
- **the report is stored raw** — the parsed rows in SQLite are a projection of
  grype's own document, which is written to disk untouched beside the load.

The false-negative guards, in order of the pipeline they protect:

1. `require_valid_db` before the scan: grype's own `valid` flag is false when
   the database is older than its allowed age; scanning anyway (or with age
   validation disabled by a config) would answer "no vulnerabilities" from a
   database grype itself rejected.
2. `check_report_distro` after the scan: the `distro` grype echoes must be the
   one requested, or OS matches were namespaced somewhere else.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

# A first run may download the vulnerability database; a slow host may parse a
# large report. Anything past this is a hung tool, not a busy one.
DEFAULT_TIMEOUT = 600.0


class GrypeError(RuntimeError):
    """Grype could not be run, or its answer was not trustworthy."""


def packaged_config() -> Path:
    """The configuration this tool runs grype with (replaces discovery)."""
    path = Path(__file__).parent / "data" / "grype.yaml"
    if not path.is_file():
        raise GrypeError(
            f"packaged grype config is missing from the installation ({path})"
        )
    return path


def locate() -> str:
    """The grype executable, or an actionable error."""
    path = shutil.which("grype")
    if path is None:
        raise GrypeError(
            "grype not found in PATH — install it "
            "(https://github.com/anchore/grype#installation, e.g. `brew install grype`)"
            " and run again"
        )
    return path


def _run(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv, capture_output=True, text=True, encoding="utf-8", timeout=timeout
        )
    except subprocess.TimeoutExpired as exc:
        raise GrypeError(
            f"grype timed out after {timeout:g}s ({' '.join(argv[1:3])})"
        ) from exc
    except OSError as exc:
        raise GrypeError(f"cannot execute {argv[0]}: {exc}") from exc


def _stderr_tail(proc: subprocess.CompletedProcess[str], limit: int = 600) -> str:
    tail = (proc.stderr or "").strip()[-limit:]
    return tail if tail else "(no output on stderr)"


def db_status(grype_bin: str, *, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """`grype db status -o json` — the state of the vulnerability database.

    grype prints the JSON on stdout and may still exit non-zero when the
    database is invalid (the reason goes to stderr); the JSON carries both
    `valid` and `error`, so stdout decides and the exit code only matters
    when stdout is not the document.
    """
    proc = _run([grype_bin, "db", "status", "-o", "json"], timeout)
    try:
        status = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise GrypeError(
            f"grype db status produced no JSON (exit {proc.returncode}): "
            f"{_stderr_tail(proc)}"
        ) from exc
    if not isinstance(status, dict) or "valid" not in status:
        raise GrypeError(
            "grype db status answered with a document this loader does not "
            f"understand (keys: {sorted(status) if isinstance(status, dict) else type(status).__name__})"
        )
    return status


def require_valid_db(status: dict[str, Any]) -> None:
    """Refuse to scan against a database grype itself calls invalid."""
    if not status.get("valid"):
        reason = status.get("error") or "invalid"
        raise GrypeError(
            f"grype's vulnerability database is not usable: {reason}. "
            "Run `grype db update` and retry — a scan against it would report "
            "'no vulnerabilities' from a database grype itself rejected."
        )


def scan(
    grype_bin: str,
    sbom_path: str | Path,
    distro: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[dict[str, Any], str]:
    """Scan an SBOM; returns (parsed report, stderr).

    `--distro` namespaced every OS match on purpose (see sbom.py): without it
    a hand-built SBOM yields "no vulnerabilities" for every OS package. No
    `--fail-on`: exit codes belong to the caller's threshold policy, and this
    one reads the report instead. `-c` replaces config discovery so an
    operator's ignore rules cannot silently empty the answer.
    """
    argv = [
        grype_bin,
        f"sbom:{sbom_path}",
        "--distro",
        distro,
        "-o",
        "json",
        "-c",
        str(packaged_config()),
    ]
    proc = _run(argv, timeout)
    if proc.returncode != 0:
        raise GrypeError(
            f"grype failed (exit {proc.returncode}): {_stderr_tail(proc)}"
        )
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise GrypeError(
            f"grype's stdout is not JSON (exit {proc.returncode}): "
            f"{_stderr_tail(proc)}"
        ) from exc
    # The report shape grype 0.x emits: there is no schemaVersion at the top,
    # so the three document keys are what identifies it as a report at all.
    if not isinstance(report, dict) or not {"matches", "distro", "descriptor"} <= set(report):
        raise GrypeError(
            "stdout is JSON but not a grype report "
            f"(keys: {sorted(report) if isinstance(report, dict) else type(report).__name__})"
        )
    if not isinstance(report.get("matches"), list):
        raise GrypeError("grype report has no 'matches' list")
    return report, proc.stderr or ""


def check_report_distro(report: dict[str, Any], distro_id: str, version_id: str) -> str:
    """The distro grype echoes must be the one we asked to match against.

    Returns the echo as `name:version` for storage. A mismatch means the
    matches are namespaced against a different distro than the audit's — the
    silent-wrong-answer case — so it is an error, not a warning.
    """
    echo = report.get("distro") or {}
    name, version = echo.get("name"), echo.get("version")
    if name == distro_id and str(version) == str(version_id):
        return f"{name}:{version}"
    raise GrypeError(
        f"grype matched against distro {name!r}:{version!r} but the audit says "
        f"{distro_id!r}:{version_id!r} — the report would namespace OS matches "
        "against the wrong distribution; refusing to store it"
    )


def config_fingerprint(report: dict[str, Any]) -> str:
    """sha256 of the effective configuration grype echoes in the report."""
    config = (report.get("descriptor") or {}).get("configuration")
    if config is None:
        raise GrypeError(
            "grype report carries no descriptor.configuration — cannot prove "
            "which configuration produced these matches"
        )
    canonical = json.dumps(config, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def grype_version(report: dict[str, Any]) -> str:
    descriptor = report.get("descriptor") or {}
    version = descriptor.get("version")
    if not version:
        raise GrypeError("grype report carries no descriptor.version")
    return str(version)
