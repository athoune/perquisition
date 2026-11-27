"""Sanitize the generated grype fixture pair for commit.

The raw report embeds machine-absolute paths (the SBOM's source.target, the
grype cache directory under the operator's home) and the home directory itself
is identity — the same reason the audit fixture is sanitized. Everything else
is kept byte-for-byte: descriptor.configuration and the matches are ground
truth about what a real grype run answered, and a hand-edited golden report
would drift the first time someone trusts it.

Run via regenerate-grype.sh from the fixtures directory.
"""
import json
import sys
from pathlib import Path


def scrub(value):
    if isinstance(value, str):
        root = str(Path(__file__).resolve().parents[3])
        home = str(Path.home())
        return (
            value.replace(root + "/", "").replace(root, "").replace(home, "/home/operator")
        )
    if isinstance(value, list):
        return [scrub(v) for v in value]
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()}
    return value


def main() -> int:
    out = Path(sys.argv[1])
    # The UUID prefix is the fixture audit's own id (regenerate-grype.sh loads
    # it), which keeps these globs from matching the already-renamed pair on a
    # second run.
    report_path = next(out.glob("report-00000000-*.json"))
    sbom_path = next(out.glob("sbom-00000000-*.json"))

    report = scrub(json.loads(report_path.read_text()))
    # The committed pair must reference itself: the SBOM is renamed below, so
    # the report points at the path where it actually lives in the repository.
    report["source"]["target"] = "analysis/tests/fixtures/sbom-debian12.json"

    (out / "grype-report-debian12.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    sbom_path.rename(out / "sbom-debian12.json")
    report_path.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
