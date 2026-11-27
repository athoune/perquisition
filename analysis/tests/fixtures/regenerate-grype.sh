#!/bin/sh
# Regenerate sbom-debian12.json and grype-report-debian12.json with the real
# grype against the committed audit fixture.
#
# Needs grype installed and a valid vulnerability database (`grype db update`).
# The matches are whatever today's database says about the fixture's package
# versions: refreshing after a DB update is expected to change them, and the
# diff is the fixture update to commit.
set -eu
cd "$(dirname "$0")/../../.."          # repository root
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd analysis
uv run perquisition-analysis load tests/fixtures/audit-offline.json \
    --db "$TMP/audit.sqlite" --force >/dev/null
uv run perquisition-analysis grype --db "$TMP/audit.sqlite" \
    --out tests/fixtures
python3 tests/fixtures/sanitize_grype.py tests/fixtures
echo "regenerated tests/fixtures/sbom-debian12.json and grype-report-debian12.json"
