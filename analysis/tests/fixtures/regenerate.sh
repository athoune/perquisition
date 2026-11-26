#!/bin/sh
# Regenerate audit-offline.json from the fixture root.
#
# The committed audit is produced by the real probe, never hand-written: a
# hand-written envelope drifts from SPECS.md §3 the day the schema moves. Run
# this after an envelope change and commit the diff like any other test fixture.
set -eu
cd "$(dirname "$0")/../../.."   # repository root
go run ./cmd/perquisition \
    --root analysis/tests/fixtures/root \
    --sample 0 --pretty \
    | python3 analysis/tests/fixtures/sanitize.py \
    > analysis/tests/fixtures/audit-offline.json
echo "regenerated analysis/tests/fixtures/audit-offline.json"
