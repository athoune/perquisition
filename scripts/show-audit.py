#!/usr/bin/env python3
"""Print the rows of a live audit, one collector at a time.

A qualification helper, not a test: it says what a collector published on a real
host so a human can compare it with SPECS.md. It exists because the golden
harness compares *images* through containers, and some collectors read the host
through the kernel — SELinux's `selinuxfs`, AppArmor's profile set — where a
container sees nothing at all. `scripts/lsm-vm/` and `scripts/golden-vm/` feed
it an envelope from a guest; the reader decides whether the row is right.

Long lists are truncated: a profile set of 118 entries is the fact, its first
six are the evidence.
"""
from __future__ import annotations

import json
import sys
import textwrap

KEEP = 6  # list entries shown before truncating


def trim(value):
    if isinstance(value, dict):
        return {k: trim(v) for k, v in value.items()}
    if isinstance(value, list):
        if len(value) > KEEP:
            return [trim(v) for v in value[:KEEP]] + [f"... {len(value) - KEEP} more"]
        return [trim(v) for v in value]
    return value


def main() -> int:
    try:
        env = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        print(f"not an envelope: {exc}", file=sys.stderr)
        return 2

    results = env.get("results") or {}
    audit = env.get("audit") or {}
    print(f"host: {audit.get('hostname')} kernel={audit.get('kernel')} "
          f"arch={audit.get('arch')} mode={audit.get('mode')}")
    for name in sorted(results):
        res = results[name]
        print(f"\n{name}: {res.get('status')}")
        err = res.get("error")
        if err:
            print(f"  error: {err.get('code')}: {err.get('message')}")
        if res.get("data") is not None:
            print(textwrap.indent(
                json.dumps(trim(res["data"]), indent=1, sort_keys=True), "  "))
        for note in res.get("notes") or []:
            print(f"  note: {note.get('message')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
