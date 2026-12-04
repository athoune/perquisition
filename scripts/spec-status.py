#!/usr/bin/env python3
"""The status line of SPECS.md and the collectors the binary links must agree.

The status paragraph is the first claim a reader meets and the only place in
the document that says what the probe *is* today. It went stale silently: it
announced twenty-one collectors and called `containers` unwritten after the
collector had shipped, because a number written once is a number nobody
re-derives. Nothing in the build could see it — the envelope is fine, the tests
are fine, only the prose lied.

This gate re-derives both halves from the file that decides what the binary
links, `internal/collect/all/all.go`, and compares them with the list and the
count in the status paragraph. It reads that paragraph and stops at the first
`Changes in`, so the version journal below it stays history and is free to
mention collectors that were unwritten when its entry was written.

    python3 scripts/spec-status.py

Exit 0 when they agree. Exit 1 with the difference named otherwise — and also
when either side parses to nothing, because an empty parse must not read as
agreement (the `VmHWM` defect, SPECS.md §11).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPECS = ROOT / "SPECS.md"
REGISTRY = ROOT / "internal" / "collect" / "all" / "all.go"

# The skeleton shipped thirteen collectors; a parse that finds fewer has lost
# the paragraph, not discovered a smaller project.
MIN_COLLECTORS = 13

_TEENS = (
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
)
_TENS = {
    "twenty": 20,
    "thirty": 30,
    "forty": 40,
    "fifty": 50,
    "sixty": 60,
    "seventy": 70,
    "eighty": 80,
    "ninety": 90,
}
_UNITS = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")

COUNT = re.compile(r"decided and \*\*([a-z-]+)\*\*")
LIST = re.compile(r"collectors are implemented\s*\((.*?)\)", re.DOTALL)
NAMED = re.compile(r"`([a-z][a-z0-9-]*)`")
LINKED = re.compile(
    r'_ "github\.com/athoune/perquisition/internal/collect/([a-z0-9]+)"'
)


def word_to_int(word: str) -> int | None:
    """Turn the spelled-out count the header uses ("twenty-two") into 22."""
    word = word.lower()
    if word in _TEENS:
        return 10 + _TEENS.index(word)
    if word in _TENS:
        return _TENS[word]
    if "-" in word:
        tens, _, unit = word.partition("-")
        if tens in _TENS and unit in _UNITS:
            return _TENS[tens] + _UNITS.index(unit)
    return None


def status_paragraph(text: str) -> str:
    """The status paragraph, ending before the first journal entry."""
    start = text.find("Status:")
    if start < 0:
        return ""
    end = text.find("Changes in ", start)
    return text[start:] if end < 0 else text[start:end]


def fail(message: str) -> int:
    print(f"spec-status: {message}", file=sys.stderr)
    print(
        "Update the status paragraph of SPECS.md: it is the one sentence that "
        "says what the probe is today.",
        file=sys.stderr,
    )
    return 1


def main() -> int:
    for path in (SPECS, REGISTRY):
        if not path.is_file():
            print(f"spec-status: {path} is missing; nothing was verified", file=sys.stderr)
            return 1

    paragraph = status_paragraph(SPECS.read_text(encoding="utf-8"))
    linked = LINKED.findall(REGISTRY.read_text(encoding="utf-8"))

    if len(linked) < MIN_COLLECTORS:
        print(
            f"spec-status: {REGISTRY} names {len(linked)} collector(s); the "
            f"skeleton ships {MIN_COLLECTORS} — the registry was not parsed, "
            "so this gate measured nothing",
            file=sys.stderr,
        )
        return 1

    block = LIST.search(paragraph)
    if block is None:
        print(
            "spec-status: the status paragraph does not contain the sentence "
            "'collectors are implemented (…)'; this gate measured nothing",
            file=sys.stderr,
        )
        return 1
    named = NAMED.findall(block.group(1))
    if len(named) < MIN_COLLECTORS:
        print(
            f"spec-status: the status paragraph names {len(named)} collector(s); "
            f"the parse lost the list (the sentence must keep the backticks)",
            file=sys.stderr,
        )
        return 1

    problems: list[str] = []

    missing = sorted(set(linked) - set(named))
    if missing:
        problems.append("linked but not named: " + ", ".join(missing))
    extra = sorted(set(named) - set(linked))
    if extra:
        problems.append("named but not linked: " + ", ".join(extra))
    duplicates = sorted({n for n in named if named.count(n) > 1})
    if duplicates:
        problems.append("named twice: " + ", ".join(duplicates))

    count_match = COUNT.search(paragraph)
    word = count_match.group(1) if count_match else ""
    declared = word_to_int(word) if word else None
    if declared is None:
        problems.append(f"cannot read the count from '**{word}**'")
    elif declared != len(linked):
        problems.append(f"the header says {declared}, the registry links {len(linked)}")
    elif declared != len(named):
        problems.append(f"the header says {declared}, the list names {len(named)}")

    if problems:
        print("spec-status: SPECS.md and internal/collect/all/all.go disagree", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return fail(f"{len(named)} named, {len(linked)} linked")

    print(f"spec-status: ok — {len(linked)} collectors, named and counted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
