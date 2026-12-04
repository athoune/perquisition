#!/usr/bin/env python3
"""Cut a release: the fixture first, the tag second.

A git tag names a tree, and this repository publishes two artifacts from that
tree: `schema/envelope.schema.json` and `schema/fixtures/audit-offline.json`.
A consumer vendors them at a tag, so the fixture read at `vX.Y` must be the one
built by `vX.Y`. The old procedure did it backwards:

    git tag v0.9.0 && git push origin v0.9.0
    make fixture
    git add schema/fixtures/audit-offline.json && git commit

The tag landed on the commit *before* the regenerated fixture, so
`v0.9.0:schema/fixtures/audit-offline.json` still carried `0.8.0`. The fixture
that matched the tag only existed on `main` afterwards, where no consumer
looks: `tools/refresh-upstream` in the reference library fetched a fixture
naming the previous release, and the one thing a tag was supposed to rule out
is exactly what it delivered.

This tool performs the order that cannot have that hole:

    make release-tag TAG=v0.10.0     # or TAG=minor, TAG=patch

  1. preflight: clean tree, on `main`, not behind origin, tag unused;
  2. `make check`: the gate before review, so a tag never points at a tree
     that fails its own tests;
  3. `make fixture VERSION=v0.10.0`: regenerate the fixture from a *stamped*
     build, and refuse it unless it names the tag being cut;
  4. commit the fixture, with a message that says why it is its own commit;
  5. tag that commit, annotated, and verify the tag carries the fixture it
     names.

Step 3 builds at the pre-commit HEAD, so the fixture records that commit: a
file cannot name the commit that contains it. The tag adds only the fixture,
so the code the fixture was built from is the code at the tag, and
`make check-release` asserts that the recorded commit is an ancestor of it.

The tag is stable semver only (`vX.Y` or `vX.Y.Z`). A prerelease suffix is
refused because it is not what the reference library accepts either: its
refresh tool matches `vX.Y[.Z]` and nothing looser.

It does not push. Publishing is the maintainer's decision; the last line
prints the two commands that do it.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "schema" / "fixtures" / "audit-offline.json"
TAG_PREFIX = "v"
DEFAULT_BRANCH = "main"
PROJECT = "perquisition"

# What a release may be: `0.10`, `0.10.0`, `v0.10.0`, or a bump keyword.
_INPUT = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?$")
# What a tag must be, exactly: the reference library refuses anything looser,
# and a tag its consumer cannot vendor is not a release.
_STABLE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
_KEYWORDS = ("major", "minor", "patch")


class ReleaseError(RuntimeError):
    pass


def run(args: list[str], check: bool = True, input: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, cwd=ROOT, text=True, capture_output=True, check=check, input=input
    )


def git(*args: str, check: bool = True) -> str:
    return run(["git", *args], check=check).stdout.strip()


def parts_of(text: str) -> tuple[int, int, int]:
    match = _INPUT.match(text.strip())
    if match is None:
        raise ReleaseError(
            f"{text!r} is not a release version: expected MAJOR.MINOR[.PATCH], "
            f"a v-prefixed tag, or one of {', '.join(_KEYWORDS)}"
        )
    return int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)


def current_release() -> tuple[int, int, int]:
    """The highest stable tag, not the nearest one.

    `git describe` answers "closest reachable tag", which on a branch that
    cherry-picked an older release can be behind the highest version. Sorting
    the stable tags is what makes `TAG=patch` mean "after the newest release".
    """
    tags = [
        line
        for line in git("tag", "--list", f"{TAG_PREFIX}*", "--sort=-v:refname").splitlines()
        if _STABLE_TAG.match(line)
    ]
    if not tags:
        raise ReleaseError(
            f"no {TAG_PREFIX}X.Y.Z tag exists yet: pass an explicit version "
            "for the first release (e.g. TAG=0.1.0)"
        )
    major, minor, patch = (int(n) for n in _STABLE_TAG.match(tags[0]).groups())
    return major, minor, patch


def next_release(part: str) -> tuple[int, int, int]:
    if _INPUT.match(part.strip()):
        return parts_of(part)
    if part not in _KEYWORDS:
        raise ReleaseError(
            f"{part!r}: expected major, minor, patch, or an explicit X.Y[.Z]"
        )
    major, minor, patch = current_release()
    if part == "major":
        return major + 1, 0, 0
    if part == "minor":
        return major, minor + 1, 0
    return major, minor, patch + 1


def preflight(branch: str) -> None:
    if git("rev-parse", "--is-inside-work-tree") != "true":
        raise ReleaseError(f"{ROOT} is not a git repository")

    dirty = git("status", "--porcelain=v1", "--untracked-files=normal")
    if dirty:
        raise ReleaseError(
            "the working tree is not clean, and a release must not decide what "
            "to leave out:\n  " + "\n  ".join(dirty.splitlines())
        )

    current = git("rev-parse", "--abbrev-ref", "HEAD")
    if current != branch:
        raise ReleaseError(
            f"on branch {current!r}, not {branch!r}: you tag what you push. "
            f"If this is deliberate, pass --branch {current}."
        )

    # A tag on a commit origin has already moved past would be a tag on the
    # wrong history. An unreachable origin is not a reason to refuse: the
    # maintainer may be on a plane, and the tag is local until it is pushed.
    try:
        run(["git", "fetch", "--quiet", "origin"], check=True)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        print(
            "warning: could not reach origin; skipping the up-to-date check",
            file=sys.stderr,
        )
        return
    upstream = run(
        ["git", "rev-parse", "--verify", "--quiet", f"origin/{branch}"], check=False
    )
    if upstream.returncode != 0:
        return
    behind = run(
        ["git", "merge-base", "--is-ancestor", f"origin/{branch}", "HEAD"], check=False
    )
    if behind.returncode != 0:
        raise ReleaseError(
            f"origin/{branch} has commits this checkout does not have: pull or "
            "merge first, or the tag lands on a history that is about to change"
        )


def refuse_existing_tag(tag: str) -> None:
    if run(
        ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}"], check=False
    ).returncode == 0:
        raise ReleaseError(f"tag {tag} already exists locally; tags are never moved")
    remote = run(["git", "ls-remote", "--tags", "origin", tag], check=False)
    if remote.returncode == 0 and remote.stdout.strip():
        raise ReleaseError(
            f"tag {tag} already exists on origin; a moved tag breaks every past report"
        )


def fixture_at(ref: str | None) -> dict:
    """The fixture in the working tree, or in a tag's tree (never both)."""
    if ref is None:
        text = FIXTURE.read_text(encoding="utf-8")
    else:
        path = FIXTURE.relative_to(ROOT).as_posix()
        text = run(["git", "show", f"{ref}:{path}"], check=False).stdout
        if not text:
            raise ReleaseError(
                f"{ref} carries no {path}: the tag was cut before the fixture "
                "existed, or from a tree that never had it"
            )
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReleaseError(f"{ref or 'working tree'}: fixture is not JSON: {exc}") from exc


def is_shallow() -> bool:
    """A grafted history cannot prove ancestry, only look like it."""
    result = run(["git", "rev-parse", "--is-shallow-repository"], check=False)
    return result.returncode == 0 and result.stdout.strip() == "true"


def check_fixture(env: dict, expected: str, where: str) -> tuple[str, str]:
    """The fixture must name the release, from a real commit.

    This is the assertion the old procedure could not make, because the
    fixture it published at the tag did not exist yet when the tag was made.
    """
    probe = env.get("probe") or {}
    version = probe.get("version")
    commit = probe.get("commit")
    if version != expected:
        raise ReleaseError(
            f"{where}: fixture names probe {version!r}, expected {expected!r}. "
            "The fixture was regenerated after the tag — a tag is never moved, "
            "so cut the release again from a commit that carries it."
        )
    if not commit or commit == "unknown":
        raise ReleaseError(
            f"{where}: fixture carries no build commit: it came from `go run`, "
            "whose buildinfo placeholders name no release"
        )
    resolved = run(["git", "rev-parse", "--verify", f"{commit}^{{commit}}"], check=False)
    if resolved.returncode != 0:
        if is_shallow():
            raise ReleaseError(
                f"{where}: fixture says commit {commit!r}, which this clone does "
                f"not carry: it is shallow (depth-limited), so the build commit "
                f"is outside what was fetched. The fixture is not wrong, the "
                f"checkout is incomplete — fetch the full history and re-run."
            )
        raise ReleaseError(
            f"{where}: fixture says commit {commit!r}, which is not in this repository"
        )
    return version, resolved.stdout.strip()


def check_release(tag: str) -> None:
    match = _STABLE_TAG.match(tag)
    if match is None:
        raise ReleaseError(
            f"{tag!r} is not a stable release tag: expected vX.Y[.Z], the form "
            "the reference library's refresh tool accepts. Pass VERSION=vX.Y.Z "
            "if HEAD is not exactly on the tag."
        )
    if run(
        ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}"], check=False
    ).returncode != 0:
        raise ReleaseError(f"{tag} is not a tag in this repository")
    # Answer before reading anything: in a grafted history `merge-base
    # --is-ancestor` reports "no" for a commit whose missing parents are the
    # reason, which would fail a release over the shape of the clone.
    if is_shallow():
        raise ReleaseError(
            f"{tag}: this clone is shallow, so it cannot tell whether the "
            "fixture's build commit is an ancestor of the tag. That is a limit "
            "of the checkout, not of the release: fetch the full history "
            "(actions/checkout `fetch-depth: 0`) and run this again."
        )
    expected = ".".join(str(int(group)) for group in match.groups())
    env = fixture_at(tag)
    version, commit = check_fixture(env, expected, f"tag {tag}")
    if run(["git", "merge-base", "--is-ancestor", commit, tag], check=False).returncode != 0:
        raise ReleaseError(
            f"tag {tag}: the fixture was built from {commit[:7]}, which is not "
            "an ancestor of the tag. The audit describes code the tag does not "
            "contain, so it cannot be regenerated from the tag."
        )
    print(f"{tag}: fixture names probe {version} built from {commit[:7]}, and the tag carries it")


def gate(command: list[str]) -> subprocess.CompletedProcess[str]:
    result = run(command, check=False)
    if result.returncode != 0:
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        raise ReleaseError(
            f"`{' '.join(command)}` failed; nothing was committed or tagged"
        )
    return result


def commit_message(tag: str, parent: str) -> tuple[str, str]:
    subject = f"release: {tag}"
    body = (
        "Regenerate the offline fixture at the release version and commit it\n"
        f"before the tag, so the tree {tag} points at carries the fixture {tag}\n"
        "names. The old order tagged first and committed the fixture\n"
        "afterwards: a consumer vendoring schema/fixtures/audit-offline.json at\n"
        "the tag received the previous release's audit.\n"
        "\n"
        "`make release-tag` performs the order that cannot have that hole, and\n"
        "`make check-release` asserts the result from the tag itself.\n"
        "\n"
        f"probe.version {tag.removeprefix(TAG_PREFIX)}, built from {parent[:7]}."
    )
    return subject, body


def release(part: str, branch: str, dry_run: bool) -> None:
    preflight(branch)
    major, minor, patch = next_release(part)
    target = f"{major}.{minor}.{patch}"
    tag = f"{TAG_PREFIX}{target}"
    refuse_existing_tag(tag)

    print(f"{PROJECT}: cut {tag}")
    if dry_run:
        print(
            "dry run: would run `make check`, regenerate the fixture with "
            f"VERSION={tag}, commit it, and tag that commit; nothing changed"
        )
        return

    # The gate runs on the code the fixture is about to be built from. Doing
    # it first means a failing test leaves a clean tree and no fixture churn.
    print("gate: make check")
    gate(["make", "check"])

    parent = git("rev-parse", "HEAD")
    print(f"fixture: regenerating with VERSION={tag}")
    gate(["make", "fixture", f"VERSION={tag}"])
    version, built_from = check_fixture(fixture_at(None), target, "working tree")
    # Regeneration can add a field the schema has never seen; the schema is
    # closed, so this is the check that turns that into a failed release.
    print("gate: make check-schema")
    gate(["make", "check-schema"])

    fixture_path = FIXTURE.relative_to(ROOT).as_posix()
    git("add", fixture_path)
    staged = run(["git", "diff", "--cached", "--quiet"], check=False).returncode != 0

    subject, body = commit_message(tag, parent)
    committed = False
    tagged = False
    try:
        if staged:
            git("commit", "-m", subject, "-m", body)
            committed = True
        else:
            # Only the clock's second is missing: the fixture already names
            # this release, and tagging the current commit is still correct.
            print("fixture: already current, nothing to commit")
        git("tag", "-a", tag, "-m", tag)
        tagged = True
        # Verify from the tag, not from the working tree: the tag is the thing
        # a consumer reads, and it is the only state that must be right.
        check_release(tag)
    except BaseException:
        # Leave the tree exactly as preflight found it. A half-release is
        # worse than no release: the tag may be local, but the commit is not.
        if tagged:
            run(["git", "tag", "-d", tag], check=False)
        if committed:
            run(["git", "reset", "--hard", parent], check=False)
        elif staged:
            run(["git", "reset", "--quiet"], check=False)
            run(["git", "checkout", "--", fixture_path], check=False)
        raise

    print(f"tagged {tag} at {git('rev-parse', '--short', 'HEAD')}")
    print(f"fixture: probe {version}, built from {built_from[:7]} (an ancestor of the tag)")
    print(f"publish:  git push origin {branch} && git push origin {tag}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("part", nargs="?", help="major, minor, patch, or an explicit X.Y[.Z]")
    parser.add_argument(
        "--verify", metavar="TAG", help="check an existing tag carries the fixture it names"
    )
    parser.add_argument("--branch", default=DEFAULT_BRANCH, help="branch a release may start from")
    parser.add_argument("--dry-run", action="store_true", help="say what would happen, change nothing")
    args = parser.parse_args(argv)

    try:
        if args.verify is not None:
            check_release(args.verify)
            return 0
        if args.part is None:
            parser.error("a version or bump keyword is required unless --verify is used")
        release(args.part, args.branch, args.dry_run)
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as exc:
        print(f"error: {exc.cmd[0]} failed\n{exc.stderr}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
