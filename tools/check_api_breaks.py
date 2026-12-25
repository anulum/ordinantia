# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — public Python API breaking-change gate
"""Enforce Griffe public API compatibility against a base Git revision."""

from __future__ import annotations

import argparse
import json
import re
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final, TextIO

import griffe
from dulwich.errors import (
    FileFormatException,
    NotGitRepository,
    ObjectMissing,
    WrongObjectException,
)
from dulwich.graph import find_merge_base
from dulwich.object_store import iter_tree_contents, tree_lookup_path
from dulwich.objects import Commit
from dulwich.objectspec import parse_commit, parse_object
from dulwich.repo import Repo

_GIT_ERRORS = (
    OSError,
    KeyError,
    ValueError,
    NotGitRepository,
    FileFormatException,
    WrongObjectException,
    ObjectMissing,
)

_IDENT_RE: Final[re.Pattern[str]] = re.compile(
    r"`([A-Za-z_][A-Za-z0-9_.]*)`"
    r"|\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\b"
)
_BREAK_SUBSECTIONS: Final[frozenset[str]] = frozenset({"### changed", "### removed"})


def _identifiers(text: str) -> set[str]:
    """Return the names in backticks and the dotted names of a text."""
    return {backticked or dotted for backticked, dotted in _IDENT_RE.findall(text)}


def _declared_breaking_identifiers(root: Path) -> frozenset[str] | None:
    """Extract the names that the unreleased changes declare as changed or removed.

    They stand in the ``removal`` news fragments, and in the Changed and Removed
    sections of ``## [Unreleased]`` for the entries older than the fragments.
    """
    try:
        text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
        fragments = [
            path.read_text(encoding="utf-8")
            for path in sorted((root / "changelog.d").glob("*.removal.md"))
        ]
    except OSError:
        return None
    declared: set[str] = set()
    for fragment in fragments:
        declared |= _identifiers(fragment.rpartition("-->")[2])
    in_unreleased = False
    in_break_section = False
    for line in text.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("## "):
            if in_unreleased:
                break
            in_unreleased = lower.startswith("## [unreleased]")
            continue
        if not in_unreleased:
            continue
        if lower.startswith("### "):
            in_break_section = lower in _BREAK_SUBSECTIONS
            continue
        if in_break_section:
            declared |= _identifiers(stripped)
    return frozenset(declared)


def _resolve_base_commit(repo: Repo, base: str, default_branch: str) -> Commit | None:
    """Resolve an explicit base, or use a common ancestor for a zero push base."""
    clean = base.strip()
    branch = default_branch.strip()
    if not clean or clean.startswith("-") or not branch or branch.startswith("-"):
        return None
    if set(clean) == {"0"}:
        ancestor = parse_commit(repo, parse_object(repo, branch).id)
        bases = find_merge_base(repo, [ancestor.id, repo.head()])
        return parse_commit(repo, bases[0]) if bases else None
    return parse_commit(repo, parse_object(repo, clean).id)


def _export_base_src(repo: Repo, commit: Commit, dest: Path) -> bool:
    """Materialise only regular files from the selected commit's source tree."""
    store = repo.object_store
    try:
        mode, tree = tree_lookup_path(store.__getitem__, commit.tree, b"src")
        if not stat.S_ISDIR(mode):
            return False
        for entry in iter_tree_contents(store, tree):
            if not stat.S_ISREG(entry.mode):
                return False
            relative = entry.path.decode("utf-8")
            if (
                "\\" in relative
                or ":" in relative
                or any(part in {"", ".", ".."} for part in relative.split("/"))
            ):
                return False
            target = dest / "src" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(store.get_raw(entry.sha)[1])
    except _GIT_ERRORS:
        return False
    return True


def _is_declared(obj_path: str, declared: frozenset[str]) -> bool:
    """Return True when ``obj_path`` matches a declared identifier."""
    return any(tok == obj_path or obj_path.endswith(f".{tok}") for tok in declared)


def check_api_breaks(
    root: Path,
    *,
    base: str,
    package: str = "ordinantia",
    default_branch: str = "origin/main",
) -> tuple[int, tuple[str, ...]]:
    """Compare ``package`` public API at ``base`` against ``root/src`` using Griffe."""
    declared = _declared_breaking_identifiers(root)
    if declared is None:
        return 2, ("missing_changelog",)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        try:
            with Repo(root) as repo:
                commit = _resolve_base_commit(repo, base, default_branch)
                if commit is None:
                    return 2, ("invalid_base_revision",)
                if not _export_base_src(repo, commit, tmp_root):
                    return 2, ("base_source_export_failed",)
        except _GIT_ERRORS:
            return 2, ("invalid_base_revision",)
        try:
            old_pkg = griffe.load(
                package,
                search_paths=[tmp_root / "src"],
                allow_inspection=False,
            )
            new_pkg = griffe.load(
                package,
                search_paths=[root / "src"],
                allow_inspection=False,
            )
            breaks = list(griffe.find_breaking_changes(old_pkg, new_pkg))
        except Exception:
            return 2, ("griffe_load_failed",)
    undeclared = tuple(
        sorted({b.obj.path for b in breaks if not _is_declared(b.obj.path, declared)})
    )
    if undeclared:
        return 1, undeclared
    return 0, ()


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the Griffe public API breaking-change CLI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root.")
    parser.add_argument("--package", default="ordinantia", help="Top-level package name.")
    parser.add_argument("--base", required=True, help="Base Git revision to compare against.")
    parser.add_argument(
        "--default-branch",
        default="origin/main",
        help="Fallback branch for all-zero base SHAs.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 4
    code, details = check_api_breaks(
        Path(args.root),
        base=args.base,
        package=args.package,
        default_branch=args.default_branch,
    )
    status = "pass" if code == 0 else ("breaking" if code == 1 else "refused")
    out = sys.stdout if stdout is None else stdout
    if args.json:
        out.write(
            json.dumps(
                {
                    "gate": "api_breaks",
                    "status": status,
                    "details": list(details),
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(f"api_breaks: {status}\n")
        for item in details:
            out.write(f"  - {item}\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
