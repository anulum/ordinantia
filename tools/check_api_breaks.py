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
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final, TextIO

import griffe

_IDENT_RE: Final[re.Pattern[str]] = re.compile(
    r"`([A-Za-z_][A-Za-z0-9_.]*)`"
    r"|\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\b"
)
_BREAK_SUBSECTIONS: Final[frozenset[str]] = frozenset({"### changed", "### removed"})


def _declared_breaking_identifiers(changelog_path: Path) -> frozenset[str] | None:
    """Extract declared identifiers under ``## [Unreleased]`` Changed/Removed sections."""
    try:
        text = changelog_path.read_text(encoding="utf-8")
    except OSError:
        return None
    declared: set[str] = set()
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
        if not in_break_section:
            continue
        for backticked, dotted in _IDENT_RE.findall(stripped):
            declared.add(backticked or dotted)
    return frozenset(declared)


def _run_git(root: Path, args: Sequence[str]) -> subprocess.CompletedProcess[bytes] | None:
    """Run ``git -C <root> <args>`` and return CompletedProcess, or None on any failure."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    return proc if proc.returncode == 0 else None


def _resolve_base_commit(root: Path, base: str, default_branch: str) -> str | None:
    """Resolve ``base`` (or merge-base for all-zeros) to a verified commit SHA."""
    clean = base.strip()
    clean_branch = default_branch.strip()
    if not clean or clean.startswith("-") or not clean_branch or clean_branch.startswith("-"):
        return None
    if set(clean) == {"0"}:
        mb = _run_git(root, ["merge-base", "--end-of-options", clean_branch, "HEAD"])
        if mb is None:
            return None
        clean = mb.stdout.decode("utf-8", "strict").strip()
    rev = _run_git(
        root,
        ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{clean}^{{commit}}"],
    )
    if rev is None:
        return None
    return rev.stdout.decode("utf-8", "strict").strip()


def _export_base_src(root: Path, commit: str, dest: Path) -> bool:
    """Export ``src`` from ``commit`` via ``git archive`` into ``dest``."""
    proc = _run_git(root, ["archive", "--format=tar", commit, "src"])
    if proc is None:
        return False
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as archive:
        for member in archive:
            if not (member.isdir() or member.isfile()):
                return False
            archive.extract(member, dest, filter="data")
    return True


def _is_declared(obj_path: str, declared: frozenset[str]) -> bool:
    """Return True when ``obj_path`` matches a declared identifier in CHANGELOG.md."""
    return any(tok == obj_path or obj_path.endswith(f".{tok}") for tok in declared)


def check_api_breaks(
    root: Path,
    *,
    base: str,
    package: str = "ordinantia",
    default_branch: str = "origin/main",
) -> tuple[int, tuple[str, ...]]:
    """Compare ``package`` public API at ``base`` against ``root/src`` using Griffe."""
    declared = _declared_breaking_identifiers(root / "CHANGELOG.md")
    if declared is None:
        return 2, ("missing_changelog",)
    commit = _resolve_base_commit(root, base, default_branch)
    if commit is None:
        return 2, ("invalid_base_revision",)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        if not _export_base_src(root, commit, tmp_root):
            return 2, ("base_source_export_failed",)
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
