# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — suppression-marker and pragma-ledger gate
"""Enforce zero unapproved lint, typing, security, skip or coverage-exclusion markers."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, TextIO, cast

_SCAN_DIRS: Final[tuple[str, ...]] = ("src", "tools", "tests")
_SKIP_PARTS: Final[frozenset[str]] = frozenset(
    {".git", ".venv", ".tool-cache", ".pytest_cache", ".mypy_cache", ".ruff_cache", "__pycache__"}
)
_FORBIDDEN_MARKER_RE: Final = re.compile(
    r"(?:"
    + r"#\s*(?:no"
    + r"qa\b|type:\s*ig"
    + r"nore\b|no"
    + r"sec\b)"
    + r"|\bpytest\.(?:sk"
    + r"ip|xf"
    + r"ail)\b"
    + r"|@pytest\.mark\.(?:sk"
    + r"ip|sk"
    + r"ipif|xf"
    + r"ail)\b"
    + r")"
)
_COVERAGE_EXCLUSION_RE: Final = re.compile(r"#\s*prag" + r"ma:\s*no\s*cover\b")
LEDGER_REL_PATH: Final = "tools/pragma_ledger.json"
LEDGER_SCHEMA_VERSION: Final = "ordinantia.pragma_ledger.v1"


@dataclass(frozen=True)
class MarkerIssue:
    """One located suppression-marker or pragma-ledger violation."""

    path: str
    line: int
    code: str


def _load_ledger(root: Path) -> tuple[list[tuple[str, str]], list[MarkerIssue]]:
    """Load and validate ``tools/pragma_ledger.json`` entries."""
    ledger_path = root / LEDGER_REL_PATH
    if not ledger_path.is_file():
        return [], [MarkerIssue(LEDGER_REL_PATH, 0, "missing_pragma_ledger")]
    try:
        raw = cast(object, json.loads(ledger_path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return [], [MarkerIssue(LEDGER_REL_PATH, 0, "invalid_pragma_ledger_json")]
    if not isinstance(raw, dict) or raw.get("schema_version") != LEDGER_SCHEMA_VERSION:
        return [], [MarkerIssue(LEDGER_REL_PATH, 0, "invalid_pragma_ledger_schema")]
    raw_entries = raw.get("entries")
    if not isinstance(raw_entries, list):
        return [], [MarkerIssue(LEDGER_REL_PATH, 0, "invalid_pragma_ledger_entries")]

    parsed: list[tuple[str, str]] = []
    issues: list[MarkerIssue] = []
    for entry in raw_entries:
        if not isinstance(entry, dict):
            issues.append(MarkerIssue(LEDGER_REL_PATH, 0, "invalid_ledger_entry"))
            continue
        rel_path = entry.get("path")
        match_sub = entry.get("match_substring")
        reason = entry.get("reason")
        if (
            not isinstance(rel_path, str)
            or not rel_path.strip()
            or not isinstance(match_sub, str)
            or not match_sub.strip()
            or not isinstance(reason, str)
            or not reason.strip()
        ):
            issues.append(MarkerIssue(LEDGER_REL_PATH, 0, "invalid_ledger_entry"))
            continue
        parsed.append((rel_path.strip(), match_sub.strip()))
    return parsed, issues


def _check_file_markers(
    file_path: Path,
    rel_posix: str,
    ledger_entries: list[tuple[str, str]],
    issues: list[MarkerIssue],
    used_indices: set[int],
) -> int:
    justified_hits = 0
    for lineno, line in enumerate(
        file_path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        if _FORBIDDEN_MARKER_RE.search(line):
            issues.append(MarkerIssue(rel_posix, lineno, "forbidden_suppression_marker"))
        if _COVERAGE_EXCLUSION_RE.search(line):
            matched_idx = next(
                (
                    idx
                    for idx, (entry_path, entry_sub) in enumerate(ledger_entries)
                    if entry_path == rel_posix and entry_sub in line
                ),
                None,
            )
            if matched_idx is None:
                issues.append(MarkerIssue(rel_posix, lineno, "unledgered_coverage_exclusion"))
            else:
                used_indices.add(matched_idx)
                justified_hits += 1
    return justified_hits


def validate_suppression_markers(root: Path) -> tuple[tuple[MarkerIssue, ...], int]:
    """Scan ``src/``, ``tools/`` and ``tests/`` against marker rules and ledger."""
    ledger_entries, issues = _load_ledger(root)
    used_indices: set[int] = set()
    justified_hits = 0

    for top in _SCAN_DIRS:
        base = root / top
        if not base.is_dir():
            continue
        for file_path in sorted(base.rglob("*.py")):
            rel_parts = file_path.relative_to(root).parts
            if any(part in _SKIP_PARTS for part in rel_parts):
                continue
            rel_posix = file_path.relative_to(root).as_posix()
            justified_hits += _check_file_markers(
                file_path, rel_posix, ledger_entries, issues, used_indices
            )

    for idx, (entry_path, _entry_sub) in enumerate(ledger_entries):
        if idx not in used_indices:
            issues.append(MarkerIssue(entry_path, 0, "stale_ledger_entry"))

    return tuple(issues), justified_hits


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the suppression-marker gate CLI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 4
    issues, justified_count = validate_suppression_markers(Path(args.root))
    status = "pass" if not issues else "refused"
    out = sys.stdout if stdout is None else stdout
    if args.json:
        out.write(
            json.dumps(
                {
                    "gate": "suppression_markers",
                    "status": status,
                    "justified_pragma_count": justified_count,
                    "reasons": [{"path": i.path, "line": i.line, "code": i.code} for i in issues],
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(f"suppression_markers: {status} (justified_exclusions={justified_count})\n")
    return 0 if not issues else 2


if __name__ == "__main__":
    raise SystemExit(main())
