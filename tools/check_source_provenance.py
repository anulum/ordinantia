# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — SPDX header and public-surface hygiene gate
"""Verify diff-aware SPDX provenance headers and public-surface cleanliness."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, TextIO

MIN_SPDX_END_YEAR: Final[int] = 2026
HASH_HEADER_PREFIX = (
    "# " + "SPDX-License-" + "Identifier: AGPL-3.0-or-later",
    "# Commercial license available",
)
HASH_HEADER_SUFFIX = (
    "# ORCID: 0009-0009-3560-0851",
    "# Contact: www.anulum.li | protoscience@anulum.li",
)
HTML_HEADER_PREFIX = (
    "<!--",
    "SPDX-License-" + "Identifier: AGPL-3.0-or-later",
    "Commercial license available",
)
HTML_HEADER_SUFFIX = (
    "ORCID: 0009-0009-3560-0851",
    "Contact: www.anulum.li | protoscience@anulum.li",
)
_CONCEPTS_RE: Final[re.Pattern[str]] = re.compile(
    r"^© Concepts 1996–([0-9]{4}) Miroslav Šotek\. All rights reserved\.$"
)
_CODE_RE: Final[re.Pattern[str]] = re.compile(
    r"^© Code 2020–([0-9]{4}) Miroslav Šotek\. All rights reserved\.$"
)
_SIDECAR_CONCEPTS_RE: Final[re.Pattern[str]] = re.compile(
    r"^SPDX-FileCopyrightText: 1996-([0-9]{4}) Miroslav Šotek "
    r"<protoscience@anulum\.li> \(concepts\)$"
)
_SIDECAR_CODE_RE: Final[re.Pattern[str]] = re.compile(
    r"^SPDX-FileCopyrightText: 2020-([0-9]{4}) Miroslav Šotek "
    r"<protoscience@anulum\.li> \(code\)$"
)
EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        ".tool-cache",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "__pycache__",
        "LICENSES",
        "site",
        "dist",
        "build",
    }
)
HASH_SUFFIXES = frozenset({".py", ".yml", ".yaml", ".toml", ".ini"})
FORBIDDEN_PUBLIC_RE = re.compile(
    r"\.coordination/|04_ARCANE_SAPIENCE/|/home/anulum|/media/anulum"
    r"|scpn[- ]control[- ]infinity"
    r"|\b(?:comprehensive|robust|leveraging|in order to|world-class|best-in-class|etalon)\b",
    re.IGNORECASE,
)
INTERNAL_PREVIEW_LEAK_RE = re.compile(
    r"<!--\s*uwg-internal-preview:\s*do-not-publish\s*-->",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ProvenanceIssue:
    """One located header or public-hygiene violation."""

    path: str
    code: str


def current_spdx_end_year(now_utc: datetime | None = None) -> int:
    """Return the active UTC end year for newly created or modified provenance headers."""
    instant = datetime.now(UTC) if now_utc is None else now_utc.astimezone(UTC)
    return instant.year


def _parse_header_year(concepts_line: str, code_line: str, *, active_year: int) -> int | None:
    """Return the validated matching copyright end year or None when malformed/out-of-range."""
    m_concepts = _CONCEPTS_RE.fullmatch(concepts_line)
    m_code = _CODE_RE.fullmatch(code_line)
    if m_concepts is None or m_code is None or m_concepts.group(1) != m_code.group(1):
        return None
    year = int(m_concepts.group(1))
    if not (MIN_SPDX_END_YEAR <= year <= active_year):
        return None
    return year


def _validate_hash_header_year(lines: Sequence[str], *, active_year: int) -> int | None:
    """Validate a hash-prefixed 7-line SPDX header and return its end year."""
    if (
        len(lines) < 7
        or tuple(lines[:2]) != HASH_HEADER_PREFIX
        or tuple(lines[4:6]) != HASH_HEADER_SUFFIX
        or not lines[2].startswith("# ")
        or not lines[3].startswith("# ")
        or not lines[6].startswith("# ORDINANTIA — ")
    ):
        return None
    return _parse_header_year(lines[2][2:], lines[3][2:], active_year=active_year)


def _validate_html_header_year(lines: Sequence[str], *, active_year: int) -> int | None:
    """Validate an HTML-commented Markdown SPDX header and return its end year."""
    if (
        len(lines) < 9
        or tuple(lines[:3]) != HTML_HEADER_PREFIX
        or tuple(lines[5:7]) != HTML_HEADER_SUFFIX
        or not lines[7].startswith("ORDINANTIA — ")
        or lines[8] != "-->"
    ):
        return None
    return _parse_header_year(lines[3], lines[4], active_year=active_year)


def _validate_license_sidecar_year(lines: Sequence[str], *, active_year: int) -> int | None:
    """Validate a `.license` attribution sidecar header and SPDX-FileCopyrightText lines."""
    if (
        len(lines) < 9
        or tuple(lines[:2]) != HTML_HEADER_PREFIX[1:]
        or tuple(lines[4:6]) != HTML_HEADER_SUFFIX
        or not lines[6].startswith("ORDINANTIA — ")
    ):
        return None
    year = _parse_header_year(lines[2], lines[3], active_year=active_year)
    m_sc = _SIDECAR_CONCEPTS_RE.fullmatch(lines[7])
    m_sd = _SIDECAR_CODE_RE.fullmatch(lines[8])
    if (
        year is None
        or m_sc is None
        or m_sd is None
        or int(m_sc.group(1)) != year
        or int(m_sd.group(1)) != year
    ):
        return None
    return year


def _parse_porcelain_z(raw: bytes) -> frozenset[str]:
    """Parse ``git status --porcelain=v1 -z`` bytes, consuming rename/copy original paths."""
    tokens = raw.split(b"\0")
    touched: set[str] = set()
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if len(entry) < 4:
            continue
        xy = entry[:2]
        path = entry[3:].decode("utf-8", "strict")
        if b"R" in xy or b"C" in xy:
            idx += 1
        if xy not in {b"D ", b" D", b"DD"}:
            touched.add(path)
    return frozenset(touched)


def _run_git_bytes(root: Path, args: Sequence[str]) -> bytes | None:
    """Run ``git -C <root> <args>`` and return stdout bytes, or None on any failure."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _detect_git_touched_paths(
    root: Path,
    *,
    base_ref: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[frozenset[str], tuple[ProvenanceIssue, ...]]:
    """Compute touched POSIX paths from optional ``base_ref...HEAD`` diff plus local status."""
    eff_env = os.environ if env is None else env
    in_ci = (
        eff_env.get("CI", "").strip().lower() in {"1", "true", "yes"}
        or eff_env.get("GITHUB_ACTIONS", "").strip().lower() == "true"
    )
    clean_base = (base_ref or "").strip()
    if in_ci and not clean_base:
        return frozenset(), (ProvenanceIssue(".", "missing_ci_base_ref"),)
    if clean_base.startswith("-"):
        return frozenset(), (ProvenanceIssue(".", "invalid_base_ref"),)
    if not (root / ".git").exists():
        if clean_base:
            return frozenset(), (ProvenanceIssue(".", "git_diff_failed"),)
        return frozenset(), ()

    touched: set[str] = set()
    if clean_base:
        rev_out = _run_git_bytes(
            root,
            ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{clean_base}^{{commit}}"],
        )
        if rev_out is None:
            return frozenset(), (ProvenanceIssue(".", "git_diff_failed"),)
        resolved_base = rev_out.decode("utf-8", "strict").strip()
        diff_out = _run_git_bytes(
            root,
            [
                "diff",
                "--name-only",
                "-z",
                "--no-renames",
                "--diff-filter=AM",
                f"{resolved_base}...HEAD",
            ],
        )
        if diff_out is None:
            return frozenset(), (ProvenanceIssue(".", "git_diff_failed"),)
        for raw_path in diff_out.split(b"\0"):
            if raw_path:
                touched.add(raw_path.decode("utf-8", "strict"))

    status_out = _run_git_bytes(
        root,
        ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames"],
    )
    if status_out is None:
        return frozenset(), (ProvenanceIssue(".", "git_status_failed"),)
    touched.update(_parse_porcelain_z(status_out))
    return frozenset(touched), ()


def _iter_source_files(root: Path) -> list[Path]:
    """Return sorted maintained source files outside excluded cache directories."""
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def validate_source_provenance(
    root: Path,
    *,
    now_utc: datetime | None = None,
    touched_paths: AbstractSet[str] | None = None,
    base_ref: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[ProvenanceIssue, ...]:
    """Check diff-aware canonical SPDX headers and scan public text for forbidden leaks."""
    active_year = current_spdx_end_year(now_utc)
    if touched_paths is None:
        touched, git_issues = _detect_git_touched_paths(root, base_ref=base_ref, env=env)
        issues: list[ProvenanceIssue] = list(git_issues)
    else:
        touched = frozenset(touched_paths)
        issues = []
    for path in _iter_source_files(root):
        rel = path.relative_to(root).as_posix()
        if path.suffix in {".png", ".jpg", ".jpeg", ".webp"} or path.name == "py.typed":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            issues.append(ProvenanceIssue(rel, "unreadable_text"))
            continue
        lines = text.splitlines()
        header_year: int | None = None
        if path.suffix in HASH_SUFFIXES or path.name in {"Makefile", "CITATION.cff"}:
            header_year = _validate_hash_header_year(lines, active_year=active_year)
            if header_year is None:
                issues.append(ProvenanceIssue(rel, "missing_hash_header"))
        elif path.suffix == ".md":
            header_year = _validate_html_header_year(lines, active_year=active_year)
            if header_year is None:
                issues.append(ProvenanceIssue(rel, "missing_html_header"))
        elif path.suffix == ".license":
            header_year = _validate_license_sidecar_year(lines, active_year=active_year)
            if header_year is None:
                issues.append(ProvenanceIssue(rel, "missing_license_header"))
        if header_year is not None and rel in touched and header_year < active_year:
            issues.append(ProvenanceIssue(rel, "stale_header_year"))
        # Skip self-definition lines inside check_source_provenance.py / tests
        is_preview_leak = path.suffix != ".py" and INTERNAL_PREVIEW_LEAK_RE.search(text) is not None
        if is_preview_leak or (
            rel
            not in {
                ".gitignore",
                "LICENSE",
                "tools/check_source_provenance.py",
                "tools/check_commit_message.py",
                "tests/test_repository_gates.py",
            }
            and FORBIDDEN_PUBLIC_RE.search(text)
        ):
            issues.append(ProvenanceIssue(rel, "forbidden_public_text"))
    return tuple(issues)


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the source-provenance CLI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root.")
    parser.add_argument(
        "--base",
        default=None,
        help="Base Git revision for diff-aware copyright year enforcement.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 4
    issues = validate_source_provenance(Path(args.root), base_ref=args.base)
    status = "pass" if not issues else "refused"
    out = sys.stdout if stdout is None else stdout
    if args.json:
        out.write(
            json.dumps(
                {
                    "gate": "source_provenance",
                    "status": status,
                    "reasons": [{"path": i.path, "code": i.code} for i in issues],
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(f"source_provenance: {status}\n")
    return 0 if not issues else 2


if __name__ == "__main__":
    raise SystemExit(main())
