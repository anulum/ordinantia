# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — SPDX header and public-surface hygiene gate
"""Verify canonical SPDX provenance headers and public-surface cleanliness."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

HASH_HEADER_LINES = (
    "# " + "SPDX-License-" + "Identifier: AGPL-3.0-or-later",
    "# Commercial license available",
    "# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.",
    "# © Code 2020–2026 Miroslav Šotek. All rights reserved.",
    "# ORCID: 0009-0009-3560-0851",
    "# Contact: www.anulum.li | protoscience@anulum.li",
)
HTML_HEADER_LINES = (
    "<!--",
    "SPDX-License-" + "Identifier: AGPL-3.0-or-later",
    "Commercial license available",
    "© Concepts 1996–2026 Miroslav Šotek. All rights reserved.",
    "© Code 2020–2026 Miroslav Šotek. All rights reserved.",
    "ORCID: 0009-0009-3560-0851",
    "Contact: www.anulum.li | protoscience@anulum.li",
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
    r"|\b(?:comprehensive|robust|leveraging|in order to|world-class|best-in-class|etalon)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ProvenanceIssue:
    """One located header or public-hygiene violation."""

    path: str
    code: str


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


def validate_source_provenance(root: Path) -> tuple[ProvenanceIssue, ...]:
    """Check canonical SPDX headers and scan public text for forbidden leaks."""
    issues: list[ProvenanceIssue] = []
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
        if path.suffix in HASH_SUFFIXES or path.name in {"Makefile", "CITATION.cff"}:
            if (
                tuple(lines[:6]) != HASH_HEADER_LINES
                or len(lines) < 7
                or not lines[6].startswith("# ORDINANTIA — ")
            ):
                issues.append(ProvenanceIssue(rel, "missing_hash_header"))
        elif path.suffix == ".md" and (
            tuple(lines[:7]) != HTML_HEADER_LINES
            or len(lines) < 9
            or not lines[7].startswith("ORDINANTIA — ")
            or lines[8] != "-->"
        ):
            issues.append(ProvenanceIssue(rel, "missing_html_header"))
        # Skip self-definition lines inside check_source_provenance.py / tests
        if rel not in {
            ".gitignore",
            "LICENSE",
            "tools/check_source_provenance.py",
            "tools/check_commit_message.py",
            "tests/test_repository_gates.py",
        } and FORBIDDEN_PUBLIC_RE.search(text):
            issues.append(ProvenanceIssue(rel, "forbidden_public_text"))
    return tuple(issues)


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the source-provenance CLI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 4
    issues = validate_source_provenance(Path(args.root))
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


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
