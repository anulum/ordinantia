# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — GitHub workflow security policy gate
"""Enforce read-only permissions, bounded timeouts and SHA-pinned actions."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

REQUIRED_WORKFLOWS = frozenset(
    {
        "ci.yml",
        "codeql.yml",
        "dependency-review.yml",
        "docs.yml",
        "pre-commit.yml",
        "sbom.yml",
        "scorecard.yml",
        "security-audit.yml",
    }
)
PINNED_ACTION_RE = re.compile(
    r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}|docker://[^\s@]+@sha256:[0-9a-f]{64})$"
)
# Both patterns read a value of any form, with or without a comment behind it, so that a line
# which the policy does not know is refused instead of being passed over.
USES_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?uses:[ \t]*(.*?)(?:[ \t]+#.*)?[ \t]*$", re.MULTILINE)
TIMEOUT_RE = re.compile(r"^[ \t]*timeout-minutes:[ \t]*(.*?)(?:[ \t]+#.*)?[ \t]*$", re.MULTILINE)
BOUNDED_TIMEOUT_RE = re.compile(r"[1-9]|[12][0-9]|30")
WRITE_PERM_RE = re.compile(r"^\s*[a-z-]+:\s*write\b", re.MULTILINE | re.IGNORECASE)


@dataclass(frozen=True)
class WorkflowIssue:
    """One located workflow-policy violation."""

    path: str
    code: str


def validate_workflow_policy(root: Path) -> tuple[WorkflowIssue, ...]:
    """Inspect ``.github/workflows`` for repository policy compliance."""
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return (WorkflowIssue(".github/workflows", "missing_workflow_dir"),)
    files = {p.name for p in wf_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}}
    issues: list[WorkflowIssue] = []
    for req in sorted(REQUIRED_WORKFLOWS - files):
        issues.append(WorkflowIssue(f".github/workflows/{req}", "missing_required_workflow"))
    for extra in sorted(files - REQUIRED_WORKFLOWS):
        issues.append(WorkflowIssue(f".github/workflows/{extra}", "unapproved_workflow"))
    for name in sorted(files & REQUIRED_WORKFLOWS):
        rel = f".github/workflows/{name}"
        text = (wf_dir / name).read_text(encoding="utf-8")
        if "contents: read" not in text or WRITE_PERM_RE.search(text):
            issues.append(WorkflowIssue(rel, "permissions_not_read_only"))
        timeouts = TIMEOUT_RE.findall(text)
        if not timeouts or any(BOUNDED_TIMEOUT_RE.fullmatch(t) is None for t in timeouts):
            issues.append(WorkflowIssue(rel, "timeout_unbounded"))
        uses = USES_RE.findall(text)
        if not uses or any(PINNED_ACTION_RE.fullmatch(u) is None for u in uses):
            issues.append(WorkflowIssue(rel, "unpinned_action"))
    return tuple(issues)


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the workflow-policy CLI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 4
    issues = validate_workflow_policy(Path(args.root))
    status = "pass" if not issues else "refused"
    out = sys.stdout if stdout is None else stdout
    if args.json:
        out.write(
            json.dumps(
                {
                    "gate": "workflow_policy",
                    "status": status,
                    "reasons": [{"path": i.path, "code": i.code} for i in issues],
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(f"workflow_policy: {status}\n")
    return 0 if not issues else 2


if __name__ == "__main__":
    raise SystemExit(main())
