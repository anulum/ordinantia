# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — local repository preflight orchestration
"""Run every local Tier 0 v2 verification gate fail-closed."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from check_repository_metadata import validate_repository_metadata
from check_source_provenance import validate_source_provenance
from check_suppression_markers import validate_suppression_markers
from check_workflow_policy import validate_workflow_policy


def run_preflight(root: Path, *, base_ref: str | None = None) -> tuple[int, dict[str, object]]:
    """Execute metadata, provenance, workflow and suppression-marker gates against ``root``."""
    meta = validate_repository_metadata(root)
    prov = validate_source_provenance(root, base_ref=base_ref)
    wf = validate_workflow_policy(root)
    marks, justified_count = validate_suppression_markers(root)
    checks = {
        "repository_metadata": [{"path": i.path, "code": i.code} for i in meta],
        "source_provenance": [{"path": i.path, "code": i.code} for i in prov],
        "workflow_policy": [{"path": i.path, "code": i.code} for i in wf],
        "suppression_markers": [{"path": i.path, "line": i.line, "code": i.code} for i in marks],
    }
    passed = not (meta or prov or wf or marks)
    payload: dict[str, object] = {
        "gate": "preflight",
        "scope": "public_repository",
        "status": "pass" if passed else "refused",
        "justified_pragma_count": justified_count,
        "checks": checks,
    }
    return (0 if passed else 2), payload


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the preflight CLI."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root.")
    parser.add_argument(
        "--base",
        default=None,
        help="Base Git revision for diff-aware provenance checks.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report.")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return 0 if exc.code in (0, None) else 4
    code, payload = run_preflight(Path(args.root), base_ref=args.base)
    out = sys.stdout if stdout is None else stdout
    if args.json:
        out.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
    else:
        out.write(f"preflight: {payload['status']}\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
