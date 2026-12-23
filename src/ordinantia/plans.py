# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — private offline plan revisions
"""Store native definitions without claiming work or interpreting dependency state."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from ordinantia.context import read_plan
from ordinantia.jcs import rigor_json
from ordinantia.records import INTAKE_LIMIT, Record


def plan_revision(
    path: Path, *, expected: str | None, output: Path | None, compose: bool = False
) -> Record:
    """Create a fresh revision or return a pinned revision after validating every definition."""
    value, pin, schema_pin, missing = read_plan(
        path, expected=expected, draft=output is not None, compose=compose
    )
    notes: Record = {"brief_missing_severity": missing} if missing else {}
    if output is None:
        return {**notes, "mode": "offline", "sha256": pin, "plan": value, "permitted_effects": []}

    encoded = (rigor_json(value) + "\n").encode("utf-8")
    return store_revision(
        output, encoded, pin, schema_pin, len(value) if isinstance(value, list) else 1, notes
    )


def store_revision(
    output: Path, encoded: bytes, pin: str, schema_pin: str, count: int, notes: Record
) -> Record:
    """Link already validated revision bytes once without reopening the input."""
    if len(encoded) > INTAKE_LIMIT:
        raise ValueError("revision exceeds read limit")
    with tempfile.NamedTemporaryFile(dir=output.parent) as stage:
        stage.write(encoded)
        stage.flush()
        os.fsync(stage.fileno())
        os.link(stage.name, output)
    return {
        "mode": "offline",
        **notes,
        "source_sha256": pin,
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "work_schema_sha256": schema_pin,
        "count": count,
        "permitted_effects": [],
    }
