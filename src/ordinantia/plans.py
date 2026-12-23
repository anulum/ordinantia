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
import json
import os
import tempfile
from pathlib import Path

from ordinantia.context import draft_findings
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.records import INTAKE_LIMIT, Record, bounded_bytes, check_text, unique_keys
from ordinantia.schema_validation import WorkItemSchema


def plan_revision(path: Path, *, expected: str | None, output: Path | None) -> Record:
    """Create a fresh revision or return a pinned revision after validating every definition."""
    data = bounded_bytes(path)
    pin = hashlib.sha256(data).hexdigest()
    if expected != pin and (output is None or expected is not None):
        raise ValueError("wrong revision")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)
    items = [value] if isinstance(value, dict) else value
    if not isinstance(items, list) or not 1 <= len(items) <= 1000:
        raise ValueError("expected native items")
    check_text(items)
    schema = WorkItemSchema()
    if draft_findings(items, schema):
        raise ValueError("invalid definitions")
    for item in items:
        if item.get("claimable") is not False:
            raise ValueError("planning only")
        if "definition_sha256" not in item:
            if output is None:
                raise ValueError("definition digest missing")
            item["definition_sha256"] = jcs_sha256(item)
    if output is None:
        return {"mode": "offline", "sha256": pin, "plan": value, "permitted_effects": []}

    encoded = (canonicalise_jcs(value) + "\n").encode("utf-8")
    if len(encoded) > INTAKE_LIMIT:
        raise ValueError("revision exceeds read limit")
    with tempfile.NamedTemporaryFile(dir=output.parent) as stage:
        stage.write(encoded)
        stage.flush()
        os.fsync(stage.fileno())
        os.link(stage.name, output)
    return {
        "mode": "offline",
        "source_sha256": pin,
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "work_schema_sha256": schema.sha256,
        "count": len(items),
        "permitted_effects": [],
    }
