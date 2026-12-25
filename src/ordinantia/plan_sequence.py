# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — local plan sequence
"""Order pinned offline revisions in one trusted append-only directory."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import cast

from ordinantia.context import draft_findings, read_plan
from ordinantia.jcs import rigor_json
from ordinantia.migration_review import closed_review
from ordinantia.plans import plan_revision, store_revision
from ordinantia.records import Record, bounded_bytes
from ordinantia.registries import RegistrySnapshot, load_lanes, load_repositories
from ordinantia.schema_validation import WorkItemSchema


class HistorySchemaMismatch(ValueError):
    """The history names a different work item schema from the client."""


def _slot(directory: Path, number: int) -> Path:
    return directory / f"revision-{number:08d}.json"


def _revision_number(entry: Path) -> int | None:
    """Validate one history entry and return its number only for a revision."""
    if entry.name == "work-schema.json":
        # Older readers refuse this unnumbered JSON file before they can append.
        marker = rigor_json({"work_schema_sha256": WorkItemSchema().sha256})
        raw = bounded_bytes(entry)
        if raw != (marker + "\n").encode("utf-8"):
            if re.fullmatch(rb'\{"work_schema_sha256":"[a-f0-9]{64}"\}\n', raw):
                raise HistorySchemaMismatch("incompatible history schema")
            raise ValueError("invalid history marker")
        return None
    if not entry.name.startswith("revision-"):
        if entry.suffix == ".json":
            raise ValueError("unsequenced plan")
        return None
    number = int(entry.stem[9:])
    if number < 1 or entry != _slot(entry.parent, number):
        raise ValueError("invalid revision name")
    if entry.is_symlink() or not entry.is_file():
        raise ValueError("regular file required")
    return number


def plan_head(directory: Path) -> Record:
    """Inspect a contiguous sequence without echoing any task data."""
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("private directory required")
    count = 0
    highest = 0
    for entry in directory.iterdir():
        number = _revision_number(entry)
        if number is None:
            continue
        count += 1
        highest = max(number, highest)
    if count != highest:
        raise ValueError("revision gap")
    result: Record = {
        "mode": "offline",
        "revision": count,
        "base": "empty",
        "permitted_effects": [],
    }
    if count:
        path = _slot(directory, count)
        pin = hashlib.sha256(bounded_bytes(path)).hexdigest()
        plan_revision(path, expected=pin, output=None)
        result.update(base=f"{count}:{pin}", sha256=pin, file=path.name)
    return result


def _routing(rows: list[Record], registry: RegistrySnapshot) -> None:
    """Keep assignments that need an external decision in the private draft."""
    repos = {
        r["repo_key"]: r for r in cast(list[Record], load_repositories(registry)["repositories"])
    }
    restricted = {
        (owner, lane["code"])
        for owner in {str(row["owner_group"]) for row in rows}
        for lane in cast(list[Record], load_lanes(owner, registry)["lanes"])
        if "exclusive_seat_constraint" in lane
    }
    for row in rows:
        if (row["owner_group"], row["lane"]) in restricted:
            raise ValueError("restricted assignment")
        for key in cast(list[str], row["repositories"]):
            repo = repos[key]
            if (
                repo["owner_group"] != row["owner_group"]
                or repo.get("owner_resolution_needed")
                or "exclusive_seat_constraint" in repo
            ):
                raise ValueError("repository decision pending")


def _checked(
    path: Path, expected: str, registry: RegistrySnapshot, schema_pin: str, migration: bool
) -> tuple[bytes, int]:
    """Return exactly the bytes reviewed against one registry and schema."""
    rows, pin, actual, _ = read_plan(path, expected=expected)
    if not isinstance(rows, list) or actual != schema_pin:
        raise ValueError("saved array and matching schema required")
    encoded = (rigor_json(rows) + "\n").encode("utf-8")
    if hashlib.sha256(encoded).hexdigest() != pin:
        raise ValueError("use the exact plan-write output")
    schema = WorkItemSchema()
    findings, _ = closed_review(
        rows, draft_findings(rows, schema, closed=True), registry, schema, migration=migration
    )
    if findings:
        raise ValueError("incomplete plan")
    _routing(rows, registry)
    return encoded, len(rows)


def advance_plan(
    directory: Path,
    base: str,
    path: Path,
    expected: str,
    *,
    registry_dir: Path,
    registry_pin: str,
    schema_pin: str,
    migration: bool,
) -> Record:
    """Publish at most one successor to the reviewed version, even for simultaneous writers."""
    current = plan_head(directory)
    conflict: Record = {"mode": "offline", "status": "revision_conflict", "permitted_effects": []}
    if current["base"] != base:
        return conflict
    registry = RegistrySnapshot(registry_dir)
    if registry.sha256 != registry_pin:
        raise ValueError("registry changed")
    encoded, count = _checked(path, expected, registry, schema_pin, migration)
    number = int(str(current["revision"])) + 1
    slot = _slot(directory, number)
    try:
        receipt = store_revision(
            slot,
            encoded,
            expected,
            schema_pin,
            count,
            {
                "registry_sha256": registry_pin,
                ("closed_migration" if migration else "closed_plan"): True,
            },
        )
    except FileExistsError:
        return conflict
    receipt.update(revision=number, file=slot.name, base=f"{number}:{receipt['sha256']}")
    return receipt
