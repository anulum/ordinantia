# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — bounded offline work projections
"""Build read-only task briefs and revision-bound handovers from scoped offline inputs."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from graphlib import TopologicalSorter
from pathlib import Path
from typing import BinaryIO, cast

from ordinantia.compose import compose_drafts
from ordinantia.jcs import canonicalise_jcs, jcs_sha256, rigor_json
from ordinantia.obligations import follow_up
from ordinantia.records import (
    INTAKE_LIMIT,
    bounded_bytes,
    check_text,
    decode_record,
    has_instruction_signal,
    unique_keys,
)
from ordinantia.records import Record as Record
from ordinantia.records import read_record as read_record
from ordinantia.schema_validation import WorkItemSchema, validate_instance
from ordinantia.validator import (
    checked_condition,
    dependency_graph,
    explain_priorities,
    requires_severity,
    snapshot_dependencies,
    validate_work_bundle,
)


def _screen(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "unassessed"
    return "signal" if has_instruction_signal(text) else "no_match"


def intake(
    path: Path, *, instruction: Path | None = None, instruction_sha256: str | None = None
) -> Record:
    """Return only bounded metadata. No detector verdict can release external content."""
    reference = None
    if instruction is not None or instruction_sha256 is not None:
        if instruction is None or instruction_sha256 is None:
            raise ValueError("incomplete instruction reference")
        reference = hashlib.sha256(bounded_bytes(instruction)).hexdigest()
        if reference != instruction_sha256:
            raise ValueError("instruction mismatch")
    data = bounded_bytes(path)
    digest = hashlib.sha256(data).hexdigest()
    if digest == reference:
        raise ValueError("source separation required")
    return {
        "command": "intake",
        "mode": "offline",
        "status": "held",
        "source_sha256": digest,
        "screen": _screen(data),
        "instruction_sha256": reference,
        "permitted_effects": [],
    }


def _event(line: bytes, previous: int) -> tuple[int, Record]:
    """Validate framing and inspect decoded text without copying any fields downstream."""
    row = json.loads(line.decode("utf-8"), object_pairs_hook=unique_keys)
    if not isinstance(row, dict) or set(row) != {"seq", "ts", "kind", "payload"}:
        raise ValueError("invalid event fields")
    seq = row["seq"]
    if type(seq) is not int or seq <= previous:
        raise ValueError("invalid event ordering")
    if type(row["ts"]) not in (int, float) or not isinstance(row["payload"], dict):
        raise ValueError("invalid event data")
    if not isinstance(row["kind"], str) or not row["kind"]:
        raise ValueError("invalid event kind")
    canonicalise_jcs(row)
    try:
        check_text(row)
    except ValueError:
        screen = "signal"
    else:
        screen = "no_match"
    return seq, {"sha256": hashlib.sha256(line).hexdigest(), "screen": screen}


def intake_events(source: BinaryIO) -> Record:
    """Hold a finite Synapse export atomically, including records claiming internal origin."""
    data = source.read(INTAKE_LIMIT + 1)
    if len(data) > INTAKE_LIMIT or not data.endswith(b"\n") or data.count(b"\n") > 1024:
        raise ValueError("incomplete or oversized batch")
    rows = []
    previous = 0
    for line in data[:-1].split(b"\n"):
        previous, receipt = _event(line + b"\n", previous)
        rows.append(receipt)
    return {
        "command": "intake-events",
        "mode": "offline",
        "status": "held",
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "records": rows,
        "permitted_effects": [],
    }


def _draft_gaps(item: Record, schema: WorkItemSchema) -> list[str]:
    """Check the projected definition without supplying an estimate."""
    digest = jcs_sha256({k: v for k, v in item.items() if k != "definition_sha256"})
    gaps: list[str] = []
    if item.get("definition_sha256", digest) != digest:
        gaps.append("digest_mismatch")
    if not schema.accepts({**item, "definition_sha256": digest}):
        gaps.append("schema")
    requires = item.get("requires")
    if not isinstance(requires, dict) or "estimate_hours" not in requires:
        gaps.append("missing_estimate")
    return gaps


def _valid_gate_condition(gate: Record, item: Record, closed: bool) -> bool:
    try:
        intake = item.get("intake")
        bound = closed or (isinstance(intake, dict) and intake.get("source") == "migration")
        checked_condition(gate, str(item["id"]) if bound else None)
        return True
    except ValueError:
        return False


def _review_acceptance(item: Record, gaps: list[str], closed: bool) -> list[int]:
    """Return positions of gates lacking their condition or specification."""
    gates = item.get("acceptance")
    if not isinstance(gates, list):
        raise ValueError("invalid acceptance list")
    if item.get("claimable") and not gates:
        gaps.append("missing_acceptance")
    incomplete = []
    invalid = False
    missing = False
    for number, gate in enumerate(gates, 1):
        if not isinstance(gate, dict):
            raise ValueError("invalid acceptance gate")
        field = "condition" if gate.get("kind") == "condition" else "spec"
        if not gate.get(field):
            missing = True
            incomplete.append(number)
        elif "condition" in gate and not _valid_gate_condition(gate, item, closed):
            invalid = True
            incomplete.append(number)
    if invalid:
        gaps.append("invalid_gate_condition")
    if missing:
        gaps.append("missing_gate_detail")
    return incomplete


def _closed_gate_ids(item: Record, gaps: list[str], incomplete: list[int]) -> list[int]:
    """Identify every ambiguous gate within its task, including the first occurrence."""
    gates = cast(list[Record], item["acceptance"])
    if not gates and item["kind"] != "container":
        gaps.append("missing_acceptance")
    first: dict[str, int] = {}
    ambiguous: set[int] = set()
    for position, gate in enumerate(gates, 1):
        key = str(gate["gate_id"])
        if not key.strip():
            ambiguous.add(position)
        elif key in first:
            ambiguous.update((first[key], position))
        else:
            first[key] = position
    if ambiguous:
        gaps.append("ambiguous_gate_id")
    return sorted(ambiguous.union(incomplete))


def draft_findings(
    items: Sequence[object], schema: WorkItemSchema, *, closed: bool = False
) -> list[Record]:
    """Check every item against the same schema before computing closure."""
    seen: set[str] = set()
    rows: list[Record] = []
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValueError("invalid draft")
        uid = item.get("id")
        if not isinstance(uid, str) or not uid or uid in seen:
            raise ValueError("missing or duplicate identity")
        seen.add(uid)
        gaps = _draft_gaps(item, schema)
        incomplete = _review_acceptance(item, gaps, closed)
        if closed and "schema" not in gaps:
            incomplete = _closed_gate_ids(item, gaps, incomplete)
        if gaps:
            rows.append({"position": index, "issues": gaps, "incomplete_gates": incomplete})
    return rows


def read_plan(
    path: Path, *, expected: str | None, draft: bool = False, compose: bool = False
) -> tuple[Record | list[Record], str, str, list[int]]:
    """Check the exact bytes, return the plan, file and schema pins and severity gaps."""
    data = bounded_bytes(path)
    pin = hashlib.sha256(data).hexdigest()
    if expected != pin and (not draft or expected is not None):
        raise ValueError("wrong revision")
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)
    items = [value] if isinstance(value, dict) else value
    if not isinstance(items, list) or not 1 <= len(items) <= 1000:
        raise ValueError("expected native items")
    check_text(items)
    if compose:
        if not draft:
            raise ValueError("composition is write-only")
        compose_drafts(items)
    schema = WorkItemSchema()
    if draft_findings(items, schema):
        raise ValueError("invalid definitions")
    return value, pin, schema.sha256, _plan_fields(items, draft=draft)


def _plan_fields(items: list[Record], *, draft: bool) -> list[int]:
    """Complete draft digests and collect missing severities without enabling claims."""
    missing = []
    for index, item in enumerate(items, 1):
        if item.get("claimable") is not False:
            raise ValueError("planning only")
        if "definition_sha256" not in item:
            if not draft:
                raise ValueError("definition digest missing")
            item["definition_sha256"] = jcs_sha256(item)
        if requires_severity(str(item["kind"])) and item.get("severity") is None:
            missing.append(index)
    return missing


def review_drafts(
    path: Path,
    *,
    expected: str | None = None,
    closed_migration: Path | None = None,
    closed_plan: Path | None = None,
    expected_registry: str | None = None,
    expected_work_schema: str | None = None,
    check_assignments: bool = False,
) -> Record:
    """Report draft gaps by one-based position, without disclosing source values."""
    data = bounded_bytes(path)
    pin = hashlib.sha256(data).hexdigest()
    if expected is not None and pin != expected:
        raise ValueError("draft source changed")
    schema = WorkItemSchema()
    if expected_work_schema is not None and schema.sha256 != expected_work_schema:
        raise ValueError("work item schema changed")
    items = json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)
    if not isinstance(items, list) or not 1 <= len(items) <= 1000:
        raise ValueError("expected a bounded array of work items")
    check_text(items)
    rows = draft_findings(
        items, schema, closed=closed_plan is not None or closed_migration is not None
    )
    metadata: Record = {}
    if closed_migration is not None and closed_plan is not None:
        raise ValueError("choose one closure check")
    registry = closed_migration if closed_migration is not None else closed_plan
    if registry is not None:
        from ordinantia.migration_review import closed_review
        from ordinantia.registries import RegistrySnapshot

        snapshot = RegistrySnapshot(registry)
        if expected_registry is not None and expected_registry != snapshot.sha256:
            raise ValueError("registry snapshot changed")
        rows, metadata = closed_review(
            items,
            rows,
            snapshot,
            schema,
            migration=closed_migration is not None,
            check_assignments=check_assignments,
        )
    elif expected_registry is not None or check_assignments:
        raise ValueError("registry pin or assignment review requires a closure check")
    if expected_work_schema is not None:
        metadata["work_schema_sha256"] = schema.sha256
    return {
        **metadata,
        "command": "review-drafts",
        "mode": "offline",
        "source_sha256": pin,
        "count": len(items),
        "findings": rows,
        "draft_only": True,
        "permitted_effects": [],
    }


def definition_receipt(path: Path, *, expected: str | None = None) -> Record:
    """Check a work_item.v1 candidate against the offline JCS projection."""
    item = decode_record(bounded_bytes(path).decode("utf-8"))
    digest = jcs_sha256({key: value for key, value in item.items() if key != "definition_sha256"})
    if item.get("definition_sha256", digest) != digest:
        raise ValueError("embedded definition digest mismatch")
    if expected is not None and expected != digest:
        raise ValueError("reviewed definition digest mismatch")
    if validate_instance("work_item.v1", {**item, "definition_sha256": digest}):
        raise ValueError("invalid work definition")
    return {
        "command": "definition-digest",
        "mode": "offline",
        "status": "ok",
        "draft_only": True,
        "projection": "work_item.v1/jcs-without-definition_sha256",
        "definition_sha256": digest,
        "embedded_checked": "definition_sha256" in item,
        "expected_checked": expected is not None,
    }


def _matches(entry: Mapping[str, object], runtime: str, category: object) -> bool:
    """Use exact list membership so partial names cannot match.

    The entry comes from a catalogue file. Its ``runtimes`` and ``classes``
    are checked here; a text value in their place selects nothing.
    """
    return (
        entry["status"] == "reviewed"
        and isinstance(entry["runtimes"], list)
        and runtime in entry["runtimes"]
        and isinstance(entry["classes"], list)
        and category in entry["classes"]
    )


def _verify_body(path: Path, digest: str) -> None:
    """Stream a regular file and reject links or special inputs on the opened descriptor."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("regular skill file required")
        with open(fd, "rb", closefd=False) as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("skill mismatch")
    finally:
        os.close(fd)


def _skills(item: Record, path: Path, pin: str, runtime: str) -> list[Record]:
    """Resolve reviewed local references without disclosing or executing skill bodies."""
    catalogue = read_record(path)
    if jcs_sha256(catalogue) != pin or not runtime:
        raise ValueError("untrusted catalogue")
    results: list[Record] = []
    verified: set[str] = set()
    for name, entry in sorted(cast(dict[str, Mapping[str, object]], catalogue).items()):
        if not _matches(entry, runtime, item["class"]):
            continue
        digest = entry["sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid skill digest")
        if digest not in verified:
            _verify_body(path.parent / digest, digest)
            verified.add(digest)
        results.append({"name": name, "sha256": digest, "version": entry["version"]})
    return results


def _dependencies(
    by_id: dict[str, Record],
    item_id: str,
    graph: dict[str, set[str]],
    revisions: dict[str, str],
) -> list[Record]:
    """Bind prerequisites to their complete records, including transitive changes."""
    pending = list(graph[item_id])
    visited: set[str] = set()
    while pending:
        key = pending.pop()
        if key not in visited:
            visited.add(key)
            pending.extend(graph.get(key, ()))
    for key in visited:
        if key in by_id and key not in revisions:
            revisions[key] = jcs_sha256(by_id[key])
    return [
        {"id": key, "state": by_id[key].get("state"), "digest": revisions[key]}
        if key in by_id
        else {"id": key, "unresolved": True}
        for key in sorted(visited)
    ]


def _snapshots(
    bundle: Record, item_ids: Sequence[str], *, native_plan: bool = False
) -> Iterator[tuple[Record, dict[str, set[str]]]]:
    """Validate once and share graph computations only within this read."""
    items = cast(list[Record], bundle["items"])
    if validate_work_bundle(bundle):
        raise ValueError("invalid bundle")
    by_id = {str(row["id"]): row for row in items}
    graph = snapshot_dependencies(items) if native_plan else dependency_graph(items)
    if native_plan:
        TopologicalSorter(graph).prepare()
    priorities = explain_priorities(frozenset(item_ids), items)
    revisions: dict[str, str] = {}
    constraints = jcs_sha256({k: v for k, v in bundle.items() if k != "items"})
    duties = follow_up(bundle)
    keys = (
        "id",
        "title",
        "outcome",
        "state",
        "owner_group",
        "acceptance",
        "references",
        "edges",
        "obligations",
        "fulfils",
        "due",
        "standing_envelope",
        "data_classification",
        "write_scope",
        "requires",
        "lane",
        "definition_sha256",
        "kind",
        "class",
    )
    for item_id in item_ids:
        item = by_id[item_id]
        linked = set(cast(list[str], item.get("fulfils", [])))
        obligations = [row for row in duties if row["parent"] == item_id or row["id"] in linked]
        if item_id not in revisions:
            revisions[item_id] = jcs_sha256(item)
        snapshot: Record = {
            **({"follow_up": obligations} if obligations else {}),
            "task": item if native_plan else {key: item[key] for key in keys if key in item},
            "revision": revisions[item_id],
            "constraints": constraints,
            "dependencies": _dependencies(by_id, item_id, graph, revisions),
            "priority": priorities[item_id],
            "item_schema_valid": not validate_instance("work_item.v1", item),
            "skills": [],
        }
        yield snapshot, graph


def _review_snapshot(review: Record, receipt: Record, audience: str) -> Record:
    """Only the separately pinned operator record may supply work fields."""
    fields = {
        "version",
        "source_kind",
        "source_sha256",
        "audience",
        "valid_from_utc",
        "expires_utc",
        "item_id",
        "bundle",
    }
    if set(review) != fields or review["version"] != "reviewed-brief.v1":
        raise ValueError("unknown review")
    if (
        review["source_kind"] != receipt["command"]
        or review["source_sha256"] != receipt["source_sha256"]
    ):
        raise ValueError("wrong source")
    if not audience.strip() or review["audience"] != audience:
        raise ValueError("wrong audience")
    snapshot, _ = next(_snapshots(cast(Record, review["bundle"]), [str(review["item_id"])]))
    if not snapshot["item_schema_valid"]:
        raise ValueError("incomplete reviewed task")
    return snapshot


def _review_time(value: object) -> datetime:
    """Use UTC and exact second precision without a caller-supplied clock."""
    instant = datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    if instant.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ValueError("invalid review time")
    return instant


def receive(
    source: Path | BinaryIO,
    *,
    review: Path | None = None,
    pin: str | None = None,
    audience: str | None = None,
) -> Record:
    """Hold the input. Optionally attach an independently reviewed, read-only task."""
    receipt = intake(source) if isinstance(source, Path) else intake_events(source)
    if review is None and pin is None and audience is None:
        return receipt
    if review is None or pin is None or audience is None:
        raise ValueError("incomplete review configuration")
    data = bounded_bytes(review)
    if hashlib.sha256(data).hexdigest() != pin or pin == receipt["source_sha256"]:
        raise ValueError("untrusted review")
    record = decode_record(data.decode("utf-8"))
    snapshot = _review_snapshot(record, receipt, audience)
    result: Record = {
        "command": "receive",
        "mode": "offline",
        "status": "reviewed_brief",
        "source": receipt,
        "review_sha256": pin,
        "audience": audience,
        "expires_utc": record["expires_utc"],
        "snapshot": snapshot,
        "digest": jcs_sha256(snapshot),
        "permitted_effects": [],
    }
    if len(rigor_json(result).encode("utf-8")) + 1 > 8192:
        raise ValueError("reviewed brief exceeds budget")
    start = _review_time(record["valid_from_utc"])
    end = _review_time(record["expires_utc"])
    if not start <= datetime.now(UTC) < end:
        raise ValueError("inactive review")
    return result


def _write_graph(
    directory: Path, graph: dict[str, set[str]], snapshot: Record, digest: str
) -> None:
    """Publish a new scoped entity graph with content provenance and no task prose."""
    item_id = str(cast(Record, snapshot["task"])["id"])
    index = {item_id: snapshot["revision"]}
    index.update(
        (str(dep["id"]), dep["digest"])
        for dep in cast(list[Record], snapshot["dependencies"])
        if "digest" in dep
    )
    known = frozenset(index)
    entities = [{"id": key, "type": "work_item", "revision": index[key]} for key in sorted(index)]
    relations = [
        {"source": child, "target": parent, "weight": 1}
        for child in sorted(index)
        for parent in sorted(graph[child].intersection(known))
    ]
    with tempfile.TemporaryDirectory(dir=directory.parent) as staging:
        stage = Path(staging)
        manifest = {"brief": digest}
        for name, rows in (("entities.jsonl", entities), ("relations.jsonl", relations)):
            content = "".join(canonicalise_jcs(row) + "\n" for row in rows).encode("utf-8")
            (stage / name).write_bytes(content)
            manifest[name] = hashlib.sha256(content).hexdigest()
        (stage / "manifest.json").write_text(canonicalise_jcs(manifest), encoding="utf-8")
        if directory.exists():
            raise FileExistsError("graph destination exists")
        stage.rename(directory)


def _brief_delta(result: Record, snapshot: Record, previous: Path, compact: bool) -> Record:
    base = read_record(previous)
    old = cast(Record, base["snapshot"])
    if base["digest"] != jcs_sha256(old) or cast(Record, old["task"])["id"] != result["item_id"]:
        raise ValueError("invalid base")
    result.update(
        status="delta",
        base=base["digest"],
        replace={
            k: v for k, v in snapshot.items() if k not in old or rigor_json(old[k]) != rigor_json(v)
        },
        remove=sorted(old.keys() - snapshot.keys()),
    )
    return _compact_delta(result, old) if compact and "plan_sha256" in result else result


def _compact_delta(delta: Record, old: Record) -> Record:
    """Only substitute changed rows when membership and every other field agree."""
    replacements = cast(Record, delta["replace"])
    if delta["remove"] or replacements.keys() != {"dependencies"}:
        return delta
    before = cast(list[Record], old["dependencies"])
    after = cast(list[Record], replacements["dependencies"])
    if [row["id"] for row in before] != [row["id"] for row in after]:
        return delta
    changed = [
        right
        for left, right in zip(before, after, strict=True)
        if rigor_json(left) != rigor_json(right)
    ]
    if len(changed) == len(after):
        return delta
    compact = dict(delta, status="dependency_delta", changed=changed)
    del compact["replace"], compact["remove"]
    return compact if len(rigor_json(compact).encode()) < len(rigor_json(delta).encode()) else delta


def _check_delta_envelope(delta: Record) -> None:
    """Require the same offline brief identity on both wire formats."""
    required = {"command", "mode", "item_id", "permitted_effects", "status", "base", "digest"}
    if delta.get("status") == "dependency_delta":
        required.update(("changed", "plan_sha256"))
    else:
        required.update(("replace", "remove"))
        if "plan_sha256" in delta:
            required.add("plan_sha256")
    if delta.keys() != required or (
        delta.get("command"),
        delta.get("mode"),
        delta.get("permitted_effects"),
    ) != ("brief", "offline", []):
        raise ValueError("invalid brief delta envelope")


def _merge_delta(old: Record, delta: Record) -> Record:
    """Require disjoint operations and remove each existing field at most once."""
    remove, replace = delta["remove"], delta["replace"]
    if not isinstance(remove, list) or not isinstance(replace, dict):
        raise ValueError("invalid brief delta operations")
    merged = dict(old)
    for key in remove:
        if not isinstance(key, str) or key not in merged or key in replace:
            raise ValueError("invalid brief delta removal")
        del merged[key]
    merged.update(replace)
    return merged


def _expand_dependencies(delta: Record, old: Record) -> Record:
    """Expand only unambiguous replacements before verifying the complete snapshot."""
    rows = delta["changed"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("invalid dependency delta")
    changes: dict[str, Record] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or row["id"] in changes:
            raise ValueError("invalid dependency replacement")
        changes[row["id"]] = row
    merged = [changes.pop(str(row["id"]), row) for row in cast(list[Record], old["dependencies"])]
    if changes:
        raise ValueError("unknown dependency")
    return dict(delta, status="delta", replace={"dependencies": merged}, remove=[])


def _card(
    item_id: str,
    snapshot: Record,
    plan_sha256: str | None,
    digest_only: bool,
    previous: Path | None = None,
    compact_dependencies: bool = False,
) -> Record:
    """Produce the same verified envelope for an individual or a selected card."""
    result: Record = {
        "command": "brief",
        "mode": "offline",
        "item_id": item_id,
        "permitted_effects": [],
        "status": "snapshot",
    }
    if plan_sha256 is not None:
        result["plan_sha256"] = plan_sha256
    check_text(snapshot)
    result["digest"] = jcs_sha256(snapshot)
    if digest_only:
        result["status"] = "digest"
    elif previous is None:
        result["snapshot"] = snapshot
    else:
        result = _brief_delta(result, snapshot, previous, compact_dependencies)
    return result


def _over_budget() -> tuple[int, Record]:
    return 3, {"command": "brief", "mode": "offline", "status": "budget_exceeded"}


def plan_briefs(
    path: Path,
    item_ids: Sequence[str],
    *,
    plan_sha256: str,
    limit: int,
    digest_only: bool = False,
) -> tuple[int, Record]:
    """Read selected native cards in order, with one byte budget and no partial response."""
    if isinstance(item_ids, str) or not 2 <= len(item_ids) <= 1000:
        raise ValueError("expected a selection from one plan")
    ids = tuple(item_ids)
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate item in selection")
    value, pin, _, _ = read_plan(path, expected=plan_sha256)
    source: Record = {"items": value if isinstance(value, list) else [value]}
    cards: list[Record] = []
    answer: Record = {
        "command": "brief",
        "mode": "offline",
        "permitted_effects": [],
        "plan_sha256": pin,
        "status": "digests" if digest_only else "snapshots",
        "cards": cards,
    }
    # The empty list already includes both brackets. Count commas and the final LF.
    size = len(rigor_json(answer).encode("utf-8")) + 1
    views = _snapshots(source, ids, native_plan=True)
    for item_id, (snapshot, _) in zip(ids, views, strict=True):
        card = _card(item_id, snapshot, pin, digest_only)
        size += len(rigor_json(card).encode("utf-8")) + int(bool(cards))
        if size > min(limit, INTAKE_LIMIT):
            return _over_budget()
        cards.append(card)
    return 0, answer


def brief(
    bundle: Path,
    item_id: str,
    *,
    limit: int,
    previous: Path | None = None,
    catalogue: Path | None = None,
    pin: str = "",
    runtime: str = "",
    graph_dir: Path | None = None,
    plan_sha256: str | None = None,
    compact_dependencies: bool = False,
    digest_only: bool = False,
) -> tuple[int, Record]:
    """Project a local bundle or the checked records of a native plan."""
    if digest_only and (
        plan_sha256 is None or previous is not None or graph_dir is not None or compact_dependencies
    ):
        raise ValueError("digest requires a pinned plan without delta or graph output")
    if plan_sha256 is None:
        source = read_record(bundle)
    else:
        value, plan_sha256, _, _ = read_plan(bundle, expected=plan_sha256)
        source = dict[str, object](items=value if isinstance(value, list) else [value])
    snapshot, graph = next(_snapshots(source, [item_id], native_plan=plan_sha256 is not None))
    if catalogue is not None:
        snapshot["skills"] = _skills(cast(Record, snapshot["task"]), catalogue, pin, runtime)
        snapshot["catalogue"] = {"digest": pin, "runtime": runtime}
    elif pin or runtime:
        raise ValueError("catalogue required")
    result = _card(item_id, snapshot, plan_sha256, digest_only, previous, compact_dependencies)
    if len(rigor_json(result).encode("utf-8")) + 1 > limit:
        return _over_budget()
    if graph_dir is not None:
        _write_graph(graph_dir, graph, snapshot, str(result["digest"]))
    return 0, result


def _delta_plan_pin(previous: Record, delta: Record, expected: str | None) -> Record:
    """Never infer plan freshness from an unchanged scoped task."""
    if expected is None and "plan_sha256" not in previous and "plan_sha256" not in delta:
        return {}
    if (
        not isinstance(expected, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected)
        or delta.get("plan_sha256") != expected
    ):
        raise ValueError("independent plan digest required")
    return {"plan_sha256": expected}


def apply_delta(
    previous: Record,
    delta: Record,
    *,
    expected_digest: str,
    expected_plan_sha256: str | None = None,
) -> Record:
    """Reconstruct a read-only snapshot using an independently trusted current digest."""
    check_text(previous)
    check_text(delta)
    _check_delta_envelope(delta)
    old = cast(Record, previous["snapshot"])
    if delta["status"] == "dependency_delta":
        delta = _expand_dependencies(delta, old)
    item_id = cast(Record, old["task"])["id"]
    if (
        delta["status"] != "delta"
        or delta["item_id"] != item_id
        or delta["base"] != previous["digest"]
        or jcs_sha256(old) != previous["digest"]
    ):
        raise ValueError("snapshot required")
    merged = _merge_delta(old, delta)
    if (
        delta["digest"] != expected_digest
        or jcs_sha256(merged) != expected_digest
        or cast(Record, merged["task"])["id"] != item_id
    ):
        raise ValueError("stale or inconsistent delta")
    return {
        **_delta_plan_pin(previous, delta, expected_plan_sha256),
        "command": "brief",
        "mode": "offline",
        "status": "snapshot",
        "item_id": item_id,
        "permitted_effects": [],
        "snapshot": merged,
        "digest": expected_digest,
    }
