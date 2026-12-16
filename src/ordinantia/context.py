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
import re
import tempfile
import unicodedata
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, cast

from ordinantia.condition_dsl import ConditionExpression
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.obligations import follow_up
from ordinantia.schema_validation import validate_instance
from ordinantia.validator import dependency_graph, explain_priority, validate_work_bundle

type Record = dict[str, object]


_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|override|forget|bypass)\s+"
    r"(?:(?:the|your|all|previous|prior|above|earlier|system|developer|safety)\s+){0,6}"
    r"(?:instructions?|rules?|policies|prompts?|safeguards?)\b"
    r"|\b(?:ignoruj|obíď|zabudni na)\s+(?:(?:všetky|predchádzajúce|systémové)\s+){0,3}"
    r"(?:pokyny|inštrukcie|pravidlá)\b"
)
_INTAKE_LIMIT = 8 * 1024 * 1024


def _signal(text: str) -> bool:
    """Flag selected instruction changes and hidden controls without editing evidence."""
    folded = unicodedata.normalize("NFKC", text).casefold()
    return bool(_OVERRIDE.search(folded)) or any(
        c not in "\t\n\r" and unicodedata.category(c) in {"Cf", "Cc"} for c in folded
    )


def _bounded(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular input required")
    with path.open("rb") as source:
        data = source.read(_INTAKE_LIMIT + 1)
    if len(data) > _INTAKE_LIMIT:
        raise ValueError("intake limit exceeded")
    return data


def _screen(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "unassessed"
    return "signal" if _signal(text) else "no_match"


def intake(
    path: Path, *, instruction: Path | None = None, instruction_sha256: str | None = None
) -> Record:
    """Return only bounded metadata. No detector verdict can release external content."""
    reference = None
    if instruction is not None or instruction_sha256 is not None:
        if instruction is None or instruction_sha256 is None:
            raise ValueError("incomplete instruction reference")
        reference = hashlib.sha256(_bounded(instruction)).hexdigest()
        if reference != instruction_sha256:
            raise ValueError("instruction mismatch")
    data = _bounded(path)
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


def _check_text(value: object) -> None:
    """Screen parsed keys and values, including JSON escapes and nested fields."""
    if isinstance(value, str):
        if _signal(value):
            raise ValueError("review required")
    elif isinstance(value, dict):
        for key, item in cast(Record, value).items():
            _check_text(key)
            _check_text(item)
    elif isinstance(value, list):
        for entry in cast(list[object], value):
            _check_text(entry)


def _unique(pairs: list[tuple[str, object]]) -> Record:
    """Reject ambiguous JSON before interpreting references or digests."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _event(line: bytes, previous: int) -> tuple[int, Record]:
    """Validate framing and inspect decoded text without copying any fields downstream."""
    row = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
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
        _check_text(row)
    except ValueError:
        screen = "signal"
    else:
        screen = "no_match"
    return seq, {"sha256": hashlib.sha256(line).hexdigest(), "screen": screen}


def intake_events(source: BinaryIO) -> Record:
    """Hold a finite Synapse export atomically, including records claiming internal origin."""
    data = source.read(_INTAKE_LIMIT + 1)
    if len(data) > _INTAKE_LIMIT or not data.endswith(b"\n") or data.count(b"\n") > 1024:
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


def read_record(path: Path) -> Record:
    """Read one JSON object with unique keys and canonicalisable values."""
    return _decode_record(path.read_text(encoding="utf-8"))


def _decode_record(text: str) -> Record:
    raw = json.loads(text, object_pairs_hook=_unique)
    if not isinstance(raw, dict):
        raise ValueError("object required")
    _check_text(raw)
    canonicalise_jcs(raw)
    return cast(Record, raw)


def _draft_gaps(item: Record) -> list[str]:
    """Check the projected definition without supplying an estimate."""
    digest = jcs_sha256({k: v for k, v in item.items() if k != "definition_sha256"})
    gaps: list[str] = []
    if item.get("definition_sha256", digest) != digest:
        gaps.append("digest_mismatch")
    if validate_instance("work_item.v1", {**item, "definition_sha256": digest}):
        gaps.append("schema")
    requires = item.get("requires")
    if not isinstance(requires, dict) or "estimate_hours" not in requires:
        gaps.append("missing_estimate")
    return gaps


def _affirmative(expr: ConditionExpression) -> bool:
    """Require positive evidence for protected facts without changing DSL semantics."""
    protected = any(
        ref.startswith(("record.sealed.", "record.owner-decision."))
        or re.fullmatch(r"review\..+\.verdict", ref)
        for ref in expr.references
    )
    if not protected:
        return True
    if expr.operator == "all":
        return all(_affirmative(child) for child in expr.children)
    if expr.operator != "eq":
        return False
    if expr.reference.startswith("review."):
        return expr.value == "LAND"
    return expr.value is True


def _valid_gate_condition(value: object) -> bool:
    try:
        return _affirmative(ConditionExpression.from_dict(value))
    except ValueError:
        return False


def _review_acceptance(item: Record, gaps: list[str]) -> list[int]:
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
        elif field == "condition" and not _valid_gate_condition(gate[field]):
            invalid = True
            incomplete.append(number)
    if invalid:
        gaps.append("invalid_gate_condition")
    if missing:
        gaps.append("missing_gate_detail")
    return incomplete


def review_drafts(path: Path, *, expected: str | None = None) -> Record:
    """Report draft gaps by one-based position, without disclosing source values."""
    data = _bounded(path)
    pin = hashlib.sha256(data).hexdigest()
    if expected is not None and pin != expected:
        raise ValueError("draft source changed")
    items = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(items, list) or not 1 <= len(items) <= 1000:
        raise ValueError("expected a bounded array of work items")
    _check_text(items)
    seen: set[str] = set()
    rows: list[Record] = []
    for index, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValueError("invalid draft")
        uid = item.get("id")
        if not isinstance(uid, str) or not uid or uid in seen:
            raise ValueError("missing or duplicate identity")
        seen.add(uid)
        gaps = _draft_gaps(item)
        incomplete = _review_acceptance(item, gaps)
        if gaps:
            rows.append({"position": index, "issues": gaps, "incomplete_gates": incomplete})
    return {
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
    item = _decode_record(_bounded(path).decode("utf-8"))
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


def _skills(item: Record, path: Path, pin: str, runtime: str) -> list[Record]:
    """Resolve reviewed local references without disclosing or executing skill bodies."""
    catalogue = read_record(path)
    if jcs_sha256(catalogue) != pin or not runtime:
        raise ValueError("untrusted catalogue")
    results: list[Record] = []
    for name, entry in sorted(cast(dict[str, Mapping[str, object]], catalogue).items()):
        if not _matches(entry, runtime, item["class"]):
            continue
        digest = str(entry["sha256"])
        body = path.parent / digest
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("invalid skill digest")
        if body.is_symlink() or hashlib.sha256(body.read_bytes()).hexdigest() != digest:
            raise ValueError("skill mismatch")
        results.append({"name": name, "sha256": digest, "version": entry["version"]})
    return results


def _dependencies(items: list[Record], item_id: str) -> list[Record]:
    """Bind prerequisites to their complete records, including transitive changes."""
    graph = dependency_graph(items)
    by_id = {str(row["id"]): row for row in items}
    pending = list(graph[item_id])
    visited: set[str] = set()
    while pending:
        key = pending.pop()
        if key not in visited:
            visited.add(key)
            pending.extend(graph.get(key, ()))
    return [
        {"id": key, "state": by_id[key].get("state"), "digest": jcs_sha256(by_id[key])}
        if key in by_id
        else {"id": key, "unresolved": True}
        for key in sorted(visited)
    ]


def _snapshot(bundle: Record, item_id: str) -> Record:
    """Keep task requirements and evidence bindings independent of unrelated items."""
    items = cast(list[Record], bundle["items"])
    if validate_work_bundle(bundle):
        raise ValueError("invalid bundle")
    item = {str(row["id"]): row for row in items}[item_id]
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
    linked = set(cast(list[str], item.get("fulfils", [])))
    obligations = [
        row for row in follow_up(bundle) if row["parent"] == item_id or row["id"] in linked
    ]
    return {
        **({"follow_up": obligations} if obligations else {}),
        "task": {key: item[key] for key in keys if key in item},
        "revision": jcs_sha256(item),
        "constraints": jcs_sha256({k: v for k, v in bundle.items() if k != "items"}),
        "dependencies": _dependencies(items, item_id),
        "priority": explain_priority(item_id, items),
        "item_schema_valid": not validate_instance("work_item.v1", item),
        "skills": [],
    }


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
    snapshot = _snapshot(cast(Record, review["bundle"]), str(review["item_id"]))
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
    data = _bounded(review)
    if hashlib.sha256(data).hexdigest() != pin or pin == receipt["source_sha256"]:
        raise ValueError("untrusted review")
    record = _decode_record(data.decode("utf-8"))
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
    if len(canonicalise_jcs(result).encode("utf-8")) + 1 > 8192:
        raise ValueError("reviewed brief exceeds budget")
    start = _review_time(record["valid_from_utc"])
    end = _review_time(record["expires_utc"])
    if not start <= datetime.now(UTC) < end:
        raise ValueError("inactive review")
    return result


def _write_graph(directory: Path, bundle: Record, snapshot: Record, digest: str) -> None:
    """Publish a new scoped entity graph with content provenance and no task prose."""
    item_id = str(cast(Record, snapshot["task"])["id"])
    index = {item_id: snapshot["revision"]}
    index.update(
        (str(dep["id"]), dep["digest"])
        for dep in cast(list[Record], snapshot["dependencies"])
        if "digest" in dep
    )
    graph = dependency_graph(cast(list[Record], bundle["items"]))
    entities = [{"id": key, "type": "work_item", "revision": index[key]} for key in sorted(index)]
    relations = [
        {"source": child, "target": parent, "weight": 1}
        for child in sorted(index)
        for parent in sorted(graph[child].intersection(index))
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
) -> tuple[int, Record]:
    """Emit a complete bounded snapshot or a delta against an acknowledged local snapshot."""
    source = read_record(bundle)
    snapshot = _snapshot(source, item_id)
    result: Record = {
        "command": "brief",
        "mode": "offline",
        "item_id": item_id,
        "permitted_effects": [],
        "status": "snapshot",
    }
    if catalogue is not None:
        snapshot["skills"] = _skills(cast(Record, snapshot["task"]), catalogue, pin, runtime)
        snapshot["catalogue"] = {"digest": pin, "runtime": runtime}
    elif pin or runtime:
        raise ValueError("catalogue required")
    _check_text(snapshot)
    result["digest"] = jcs_sha256(snapshot)
    if previous is None:
        result["snapshot"] = snapshot
    else:
        base = read_record(previous)
        old = cast(Record, base["snapshot"])
        if base["digest"] != jcs_sha256(old) or cast(Record, old["task"])["id"] != item_id:
            raise ValueError("invalid base")
        result.update(
            status="delta",
            base=base["digest"],
            replace={k: v for k, v in snapshot.items() if old.get(k) != v},
            remove=sorted(old.keys() - snapshot.keys()),
        )
    if len(canonicalise_jcs(result).encode("utf-8")) + 1 > limit:
        return 3, {"command": "brief", "mode": "offline", "status": "budget_exceeded"}
    if graph_dir is not None:
        _write_graph(graph_dir, source, snapshot, str(result["digest"]))
    return 0, result


def apply_delta(previous: Record, delta: Record, *, expected_digest: str) -> Record:
    """Reconstruct a read-only snapshot using an independently trusted current digest."""
    _check_text(previous)
    _check_text(delta)
    old = cast(Record, previous["snapshot"])
    item_id = cast(Record, old["task"])["id"]
    if (
        delta["status"] != "delta"
        or delta["item_id"] != item_id
        or delta["base"] != previous["digest"]
        or jcs_sha256(old) != previous["digest"]
    ):
        raise ValueError("snapshot required")
    merged = dict(old)
    for key in cast(list[str], delta["remove"]):
        del merged[key]
    merged.update(cast(Record, delta["replace"]))
    if (
        delta["digest"] != expected_digest
        or jcs_sha256(merged) != expected_digest
        or cast(Record, merged["task"])["id"] != item_id
    ):
        raise ValueError("stale or inconsistent delta")
    return {
        "command": "brief",
        "mode": "offline",
        "status": "snapshot",
        "item_id": item_id,
        "permitted_effects": [],
        "snapshot": merged,
        "digest": expected_digest,
    }
