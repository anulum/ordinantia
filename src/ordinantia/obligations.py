# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — accountable follow-up after task completion
"""Replay scoped offline observations without authorising or repeating effects."""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from graphlib import TopologicalSorter
from typing import cast

from ordinantia.jcs import canonicalise_jcs, jcs_sha256

type Record = dict[str, object]
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,159}")
_ID = re.compile(r"[A-Z]{2,8}-[1-9][0-9]*/ob-[0-9]{2}")


def _require(ok: bool) -> None:
    """Reject ambiguous observations without echoing their contents."""
    if not ok:
        raise ValueError("invalid obligation history")


def _token(record: Record, key: str) -> str:
    value = record[key]
    _require(isinstance(value, str) and _TOKEN.fullmatch(value) is not None)
    return str(value)


def _digest(record: Record, key: str) -> str:
    value = _token(record, key)
    _require(re.fullmatch("[0-9a-f]{64}", value) is not None)
    return value


def _instant(record: Record, key: str) -> datetime:
    value = _token(record, key)
    _require(
        re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value) is not None
    )
    return datetime.fromisoformat(value)


@dataclass
class _Case:
    """One obligation survives changes of owner, subject and delivery status."""

    owner: str
    revision: str
    successor: str = ""
    approval: str = ""
    verification: str = ""
    pending: str = ""
    delivered: str = ""
    attempts: dict[str, str] = field(default_factory=dict)
    revisions: set[str] = field(default_factory=set)
    roles: dict[str, str] = field(default_factory=dict)

    def bind(self, actor: str, role: str) -> None:
        """Allow the same person to repeat a role without switching sides."""
        _require(self.roles.setdefault(actor, role) == role)

    def handover(self, kind: str, actor: str, event: Record) -> None:
        if kind == "offer":
            _require(actor == self.owner and not self.successor)
            self.successor = _token(event, "successor")
            _require(self.successor != self.owner)
            self.bind(self.successor, "owner")
        else:
            _require(actor == self.successor)
            self.owner, self.successor = actor, ""

    def observe(self, actor: str, event: Record) -> None:
        operation = _token(event, "operation")
        _require(operation == self.pending)
        outcome = _token(event, "outcome")
        _require(outcome in {"delivered", "absent"})
        _digest(event, "evidence")
        self.bind(actor, "observer")
        self.pending = ""
        if outcome == "delivered":
            self.delivered = self.attempts[operation]

    def update(self, kind: str, actor: str, event: Record) -> None:
        if kind == "revise":
            _require(actor == self.owner)
            revision = _digest(event, "replacement")
            _require(revision not in self.revisions)
            self.revisions.add(revision)
            self.revision, self.approval, self.verification = revision, "", ""
            self.successor = ""
        elif kind == "approve":
            self.bind(actor, "approver")
            _require(not self.approval)
            self.approval = _digest(event, "evidence")
        elif kind == "attempt":
            operation = _token(event, "operation")
            _require(actor == self.owner and bool(self.approval) and not self.successor)
            _require(not self.pending and not self.delivered and operation not in self.attempts)
            self.pending = operation
            self.attempts[operation] = self.revision
        else:
            _require(kind == "verify")
            self.bind(actor, "verifier")
            _require(
                self.delivered == self.revision and not self.verification and bool(self.approval)
            )
            _require(not self.successor)
            self.verification = _digest(event, "evidence")

    def apply(self, event: Record) -> None:
        actor, kind = _token(event, "actor"), _token(event, "kind")
        _require(_digest(event, "revision") == self.revision)
        if kind in {"offer", "accept"}:
            self.handover(kind, actor, event)
        elif kind == "observe":
            self.observe(actor, event)
        else:
            self.update(kind, actor, event)

    def next_step(self) -> str:
        if self.pending:
            return "reconcile"
        if self.delivered and self.delivered != self.revision:
            return "correct_prior_delivery"
        if self.successor:
            return "acknowledge_handover"
        if self.verification:
            return "verified"
        if self.delivered:
            return "verify"
        return "await_evidence" if self.approval else "review"


def _project(record: Record, as_of: datetime, used: set[str], work_done: bool) -> Record:
    owner = _token(record, "owner")
    case = _Case(owner, _digest(record, "initial_revision"), roles={owner: "owner"})
    case.revisions.add(case.revision)
    seen: dict[int, str] = {}
    events = record["events"]
    _require(isinstance(events, list))
    for event in cast(list[Record], events):
        seq = event["seq"]
        _require(type(seq) is int)
        number = cast(int, seq)
        fingerprint = jcs_sha256(event)
        if number in seen:
            _require(seen[number] == fingerprint)
            continue
        _require(number == len(seen) + 1)
        case.apply(event)
        seen[number] = fingerprint
    _require(case.revision == _digest(record, "current_revision"))
    _require(used.isdisjoint(case.attempts))
    used.update(case.attempts)
    step = case.next_step()
    if step == "verified" and not work_done:
        step = "complete_work"
    return {
        "owner": case.owner,
        "successor": case.successor or None,
        "revision": case.revision,
        "approval": case.approval or None,
        "verification": case.verification or None,
        "unknown_effects": [case.pending] if case.pending else [],
        "remaining_condition": step,
        "due_utc": record["due_utc"],
        "escalate": _instant(record, "due_utc") <= as_of and step != "verified",
        "history_digest": jcs_sha256(list(seen.values())),
    }


def _links(items: list[Record], key: str) -> dict[str, set[str]]:
    result: dict[str, set[str]] = {}
    for item in items:
        links = item.get(key, [])
        _require(isinstance(links, list))
        for ref in cast(list[str], links):
            _require(_ID.fullmatch(ref) is not None)
            item_id = _token(item, "id")
            owners = result.setdefault(ref, set())
            _require(item_id not in owners)
            owners.add(item_id)
    return result


def follow_up(bundle: Record) -> list[Record]:
    """Return one row per declared responsibility, including unassigned or overdue work."""
    items = cast(list[Record], bundle["items"])
    _require(isinstance(items, list))
    by_id = {_token(row, "id"): row for row in items}
    _require(len(by_id) == len(items))
    declared = _links(items, "obligations")
    fulfils = _links(items, "fulfils")
    records = cast(dict[str, Record], bundle.get("obligation_history", {}))
    _require(isinstance(records, dict) and records.keys() <= declared.keys())
    _require(fulfils.keys() <= declared.keys())
    if "obligation_history" in bundle:
        _require(records.keys() == declared.keys())
    dependencies: TopologicalSorter[str] = TopologicalSorter()
    used: set[str] = set()
    rows: list[Record] = []
    for ref in sorted(declared):
        parent = ref.split("/")[0]
        children = sorted(fulfils.get(ref, ()))
        _require(declared[ref] == {parent} and parent not in children)
        dependencies.add(parent, *children)
        complete = bool(children) and all(by_id[k].get("state") == "done" for k in children)
        row: Record = {"id": ref, "parent": parent, "fulfils": children, "work_done": complete}
        if ref in records:
            row.update(_project(records[ref], _instant(bundle, "as_of_utc"), used, complete))
            complete = complete and row["remaining_condition"] == "verified"
        row["open"] = not complete
        rows.append(row)
    dependencies.prepare()
    return rows


def _continuity(previous: Record, current: Record) -> None:
    """Refuse a lost responsibility, a clock rollback or a rewritten history."""
    _require(_instant(previous, "as_of_utc") <= _instant(current, "as_of_utc"))
    older = cast(dict[str, Record], previous["obligation_history"])
    newer = cast(dict[str, Record], current["obligation_history"])
    _require(older.keys() <= newer.keys())
    for key, before in older.items():
        after = newer[key]
        _require(
            before["owner"] == after["owner"]
            and before["due_utc"] == after["due_utc"]
            and before["initial_revision"] == after["initial_revision"]
        )
        history = {e["seq"]: jcs_sha256(e) for e in cast(list[Record], after["events"])}
        for event in cast(list[Record], before["events"]):
            _require(history.get(event["seq"]) == jcs_sha256(event))


def _queue(rows: list[Record]) -> Record:
    return {
        "command": "follow-up",
        "mode": "offline",
        "status": "projection",
        "permitted_effects": [],
        "open": [row for row in rows if row["open"]],
        "total": len(rows),
    }


def queue_projection(
    bundle: Record,
    *,
    previous: Record | None = None,
    smallest: bool = False,
    require_history: bool = False,
) -> Record:
    """Project open work, optionally choosing the smaller encoding after continuity checks."""
    if require_history:
        # A first snapshot has no prior export to enforce the tracking baseline.
        _require("obligation_history" in bundle)
        _instant(bundle, "as_of_utc")
    rows = follow_up(bundle)
    result = _queue(rows)
    if previous is None:
        return result
    prior = follow_up(previous)
    _continuity(previous, bundle)
    old = {str(row["id"]): row for row in prior}
    new = {str(row["id"]): row for row in rows}
    for key, row in old.items():
        _require(
            set(cast(list[str], row["fulfils"])).issubset(cast(list[str], new[key]["fulfils"]))
        )
    delta = _delta(_queue(prior), result)
    if smallest:
        # Both wire forms use the same trailing newline. Prefer a self-contained tie.
        return min((result, delta), key=lambda row: len(canonicalise_jcs(row).encode("utf-8")))
    return delta


def _delta(previous: Record, current: Record) -> Record:
    """Describe the unique ordered change between two open queues."""
    old = {row["id"]: row for row in cast(list[Record], previous["open"])}
    new = {row["id"]: row for row in cast(list[Record], current["open"])}
    return {
        "command": "follow-up",
        "mode": "offline",
        "status": "delta",
        "permitted_effects": [],
        "base": jcs_sha256(previous),
        "digest": jcs_sha256(current),
        "total": current["total"],
        "changed": [v for k, v in new.items() if old.get(k) != v],
        "resolved": [k for k in old if k not in new],
    }


def apply_queue_update(previous: Record, update: Record, *, expected_digest: str) -> Record:
    """Verify either wire form against an independently supplied current queue digest."""
    if update["status"] == "projection":
        _require(jcs_sha256(update) == expected_digest)
        return deepcopy(update)
    return apply_queue_delta(previous, update, expected_digest=expected_digest)


def apply_queue_delta(previous: Record, delta: Record, *, expected_digest: str) -> Record:
    """Reconstruct exactly the trusted full open queue without mutating its predecessor."""
    _require(delta.get("status") == "delta" and delta.get("digest") == expected_digest)
    index = {str(row["id"]): row for row in cast(list[Record], previous["open"])}
    for key in cast(list[str], delta["resolved"]):
        _require(key in index)
        del index[key]
    for row in cast(list[Record], delta["changed"]):
        index[str(row["id"])] = row
    result = _queue([index[key] for key in sorted(index)])
    result["total"] = delta["total"]
    # Check the transition too. Conflicting edits can cancel out in the final view.
    expected = _delta(previous, result)
    _require(expected["digest"] == expected_digest)
    _require(canonicalise_jcs(delta) == canonicalise_jcs(expected))
    return deepcopy(result)
