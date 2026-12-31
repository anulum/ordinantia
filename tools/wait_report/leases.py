# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — bounded history of file reservations
"""Replay a complete Core export projected onto one request by its scope resolver.

The exporter has to resolve worktree, filesystem and object aliases. A missing
projection is not an empty tree. No path names or messages enter this reader.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ordinantia.jcs import rigor_canonical_digest
from ordinantia.journal import Document

from .contracts import Fact, Wait, exact, natural, require, rows, seat, string, utc


class Discontinuity(ValueError):
    """Keep the previous checkpoint until a new baseline is supplied."""


def _continuous(ok: bool) -> None:
    if not ok:
        raise Discontinuity("journal discontinuity")


@dataclass(frozen=True)
class Lease:
    """One incarnation of a task and its intersection with the requested scope."""

    owner: str
    epoch: int
    expires: datetime
    overlaps: bool | None

    @classmethod
    def read(cls, raw: object) -> tuple[str, Lease]:
        """Require an explicit answer about overlap, including unknown."""
        data = exact(raw, "task owner epoch expires overlaps")
        hit = data["overlaps"]
        if hit is not None and not isinstance(hit, bool):
            raise ValueError("scope projection")
        return string(data["task"]), cls(
            seat(data["owner"]), natural(data["epoch"], 1), utc(data["expires"]), hit
        )


def _leases(raw: object, at: datetime) -> dict[str, Lease]:
    result: dict[str, Lease] = {}
    for value in rows(raw, 4096):
        task, lease = Lease.read(value)
        _continuous(task not in result and at < lease.expires)
        result[task] = lease
    return result


def _ordered(raw: object, start: int, end: int) -> list[Document]:
    """Check continuity before filtering unrelated events or denials."""
    by_number: dict[int, Document] = {}
    for value in rows(raw, 16384):
        event = exact(value, "seq at kind lease")
        seq = natural(event["seq"], 1)
        _continuous(start < seq <= end)
        saved = by_number.setdefault(seq, event)
        _continuous(
            saved is event or rigor_canonical_digest(saved) == rigor_canonical_digest(event)
        )
    _continuous(len(by_number) == end - start)
    return [by_number[key] for key in sorted(by_number)]


def _apply(current: dict[str, Lease], event: Document, at: datetime, epoch: int) -> int:
    """Handle scope changes and keep delayed lapse rows from erasing a replacement."""
    kind = string(event["kind"])
    if kind in {"denial", "other"}:
        require(event["lease"] is None, "unrelated payload")
        return epoch
    _continuous(kind in {"claim", "renew", "handoff", "release", "lease_lapsed"})
    task, lease = Lease.read(event["lease"])
    old = current.get(task)
    if kind == "lease_lapsed":
        _continuous(lease.expires <= at and lease.epoch <= epoch)
        if old is None or old.epoch > lease.epoch:
            return epoch
    if kind in {"release", "lease_lapsed"}:
        _continuous(old == lease)
        del current[task]
        return epoch
    _continuous(lease.epoch > epoch and lease.expires > at)
    if kind in {"renew", "handoff"}:
        _continuous(old is not None and old.expires > at)
    if old is not None and old.expires > at:
        _continuous((old.owner != lease.owner) == (kind == "handoff"))
    current[task] = lease
    return lease.epoch


def _answer(
    wait: Wait, claims: dict[str, Lease], at: datetime, complete: bool, receipt: str
) -> Fact:
    """Keep a proven overlap even if another alias is unresolved."""
    requester = seat(exact(wait.target, "requester")["requester"])
    busy: list[datetime] = []
    for task, lease in claims.items():
        if at >= lease.expires or lease.owner == requester:
            continue
        if task == wait.subject or lease.overlaps:
            busy.append(lease.expires)
        elif lease.overlaps is None:
            complete = False
    if busy:
        return Fact("known", "busy", ("occupied",), (receipt,), min(busy))
    if not complete:
        return Fact.missing("scope_incomplete")
    return Fact("known", "free", (), (receipt,))


def replay(
    wait: Wait, proof: object, at: datetime, prior: Document | None
) -> tuple[Fact, Document]:
    """Check a fixed exclusive lower and inclusive upper range with its snapshot."""
    data = exact(
        proof,
        "instance floor base upper as_of_seq log_end_seq through scope complete events current",
    )
    instance = string(data["instance"])
    require(data["scope"] == wait.scope and type(data["complete"]) is bool, "scope binding")
    base = exact(data["base"], "seq at epoch claims")
    floor, start, end = natural(data["floor"]), natural(base["seq"]), natural(data["upper"])
    high = natural(data["log_end_seq"])
    _continuous(floor <= start <= end <= high)
    _continuous(end == natural(data["as_of_seq"]))
    entries = _ordered(data["events"], start, end)
    when = utc(base["at"])
    current = _leases(base["claims"], when)
    epoch = natural(base["epoch"])
    _continuous(all(row.epoch <= epoch for row in current.values()))
    anchor = rigor_canonical_digest([instance, floor, wait.scope, base])
    if prior is not None:
        last = natural(prior["seq"])
        _continuous(prior["anchor"] == anchor and start <= last <= end)
        _continuous(rigor_canonical_digest(entries[: last - start]) == prior["events"])
    for event in entries:
        stamp = utc(event["at"])
        _continuous(when <= stamp <= at)
        epoch = _apply(current, event, stamp, epoch)
        when = stamp
    _continuous(when <= at and utc(data["through"]) >= at)
    # A historical sequence describes its own instant. Only the complete
    # prefix through the observed high-water mark can support a quiet tick.
    _continuous(when == at or end == high)
    visible = {task: row for task, row in current.items() if row.expires > when}
    _continuous(visible == _leases(data["current"], when))
    mark: Document = {"anchor": anchor, "seq": end, "events": rigor_canonical_digest(entries)}
    receipt = rigor_canonical_digest({**data, "events": entries})
    return _answer(wait, visible, at, data["complete"] is True, receipt), mark
