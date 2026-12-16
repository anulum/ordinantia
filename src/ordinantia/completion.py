# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — verified local completion
"""Close local code only against the signed landing and the live dependency graph."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC

from . import journal, obligations, receipts
from .jcs import jcs_sha256
from .journal import Document, Outcome, Request
from .seats import SeatBinding, SeatGate


@dataclass(frozen=True)
class Permit:
    """Host decision from the current approved graph and service trust store.

    Include every declared obligation, even when it has no fulfilling tasks.
    Supply the verified history when the graph tracks follow-up effects.
    Resolve the receipt key against the current delegation and withdrawals.
    No caller-provided graph, key or status is accepted.
    """

    seat: str
    item: str
    definition_sha256: str
    action: str
    service_key: Document
    children: tuple[str, ...]
    fulfils: dict[str, tuple[str, ...]]
    history: dict[str, Document] | None


type Policy = Callable[[sqlite3.Connection, SeatBinding, str], Permit | None]


def _dependencies(db: sqlite3.Connection, permit: Permit, gate: SeatGate) -> str:
    linked: dict[str, list[str]] = {item: [] for item in permit.children}
    for ref, tasks in permit.fulfils.items():
        for task in tasks:
            linked.setdefault(task, []).append(ref)
    items: list[Document] = [{"id": permit.item, "obligations": sorted(permit.fulfils)}]
    for item, refs in sorted(linked.items()):
        row = db.execute(
            "SELECT definition_sha256 FROM uwg_items WHERE item_id=? AND state='done' "
            "AND NOT EXISTS (SELECT 1 FROM uwg_leases WHERE item_id=uwg_items.item_id) "
            "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=uwg_items.item_id)",
            (item,),
        ).fetchone()
        if row is None:
            raise PermissionError("unfinished dependency")
        items.append(
            {"id": item, "state": "done", "definition_sha256": row[0], "fulfils": sorted(refs)}
        )
    bundle: Document = {"items": items}
    if permit.history is not None:
        bundle["obligation_history"] = permit.history
        bundle["as_of_utc"] = (
            gate.clock().astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        )
    rows = obligations.follow_up(bundle)
    if any(row["open"] for row in rows):
        raise PermissionError("unresolved obligation")
    return jcs_sha256([items, sorted(permit.children), permit.history])


def complete(
    db: sqlite3.Connection, req: Request, gate: SeatGate, policy: Policy | None
) -> Outcome:
    """Revalidate the stored receipt, its journal link and all required work atomically."""
    digest = req.params.get("receipt_sha256")
    if req.params.keys() != {"receipt_sha256"} or not isinstance(digest, str):
        raise ValueError("expected only a receipt digest")
    permit = policy(db, gate.binding, req.subject) if policy else None
    if (
        permit is None
        or permit.action != "local_code"
        or permit.seat != req.caller
        or permit.item != req.subject
    ):
        raise PermissionError("local completion authority required")
    row = db.execute(
        "SELECT i.current_epoch,r.receipt_jcs,r.prior_seq,e.event_sha256,l.payload_jcs,"
        "g.candidate_bundle_sha256 FROM uwg_items i JOIN uwg_receipts r USING(item_id) "
        "JOIN uwg_landing_grants a USING(item_id,grant_epoch) "
        "JOIN uwg_review_grants g ON g.item_id=i.item_id AND g.grant_epoch=a.review_epoch "
        "JOIN uwg_events e ON e.uwgseq=r.prior_seq AND e.namespace=i.namespace "
        "JOIN uwg_events l ON l.prevsha256=e.event_sha256 AND l.namespace=i.namespace "
        "AND l.subject=i.item_id AND l.type='li.anulum.uwg.work.land' "
        "WHERE i.item_id=? AND i.namespace=? AND i.state='landed' "
        "AND i.definition_sha256=? AND g.definition_sha256=i.definition_sha256 "
        "AND r.grant_epoch+1=i.current_epoch AND r.receipt_sha256=? "
        "AND NOT EXISTS (SELECT 1 FROM uwg_leases WHERE item_id=i.item_id) "
        "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=i.item_id)",
        (req.subject, req.namespace, permit.definition_sha256, digest),
    ).fetchone()
    if row is None:
        raise PermissionError("no matching local landing")
    journal.audit(db)
    receipt = json.loads(row[1])
    if jcs_sha256(receipt) != digest:
        raise PermissionError("receipt digest mismatch")
    receipts.verify_receipt(receipt, permit.service_key)
    statement = receipt["statement"]
    predicate = statement["predicate"]
    event = json.loads(row[4])
    result = event["data"]["result"]
    if (
        event["epoch"] != row[0]
        or result["receipt_sha256"] != digest
        or result["prior_seq"] != row[2]
        or predicate["event_chain_head"] != row[3]
        or predicate["item_id"] != req.subject
        or statement["subject"] != [{"name": req.subject, "digest": {"sha256": row[5]}}]
        or predicate["landing"]["lander_seat"] != event["data"]["seat"]
        or predicate["landing"]["remote_sync_status"] != "local_only"
        or predicate["publications"]
    ):
        raise PermissionError("receipt not bound to local landing")
    dependencies = _dependencies(db, permit, gate)
    gate.admit(db, req)
    db.execute("UPDATE uwg_items SET state='done' WHERE item_id=?", (req.subject,))
    return Outcome(
        row[0],
        {"state": "done", "receipt_sha256": digest, "dependencies_sha256": dependencies},
        {"item": req.subject, "state": "done", "receipt_sha256": digest},
    )
