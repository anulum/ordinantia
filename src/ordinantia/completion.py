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
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC
from threading import Lock
from typing import cast

from . import journal, obligations, receipts
from .jcs import jcs_sha256
from .journal import Document, Outcome, Request
from .seats import SeatBinding, SeatGate
from .validator import dependency_graph
from .work_graph import Snapshot


@dataclass(frozen=True)
class Permit:
    """Host decision from the current approved graph and service trust store.

    Supply validated work definitions indexed by ID and an independently
    trusted JCS digest of the complete index (including other namespaces).
    Legacy children and fulfils may add constraints but cannot remove links.
    Without the graph and its trusted digest, completion is denied.
    Supply the verified history when the graph tracks follow-up effects.
    Resolve the receipt key against the current delegation and withdrawals.
    The host must support repeated read-only decisions under the policy lock
    through commit. A withdrawal or change during verification aborts the write.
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
    definitions: dict[str, Document] = field(default_factory=dict)
    graph_sha256: str = ""


type Policy = Callable[[sqlite3.Connection, SeatBinding, str], Permit | None]


def _approved(permit: Permit) -> tuple[dict[str, Document], dict[str, str]]:
    graph = permit.definitions
    if jcs_sha256(graph) != permit.graph_sha256 or permit.item not in graph:
        raise PermissionError("unapproved completion graph")
    pins: dict[str, str] = {}
    for key, definition in graph.items():
        pin = jcs_sha256({k: v for k, v in definition.items() if k != "definition_sha256"})
        if definition.get("id") != key or definition.get("definition_sha256", pin) != pin:
            raise PermissionError("invalid graph definition")
        pins[key] = pin
    return graph, pins


class Authority:
    """One host's completion decisions for a single authenticated graph.

    Install only after verifying the graph pin, delegations and history outside
    the client channel. Share this instance across writers for that graph.
    Updates are all-or-nothing. Retry a busy update before acknowledging it.
    This lock does not coordinate different processes.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._snapshot: Snapshot | None = None
        self._entries: dict[tuple[SeatBinding, str], Permit] = {}

    @contextmanager
    def hold(self) -> Iterator[None]:
        """Keep one policy unchanged through commit or rollback without blocking the loop."""
        if not self._lock.acquire(blocking=False):
            raise BlockingIOError("completion authority busy")
        try:
            yield
        finally:
            self._lock.release()

    def install(self, trusted_graph_sha256: str, entries: list[tuple[SeatBinding, Permit]]) -> None:
        """Replace all decisions from the verified host snapshot, or withdraw all with []."""
        with self.hold():
            self._replace(trusted_graph_sha256, deepcopy(entries))
            self._snapshot = None

    def install_signed(
        self,
        snapshot: Snapshot,
        envelope: Document,
        service_key: Document,
        entries: list[tuple[SeatBinding, Permit]],
    ) -> None:
        """Install decisions only against independently approved published heads.

        The host resolves the current signer, receipt keys and withdrawals.
        A failed refresh leaves no authority from an earlier publication.
        """
        with self.hold():
            self._entries = {}
            self._snapshot = None
            source = deepcopy(snapshot)
            graph = source.read(envelope, service_key)
            attached = []
            for binding, permit in deepcopy(entries):
                if (
                    binding.peer.destination.hub != source.hub
                    or permit.item not in graph
                    or graph[permit.item]["definition_sha256"] != permit.definition_sha256
                ):
                    raise PermissionError("decision outside published graph")
                attached.append((binding, replace(permit, definitions=graph)))
            self._replace(source.graph_sha256, attached)
            self._snapshot = source

    def _replace(
        self, trusted_graph_sha256: str, entries: list[tuple[SeatBinding, Permit]]
    ) -> None:
        updated: dict[tuple[SeatBinding, str], Permit] = {}
        for binding, permit in entries:
            key = (binding, permit.item)
            if (
                key in updated
                or binding.peer.destination.receiver != permit.seat
                or permit.graph_sha256 != trusted_graph_sha256
            ):
                raise PermissionError("invalid completion snapshot")
            _approved(permit)
            updated[key] = permit
        self._entries = updated

    def __call__(self, db: sqlite3.Connection, binding: SeatBinding, item: str) -> Permit | None:
        """Resolve the exact connection and item without exposing mutable host state."""
        if self._snapshot is not None:
            self._snapshot.check_heads()
        return deepcopy(self._entries.get((binding, item)))


def _links(permit: Permit, graph: dict[str, Document]) -> tuple[dict[str, list[str]], list[str]]:
    rows = obligations.follow_up({"items": list(graph.values())})
    children = {key for key, entry in graph.items() if entry.get("parent") == permit.item}
    declared = graph[permit.item].get("children", [])
    if not isinstance(declared, list) or not all(isinstance(key, str) for key in declared):
        raise ValueError("invalid children")
    # Pipelining allows earlier starts. Final completion still requires done.
    children.update(dependency_graph(list(graph.values()))[permit.item])
    children.update(declared)
    children.update(permit.children)
    linked: dict[str, list[str]] = {child: [] for child in children}
    refs: list[str] = []
    for link in rows:
        if link["parent"] == permit.item:
            ref = str(link["id"])
            refs.append(ref)
            for task in cast(list[str], link["fulfils"]):
                linked.setdefault(task, []).append(ref)
    for ref, tasks in permit.fulfils.items():
        if ref not in refs or any(ref not in linked.get(task, []) for task in tasks):
            raise PermissionError("inconsistent fulfilment")
    return linked, refs


def _dependencies(
    db: sqlite3.Connection, permit: Permit, gate: SeatGate, predicate: Document
) -> str:
    graph, pins = _approved(permit)
    linked, refs = _links(permit, graph)
    if pins[permit.item] != permit.definition_sha256:
        raise PermissionError("stale completion graph")
    receipts.check_acceptance(graph[permit.item], predicate)
    items: list[Document] = [{"id": permit.item, "obligations": refs}]
    for item, fulfilled in sorted(linked.items()):
        row = db.execute(
            "SELECT definition_sha256 FROM uwg_items WHERE item_id=? AND namespace=? "
            "AND state='done' "
            "AND NOT EXISTS (SELECT 1 FROM uwg_leases WHERE item_id=uwg_items.item_id) "
            "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=uwg_items.item_id)",
            (item, item.partition("-")[0]),
        ).fetchone()
        if row is None or row[0] != pins.get(item):
            raise PermissionError("unfinished dependency or stale definition")
        items.append(
            {"id": item, "state": "done", "definition_sha256": row[0], "fulfils": sorted(fulfilled)}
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
    return jcs_sha256([items, permit.graph_sha256, permit.history])


def complete(
    db: sqlite3.Connection, req: Request, gate: SeatGate, policy: Policy | None
) -> Outcome:
    """Revalidate the stored receipt, its journal link and all required work atomically."""
    digest = req.params.get("receipt_sha256")
    if req.params.keys() != {"receipt_sha256"} or not isinstance(digest, str):
        raise ValueError("expected only a receipt digest")
    if policy is None:
        raise PermissionError("local completion authority required")
    # Frozen decisions still contain mutable graph, key and history records.
    permit = deepcopy(policy(db, gate.binding, req.subject))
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
    dependencies = _dependencies(db, permit, gate, predicate)
    if policy(db, gate.binding, req.subject) != permit:
        raise PermissionError("completion authority changed during validation")
    gate.admit(db, req)
    db.execute("UPDATE uwg_items SET state='done' WHERE item_id=?", (req.subject,))
    return Outcome(
        row[0],
        {"state": "done", "receipt_sha256": digest, "dependencies_sha256": dependencies},
        {"item": req.subject, "state": "done", "receipt_sha256": digest},
    )
