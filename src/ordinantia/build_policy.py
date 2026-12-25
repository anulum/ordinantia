# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host execution policy for signed dependency graphs
"""Check direct prerequisites in the same transaction as an execution claim."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from time import monotonic_ns
from typing import cast

from . import landing
from .board import BoardAdmission
from .journal import Document, Request
from .seats import SeatBinding
from .service import BuildPermit, BuildPolicy, Preemption
from .validator import snapshot_dependencies
from .work_graph import Snapshot


def require_completed_inputs(
    policy: BuildPolicy,
    snapshot: Snapshot,
    envelope: Document,
    service_key: Document,
    *,
    current: Callable[[], Snapshot | None],
) -> BuildPolicy:
    """Restrict a host policy to one publication without pipelining.

    Install under the host publication lock with an independently approved
    service key. Keep the lock through each claim transaction. Withdraw by
    clearing current before replacing a head or changing trust. Never reuse
    a withdrawn snapshot. This policy can only withhold a build permit.
    """
    return _Inputs(snapshot, envelope, service_key, current, {}).guard(policy, False)


@dataclass(frozen=True)
class InputProof:
    """Host approval of an exact upstream journal epoch and evidence digest."""

    epoch: int
    digest: str


type Approvals = Mapping[tuple[str, str], InputProof]


def pipeline_inputs(
    build: BuildPolicy,
    land: landing.Policy,
    snapshot: Snapshot,
    envelope: Document,
    service_key: Document,
    *,
    current: Callable[[], Snapshot | None],
    approved: Approvals,
) -> tuple[BuildPolicy, landing.Policy]:
    """Install both guards together under the same lock as require_completed_inputs.

    A host approval binds a consumer and producer to a published interface
    review or local landing receipt. Renew both policies on approval changes.
    """
    inputs = _Inputs(snapshot, envelope, service_key, current, approved)
    return inputs.guard(build, False), inputs.guard(land, True)


def _thresholds(graph: dict[str, Document]) -> dict[tuple[str, str], str]:
    implicit = snapshot_dependencies([{**row, "edges": []} for row in graph.values()])
    result: dict[tuple[str, str], str] = {}
    for item, row in graph.items():
        for edge in cast(list[Document], row.get("edges", [])):
            kind = edge["kind"]
            if kind in {"constrains_only", "remediates"}:
                continue
            target = str(edge["target"])
            pair = (target, item) if kind == "blocks" else (item, target)
            minimum = str(edge.get("min_disposition", "done"))
            if (
                pair[1] in implicit[pair[0]]
                or result.get(pair, minimum) != minimum
                or (minimum == "verified_interface" and kind != "needs_artifact")
            ):
                minimum = "done"
            result[pair] = minimum
    return result


def _early(
    db: sqlite3.Connection,
    item: str,
    definition: str,
    state: str,
    epoch: int,
    minimum: str,
    proof: InputProof | None,
    landing_phase: bool,
) -> bool:
    if proof is None or proof.epoch != epoch:
        return False
    if state == "verified" and minimum == "verified_interface" and not landing_phase:
        query = """SELECT v.record_jcs FROM uwg_verifications v
                 JOIN uwg_review_grants g USING(item_id,grant_epoch)
                 WHERE v.item_id=? AND v.grant_epoch=? AND g.definition_sha256=?
                 AND v.review_record_sha256=? AND v.disposition='verified_interface'"""
    elif state == "landed" and minimum == "landed":
        query = """SELECT r.receipt_jcs FROM uwg_receipts r
                 JOIN uwg_landing_grants a USING(item_id,grant_epoch)
                 JOIN uwg_review_grants g ON g.item_id=a.item_id AND g.grant_epoch=a.review_epoch
                 WHERE r.item_id=? AND r.grant_epoch=? AND g.definition_sha256=?
                 AND r.receipt_sha256=?"""
    else:
        return False
    row = db.execute(query, (item, epoch - 1, definition, proof.digest)).fetchone()
    return row is not None and hashlib.sha256(row[0].encode()).hexdigest() == proof.digest


class _Inputs:
    """One verification and one dependency index for both policy phases."""

    def __init__(
        self,
        snapshot: Snapshot,
        envelope: Document,
        service_key: Document,
        current: Callable[[], Snapshot | None],
        approved: Approvals,
    ) -> None:
        self.snapshot = snapshot
        self.current = current
        self.approved = dict(approved)
        self.trusted = deepcopy(snapshot)
        graph = self.trusted.read(envelope, service_key)
        self.pins = {key: str(row["definition_sha256"]) for key, row in graph.items()}
        self.inputs = snapshot_dependencies(list(graph.values()))
        self.thresholds = _thresholds(graph) if self.approved else {}

    def guard[T: (BuildPermit, landing.Permit)](
        self,
        policy: Callable[[sqlite3.Connection, SeatBinding, str], T | None],
        landing_phase: bool,
    ) -> Callable[[sqlite3.Connection, SeatBinding, str], T | None]:
        """Constrain a host decision without changing its type."""

        def resolve(db: sqlite3.Connection, seat: SeatBinding, item: str) -> T | None:
            """Check the permit and every dependency at the current journal revision."""
            if (
                not db.in_transaction
                or self.current() is not self.snapshot
                or seat.peer.destination.hub != self.trusted.hub
            ):
                raise PermissionError("inactive build graph")
            permit = policy(db, seat, item)
            if permit is None:
                return None
            if (
                permit.item != item
                or item not in self.pins
                or self.pins[item] != permit.definition_sha256
            ):
                raise PermissionError("stale build definition")
            for dependency in self.inputs[item]:
                row = db.execute(
                    "SELECT state,current_epoch FROM uwg_items WHERE item_id=? AND namespace=? "
                    "AND definition_sha256=? "
                    "AND NOT EXISTS (SELECT 1 FROM uwg_leases WHERE item_id=uwg_items.item_id) "
                    "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=uwg_items.item_id)",
                    (dependency, dependency.partition("-")[0], self.pins[dependency]),
                ).fetchone()
                pair = (item, dependency)
                if row is None or (
                    row[0] != "done"
                    and not _early(
                        db,
                        dependency,
                        self.pins[dependency],
                        row[0],
                        row[1],
                        self.thresholds.get(pair, "done"),
                        self.approved.get(pair),
                        landing_phase,
                    )
                ):
                    raise PermissionError("unfinished or stale prerequisite")
            self.trusted.check_heads()
            if self.current() is not self.snapshot:
                raise PermissionError("withdrawn build graph")
            return permit

        return resolve


def _candidate(
    db: sqlite3.Connection,
    policy: BuildPolicy,
    seat: SeatBinding,
    item: str,
    digest: str,
) -> BuildPermit:
    if not db.in_transaction:
        raise PermissionError("inactive scheduler snapshot")
    permit = policy(db, seat, item)
    if permit is None:
        raise PermissionError("missing build decision")
    # Reuse claim validation locally. This request never reaches a writer.
    probe = Request(
        seat.peer.destination.receiver,
        "projection",
        item.partition("-")[0],
        item,
        "work.claim_exec",
        {"definition_sha256": digest},
    )
    permit.check(probe, seat.vendor)
    if permit.expires.utcoffset() is None or permit.expires <= datetime.now(UTC):
        raise PermissionError("expired build decision")
    return permit


def bind_board_permits(
    db: sqlite3.Connection, policy: BuildPolicy, seat: SeatBinding, decision: BoardAdmission
) -> BoardAdmission:
    """Bind a recipient's existing admission under the publication lock.

    Resolve once per policy snapshot. Withdraw on change and retain the same
    result for the exact recipient while the channel checks its identity.
    Never pass an unbound decision through on failure.
    """
    head = db.execute(
        "SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1"
    ).fetchone()
    if head is None or tuple(head) != (decision.mark.uwgseq, decision.mark.event_sha256):
        raise PermissionError("stale scheduler snapshot")
    deadline = decision.expires_ns
    caps = {}
    for item in decision.admitted:
        permit = _candidate(db, policy, seat, item, decision.definition_pins[item])
        caps[item] = permit.max_unclean_attempts
        tick = monotonic_ns()
        remaining = (permit.expires - datetime.now(UTC)) // timedelta(microseconds=1)
        deadline = min(deadline, tick + remaining * 1000)
    return replace(decision, attempt_caps=caps, expires_ns=deadline)


def bind_preemption_permit(
    db: sqlite3.Connection, policy: BuildPolicy, seat: SeatBinding, decision: Preemption
) -> Preemption:
    """Resolve for the contender's intended executor within the interrupt transaction."""
    row = db.execute(
        "SELECT definition_sha256 FROM uwg_items WHERE item_id=?", (decision.contender,)
    ).fetchone()
    if row is None:
        raise PermissionError("missing contender")
    permit = _candidate(db, policy, seat, decision.contender, row[0])
    return replace(
        decision,
        max_unclean_attempts=permit.max_unclean_attempts,
        protected_from=min(decision.protected_from, permit.expires),
    )


def _expired_attempts(item: Document) -> int:
    segments = item.get("segments")
    if not isinstance(segments, list) or not all(
        isinstance(seg, dict) and isinstance(seg.get("ended_by"), str) for seg in segments
    ):
        raise ValueError("expected closed execution segments")
    return sum(seg["ended_by"] == "lease_expired" for seg in segments)


def export_retry_item(
    db: sqlite3.Connection, item: Document, *, current: Callable[[], BoardAdmission | None]
) -> Document:
    """Copy an offline ready item with its recipient's current VAL-11 limit.

    Use a trusted offline projection with execution history under the publication
    lock. Resolve the same bound decision as BoardChannel. Never republish this
    copy as a signed definition or use it as permission to claim.
    """
    if db.in_transaction:
        raise PermissionError("dedicated retry reader required")
    grant = current()
    result = deepcopy(item)
    uid = result.get("id")
    if grant is None or not isinstance(uid, str) or uid not in grant.admitted:
        raise PermissionError("missing retry admission")
    cap = grant.attempt_caps.get(uid)
    if type(cap) is not int or cap < 0:
        raise PermissionError("missing retry limit")
    reported = result.get("max_unclean_attempts", cap)
    if type(reported) is not int or reported != cap:
        raise ValueError("conflicting retry limit")
    row = db.execute(
        "SELECT i.definition_sha256,i.unclean_attempt_count FROM uwg_items i "
        "JOIN (SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1) h "
        "ON h.uwgseq=? AND h.event_sha256=? "
        "WHERE i.namespace=? AND i.item_id=? AND i.state='ready' "
        "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=i.item_id) "
        "AND NOT EXISTS (SELECT 1 FROM uwg_leases WHERE item_id=i.item_id)",
        (grant.mark.uwgseq, grant.mark.event_sha256, grant.namespace, uid),
    ).fetchone()
    if row is None or row[0] != grant.definition_pins.get(uid):
        raise PermissionError("stale retry admission")
    if result.get("state") != "ready" or result.get("definition_sha256") != row[0]:
        raise ValueError("stale offline item")
    if _expired_attempts(result) != row[1]:
        raise ValueError("inconsistent retry count")
    result["max_unclean_attempts"] = cap
    if current() is not grant or monotonic_ns() >= grant.expires_ns:
        raise PermissionError("withdrawn retry admission")
    return result
