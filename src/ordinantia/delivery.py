# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — durable notification progress
"""Local topic positions per journal, transport hub and receiver.

Only a trusted transport adapter may call record_ack after verifying delivery.
A position is not proof of delivery. This module neither sends nor authenticates
messages. Never use directed chat delivery as acknowledgement of a broadcast.
"""

from __future__ import annotations

import re
import secrets
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from threading import Lock
from time import monotonic_ns
from typing import Literal

from .board import BoardAdmission, project_admitted_board
from .jcs import canonicalise_jcs, jcs_sha256
from .leases import transaction
from .recovery import Checkpoint, NotificationPlan, Watermark, rehearse_notifications

type Topic = Literal["work.event_published", "work.board_summary"]

BOARD_SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_board_delivery (
    hub TEXT NOT NULL,
    receiver TEXT NOT NULL,
    namespace TEXT NOT NULL,
    uwgseq INTEGER NOT NULL CHECK(uwgseq > 0) REFERENCES uwg_events(uwgseq),
    event_sha256 TEXT NOT NULL CHECK(length(event_sha256) = 64),
    PRIMARY KEY(hub,receiver,namespace)
) STRICT, WITHOUT ROWID;
"""

SCHEMA = (
    BOARD_SCHEMA
    + """
CREATE TABLE uwg_delivery_v2 (
    hub TEXT NOT NULL,
    receiver TEXT NOT NULL,
    topic TEXT NOT NULL CHECK(topic IN ('work.event_published','work.board_summary')),
    uwgseq INTEGER NOT NULL CHECK(uwgseq > 0) REFERENCES uwg_events(uwgseq),
    event_sha256 TEXT NOT NULL CHECK(length(event_sha256) = 64),
    PRIMARY KEY(hub,receiver,topic)
) STRICT, WITHOUT ROWID;
"""
)


@dataclass(frozen=True)
class Destination:
    """Exact route from trusted configuration or verified transport evidence."""

    hub: str
    receiver: str

    def __post_init__(self) -> None:
        for value in (self.hub, self.receiver):
            if not value or not value.isprintable() or value.strip() != value:
                raise ValueError("invalid delivery identity")


def _positions(
    db: sqlite3.Connection, destination: Destination, namespace: str | None = None
) -> tuple[Watermark | None, Watermark | None]:
    marks = {
        topic: Watermark(seq, digest)
        for topic, seq, digest in db.execute(
            "SELECT topic,uwgseq,event_sha256 FROM uwg_delivery_v2 WHERE hub=? AND receiver=?",
            (destination.hub, destination.receiver),
        )
    }
    event = marks.get("work.event_published")
    board = marks.get("work.board_summary")
    if namespace is not None:
        if not re.fullmatch("[A-Z]{2,8}", namespace):
            raise ValueError("invalid board namespace")
        row = db.execute(
            "SELECT uwgseq,event_sha256 FROM uwg_board_delivery "
            "WHERE hub=? AND receiver=? AND namespace=?",
            (destination.hub, destination.receiver, namespace),
        ).fetchone()
        board = Watermark(*row) if row is not None else None
    if board and (not event or board.uwgseq > event.uwgseq):
        raise ValueError("board ahead of acknowledged events")
    return event, board


def _check_reference(db: sqlite3.Connection, mark: Watermark) -> None:
    if type(mark.uwgseq) is not int or not 1 <= mark.uwgseq < 2**63:
        raise ValueError("invalid acknowledgement sequence")
    row = db.execute(
        "SELECT event_sha256 FROM uwg_events WHERE uwgseq=?", (mark.uwgseq,)
    ).fetchone()
    if row is None or row[0] != mark.event_sha256:
        raise ValueError("acknowledgement does not match journal")


def audit_positions(db: sqlite3.Connection) -> None:
    """Reconcile every saved event and board position against the startup snapshot."""
    # Keep unmatched rows visible. A missing journal entry or event receipt
    # must fail even when auditing a backup opened without foreign keys.
    rows = db.execute(
        """WITH routes AS (
            SELECT hub,receiver,topic,NULL AS namespace,uwgseq,event_sha256
            FROM uwg_delivery_v2
            UNION ALL
            SELECT hub,receiver,'work.board_summary',namespace,uwgseq,event_sha256
            FROM uwg_board_delivery
        )
        SELECT r.hub,r.receiver,r.topic,r.namespace,r.uwgseq,r.event_sha256,
               j.event_sha256,e.uwgseq
        FROM routes r
        LEFT JOIN uwg_events j ON j.uwgseq=r.uwgseq
        LEFT JOIN uwg_delivery_v2 e ON e.hub=r.hub AND e.receiver=r.receiver
                                  AND e.topic='work.event_published'"""
    )
    for hub, receiver, topic, namespace, seq, digest, expected, through in rows:
        Destination(hub, receiver)
        if topic not in ("work.event_published", "work.board_summary"):
            raise ValueError("unknown delivery topic")
        if namespace is not None and not re.fullmatch("[A-Z]{2,8}", namespace):
            raise ValueError("invalid board namespace")
        if type(seq) is not int or not 1 <= seq < 2**63:
            raise ValueError("invalid acknowledgement sequence")
        if expected is None or digest != expected:
            raise ValueError("acknowledgement does not match journal")
        if topic == "work.board_summary" and (through is None or seq > through):
            raise ValueError("board ahead of acknowledged events")


@dataclass(frozen=True)
class Position:
    """Minimum acknowledged progress on one independently retained route."""

    destination: Destination
    topic: Topic
    mark: Watermark
    namespace: str | None = None


def capture_positions(db: sqlite3.Connection) -> tuple[Position, ...]:
    """Read a consistent receipt snapshot before taking an online backup.

    Retain the ordered rows and their digest outside the journal. Capture event
    checkpoints separately. These unsigned positions never authorise delivery.
    """
    with transaction(db):
        return _read_positions(db)


def _read_positions(db: sqlite3.Connection) -> tuple[Position, ...]:
    """Read and audit all routes in the caller's transaction."""
    audit_positions(db)
    rows = db.execute(
        "SELECT hub,receiver,topic,NULL AS namespace,uwgseq,event_sha256 FROM uwg_delivery_v2 "
        "UNION ALL SELECT hub,receiver,'work.board_summary',namespace,uwgseq,event_sha256 "
        "FROM uwg_board_delivery ORDER BY hub,receiver,topic,namespace"
    )
    return tuple(
        Position(Destination(hub, receiver), topic, Watermark(seq, digest), namespace)
        for hub, receiver, topic, namespace, seq, digest in rows
    )


def position_rows(positions: tuple[Position, ...]) -> list[list[str | None]]:
    """Encode ordered routes with lossless decimal sequence numbers."""
    return [
        [
            p.destination.hub,
            p.destination.receiver,
            p.topic,
            p.namespace,
            str(p.mark.uwgseq),
            p.mark.event_sha256,
        ]
        for p in positions
    ]


def position_digest(positions: tuple[Position, ...]) -> str:
    """Bind the exact route, topic and journal reference of each retained receipt."""
    return jcs_sha256(
        {
            "schema": "ordinantia.delivery.positions.v1",
            "positions": position_rows(positions),
        }
    )


def verify_positions(
    db: sqlite3.Connection, positions: tuple[Position, ...], pin: str | None
) -> None:
    """Check trusted minimum positions under the audited service startup lock."""
    if not db.in_transaction:
        raise ValueError("delivery verification requires a startup transaction")
    audit_positions(db)
    if pin is None and not positions:
        return
    if position_digest(positions) != pin:
        raise ValueError("missing or mismatched delivery position pin")
    for p in positions:
        _check_reference(db, p.mark)
        event, board = _positions(db, p.destination, p.namespace)
        if p.topic == "work.event_published" and p.namespace is None:
            current = event
        elif p.topic == "work.board_summary":
            current = board
        else:
            raise ValueError("invalid delivery position route")
        if current is None or current.uwgseq < p.mark.uwgseq:
            raise ValueError("delivery position regressed")


def record_ack(
    db: sqlite3.Connection,
    topic: Topic,
    mark: Watermark,
    *,
    destination: Destination,
    authenticated: Destination,
) -> bool:
    """Advance a verified topic acknowledgement, ignoring exact or delayed retries."""
    if not isinstance(destination, Destination) or authenticated != destination:
        raise ValueError("delivery destination mismatch")
    if topic not in ("work.event_published", "work.board_summary"):
        raise ValueError("unknown delivery topic")
    with transaction(db):
        return _advance(db, topic, mark, destination)


def _advance(
    db: sqlite3.Connection,
    topic: Topic,
    mark: Watermark,
    destination: Destination,
    namespace: str | None = None,
) -> bool:
    event, board = _positions(db, destination, namespace)
    for ref in (event, board, mark):
        if ref is not None:
            _check_reference(db, ref)
    through = event.uwgseq if event else 0
    previous = event if topic == "work.event_published" else board
    if previous and mark.uwgseq <= previous.uwgseq:
        return False
    if topic == "work.event_published" and mark.uwgseq != through + 1:
        raise ValueError("noncontiguous event acknowledgement")
    if topic == "work.board_summary" and mark.uwgseq > through:
        raise ValueError("board ahead of acknowledged events")
    if namespace is not None:
        db.execute(
            "INSERT INTO uwg_board_delivery(hub,receiver,namespace,uwgseq,event_sha256) "
            "VALUES(?,?,?,?,?) ON CONFLICT(hub,receiver,namespace) DO UPDATE SET "
            "uwgseq=excluded.uwgseq,event_sha256=excluded.event_sha256",
            (destination.hub, destination.receiver, namespace, mark.uwgseq, mark.event_sha256),
        )
        return True
    db.execute(
        "INSERT INTO uwg_delivery_v2(hub,receiver,topic,uwgseq,event_sha256) VALUES(?,?,?,?,?) "
        "ON CONFLICT(hub,receiver,topic) DO UPDATE SET uwgseq=excluded.uwgseq,"
        "event_sha256=excluded.event_sha256",
        (destination.hub, destination.receiver, topic, mark.uwgseq, mark.event_sha256),
    )
    return True


def pending(
    db: sqlite3.Connection,
    checkpoints: Iterable[Checkpoint],
    *,
    destination: Destination,
    expected_manifest_sha256: str,
    limit: int = 100,
    namespace: str | None = None,
) -> NotificationPlan:
    """Rehearse retries from durable progress without changing the journal.

    A racing acknowledgement may cause a duplicate retry, never an advance.
    Supply namespace for P3. Legacy board progress never authorises skipping a
    namespace. Event progress remains shared by the receiver across namespaces.
    """
    event, board = _positions(db, destination, namespace)
    return rehearse_notifications(
        db,
        checkpoints,
        expected_manifest_sha256=expected_manifest_sha256,
        events_ack=event,
        board_ack=board,
        limit=limit,
    )


@dataclass(frozen=True)
class SessionIdentity:
    """Hub and gate metadata supplied independently of the acknowledgement body."""

    destination: Destination
    pinned_key_id: str
    posture: Literal["operator", "tofu"]

    def __post_init__(self) -> None:
        if self.posture not in ("operator", "tofu") or not self.pinned_key_id.strip():
            raise ValueError("invalid session identity")


@dataclass(frozen=True)
class DeliveryAttempt:
    """Locally retained expectation for a single offline notification attempt."""

    expected: SessionIdentity
    topic: Topic
    mark: Watermark
    payload_sha256: str
    attempt_id: str

    def acknowledgement(self) -> dict[str, object]:
        """Return the exact proposed positive acknowledgement body for this attempt."""
        return {
            "type": "work.delivery_ack",
            "version": 1,
            "hub_id": self.expected.destination.hub,
            "sender": self.expected.destination.receiver,
            "topic": self.topic,
            "uwgseq": self.mark.uwgseq,
            "event_sha256": self.mark.event_sha256,
            "payload_sha256": self.payload_sha256,
            "attempt_id": self.attempt_id,
            "delivered": True,
        }


def prepare_attempt(
    expected: SessionIdentity, topic: Topic, mark: Watermark, payload: dict[str, object]
) -> DeliveryAttempt:
    """Bind a fresh attempt to the complete outgoing notification before transport."""
    if topic not in ("work.event_published", "work.board_summary") or payload.get("type") != topic:
        raise ValueError("invalid notification topic")
    seq = payload.get("uwgseq")
    if type(seq) is not int or seq < 1 or seq != mark.uwgseq:
        raise ValueError("invalid notification sequence")
    if (
        not re.fullmatch("[0-9a-f]{64}", mark.event_sha256)
        or payload.get("event_sha256") != mark.event_sha256
    ):
        raise ValueError("invalid notification digest")
    return DeliveryAttempt(expected, topic, mark, jcs_sha256(payload), secrets.token_hex(32))


def record_forwarded_ack(
    db: sqlite3.Connection,
    attempt: DeliveryAttempt,
    *,
    verified_session: SessionIdentity,
    body: dict[str, object],
) -> bool:
    """Rehearse the service side after Core verifies a frame and enforces replay protection.

    The trusted caller retains the attempt and resolves session metadata from Core.
    Neither may be populated from the received body. This adapter does no signing.
    """
    _check_ack(attempt, verified_session, body)
    return record_ack(
        db,
        attempt.topic,
        attempt.mark,
        destination=attempt.expected.destination,
        authenticated=verified_session.destination,
    )


def _check_ack(
    attempt: DeliveryAttempt, verified_session: SessionIdentity, body: dict[str, object]
) -> None:
    if verified_session != attempt.expected:
        raise ValueError("unexpected acknowledgement identity")
    expected = attempt.acknowledgement()
    if body.keys() != expected.keys() or any(
        type(body[k]) is not type(v) or body[k] != v for k, v in expected.items()
    ):
        raise ValueError("unexpected acknowledgement body")


class DeliverySession:
    """Keep one outstanding attempt per topic for one verified Core connection.

    The service closes the old session before replacing it. Connection metadata
    comes from Core, never from the message body. Reconnects start empty and
    recover only durable positions through pending().
    """

    def __init__(self, identity: SessionIdentity, session_nonce: str) -> None:
        if not session_nonce.strip():
            raise ValueError("missing session nonce")
        self._identity = identity
        self._nonce = session_nonce
        self._lock = Lock()
        self._pending: dict[Topic, tuple[DeliveryAttempt, int]] = {}

    def close(self) -> None:
        """Invalidate all outstanding attempts and permanently close this connection."""
        with self._lock:
            self._nonce = ""
            self._pending.clear()

    def begin(
        self, topic: Topic, mark: Watermark, payload: dict[str, object], *, timeout_ns: int
    ) -> DeliveryAttempt:
        """Create a new attempt, superseding any previous attempt for this topic."""
        with self._lock:
            if not self._nonce:
                raise ValueError("closed delivery session")
            if type(timeout_ns) is not int or timeout_ns <= 0:
                raise ValueError("invalid acknowledgement timeout")
            attempt = prepare_attempt(self._identity, topic, mark, payload)
            self._pending[topic] = (attempt, monotonic_ns() + timeout_ns)
            return attempt

    def acknowledge(
        self,
        db: sqlite3.Connection,
        topic: Topic,
        *,
        verified_session: SessionIdentity,
        verified_nonce: str,
        body: dict[str, object],
    ) -> bool:
        """Consume the current verified reply only after its position commits."""
        with self._lock:
            if not self._nonce or self._nonce != verified_nonce:
                raise ValueError("inactive delivery session")
            entry = self._pending.get(topic)
            if entry is None:
                raise ValueError("no outstanding attempt")
            attempt, deadline = entry
            _check_ack(attempt, verified_session, body)

            def check_deadline() -> None:
                if monotonic_ns() >= deadline:
                    del self._pending[topic]
                    raise TimeoutError("expired delivery attempt")

            with transaction(db):
                check_deadline()
                advanced = _advance(db, topic, attempt.mark, self._identity.destination)
                check_deadline()
            del self._pending[topic]
            return advanced


@dataclass(frozen=True, eq=False, slots=True)
class BoardTicket:
    """Opaque, single-use queue entry. Only the issuing channel can redeem it."""


class BoardChannel:
    """One namespace on a verified connection, owned by a trusted transport adapter.

    Resolve recipient-specific admission on every call. The enqueue callback must
    synchronously accept immutable bytes for this exact route or return False.
    For deferred writes queue only a ticket and release it at the writer.
    Callbacks must not reenter the channel. Transport writes never imply receipt.
    """

    def __init__(
        self,
        identity: SessionIdentity,
        nonce: str,
        namespace: str,
        *,
        current: Callable[[SessionIdentity, str], BoardAdmission | None],
    ) -> None:
        if not nonce.strip() or not re.fullmatch("[A-Z]{2,8}", namespace):
            raise ValueError("invalid board channel")
        self._identity = identity
        self._nonce = nonce
        self._namespace = namespace
        self._current = current
        self._lock = Lock()
        self._queued: tuple[BoardTicket, BoardAdmission] | None = None
        self._active: tuple[BoardAdmission, DeliveryAttempt] | None = None

    def close(self) -> None:
        """Withdraw the connection before replacing its underlying socket."""
        with self._lock:
            self._nonce = ""
            self._active = None
            self._queued = None

    def _grant(self) -> BoardAdmission:
        grant = self._current(self._identity, self._namespace)
        if not self._nonce or grant is None or grant.namespace != self._namespace:
            raise ValueError("inactive board channel")
        return grant

    def _check(self, grant: BoardAdmission) -> BoardAdmission:
        if self._grant() is not grant or monotonic_ns() >= grant.expires_ns:
            raise ValueError("board permission changed")
        return grant

    def _check_receipt_grant(self, grant: BoardAdmission) -> None:
        """Retire a withdrawn attempt even if the database transaction rolls back."""
        try:
            self._check(grant)
        except (ValueError, PermissionError):
            self._active = None
            raise

    def reserve(self) -> BoardTicket:
        """Supersede prior work without placing any board content in the queue."""
        with self._lock:
            self._active = None
            self._queued = None
            grant = self._grant()
            if monotonic_ns() >= grant.expires_ns:
                raise ValueError("expired board permission")
            ticket = BoardTicket()
            self._queued = ticket, grant
            return ticket

    def dispatch(
        self,
        db: sqlite3.Connection,
        items: list[dict[str, object]],
        *,
        enqueue: Callable[[DeliveryAttempt, bytes], bool],
    ) -> None:
        """Immediate handoff for a synchronous writer."""
        self.release(self.reserve(), db, items, write=enqueue)

    def release(
        self,
        ticket: BoardTicket,
        db: sqlite3.Connection,
        items: list[dict[str, object]],
        *,
        write: Callable[[DeliveryAttempt, bytes], bool],
    ) -> None:
        """Consume the ticket even on failure and project under its original grant."""
        with self._lock:
            if self._queued is None or self._queued[0] is not ticket:
                raise ValueError("invalid board ticket")
            _, grant = self._queued
            self._queued = None
            payload = project_admitted_board(
                db, self._namespace, items, current=lambda: self._check(grant)
            )
            attempt = prepare_attempt(self._identity, "work.board_summary", grant.mark, payload)
            wire = canonicalise_jcs(payload).encode()
            self._check(grant)
            if write(attempt, wire) is not True:
                raise RuntimeError("board handoff failed")
            self._active = grant, attempt

    def acknowledge(
        self,
        db: sqlite3.Connection,
        *,
        verified_session: SessionIdentity,
        verified_nonce: str,
        body: dict[str, object],
    ) -> bool:
        """Commit only a matching verified receipt under the original live grant."""
        with self._lock:
            if self._active is None or verified_nonce != self._nonce:
                raise ValueError("no matching board attempt")
            grant, attempt = self._active
            _check_ack(attempt, verified_session, body)
            with transaction(db):
                self._check_receipt_grant(grant)
                advanced = _advance(
                    db, attempt.topic, attempt.mark, self._identity.destination, self._namespace
                )
                self._check_receipt_grant(grant)
            self._active = None
            return advanced
