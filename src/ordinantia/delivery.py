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
from collections.abc import Iterable
from dataclasses import dataclass
from threading import Lock
from time import monotonic_ns
from typing import Literal

from .jcs import jcs_sha256
from .leases import transaction
from .recovery import Checkpoint, NotificationPlan, Watermark, rehearse_notifications

type Topic = Literal["work.event_published", "work.board_summary"]

SCHEMA = """
CREATE TABLE uwg_delivery_v2 (
    hub TEXT NOT NULL,
    receiver TEXT NOT NULL,
    topic TEXT NOT NULL CHECK(topic IN ('work.event_published','work.board_summary')),
    uwgseq INTEGER NOT NULL CHECK(uwgseq > 0) REFERENCES uwg_events(uwgseq),
    event_sha256 TEXT NOT NULL CHECK(length(event_sha256) = 64),
    PRIMARY KEY(hub,receiver,topic)
) STRICT, WITHOUT ROWID;
"""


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
    db: sqlite3.Connection, destination: Destination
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
    db: sqlite3.Connection, topic: Topic, mark: Watermark, destination: Destination
) -> bool:
    event, board = _positions(db, destination)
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
) -> NotificationPlan:
    """Rehearse retries from durable progress without changing the journal.

    A racing acknowledgement may cause a duplicate retry, never an advance.
    Consumers deduplicate by destination, topic, sequence and event digest.
    """
    event, board = _positions(db, destination)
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
            with transaction(db):
                if monotonic_ns() >= deadline:
                    del self._pending[topic]
                    raise TimeoutError("expired delivery attempt")
                advanced = _advance(db, topic, attempt.mark, self._identity.destination)
            del self._pending[topic]
            return advanced
