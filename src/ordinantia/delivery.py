# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — durable notification progress
"""Local topic positions for a single journal and delivery destination.

Only a trusted transport adapter may call record_ack after verifying delivery.
A position is not proof of delivery. This module neither sends nor authenticates
messages. Never use directed chat delivery as acknowledgement of a broadcast.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from typing import Literal

from .leases import transaction
from .recovery import Checkpoint, NotificationPlan, Watermark, rehearse_notifications

type Topic = Literal["work.event_published", "work.board_summary"]

SCHEMA = """
CREATE TABLE uwg_delivery (
    topic TEXT PRIMARY KEY CHECK(topic IN ('work.event_published','work.board_summary')),
    uwgseq INTEGER NOT NULL CHECK(uwgseq > 0) REFERENCES uwg_events(uwgseq),
    event_sha256 TEXT NOT NULL CHECK(length(event_sha256) = 64)
) STRICT, WITHOUT ROWID;
"""


def _positions(db: sqlite3.Connection) -> tuple[Watermark | None, Watermark | None]:
    marks = {
        topic: Watermark(seq, digest)
        for topic, seq, digest in db.execute("SELECT topic,uwgseq,event_sha256 FROM uwg_delivery")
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


def record_ack(db: sqlite3.Connection, topic: Topic, mark: Watermark) -> bool:
    """Advance a verified topic acknowledgement, ignoring exact or delayed retries."""
    if topic not in ("work.event_published", "work.board_summary"):
        raise ValueError("unknown delivery topic")
    with transaction(db):
        event, board = _positions(db)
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
            "INSERT INTO uwg_delivery(topic,uwgseq,event_sha256) VALUES(?,?,?) "
            "ON CONFLICT(topic) DO UPDATE SET uwgseq=excluded.uwgseq,"
            "event_sha256=excluded.event_sha256",
            (topic, mark.uwgseq, mark.event_sha256),
        )
        return True


def pending(
    db: sqlite3.Connection,
    checkpoints: Iterable[Checkpoint],
    *,
    expected_manifest_sha256: str,
    limit: int = 100,
) -> NotificationPlan:
    """Rehearse retries from durable progress without changing the journal.

    A racing acknowledgement may cause a duplicate retry, never an advance.
    Consumers deduplicate by topic, sequence and event digest.
    """
    event, board = _positions(db)
    return rehearse_notifications(
        db,
        checkpoints,
        expected_manifest_sha256=expected_manifest_sha256,
        events_ack=event,
        board_ack=board,
        limit=limit,
    )
