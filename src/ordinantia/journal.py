# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — atomic event journal
"""Persist admitted mutations, namespace hash chains and retry receipts together.

The caller authenticates and authorises before entry. The trusted transition
uses the supplied connection for all writes and must never commit or perform
external effects. Dispatch notifications only after a fresh commit returns.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import uuid4

from .jcs import canonicalise_jcs, jcs_sha256
from .leases import transaction
from .schema_validation import valid_event

SCHEMA = """
CREATE TABLE uwg_events (
  uwgseq          INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id        TEXT NOT NULL UNIQUE,
  specversion     TEXT NOT NULL DEFAULT '1.0',
  type            TEXT NOT NULL,
  source          TEXT NOT NULL,
  subject         TEXT NOT NULL,
  time_utc        TEXT NOT NULL,
  namespace       TEXT NOT NULL,
  payload_jcs     TEXT NOT NULL,
  prevsha256      TEXT NOT NULL,
  event_sha256    TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE uwg_idempotency (
  caller_seat      TEXT NOT NULL,
  idempotency_key  TEXT NOT NULL,
  request_digest   TEXT NOT NULL,
  response_jcs     TEXT NOT NULL,
  created_at_utc   TEXT NOT NULL,
  PRIMARY KEY (caller_seat, idempotency_key)
) STRICT;
CREATE INDEX namespace_tail ON uwg_events(namespace, uwgseq);
CREATE INDEX receipt_age ON uwg_idempotency(created_at_utc);
CREATE TRIGGER immutable_events BEFORE UPDATE ON uwg_events
BEGIN SELECT RAISE(ABORT, 'immutable event'); END;
CREATE TRIGGER keep_events BEFORE DELETE ON uwg_events
BEGIN SELECT RAISE(ABORT, 'immutable event'); END;
CREATE TRIGGER no_replace_event BEFORE INSERT ON uwg_events
WHEN EXISTS (SELECT 1 FROM uwg_events WHERE uwgseq=NEW.uwgseq
             OR event_id=NEW.event_id OR event_sha256=NEW.event_sha256)
BEGIN SELECT RAISE(ABORT, 'duplicate event'); END;
"""

type Document = dict[str, object]


@dataclass(frozen=True)
class Request:
    """Stable RPC identity excluding transport metadata and generated server time."""

    caller: str
    key: str
    namespace: str
    subject: str
    method: str
    params: Document


@dataclass(frozen=True)
class Outcome:
    """Result of an admitted transition with separate safe-to-log fields."""

    epoch: int
    data: Document
    response: Document
    before_commit: Callable[[], None] | None = None


@dataclass(frozen=True)
class Receipt:
    """Canonical response and local notification decision."""

    response_jcs: str
    replayed: bool


def _stamp(now: datetime, age: timedelta = timedelta()) -> str:
    if now.utcoffset() is None:
        raise ValueError("timezone required")
    return (now.astimezone(UTC) - age).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _genesis(namespace: str) -> str:
    return hashlib.sha256(("ordinantia.uwg.genesis.v1:" + namespace).encode()).hexdigest()


def seat_subject(namespace: str, caller: str) -> str:
    """Identify a registration without assigning or inventing a work item."""
    return "seat:" + jcs_sha256(["work.register_seat.v1", namespace, caller])


def _append(db: sqlite3.Connection, req: Request, result: Outcome, stamp: str) -> None:
    tail = db.execute(
        "SELECT event_sha256 FROM uwg_events WHERE namespace=? ORDER BY uwgseq DESC LIMIT 1",
        (req.namespace,),
    ).fetchone()
    previous = tail[0] if tail else _genesis(req.namespace)
    seq = db.execute("SELECT coalesce(max(uwgseq),0)+1 FROM uwg_events").fetchone()[0]
    data = {"namespace": req.namespace, "seat": req.caller, "result": result.data}
    event = {
        "specversion": "1.0",
        "schema_version": "event.v1",
        "id": "evt-" + str(uuid4()),
        "source": "urn:anulum:uwg:hub",
        "type": "li.anulum.uwg." + req.method,
        "subject": req.subject,
        "time": stamp,
        "datacontenttype": "application/json",
        "epoch": result.epoch,
        "seq": seq,
        "prev_event_sha256": previous,
        "jcs_sha256": jcs_sha256(data),
        "data": data,
    }
    if not valid_event(event):
        raise ValueError("invalid event")
    db.execute(
        "INSERT INTO uwg_events(uwgseq,event_id,type,source,subject,time_utc,namespace,"
        "payload_jcs,prevsha256,event_sha256) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            seq,
            event["id"],
            event["type"],
            event["source"],
            req.subject,
            stamp,
            req.namespace,
            canonicalise_jcs(event),
            previous,
            jcs_sha256(event),
        ),
    )


type Admission = Callable[[sqlite3.Connection, Request], None]


def commit(
    db: sqlite3.Connection,
    req: Request,
    now: datetime,
    transition: Callable[[sqlite3.Connection, Request], Outcome],
    *,
    admit: Admission | None = None,
) -> Receipt:
    """Apply once per caller and retained key or return the exact durable response."""
    if not all(s.strip() for s in (req.caller, req.key, req.namespace, req.subject, req.method)):
        raise ValueError("missing request identity")
    if req.method == "work.register_seat" and req.subject != seat_subject(
        req.namespace, req.caller
    ):
        raise ValueError("registration subject mismatch")
    stamp = _stamp(now)
    digest = jcs_sha256([req.namespace, req.subject, req.method, req.params])
    with transaction(db):
        if admit is not None:
            admit(db, req)
        cached = db.execute(
            "SELECT request_digest,response_jcs FROM uwg_idempotency "
            "WHERE caller_seat=? AND idempotency_key=?",
            (req.caller, req.key),
        ).fetchone()
        if cached:
            if cached[0] != digest:
                raise ValueError("IDEMPOTENCY_CONFLICT")
            return Receipt(cached[1], True)
        result = transition(db, req)
        response = canonicalise_jcs(result.response)
        _append(db, req, result, stamp)
        db.execute(
            "INSERT INTO uwg_idempotency VALUES (?,?,?,?,?)",
            (req.caller, req.key, digest, response, stamp),
        )
        # Run time-sensitive checks after all writes and before leaving the
        # transaction. A historical retry above performs no new transition.
        if result.before_commit is not None:
            result.before_commit()
        return Receipt(response, False)


def prune(db: sqlite3.Connection, now: datetime) -> int:
    """Remove at most 1000 receipts strictly older than 24 hours per maintenance call."""
    cutoff = _stamp(now, timedelta(days=1))
    with transaction(db):
        return db.execute(
            "DELETE FROM uwg_idempotency WHERE rowid IN (SELECT rowid FROM uwg_idempotency "
            "WHERE created_at_utc < ? ORDER BY created_at_utc,rowid LIMIT 1000)",
            (cutoff,),
        ).rowcount


def check_envelope(event: Document, seq: int, tips: dict[str, str]) -> str:
    """Verify one full journal envelope and advance its namespace only on success."""
    if not valid_event(event):
        raise ValueError("invalid stored event")
    data = cast(Document, event["data"])
    namespace = data.get("namespace")
    if not isinstance(namespace, str) or not namespace.strip():
        raise ValueError("missing event namespace")
    subject = cast(str, event["subject"])
    if subject.startswith("seat:") and subject != seat_subject(namespace, cast(str, data["seat"])):
        raise ValueError("stored registration subject mismatch")
    if (
        event["seq"] != seq
        or event["prev_event_sha256"] != tips.get(namespace, _genesis(namespace))
        or event["jcs_sha256"] != jcs_sha256(data)
    ):
        raise ValueError("event integrity failure")
    tips[namespace] = jcs_sha256(event)
    return namespace


def audit(db: sqlite3.Connection) -> dict[str, str]:
    """Check each envelope and its SQL projection in one snapshot before replay.

    Compare the returned tips to independently retained anchors for truncation detection.
    """
    return dict(verified_digests(db))


def verified_digests(db: sqlite3.Connection) -> Iterator[tuple[str, str]]:
    """Stream namespace and envelope hash in global order from one verified snapshot."""
    tips: dict[str, str] = {}
    rows = db.execute(
        "SELECT uwgseq,event_id,specversion,type,source,subject,time_utc,namespace,"
        "payload_jcs,prevsha256,event_sha256 FROM uwg_events ORDER BY uwgseq"
    )
    for seq, row in enumerate(rows, 1):
        event = json.loads(row[8])
        namespace = check_envelope(event, seq, tips)
        expected = (
            seq,
            event["id"],
            event["specversion"],
            event["type"],
            event["source"],
            event["subject"],
            event["time"],
            namespace,
            canonicalise_jcs(event),
            event["prev_event_sha256"],
            tips[namespace],
        )
        if tuple(row) != expected:
            raise ValueError("event integrity failure")
        yield namespace, tips[namespace]
