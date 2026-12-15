# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — connection-bound seat registration
"""Offline machine-key registration for an already authenticated Core connection.

Construct a new gate per verified connection from host-approved metadata.
The resolver supplies the current binding, never request-body identity claims.
This proves possession of a machine key, not independent human or seat identity.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto import parse_utc_timestamp
from .delivery import SessionIdentity
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import Outcome, Request

SCHEMA = """
CREATE TABLE uwg_registered_seats (
    seat_id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    vendor TEXT NOT NULL,
    model_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    machine_key_id TEXT NOT NULL,
    transcript_commitment_sha256 TEXT NOT NULL,
    registered_at_utc TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    registration_sha256 TEXT NOT NULL,
    signature TEXT NOT NULL,
    request_sha256 TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0)
) STRICT;
"""


def registration_scope(req: Request) -> str:
    """Bind the registration to its exact journal route and retry key."""
    return jcs_sha256([req.namespace, req.subject, req.key])


@dataclass(frozen=True)
class SeatBinding:
    """Trusted host profile and fresh Core connection tag, pinned until withdrawal."""

    peer: SessionIdentity
    connection_tag: str
    project: str
    vendor: str
    model_id: str
    host_id: str
    transcript_commitment_sha256: str
    public_key: bytes

    def __post_init__(self) -> None:
        if self.peer.posture != "operator" or len(self.public_key) != 32:
            raise ValueError("operator binding required")
        if not re.fullmatch("[0-9a-f]{64}", self.transcript_commitment_sha256):
            raise ValueError("invalid transcript commitment")
        for field in (self.connection_tag, self.project, self.vendor, self.model_id, self.host_id):
            if not field.strip() or not field.isprintable():
                raise ValueError("invalid seat metadata")

    def statement(self, issued: str, expires: str, scope: str) -> dict[str, object]:
        """Return the exact signing input, excluding the raw connection tag."""
        return {
            "type": "work.register_seat.v1",
            "request_sha256": scope,
            "session_sha256": jcs_sha256([self.peer.destination.hub, self.connection_tag]),
            "seat_id": self.peer.destination.receiver,
            "machine_key_id": self.peer.pinned_key_id,
            "project": self.project,
            "vendor": self.vendor,
            "model_id": self.model_id,
            "host_id": self.host_id,
            "transcript_pointer_commitment_sha256": self.transcript_commitment_sha256,
            "registered_at_utc": issued,
            "expires_at_utc": expires,
        }


@dataclass(frozen=True)
class SeatGate:
    """Bind to one writer. The host must withdraw the binding on disconnect or revocation."""

    binding: SeatBinding
    current: Callable[[], SeatBinding | None]
    clock: Callable[[], datetime]

    def _verify(self, issued: str, expires: str, signature: str, scope: str) -> str:
        start, end = parse_utc_timestamp(issued), parse_utc_timestamp(expires)
        if not start <= self.clock() < end or end - start > timedelta(hours=4):
            raise PermissionError("UNREGISTERED_OR_EXPIRED_SEAT")
        statement = self.binding.statement(issued, expires, scope)
        if not re.fullmatch("[0-9a-f]{128}", signature):
            raise PermissionError("invalid registration signature")
        try:
            Ed25519PublicKey.from_public_bytes(self.binding.public_key).verify(
                bytes.fromhex(signature), canonicalise_jcs(statement).encode()
            )
        except InvalidSignature as exc:
            raise PermissionError("invalid registration signature") from exc
        return jcs_sha256(statement)

    def admit(self, db: sqlite3.Connection, req: Request) -> None:
        """Check current authority inside the transaction, even for cached responses."""
        if (
            self.current() is not self.binding
            or req.caller != self.binding.peer.destination.receiver
        ):
            raise PermissionError("inactive seat binding")
        row = db.execute(
            "SELECT registered_at_utc,expires_at_utc,signature,registration_sha256,request_sha256 "
            "FROM uwg_registered_seats WHERE seat_id=?",
            (req.caller,),
        ).fetchone()
        if req.method == "work.register_seat":
            self._check_registration(req, row)
        elif row is None or self._verify(row[0], row[1], row[2], row[4]) != row[3]:
            raise PermissionError("UNREGISTERED_OR_EXPIRED_SEAT")

    def _check_registration(self, req: Request, row: tuple[object, ...] | None) -> None:
        if req.params.keys() != {"issued", "expires", "signature"} or not all(
            isinstance(value, str) for value in req.params.values()
        ):
            raise ValueError("invalid registration fields")
        issued, expires, signature = (
            str(req.params[k]) for k in ("issued", "expires", "signature")
        )
        digest = self._verify(issued, expires, signature, registration_scope(req))
        if (
            row
            and row[3] != digest
            and parse_utc_timestamp(issued) <= parse_utc_timestamp(str(row[0]))
        ):
            raise PermissionError("stale registration")

    def register(self, db: sqlite3.Connection, req: Request) -> Outcome:
        """Journal handler for work.register_seat. Never emit private registration fields."""
        if req.method != "work.register_seat" or not db.in_transaction:
            raise ValueError("registration transaction required")
        self.admit(db, req)
        b = self.binding
        issued, expires = str(req.params["issued"]), str(req.params["expires"])
        digest = jcs_sha256(b.statement(issued, expires, registration_scope(req)))
        previous = db.execute(
            "SELECT generation FROM uwg_registered_seats WHERE seat_id=?", (req.caller,)
        ).fetchone()
        generation = previous[0] + 1 if previous else 1
        db.execute("DELETE FROM uwg_registered_seats WHERE seat_id=?", (req.caller,))
        db.execute(
            "INSERT INTO uwg_registered_seats VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                req.caller,
                b.project,
                b.vendor,
                b.model_id,
                b.host_id,
                b.peer.pinned_key_id,
                b.transcript_commitment_sha256,
                issued,
                expires,
                digest,
                req.params["signature"],
                registration_scope(req),
                generation,
            ),
        )
        return Outcome(generation, {"registration_sha256": digest}, {"expires_at_utc": expires})
