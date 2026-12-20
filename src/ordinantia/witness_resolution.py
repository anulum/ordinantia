# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — fenced offline witness resolution
"""Resolve a pending attempt only from an authenticated independent delivery."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import asdict, dataclass

from .leases import transaction
from .witness import PendingAttempt, _append, _write_one
from .witness_ledger import Delivery, WitnessLedger, _genesis, _sha
from .witness_outbox import _binding, _read
from .witness_range import Head, Reservation, _encode, _number


class Hold(PendingAttempt):
    """Resolution refused without releasing the sender's reservation."""


def install(log: sqlite3.Connection) -> None:
    """Install the local resolution table before the first bound reservation."""
    with transaction(log):
        if log.execute("SELECT 1 FROM witness_outbox LIMIT 1").fetchone():
            raise Hold("missing_evidence")
        log.execute("""CREATE TABLE witness_resolutions(
            id TEXT PRIMARY KEY, attempt_id INTEGER UNIQUE NOT NULL,
            fence INTEGER NOT NULL, event BLOB NOT NULL, resolution BLOB NOT NULL,
            proof BLOB NOT NULL) WITHOUT ROWID""")


def _protect(db: sqlite3.Connection, table: str) -> None:
    for op in ("DELETE", "UPDATE"):
        db.execute(
            f"CREATE TRIGGER protect_{table}_{op} BEFORE {op} ON {table} "
            "BEGIN SELECT RAISE(ABORT,'immutable witness evidence'); END"
        )


def commission_floor(db: sqlite3.Connection, ledger_id: str) -> None:
    """Create the independent monotone delivery history at commissioning only."""
    with transaction(db):
        db.execute("""CREATE TABLE witness_floor(
            n INTEGER PRIMARY KEY, digest TEXT NOT NULL, pin TEXT NOT NULL,
            id TEXT UNIQUE, binding BLOB, registration BLOB, delivery BLOB, tip BLOB)""")
        _protect(db, "witness_floor")
        head = _genesis(ledger_id)
        _write_one(
            db,
            "INSERT INTO witness_floor(n,digest,pin) VALUES(0,?,?)",
            (head.ledger_head_sha256, _sha(_encode(asdict(head)))),
        )


def commission_review(db: sqlite3.Connection) -> None:
    """Create the private append-only conflict table under separate host custody."""
    with transaction(db):
        db.execute("""CREATE TABLE witness_conflicts(
            id TEXT NOT NULL,generation INTEGER NOT NULL,reason TEXT NOT NULL,
            retained BLOB NOT NULL,offered BLOB NOT NULL,
            retained_sha256 TEXT NOT NULL,offered_sha256 TEXT NOT NULL)""")
        _protect(db, "witness_conflicts")


def _attempt(record: Reservation) -> tuple[object, ...]:
    end = record.draft.boundary
    return (
        end.journal_instance,
        end.epoch,
        end.seq,
        end.sha256,
        record.draft.frame,
        record.tick,
        record.attempt,
    )


def _events(record: Reservation, proof: bytes, fence: int) -> tuple[bytes, bytes]:
    _number(fence)
    binding = record.binding()
    event = _encode(
        dict(
            schema="uwg.witness.outcome.v1",
            binding=binding,
            digest=record.draft.boundary.sha256,
            result="RECORDED",
            sent=True,
        )
    )
    resolution = _encode(
        dict(
            schema="uwg.witness.resolution.v1",
            tuple=binding["tuple"],
            reservation_id=record.reservation_id,
            proof_sha256=_sha(proof),
            fence_generation=fence,
            outcome="RECORDED",
            event_sha256=_sha(event),
        )
    )
    return event, resolution


@dataclass(frozen=True)
class Resolver:
    """Trusted, exclusive offline resolver with independent floor and conflict stores."""

    ledger: WitnessLedger
    floor: sqlite3.Connection
    review: sqlite3.Connection
    generation: int
    fence: int
    current: Callable[[Reservation, int], bool]

    def _check(self, record: Reservation) -> None:
        if type(self.generation) is not int or record.generation != self.generation:
            raise Hold("generation_mismatch")
        try:
            _number(self.fence)
        except ValueError as exc:
            raise Hold("stale_fence") from exc
        if self.current(record, self.fence) is not True:
            raise Hold("stale_fence")
        self.ledger._check(record)

    def _compare(self, record: Reservation, retained: bytes, offered: bytes) -> None:
        if offered == retained:
            return
        try:
            with transaction(self.review):
                _write_one(
                    self.review,
                    "INSERT INTO witness_conflicts VALUES(?,?,?,?,?,?,?)",
                    (
                        record.reservation_id,
                        self.generation,
                        "conflicting_proof",
                        retained,
                        offered,
                        _sha(retained),
                        _sha(offered),
                    ),
                )
        except (sqlite3.Error, PendingAttempt) as exc:
            raise Hold("evidence_unavailable") from exc
        raise Hold("conflicting_proof")

    def position(self) -> Head:
        """Read the latest pinned delivery, refusing a missing or mismatched floor."""
        row = self.floor.execute(
            "SELECT n,digest,pin FROM witness_floor ORDER BY n DESC LIMIT 1"
        ).fetchone()
        if row is None:
            raise Hold("missing_evidence")
        head = Head(self.ledger.ledger_id, row[0], row[1])
        if row[2] != _sha(_encode(asdict(head))):
            raise Hold("stale_witness")
        return head

    def _retain(self, record: Reservation, proof: Delivery) -> Head:
        statement = json.loads(proof.delivery)["statement"]
        head = Head(
            self.ledger.ledger_id, statement["witness_seq"], statement["ledger_head_sha256"]
        )
        expected = proof.snapshot.floor
        with transaction(self.floor):
            if self.position() != expected:
                raise Hold("stale_witness")
            if head != expected:
                _write_one(
                    self.floor,
                    "INSERT INTO witness_floor VALUES(?,?,?,?,?,?,?,?)",
                    (
                        head.witness_seq,
                        head.ledger_head_sha256,
                        _sha(_encode(asdict(head))),
                        record.reservation_id,
                        _binding(record),
                        proof.registration,
                        proof.delivery,
                        _encode(asdict(proof.snapshot.tip)),
                    ),
                )
            self._retained(record, proof.delivery, proof.registration)
            self._check(record)
            proof.snapshot.check()
        return head

    def _retained(self, record: Reservation, delivery: bytes, registration: bytes) -> None:
        row = self.floor.execute(
            "SELECT binding,delivery,registration,n,digest,pin FROM witness_floor WHERE id=?",
            (record.reservation_id,),
        ).fetchone()
        if row is None or row[0] != _binding(record):
            raise Hold("missing_evidence")
        self._compare(record, row[1], delivery)
        self._compare(record, row[2], registration)
        head = Head(self.ledger.ledger_id, row[3], row[4])
        if row[5] != _sha(_encode(asdict(head))) or self.position().witness_seq < row[3]:
            raise Hold("stale_witness")

    def _existing(
        self, log: sqlite3.Connection, record: Reservation, offered: bytes | None
    ) -> bytes | None:
        row = log.execute(
            "SELECT attempt_id,fence,event,resolution,proof FROM witness_resolutions WHERE id=?",
            (record.reservation_id,),
        ).fetchone()
        if row is None:
            return None
        attempt = log.execute(
            "SELECT journal,epoch,seq,digest,frame,tick,attempt,verdict,sent "
            "FROM witness_attempts WHERE id=?",
            (row[0],),
        ).fetchone()
        if (
            attempt is None
            or tuple(attempt) != (*_attempt(record), "RECORDED", 1)
            or _events(record, row[4], row[1]) != (row[2], row[3])
        ):
            raise Hold("missing_evidence")
        end = record.draft.boundary
        ack = log.execute(
            "SELECT registration FROM witness_outbox WHERE reservation_id=? AND binding=? "
            "AND journal=? AND epoch=? AND seq=? AND attempt=? AND generation=? "
            "AND policy=? AND destinations=? AND claimed=1 AND NOT EXISTS "
            "(SELECT 1 FROM witness_pending p WHERE p.journal=witness_outbox.journal "
            "AND p.epoch=witness_outbox.epoch AND p.seq=witness_outbox.seq)",
            (
                record.reservation_id,
                _binding(record),
                end.journal_instance,
                end.epoch,
                end.seq,
                record.attempt,
                record.generation,
                record.policy_sha256,
                record.destinations_sha256,
            ),
        ).fetchone()
        if ack is None:
            raise Hold("missing_evidence")
        self._retained(record, row[4], ack[0])
        if offered is not None:
            self._compare(record, row[4], offered)
        self._check(record)
        return bytes(row[3])

    def _apply(self, log: sqlite3.Connection, record: Reservation, proof: Delivery) -> bytes:
        stored, _, ack, claimed = _read(log, record.draft)
        if stored != record or claimed != 1 or ack is None:
            raise Hold("missing_evidence")
        self._compare(record, proof.registration, ack)
        head = self._retain(record, proof)
        event, resolution = _events(record, proof.delivery, self.fence)
        row = _attempt(record)
        _write_one(
            log,
            "DELETE FROM witness_pending WHERE journal=? AND epoch=? AND seq=? "
            "AND digest=? AND frame=? AND tick=? AND attempt=?",
            row,
        )
        _append(log, row, "RECORDED", True)
        _write_one(
            log,
            "INSERT INTO witness_resolutions VALUES(?,last_insert_rowid(),?,?,?,?)",
            (record.reservation_id, self.fence, event, resolution, proof.delivery),
        )
        if self._existing(log, record, proof.delivery) != resolution or self.position() != head:
            raise Hold("stale_witness")
        proof.snapshot.check()
        return resolution

    def resolve(
        self, log: sqlite3.Connection, record: Reservation, *, offered: bytes | None = None
    ) -> bytes:
        """Resolve a verified delivery once or return the original committed event.

        The host fences all earlier writers and supplies a synchronous
        current check for lease, policy, builds, roster and destinations.
        No callback may dispatch or perform network I/O inside the transactions.
        """
        stores = (log, self.floor, self.review, self.ledger.db)
        if len(set(stores)) != 4 or any(db.in_transaction for db in stores):
            raise Hold("missing_evidence")
        try:
            self._check(record)
            with transaction(log):
                existing = self._existing(log, record, offered)
                if existing is not None:
                    return existing
            with self.ledger.read(record, self.position()) as proof:
                if offered is not None:
                    self._compare(record, proof.delivery, offered)
                with transaction(log):
                    self._check(record)
                    proof.snapshot.check()
                    existing = self._existing(log, record, offered)
                    if existing is not None:
                        return existing
                    return self._apply(log, record, proof)
        except Hold:
            raise
        except PermissionError as exc:
            raise Hold("untrusted_proof") from exc
        except (sqlite3.Error, PendingAttempt) as exc:
            raise Hold("missing_evidence") from exc
        except ValueError as exc:
            if str(exc) in ("missing delivery", "missing registration"):
                raise Hold("missing_evidence") from exc
            raise Hold("stale_witness") from exc
