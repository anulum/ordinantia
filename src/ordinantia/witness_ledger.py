# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — independent offline witness ledger
"""Persist accepted witness entries before signing and fence a complete verification view."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass

from .leases import transaction
from .witness import _write_one
from .witness_outbox import Registration
from .witness_range import (
    _DEL,
    _REG,
    Head,
    Reservation,
    Snapshot,
    WitnessRoster,
    _encode,
    _number,
    _observe,
    verify_delivery,
)


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _genesis(ledger: str) -> Head:
    return Head(ledger, 0, _sha(b"uwg.witness.genesis.v1\0" + bytes.fromhex(ledger)))


def commission(db: sqlite3.Connection, ledger_id: str) -> None:
    """Commission a new independent witness store once with a host-generated ID."""
    raw = _encode(asdict(_genesis(ledger_id)))
    with transaction(db):
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone():
            raise ValueError("witness requires an empty independent store")
        db.execute(
            "CREATE TABLE witness_tip (id INTEGER PRIMARY KEY CHECK(id=1),"
            "head BLOB NOT NULL,pin TEXT NOT NULL)"
        )
        db.execute("""CREATE TABLE witness_events (
            n INTEGER PRIMARY KEY, id TEXT NOT NULL, phase TEXT NOT NULL,
            journal TEXT NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
            attempt INTEGER NOT NULL, binding BLOB NOT NULL, entry BLOB NOT NULL,
            digest TEXT NOT NULL, receipt BLOB, consumed INTEGER NOT NULL DEFAULT 0,
            UNIQUE(id,phase), UNIQUE(journal,epoch,seq,attempt,phase))""")
        db.execute(
            "CREATE UNIQUE INDEX accepted_tuple ON witness_events(journal,epoch,seq) "
            "WHERE phase='delivery'"
        )
        _write_one(db, "INSERT INTO witness_tip VALUES(1,?,?)", (raw, _sha(raw)))


@dataclass(frozen=True)
class Delivery:
    """One read-fenced proof bundle valid only inside the ledger context."""

    snapshot: Snapshot
    registration: bytes
    delivery: bytes
    evidence: bytes


@dataclass(frozen=True)
class _Event:
    head: Head
    entry: bytes
    receipt: bytes | None
    consumed: int


@dataclass(frozen=True)
class WitnessLedger:
    """Host-scoped witness with an independent database and external signing callbacks."""

    db: sqlite3.Connection
    ledger_id: str
    roster: WitnessRoster
    authorize: Callable[[Reservation], bool]
    sign: Callable[[str, bytes], bytes]
    retry_confirmed: Callable[[bytes, Reservation], bool] | None = None

    def _check(self, record: Reservation) -> None:
        if self.authorize(record) is not True:
            raise PermissionError("witness authority lost")

    def _head(self, n: int) -> Head:
        if n == 0:
            return _genesis(self.ledger_id)
        row = self.db.execute("SELECT digest FROM witness_events WHERE n=?", (n,)).fetchone()
        if row is None:
            raise ValueError("missing ledger position")
        return Head(self.ledger_id, n, row[0])

    def _tip(self) -> Head:
        n = self.db.execute("SELECT coalesce(max(n),0) FROM witness_events").fetchone()[0]
        head = self._head(n)
        raw = _encode(asdict(head))
        row = self.db.execute("SELECT head,pin FROM witness_tip WHERE id=1").fetchone()
        if row is None or tuple(row) != (raw, _sha(raw)):
            raise ValueError("independent tip mismatch")
        return head

    def _lookup(self, record: Reservation, phase: str) -> _Event | None:
        row = self.db.execute(
            "SELECT n,digest,entry,receipt,consumed,binding FROM witness_events "
            "WHERE id=? AND phase=?",
            (record.reservation_id, phase),
        ).fetchone()
        if row is None:
            return None
        if row[5] != _encode(record.binding()):
            raise ValueError("conflicting witness binding")
        return _Event(Head(self.ledger_id, row[0], row[1]), row[2], row[3], row[4])

    def _latest(self, record: Reservation) -> tuple[int, str] | None:
        end = record.draft.boundary
        row = self.db.execute(
            "SELECT attempt,phase FROM witness_events WHERE journal=? AND epoch=? AND seq=? "
            "ORDER BY n DESC LIMIT 1",
            (end.journal_instance, end.epoch, end.seq),
        ).fetchone()
        return (row[0], row[1]) if row else None

    def _retry(self, record: Reservation) -> None:
        end = record.draft.boundary
        rows = self.db.execute(
            "SELECT binding,consumed,receipt FROM witness_events WHERE journal=? AND epoch=? "
            "AND seq=? AND phase='registration' ORDER BY n LIMIT 3",
            (end.journal_instance, end.epoch, end.seq),
        ).fetchall()
        if len(rows) != record.attempt - 1 or self.retry_confirmed is None:
            raise PermissionError("missing independent retry evidence")
        previous = json.loads(rows[-1][0])
        if (
            rows[-1][1] != 1
            or rows[-1][2] is None
            or previous["frame_sha256"] != _sha(record.draft.frame)
            or not previous["tick"] <= record.tick < json.loads(rows[0][0])["tick"] + 60
            or self.retry_confirmed(rows[-1][0], record) is not True
        ):
            raise PermissionError("unresolved witness attempt")

    def _append(self, record: Reservation, prior: bytes | None, tip: Head) -> _Event:
        phase = "registration" if prior is None else "delivery"
        expected = record.attempt - (prior is None)
        if self._latest(record) != ((expected, "registration") if expected else None):
            raise ValueError("conflicting witness attempt")
        if prior is None and record.attempt > 1:
            self._retry(record)
        n = tip.witness_seq + 1
        binding = _encode(record.binding())
        extra = {} if prior is None else {"registration_sha256": _sha(prior)}
        entry = _encode(
            dict(
                schema=f"uwg.witness.entry.{phase}.v1",
                ledger_id=self.ledger_id,
                witness_seq=n,
                binding_sha256=_sha(binding),
                **extra,
            )
        )
        digest = _sha(bytes.fromhex(tip.ledger_head_sha256) + entry)
        head = Head(self.ledger_id, n, digest)
        end = record.draft.boundary
        _write_one(
            self.db,
            "INSERT INTO witness_events "
            "(n,id,phase,journal,epoch,seq,attempt,binding,entry,digest) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                n,
                record.reservation_id,
                phase,
                end.journal_instance,
                end.epoch,
                end.seq,
                record.attempt,
                binding,
                entry,
                digest,
            ),
        )
        raw = _encode(asdict(head))
        _write_one(
            self.db,
            "UPDATE witness_tip SET head=?,pin=? WHERE id=1 AND pin=?",
            (raw, _sha(raw), _sha(_encode(asdict(tip)))),
        )
        self._tip()
        return _Event(head, entry, None, 0)

    def _verify(self, record: Reservation, event: _Event, prior: bytes | None, raw: bytes) -> None:
        proof = _observe(raw, self.ledger_id, self.roster, record.binding(), prior)
        if proof.head != event.head or proof.entry != event.entry:
            raise ValueError("receipt does not match retained entry")

    def _receipt(self, record: Reservation, event: _Event, prior: bytes | None) -> bytes:
        if event.receipt is not None:
            self._verify(record, event, prior, event.receipt)
            self._check(record)
            return event.receipt
        schema = _REG if prior is None else _DEL
        extra = {} if prior is None else {"registration_sha256": _sha(prior)}
        statement = _encode(
            dict(
                schema=schema,
                binding=record.binding(),
                witness_seq=event.head.witness_seq,
                ledger_head_sha256=event.head.ledger_head_sha256,
                **extra,
            )
        )
        raw = self.sign(schema, statement)
        self._verify(record, event, prior, raw)
        with transaction(self.db):
            self._tip()
            self._check(record)
            stored = self._lookup(record, "registration" if prior is None else "delivery")
            if stored is None or stored.head != event.head or stored.entry != event.entry:
                raise ValueError("lost committed witness entry")
            if stored.receipt is not None:
                self._verify(record, stored, prior, stored.receipt)
                raw = stored.receipt
            else:
                _write_one(
                    self.db,
                    "UPDATE witness_events SET receipt=? WHERE n=? AND receipt IS NULL",
                    (raw, event.head.witness_seq),
                )
            self._check(record)
        return raw

    def register(self, record: Reservation) -> Registration:
        """Return the original signed registration, resuming an unsigned committed entry."""
        with transaction(self.db):
            self._check(record)
            tip = self._tip()
            event = self._lookup(record, "registration") or self._append(record, None, tip)
            self._check(record)
        raw = self._receipt(record, event, None)
        return Registration(raw, event.head, _sha(raw), self._head(event.head.witness_seq - 1))

    def _registered(self, record: Reservation) -> tuple[_Event, bytes]:
        event = self._lookup(record, "registration")
        if event is None or event.receipt is None:
            raise ValueError("missing registration")
        self._verify(record, event, None, event.receipt)
        return event, event.receipt

    def consume(self, record: Reservation, digest: str) -> bool:
        """Consume the latest exact registration once outside the sender transaction."""
        with transaction(self.db):
            self._check(record)
            self._tip()
            event, raw = self._registered(record)
            if (
                event.consumed
                or _sha(raw) != digest
                or self._latest(record) != (record.attempt, "registration")
            ):
                return False
            _write_one(
                self.db,
                "UPDATE witness_events SET consumed=1 WHERE n=? AND consumed=0",
                (event.head.witness_seq,),
            )
            self._check(record)
        return True

    def accept(self, record: Reservation, metadata: bytes) -> bytes:
        """Commit a delivery once and return the linked witness envelope."""
        with transaction(self.db):
            self._check(record)
            tip = self._tip()
            registration, raw = self._registered(record)
            expected = _encode(
                dict(reservation_id=record.reservation_id, registration_sha256=_sha(raw))
            )
            if registration.consumed != 1 or type(metadata) is not bytes or metadata != expected:
                raise PermissionError("unclaimed or mismatched handoff")
            event = self._lookup(record, "delivery") or self._append(record, raw, tip)
            self._check(record)
        return self._receipt(record, event, raw)

    @contextmanager
    def read(
        self, record: Reservation, floor: Head, *, max_entries: int = 65536
    ) -> Iterator[Delivery]:
        """Hold an exclusive writer fence through the caller's local decision."""
        active = True

        def current() -> bool:
            return active and self.db.in_transaction and self.authorize(record) is True

        with transaction(self.db):
            try:
                self._check(record)
                tip = self._tip()
                first, raw = self._registered(record)
                last = self._lookup(record, "delivery")
                if last is None or last.receipt is None:
                    raise ValueError("missing delivery")
                _number(max_entries)
                start = min(floor.witness_seq, first.head.witness_seq - 1)
                if tip.witness_seq - start > max_entries:
                    raise ValueError("witness range exceeds budget")
                rows = self.db.execute(
                    "SELECT entry FROM witness_events WHERE n>? ORDER BY n", (start,)
                )
                evidence = (
                    b'{"base":'
                    + _encode(asdict(self._head(start)))
                    + b',"entries":['
                    + b",".join(row[0] for row in rows)
                    + b'],"schema":"uwg.witness.range.v1","tip":'
                    + _encode(asdict(tip))
                    + b"}"
                )
                snapshot = Snapshot(floor, tip, current, max_entries)
                verify_delivery(
                    record,
                    snapshot,
                    self.roster,
                    registration=raw,
                    delivery=last.receipt,
                    evidence=evidence,
                )
                yield Delivery(snapshot, raw, last.receipt, evidence)
                snapshot.check()
            finally:
                active = False
