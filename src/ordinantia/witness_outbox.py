# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — durable offline witness reservations
"""Fence offline witness handoffs without performing network I/O or resolving holds."""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field

from .jcs import canonicalise_jcs
from .leases import transaction
from .witness import (
    Draft,
    PendingAttempt,
    _check_pending,
    _extends,
    _match_pending,
    _pending_schema,
    _prepare,
    _write_one,
)
from .witness_range import Head, Reservation, WitnessRoster, _digest, _observe

_TABLE = """CREATE TABLE witness_outbox (
    journal TEXT NOT NULL, epoch INTEGER NOT NULL, seq INTEGER NOT NULL,
    attempt INTEGER NOT NULL, reservation_id TEXT PRIMARY KEY NOT NULL,
    binding BLOB NOT NULL, generation INTEGER NOT NULL, policy TEXT NOT NULL,
    destinations TEXT NOT NULL, owner_digest TEXT NOT NULL,
    registration BLOB, claimed INTEGER NOT NULL DEFAULT 0 CHECK(claimed IN (0,1)),
    UNIQUE (journal,epoch,seq,attempt),
    CHECK (claimed=0 OR registration IS NOT NULL)
) WITHOUT ROWID"""


@dataclass(frozen=True)
class Writer:
    """Original in-memory owner and local, synchronous snapshot and budget fence."""

    current: Callable[[Reservation], bool]
    ledger_id: str | None = None
    _nonce: bytes = field(default_factory=lambda: secrets.token_bytes(32), init=False, repr=False)

    def _ledger(self) -> str:
        if self.ledger_id is None:
            raise PermissionError("missing witness ledger pin")
        _digest(self.ledger_id)
        return self.ledger_id

    def check(self, record: Reservation) -> None:
        """Require the exclusive writer and externally confirmed retry eligibility."""
        if self.current(record) is not True:
            raise PermissionError("stale witness writer")

    @property
    def digest(self) -> str:
        """Return the commitment stored in the log, never the original secret."""
        return hashlib.sha256(self._nonce).hexdigest()


@dataclass(frozen=True)
class Registration:
    """Independent witness registration evidence with its retained position and pin."""

    raw: bytes
    head: Head
    sha256: str
    previous: Head | None = None

    def verify(
        self, record: Reservation, roster: WitnessRoster, *, ledger_id: str | None = None
    ) -> None:
        """Authenticate the exact registration before entering a write transaction."""
        ledger = self.head.ledger_id
        if ledger_id is not None and ledger_id != ledger:
            raise ValueError("unexpected witness ledger")
        observed = _observe(self.raw, ledger, roster, record.binding(), None)
        previous = self.previous
        if previous is None and self.head.witness_seq == 1:
            digest = hashlib.sha256(b"uwg.witness.genesis.v1\x00" + bytes.fromhex(ledger))
            previous = Head(ledger, 0, digest.hexdigest())
        if (
            previous is None
            or previous.ledger_id != ledger
            or previous.witness_seq + 1 != self.head.witness_seq
        ):
            raise ValueError("missing or mismatched registration predecessor")
        expected = hashlib.sha256(bytes.fromhex(previous.ledger_head_sha256) + observed.entry)
        if (
            expected.hexdigest() != self.head.ledger_head_sha256
            or observed.head != self.head
            or hashlib.sha256(self.raw).hexdigest() != self.sha256
        ):
            raise ValueError("wrong witness registration pin")


def provision(log: sqlite3.Connection) -> None:
    """Explicitly initialize a dedicated empty retry log once, never on recovery."""
    with transaction(log):
        if log.execute("SELECT 1 FROM witness_attempts LIMIT 1").fetchone() or _pending_schema(log):
            raise PendingAttempt("existing attempt log requires review")
        _prepare(log, "")
        log.execute(_TABLE)


def _binding(record: Reservation) -> bytes:
    return canonicalise_jcs(record.binding()).encode()


def _next(log: sqlite3.Connection, draft: Draft, tick: int) -> int:
    end = draft.boundary
    journal = end.journal_instance
    if not _pending_schema(log):
        raise PendingAttempt("missing reservation guards")
    _check_pending(log, journal)
    last = log.execute(
        "SELECT epoch,seq,digest,verdict,tick,attempt FROM witness_attempts "
        "WHERE journal=? ORDER BY id DESC LIMIT 1",
        (journal,),
    ).fetchone()
    if last and (tick < last[4] or last[3] not in ("RECORDED", "UNAVAILABLE")):
        raise PendingAttempt("held witness history")
    if last and last[3] == "UNAVAILABLE":
        if tuple(last[:3]) != (end.epoch, end.seq, end.sha256):
            raise PendingAttempt("different retry interval")
        return int(last[5]) + 1
    if not _extends(tuple(last[:4]) if last else None, draft):
        raise PendingAttempt("discontinuous reservation")
    return 1


def reserve(
    log: sqlite3.Connection,
    writer: Writer,
    draft: Draft,
    *,
    tick: int,
    generation: int,
    policy_sha256: str,
    destinations_sha256: str,
) -> Reservation:
    """Atomically retain a new random ID, original frame, retry slot and writer commitment."""
    writer._ledger()
    end = draft.boundary
    with transaction(log):
        attempt = _next(log, draft, tick)
        record = Reservation(
            draft,
            secrets.token_hex(32),
            attempt,
            tick,
            generation,
            policy_sha256,
            destinations_sha256,
        )
        binding = _binding(record)
        writer.check(record)
        key = (end.journal_instance, end.epoch, end.seq)
        _write_one(
            log,
            "INSERT INTO witness_pending VALUES(?,?,?,?,?,?,?)",
            (*key, end.sha256, draft.frame, tick, attempt),
        )
        _write_one(
            log,
            "INSERT INTO witness_outbox(journal,epoch,seq,attempt,reservation_id,binding,"
            "generation,policy,destinations,owner_digest) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                *key,
                attempt,
                record.reservation_id,
                binding,
                generation,
                policy_sha256,
                destinations_sha256,
                writer.digest,
            ),
        )
        _require(log, writer, record, None, 0)
    return record


def _read(log: sqlite3.Connection, draft: Draft) -> tuple[Reservation, str, bytes | None, int]:
    end = draft.boundary
    row = log.execute(
        "SELECT o.reservation_id,o.attempt,p.tick,o.generation,o.policy,o.destinations,"
        "o.binding,o.owner_digest,o.registration,o.claimed FROM witness_outbox o "
        "JOIN witness_pending p USING(journal,epoch,seq,attempt) "
        "WHERE o.journal=? AND o.epoch=? AND o.seq=?",
        (end.journal_instance, end.epoch, end.seq),
    ).fetchone()
    if row is None:
        raise PendingAttempt("missing bound reservation")
    record = Reservation(draft, *row[:6])
    if _binding(record) != row[6]:
        raise PendingAttempt("changed reservation binding")
    _match_pending(log, draft, record.tick, record.attempt)
    return record, row[7], row[8], row[9]


def recover(log: sqlite3.Connection, draft: Draft) -> Reservation:
    """Read only the exact durable binding for reconciliation, never a dispatch permit."""
    log.execute("BEGIN")
    try:
        return _read(log, draft)[0]
    finally:
        log.execute("ROLLBACK")


def _require(
    log: sqlite3.Connection,
    writer: Writer,
    record: Reservation,
    receipt: bytes | None,
    claimed: int,
) -> None:
    if _read(log, record.draft) != (record, writer.digest, receipt, claimed):
        raise PendingAttempt("wrong dispatcher or reservation state")
    writer.check(record)


def acknowledge(
    log: sqlite3.Connection,
    writer: Writer,
    record: Reservation,
    registration: Registration,
    roster: WitnessRoster,
) -> None:
    """Persist an independently retained signed acknowledgement before any claim."""
    registration.verify(record, roster, ledger_id=writer._ledger())
    with transaction(log):
        if _read(log, record.draft) == (record, writer.digest, registration.raw, 0):
            writer.check(record)
            return
        _require(log, writer, record, None, 0)
        _write_one(
            log,
            "UPDATE witness_outbox SET registration=? WHERE reservation_id=? "
            "AND registration IS NULL AND claimed=0",
            (registration.raw, record.reservation_id),
        )
        _require(log, writer, record, registration.raw, 0)


def claim(
    log: sqlite3.Connection,
    writer: Writer,
    record: Reservation,
    registration: Registration,
    roster: WitnessRoster,
    *,
    consume: Callable[[Reservation, str], bool],
) -> bytes:
    """Consume an independent single-use fence and commit a local claim before returning bytes.

    The host's consume operation must durably compare and swap this reservation
    and registration digest. A lost reply or local commit failure leaves a hold.
    """
    registration.verify(record, roster, ledger_id=writer._ledger())
    with transaction(log):
        _require(log, writer, record, registration.raw, 0)
    if consume(record, registration.sha256) is not True:
        raise PermissionError("independent dispatch fence refused")
    with transaction(log):
        _require(log, writer, record, registration.raw, 0)
        _write_one(
            log,
            "UPDATE witness_outbox SET claimed=1 WHERE reservation_id=? AND claimed=0",
            (record.reservation_id,),
        )
        _require(log, writer, record, registration.raw, 1)
    return canonicalise_jcs(
        dict(reservation_id=record.reservation_id, registration_sha256=registration.sha256)
    ).encode()
