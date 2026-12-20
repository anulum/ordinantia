# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — independent signed ledger controls
"""Exercise atomic acceptance, restart, replay and read fencing over SQLite."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from ordinantia import witness
from ordinantia import witness_outbox as outbox
from ordinantia.witness_ledger import WitnessLedger, commission
from ordinantia.witness_range import Head, Reservation
from tests.test_witness import PIN, pair
from tests.test_witness_range import LEDGER, Issuer, encode, message

START = Head(
    LEDGER, 0, hashlib.sha256(b"uwg.witness.genesis.v1\0" + bytes.fromhex(LEDGER)).hexdigest()
)


def _record() -> Reservation:
    with closing(sqlite3.connect(":memory:")) as db:
        return Reservation(pair(db)[0], "a" * 64, 1, 3, 4, PIN, "b" * 64)


def _ledger(db: sqlite3.Connection, issuer: Issuer) -> WitnessLedger:
    def sign(schema: str, statement: bytes) -> bytes:
        assert not db.in_transaction
        sig = issuer.key.sign(message(schema, hashlib.sha256(statement).hexdigest()))
        return encode(
            dict(statement=json.loads(statement), signature_hex=sig.hex(), key_id="witness")
        )

    return WitnessLedger(db, LEDGER, issuer, lambda _: True, sign)


def _meta(record: Reservation, registration: outbox.Registration) -> bytes:
    return encode(
        dict(reservation_id=record.reservation_id, registration_sha256=registration.sha256)
    )


def test_end_to_end(tmp_path: Path) -> None:
    """Link the actual sender to the dedicated ledger and keep the local hold."""
    path = tmp_path / "witness.db"
    record = _record()
    issuer = Issuer(record)
    writer = outbox.Writer(lambda _: True, ledger_id=LEDGER)
    with (
        closing(sqlite3.connect(path)) as db,
        closing(sqlite3.connect(tmp_path / "retry.db")) as log,
    ):
        commission(db, LEDGER)
        with pytest.raises(ValueError, match="empty"):
            commission(db, LEDGER)
        ledger = _ledger(db, issuer)
        log.executescript(witness.RETRY_SCHEMA)
        outbox.provision(log)
        rec = outbox.reserve(
            log,
            writer,
            record.draft,
            tick=3,
            generation=4,
            policy_sha256=PIN,
            destinations_sha256="b" * 64,
        )
        with pytest.raises(ValueError, match="missing registration"):
            ledger.consume(rec, "bad")
        ack = ledger.register(rec)
        outbox.acknowledge(log, writer, rec, ack, issuer)
        assert not ledger.consume(rec, "bad")
        with pytest.raises(PermissionError):
            ledger.accept(rec, _meta(rec, ack))
        meta = outbox.claim(log, writer, rec, ack, issuer, consume=ledger.consume)
        assert not ledger.consume(rec, ack.sha256)
        with pytest.raises(PermissionError):
            ledger.accept(rec, meta + b" ")
        with pytest.raises(ValueError, match="missing delivery"), ledger.read(rec, START):
            pytest.fail("unconfirmed delivery")
        delivery = ledger.accept(rec, meta)
        assert outbox.recover(log, rec.draft) == rec
        with pytest.raises(ValueError, match="budget"), ledger.read(rec, START, max_entries=1):
            pytest.fail("over budget")
        with ledger.read(rec, START) as proof, closing(sqlite3.connect(path, timeout=0)) as rival:
            assert (proof.registration, proof.delivery) == (ack.raw, delivery)
            assert proof.snapshot.tip.witness_seq == 2
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                rival.execute("BEGIN IMMEDIATE")
        with pytest.raises(PermissionError, match="lost"):
            proof.snapshot.check()
        before = tuple(db.iterdump())
    with closing(sqlite3.connect(path)) as reopened:
        ledger = replace(_ledger(reopened, issuer), sign=lambda *_: pytest.fail("re-signed replay"))
        assert ledger.register(rec) == ack
        assert ledger.accept(rec, meta) == delivery
        with pytest.raises(ValueError, match="binding"):
            ledger.register(replace(rec, generation=5))
        for attempt in (1, 2):
            with pytest.raises(ValueError, match="attempt"):
                ledger.register(replace(rec, reservation_id="e" * 64, attempt=attempt))
        assert tuple(reopened.iterdump()) == before
        assert reopened.total_changes == 0


def test_signer_loss_and_competition() -> None:
    """Resume a committed unsigned entry, returning a concurrent winner verbatim."""
    rec = _record()
    with closing(sqlite3.connect(":memory:")) as db:
        commission(db, LEDGER)
        ledger = _ledger(db, Issuer(rec))

        def fail(schema: str, statement: bytes) -> bytes:
            raise TimeoutError

        with pytest.raises(TimeoutError):
            replace(ledger, sign=fail).register(rec)
        assert db.execute("SELECT n,receipt FROM witness_events").fetchall() == [(1, None)]

        def race(schema: str, statement: bytes) -> bytes:
            return ledger.register(rec).raw

        assert replace(ledger, sign=race).register(rec) == ledger.register(rec)
        db.execute("UPDATE witness_events SET entry=x'00'")
        db.commit()
        with pytest.raises(ValueError, match="retained entry"):
            ledger.register(rec)


def test_retries() -> None:
    """No retry until a conclusive, independently authenticated prior outcome."""
    rec = _record()
    retry = replace(rec, reservation_id="e" * 64, attempt=2, tick=5)
    with closing(sqlite3.connect(":memory:")) as db:
        commission(db, LEDGER)
        ledger = _ledger(db, Issuer(rec))
        first = ledger.register(rec)
        confirmed = replace(
            ledger, retry_confirmed=lambda raw, nxt: raw == encode(rec.binding()) and nxt == retry
        )
        with pytest.raises(PermissionError, match="unresolved"):
            confirmed.register(retry)
        assert ledger.consume(rec, first.sha256)
        with pytest.raises(PermissionError, match="missing independent"):
            ledger.register(retry)
        for bad in (replace(retry, tick=2), replace(retry, tick=63), replace(retry, generation=8)):
            with pytest.raises(PermissionError, match="unresolved"):
                confirmed.register(bad)
        second = confirmed.register(retry)
        second.verify(retry, ledger.roster, ledger_id=LEDGER)
        assert second.previous == first.head
        for previous in (None, START, replace(first.head, ledger_id="c" * 64)):
            with pytest.raises(ValueError, match="predecessor"):
                replace(second, previous=previous).verify(retry, ledger.roster)
        with pytest.raises(ValueError, match="pin"):
            replace(second, previous=replace(first.head, ledger_head_sha256="b" * 64)).verify(
                retry, ledger.roster
            )
        with pytest.raises(ValueError, match="pin"):
            replace(
                second,
                head=replace(second.head, ledger_id="e" * 64),
                previous=replace(first.head, ledger_id="e" * 64),
            ).verify(retry, ledger.roster)

        with pytest.raises(ValueError, match="attempt"):
            ledger.accept(rec, _meta(rec, first))
        assert confirmed.consume(retry, second.sha256)
        confirmed.accept(retry, _meta(retry, second))
        with confirmed.read(retry, first.head) as proof:
            assert proof.snapshot.tip.witness_seq == 3
        active = True
        fenced = replace(confirmed, authorize=lambda _: active)
        with (
            pytest.raises(PermissionError, match="lost witness snapshot"),
            fenced.read(retry, first.head),
        ):
            active = False
        assert not db.in_transaction
        db.execute("DELETE FROM witness_events WHERE n=1")
        db.commit()
        with (
            pytest.raises(ValueError, match="missing ledger position"),
            confirmed.read(retry, first.head),
        ):
            pytest.fail("missing prefix accepted")


def test_tip_and_fence() -> None:
    """Rollback on lost authority and refuse independently damaged ledger state."""
    rec = _record()
    with closing(sqlite3.connect(":memory:")) as db:
        commission(db, LEDGER)
        ledger = _ledger(db, Issuer(rec))
        before = tuple(db.iterdump())
        checks = iter([True, False])
        with pytest.raises(PermissionError, match="lost"):
            replace(ledger, authorize=lambda _: next(checks)).register(rec)
        assert tuple(db.iterdump()) == before
        db.execute("UPDATE witness_tip SET pin='other'")
        db.commit()
        with pytest.raises(ValueError, match="tip"):
            ledger.register(rec)
    with closing(sqlite3.connect(":memory:")) as db:
        commission(db, LEDGER)
        ledger = _ledger(db, Issuer(rec))

        def remove(schema: str, statement: bytes) -> bytes:
            with db:
                db.execute("UPDATE witness_events SET entry=x'00'")
            return ledger.sign(schema, statement)

        with pytest.raises(ValueError, match="lost committed"):
            replace(ledger, sign=remove).register(rec)
