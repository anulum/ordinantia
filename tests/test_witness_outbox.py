# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — durable offline handoff tests
"""Exercise original ownership, lost replies and SQLite rollback at the claim boundary."""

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
from ordinantia.witness_range import Reservation
from tests.test_witness import PIN, pair
from tests.test_witness_range import LEDGER, Issuer


def _reserve(
    log: sqlite3.Connection, writer: outbox.Writer, draft: witness.Draft, tick: int = 1
) -> Reservation:
    return outbox.reserve(
        log, writer, draft, tick=tick, generation=3, policy_sha256=PIN, destinations_sha256="b" * 64
    )


def _signed(record: Reservation) -> tuple[Issuer, outbox.Registration]:
    issuer = Issuer(record)
    raw = issuer.append()
    return issuer, outbox.Registration(raw, issuer.heads[-1], hashlib.sha256(raw).hexdigest())


def test_durable_owner(tmp_path: Path) -> None:
    """Reopen after each commit and reject a replacement writer and wrong receipt."""
    path = tmp_path / "retry.db"
    writer = outbox.Writer(lambda _: True, ledger_id=LEDGER)
    with closing(sqlite3.connect(":memory:")) as db, closing(sqlite3.connect(path)) as log:
        first, second = pair(db)
        log.executescript(witness.RETRY_SCHEMA)
        outbox.provision(log)
        with pytest.raises(witness.PendingAttempt, match="existing"):
            outbox.provision(log)
        with pytest.raises(witness.PendingAttempt, match="discontinuous"):
            _reserve(log, writer, second)
        record = _reserve(log, writer, first)
        assert len(bytes.fromhex(record.reservation_id)) == 32
        with pytest.raises(witness.PendingAttempt, match="original"):
            witness.rehearse_attempt(log, first, tick=2, available=True)
        with pytest.raises(witness.PendingAttempt, match="pending"):
            _reserve(log, writer, first)
    with closing(sqlite3.connect(path)) as log:
        restored = outbox.recover(log, first)
        assert restored == record
        issuer, receipt = _signed(restored)
        altered = replace(receipt, head=replace(receipt.head, ledger_id="c" * 64))
        with pytest.raises(ValueError, match="pin"):
            altered.verify(record, issuer)
        with pytest.raises(ValueError, match="unexpected witness ledger"):
            outbox.acknowledge(log, writer, record, altered, issuer)
        with pytest.raises(ValueError, match="unexpected witness ledger"):
            receipt.verify(record, issuer, ledger_id="c" * 64)
        with pytest.raises(ValueError, match="pin"):
            outbox.acknowledge(log, writer, record, replace(receipt, sha256="0" * 64), issuer)
        with pytest.raises(PermissionError, match="signature"):
            outbox.acknowledge(log, writer, record, receipt, Issuer(restored))
        with pytest.raises(witness.PendingAttempt, match="dispatcher"):
            outbox.acknowledge(
                log, outbox.Writer(lambda _: True, ledger_id=LEDGER), record, receipt, issuer
            )
        with pytest.raises(witness.PendingAttempt, match="dispatcher"):
            outbox.claim(
                log, writer, record, receipt, issuer, consume=lambda *_: pytest.fail("early claim")
            )
        outbox.acknowledge(log, writer, record, receipt, issuer)
        count = log.total_changes
        outbox.acknowledge(log, writer, record, receipt, issuer)
        assert log.total_changes == count
    with closing(sqlite3.connect(path)) as log:
        called = []

        def consume(r: Reservation, digest: str) -> bool:
            assert not log.in_transaction
            assert (r, digest) == (record, receipt.sha256)
            called.append(r.reservation_id)
            return True

        with pytest.raises(ValueError, match="unexpected witness ledger"):
            outbox.claim(log, writer, record, altered, issuer, consume=consume)
        assert not called
        result = outbox.claim(log, writer, record, receipt, issuer, consume=consume)
        assert json.loads(result) == dict(
            reservation_id=record.reservation_id, registration_sha256=receipt.sha256
        )
        assert log.execute("SELECT claimed,registration FROM witness_outbox").fetchone() == (
            1,
            receipt.raw,
        )
        with pytest.raises(witness.PendingAttempt, match="dispatcher"):
            outbox.claim(log, writer, record, receipt, issuer, consume=consume)
        assert called == [record.reservation_id]
        assert log.execute("SELECT count(*) FROM witness_attempts").fetchone() == (0,)
        with pytest.raises(witness.PendingAttempt):
            witness.attempt_trace(log, "test")


def test_lost_claim(tmp_path: Path) -> None:
    """Durable external consumption blocks another handoff after local rollback."""
    with (
        closing(sqlite3.connect(":memory:")) as db,
        closing(sqlite3.connect(tmp_path / "log")) as log,
        closing(sqlite3.connect(tmp_path / "fence")) as external,
    ):
        first, _ = pair(db)
        log.executescript(witness.RETRY_SCHEMA)
        outbox.provision(log)
        active = True
        writer = outbox.Writer(lambda _: active, ledger_id=LEDGER)
        record = _reserve(log, writer, first)
        issuer, receipt = _signed(record)
        outbox.acknowledge(log, writer, record, receipt, issuer)
        external.execute("CREATE TABLE consumed(id TEXT PRIMARY KEY, registration TEXT)")

        def consume(r: Reservation, digest: str) -> bool:
            with external:
                return (
                    external.execute(
                        "INSERT OR IGNORE INTO consumed VALUES(?,?)", (r.reservation_id, digest)
                    ).rowcount
                    == 1
                )

        def expire() -> int:
            nonlocal active
            active = False
            return 1

        log.create_function("expire", 0, expire)
        log.execute(
            "CREATE TEMP TRIGGER lose AFTER UPDATE OF claimed ON witness_outbox "
            "BEGIN SELECT expire(); END"
        )
        before = tuple(log.iterdump())
        with pytest.raises(PermissionError, match="stale"):
            outbox.claim(log, writer, record, receipt, issuer, consume=consume)
        assert tuple(log.iterdump()) == before
        assert external.execute("SELECT * FROM consumed").fetchall() == [
            (record.reservation_id, receipt.sha256)
        ]
        active = True
        with pytest.raises(PermissionError, match="independent"):
            outbox.claim(log, writer, record, receipt, issuer, consume=consume)
        assert tuple(log.iterdump()) == before


def test_reservation_integrity() -> None:
    """Reject incomplete guards, stale evidence and changed bindings without backfill."""
    with closing(sqlite3.connect(":memory:")) as db, closing(sqlite3.connect(":memory:")) as log:
        first, second = pair(db)
        writer = outbox.Writer(lambda _: True, ledger_id=LEDGER)
        log.executescript(witness.RETRY_SCHEMA)
        with pytest.raises(witness.PendingAttempt, match="guards"):
            _reserve(log, writer, first)
        outbox.provision(log)
        with pytest.raises(witness.PendingAttempt, match="missing"):
            outbox.recover(log, first)
        log.execute(
            "CREATE TEMP TRIGGER corrupt AFTER INSERT ON witness_outbox "
            "BEGIN UPDATE witness_outbox SET binding=x'00'; END"
        )
        with pytest.raises(witness.PendingAttempt, match="changed"):
            _reserve(log, writer, first)
        assert log.execute("SELECT * FROM witness_pending").fetchall() == []
        log.execute("DROP TRIGGER corrupt")
        h = first.boundary
        log.execute(
            "INSERT INTO witness_attempts(journal,epoch,seq,digest,frame,"
            "tick,attempt,verdict,sent) "
            "VALUES(?,?,?,?,?,?,1,'UNAVAILABLE',1)",
            (h.journal_instance, h.epoch, h.seq, h.sha256, first.frame, 2),
        )
        log.commit()
        with pytest.raises(witness.PendingAttempt, match="held"):
            _reserve(log, writer, first)
        with pytest.raises(witness.PendingAttempt, match="different"):
            _reserve(log, writer, second, 3)
        with pytest.raises(ValueError, match="budget"):
            _reserve(log, writer, first, 62)
        retry = _reserve(log, writer, first, 61)
        assert retry.attempt == 2
        assert outbox.recover(log, first) == retry


@pytest.mark.parametrize("bad_id", ["", "0" * 63, "a" * 65, "A" * 64, "z" * 64])
def test_writer_identity(bad_id: str) -> None:
    """Reject malformed host configuration before a writer can reserve work."""
    with closing(sqlite3.connect(":memory:")) as log:
        draft, _ = pair(log)
        with pytest.raises(ValueError, match="invalid witness digest"):
            _reserve(log, outbox.Writer(lambda _: True, ledger_id=bad_id), draft)


def test_shared_signer() -> None:
    """Two commissioned ledgers with one trusted signer cannot exchange receipts."""
    from ordinantia.witness_ledger import commission
    from tests.test_witness_ledger import _ledger

    with (
        closing(sqlite3.connect(":memory:")) as log,
        closing(sqlite3.connect(":memory:")) as intended,
        closing(sqlite3.connect(":memory:")) as foreign,
    ):
        draft, _ = pair(log)
        log.executescript(witness.RETRY_SCHEMA)
        outbox.provision(log)
        writer = outbox.Writer(lambda _: True, ledger_id=LEDGER)
        unbound = outbox.Writer(lambda _: True)
        before = tuple(log.iterdump())
        with pytest.raises(PermissionError, match="missing witness ledger pin"):
            _reserve(log, unbound, draft)
        assert tuple(log.iterdump()) == before
        record = _reserve(log, writer, draft)
        issuer = Issuer(record)
        other_id = "ab" * 32
        commission(intended, LEDGER)
        commission(foreign, other_id)
        authority = _ledger(intended, issuer)
        other = replace(_ledger(foreign, issuer), ledger_id=other_id)
        valid = authority.register(record)
        wrong = other.register(record)
        wrong.verify(record, issuer)
        before = tuple(log.iterdump())
        with pytest.raises(PermissionError, match="missing witness ledger pin"):
            outbox.acknowledge(log, unbound, record, wrong, issuer)
        with pytest.raises(PermissionError, match="missing witness ledger pin"):
            outbox.claim(log, unbound, record, wrong, issuer, consume=other.consume)
        with pytest.raises(ValueError, match="unexpected witness ledger"):
            outbox.acknowledge(log, writer, record, wrong, issuer)
        assert tuple(log.iterdump()) == before
        outbox.acknowledge(log, writer, record, valid, issuer)
        before = tuple(log.iterdump())
        with pytest.raises(ValueError, match="unexpected witness ledger"):
            outbox.claim(log, writer, record, wrong, issuer, consume=other.consume)
        assert tuple(log.iterdump()) == before
        assert other.consume(record, wrong.sha256)
        meta = outbox.claim(log, writer, record, valid, issuer, consume=authority.consume)
        assert authority.accept(record, meta)
