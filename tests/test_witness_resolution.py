# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — independent delivery recovery
"""Exercise offline resolution across independent SQLite stores."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import ExitStack, closing
from dataclasses import replace
from hashlib import sha256

import pytest

from ordinantia import witness
from ordinantia import witness_outbox as outbox
from ordinantia.witness_ledger import commission
from ordinantia.witness_range import Reservation
from ordinantia.witness_resolution import (
    Hold,
    Resolver,
    commission_floor,
    commission_review,
    install,
)
from tests.test_witness import PIN, pair
from tests.test_witness_ledger import _ledger
from tests.test_witness_range import LEDGER, Issuer

Case = tuple[Resolver, sqlite3.Connection, Reservation, bytes]


@pytest.fixture
def case() -> Iterator[Case]:
    """Prepare one authenticated delivery with no local outcome."""
    with ExitStack() as stack:
        log, db, floor, review = [
            stack.enter_context(closing(sqlite3.connect(":memory:"))) for _ in range(4)
        ]
        draft, _ = pair(log)
        log.executescript(witness.RETRY_SCHEMA)
        outbox.provision(log)
        install(log)
        commission(db, LEDGER)
        commission_floor(floor, LEDGER)
        commission_review(review)
        writer = outbox.Writer(lambda _: True, ledger_id=LEDGER)
        rec = outbox.reserve(
            log,
            writer,
            draft,
            tick=3,
            generation=7,
            policy_sha256=PIN,
            destinations_sha256="f" * 64,
        )
        issuer = Issuer(rec)
        ledger = _ledger(db, issuer)
        ack = ledger.register(rec)
        outbox.acknowledge(log, writer, rec, ack, issuer)
        meta = outbox.claim(log, writer, rec, ack, issuer, consume=ledger.consume)
        receipt = ledger.accept(rec, meta)
        yield (
            Resolver(ledger, floor, review, 7, 12, lambda r, f: r == rec and f >= 12),
            log,
            rec,
            receipt,
        )


def test_replay(case: Case) -> None:
    """Bind the original attempt and replay its first fence without rewriting."""
    r, log, rec, receipt = case
    with pytest.raises(Hold, match="missing_evidence"):
        install(log)
    event = r.resolve(log, rec, offered=receipt)
    assert json.loads(event)["proof_sha256"] == sha256(receipt).hexdigest()
    before = log.total_changes
    assert replace(r, fence=14).resolve(log, rec, offered=receipt) == event
    assert before == log.total_changes
    assert log.execute("SELECT tick,attempt,verdict,sent FROM witness_attempts").fetchall() == [
        (3, 1, "RECORDED", 1)
    ]
    assert r.position().witness_seq == 2
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        r.floor.execute("DELETE FROM witness_floor")


def test_conflict(case: Case) -> None:
    """Retain both byte strings before reporting a conflict even on replay."""
    r, log, rec, receipt = case
    for _ in range(2):
        before = log.total_changes
        with pytest.raises(Hold, match="conflicting_proof"):
            r.resolve(log, rec, offered=b"foreign")
        assert before == log.total_changes
        assert r.review.execute("SELECT retained,offered FROM witness_conflicts").fetchone() == (
            receipt,
            b"foreign",
        )
        r.resolve(log, rec)
    r.review.execute("DROP TABLE witness_conflicts")
    with pytest.raises(Hold, match="evidence_unavailable"):
        r.resolve(log, rec, offered=b"lost")


def test_authority(case: Case) -> None:
    """Reject stale authority, missing independent stores and unauthorized reads."""
    r, log, rec, _ = case
    for alt, reason in (
        (replace(r, generation=6), "generation_mismatch"),
        (replace(r, fence=11), "stale_fence"),
        (replace(r, review=log), "missing_evidence"),
        (replace(r, ledger=replace(r.ledger, authorize=lambda _: False)), "untrusted_proof"),
        (replace(r, ledger=replace(r.ledger, ledger_id="3" * 64)), "stale_witness"),
        (replace(r, fence=0), "stale_fence"),
        (replace(r, fence=True), "stale_fence"),
        (replace(r, fence=2**53), "stale_fence"),
    ):
        with pytest.raises(Hold, match=reason):
            alt.resolve(log, rec)
    assert outbox.recover(log, rec.draft) == rec
    assert r.position().witness_seq == 0


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE witness_resolutions SET event=x'00'",
        "DELETE FROM witness_attempts",
        "UPDATE witness_outbox SET claimed=0",
        "DELETE FROM witness_resolutions",
    ],
)
def test_rollback(case: Case, sql: str) -> None:
    """A lost local write keeps the original hold and allows equal-floor recovery."""
    r, log, rec, _ = case
    log.execute(f"CREATE TRIGGER damage AFTER INSERT ON witness_resolutions BEGIN {sql}; END")
    with pytest.raises(Hold, match="missing_evidence|stale_witness"):
        r.resolve(log, rec)
    assert r.position().witness_seq == 2
    assert outbox.recover(log, rec.draft) == rec
    log.execute("DROP TRIGGER damage")
    assert json.loads(replace(r, fence=13).resolve(log, rec))["fence_generation"] == 13


def test_lost_fence(case: Case) -> None:
    """Recheck authority immediately before committing the outcome."""
    r, log, rec, _ = case

    def current(_: Reservation, fence: int) -> bool:
        return bool(log.execute("SELECT count(*) FROM witness_resolutions").fetchone() == (0,))

    with pytest.raises(Hold, match="stale_fence"):
        replace(r, current=current).resolve(log, rec)
    assert outbox.recover(log, rec.draft) == rec
    r.resolve(log, rec)


def test_corruption(case: Case) -> None:
    """Do not adopt a missing pin, history or delivery."""
    r, log, rec, _ = case
    r.resolve(log, rec)
    r.floor.executescript(
        "DROP TRIGGER protect_witness_floor_UPDATE;UPDATE witness_floor SET pin='bad' WHERE n=2;"
    )
    with pytest.raises(Hold, match="stale_witness"):
        r.resolve(log, rec)
    r.floor.executescript("DROP TRIGGER protect_witness_floor_DELETE;DELETE FROM witness_floor;")
    with pytest.raises(Hold, match="missing_evidence"):
        r.resolve(log, rec)
    with pytest.raises(Hold, match="missing_evidence"):
        r.position()


def test_missing(case: Case) -> None:
    """An unclaimed handoff cannot advance the floor."""
    r, log, rec, _ = case
    log.executescript("UPDATE witness_outbox SET claimed=0;")
    with pytest.raises(Hold, match="missing_evidence"):
        r.resolve(log, rec)
    assert r.position().witness_seq == 0
    with pytest.raises(Hold, match="missing_evidence"):
        replace(r, current=lambda *_: True).resolve(log, replace(rec, reservation_id="3" * 64))
    log.execute("DROP TABLE witness_pending")
    with pytest.raises(Hold, match="missing_evidence"):
        r.resolve(log, rec)


def test_floor_change(case: Case) -> None:
    """A competing advance between read and retention aborts the local write."""
    from dataclasses import asdict

    from ordinantia.witness_range import Head
    from tests.test_witness_range import encode

    r, log, rec, _ = case
    head = Head(LEDGER, 1, "b" * 64)

    def current(_: Reservation, fence: int) -> bool:
        if r.ledger.db.in_transaction and not r.floor.in_transaction:
            r.floor.execute(
                "INSERT INTO witness_floor(n,digest,pin) VALUES(1,?,?)",
                (head.ledger_head_sha256, sha256(encode(asdict(head))).hexdigest()),
            )
            r.floor.commit()
        return True

    with pytest.raises(Hold, match="stale_witness"):
        replace(r, current=current).resolve(log, rec)
    assert r.position() == head
    assert outbox.recover(log, rec.draft) == rec
    r.floor.executescript(
        "DROP TRIGGER protect_witness_floor_UPDATE;UPDATE witness_floor SET pin='wrong';"
    )
    with pytest.raises(Hold, match="stale_witness"):
        r.resolve(log, rec)


def test_competing_commit(case: Case) -> None:
    """A second resolver wins between local lookup and acquisition of the ledger lock."""
    r, log, rec, _ = case
    results: list[bytes] = []

    from contextlib import contextmanager

    from ordinantia.witness_ledger import Delivery, WitnessLedger
    from ordinantia.witness_range import Head

    class Interleaved(WitnessLedger):
        @contextmanager
        def read(
            self, record: Reservation, floor: Head, *, max_entries: int = 65536
        ) -> Iterator[Delivery]:
            results.append(replace(r, fence=13).resolve(log, rec))
            with super().read(record, floor, max_entries=max_entries) as proof:
                yield proof

    ledger = r.ledger
    competing = Interleaved(ledger.db, LEDGER, ledger.roster, ledger.authorize, ledger.sign)
    result = replace(r, ledger=competing).resolve(log, rec)
    assert results == [result]
    assert json.loads(result)["fence_generation"] == 13
