# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — witness destination agreement
"""Exercise independently reconstructed checkpoints and membership failures."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import ExitStack, closing
from dataclasses import replace

import pytest

from ordinantia import witness
from ordinantia import witness_outbox as outbox
from ordinantia.delivery import Destination
from ordinantia.jcs import jcs_sha256
from ordinantia.witness_destinations import Manifest, Route, compare
from tests.test_witness import PIN, START, pair
from tests.test_witness_range import LEDGER

A = Destination("hub", "one")
B = Destination("hub", "two")
ABC = Route("ABC", A, 3)
DEF = Route("DEF", B, 4)
PLAN = Manifest(8, (DEF, ABC, Route("DEF", A, 3)))
DB = sqlite3.Connection


@pytest.fixture
def journals() -> Iterator[tuple[DB, DB, DB]]:
    """Give two receivers their own copies of one real source journal."""
    with ExitStack() as stack:
        source, left, right = [
            stack.enter_context(closing(sqlite3.connect(":memory:"))) for _ in range(3)
        ]
        pair(source)
        source.backup(left)
        source.backup(right)
        yield source, left, right


def test_membership() -> None:
    """Pin the complete assignment even when a namespace is idle."""
    expected = jcs_sha256(
        {
            "schema": "uwg.destinations.draft1",
            "generation": 8,
            "routes": [
                ["ABC", "hub", "one", 3],
                ["DEF", "hub", "one", 3],
                ["DEF", "hub", "two", 4],
            ],
        }
    )
    assert PLAN.digest() == expected == Manifest(8, PLAN.routes[::-1]).digest()
    assert Manifest(8, (ABC,)).digest() != expected
    assert replace(PLAN, generation=9).digest() != expected
    for rows in (
        (),
        (ABC, ABC),
        (ABC, Route("DEF", A, 4)),
        (replace(DEF, namespace="x"),),
        (replace(ABC, generation=True),),
    ):
        with pytest.raises(ValueError):
            Manifest(8, rows).digest()


def test_two_receivers(journals: tuple[DB, DB, DB]) -> None:
    """Require both receivers and stop reuse after the fenced scope ends."""
    source, left, right = journals
    readers = {(A, 3): left, (B, 4): right}
    with (
        compare(
            source,
            START,
            3,
            policy_sha256=PIN,
            manifest=PLAN,
            expected_sha256=PLAN.digest(),
            readers=readers,
            current=lambda: True,
        ) as agreement,
        closing(sqlite3.connect(":memory:")) as log,
    ):
        log.executescript(witness.RETRY_SCHEMA)
        outbox.provision(log)
        writer = outbox.Writer(agreement.matches, ledger_id=LEDGER)
        rec = outbox.reserve(
            log,
            writer,
            agreement.draft,
            tick=2,
            generation=8,
            policy_sha256=PIN,
            destinations_sha256=PLAN.digest(),
        )
        assert agreement.matches(rec)
        assert not agreement.matches(replace(rec, policy_sha256="0" * 64))
        assert not agreement.matches(replace(rec, destinations_sha256="0" * 64))
        assert not agreement.matches(replace(rec, generation=9))
        assert not agreement.matches(replace(rec, draft=replace(rec.draft, frame=b"changed")))
        assert outbox.recover(log, agreement.draft) == rec
    assert not agreement.matches(rec)


def test_affected_only(journals: tuple[DB, DB, DB]) -> None:
    """An unrelated offline receiver is optional until its namespace is touched."""
    source, left, _ = journals
    with compare(
        source,
        START,
        1,
        policy_sha256=PIN,
        manifest=PLAN,
        expected_sha256=PLAN.digest(),
        readers={(A, 3): left},
        current=lambda: True,
    ) as result:
        initial = result.draft.boundary
    for plan, pin, readers, error in (
        (PLAN, "0" * 64, {(A, 3): left}, "pin"),
        (Manifest(8, (ABC,)), Manifest(8, (ABC,)).digest(), {(A, 3): left}, "namespace"),
        (PLAN, PLAN.digest(), {(A, 3): left}, "reader"),
        (PLAN, PLAN.digest(), {(A, 3): left, (B, 5): source}, "reader"),
        (PLAN, PLAN.digest(), {(A, 3): left, (B, 4): source}, "reader"),
        (PLAN, PLAN.digest(), {(A, 3): left, (B, 4): left}, "reader"),
    ):
        with (
            pytest.raises(ValueError, match=error),
            compare(
                source,
                initial,
                3,
                policy_sha256=PIN,
                manifest=plan,
                expected_sha256=pin,
                readers=readers,
                current=lambda: True,
            ),
        ):
            pytest.fail("incomplete destination evidence")


def test_stale(journals: tuple[DB, DB, DB]) -> None:
    """Revoke the host snapshot during a real SQLite reservation and roll it back."""
    source, left, right = journals
    live = True

    def withdraw() -> int:
        nonlocal live
        live = False
        return 1

    with closing(sqlite3.connect(":memory:")) as log:
        log.executescript(witness.RETRY_SCHEMA)
        outbox.provision(log)
        log.create_function("withdraw", 0, withdraw)
        log.execute(
            "CREATE TEMP TRIGGER lost AFTER INSERT ON witness_outbox BEGIN SELECT withdraw(); END"
        )
        before = tuple(log.iterdump())
        with (
            pytest.raises(PermissionError, match="stale destination"),
            compare(
                source,
                START,
                3,
                policy_sha256=PIN,
                manifest=PLAN,
                expected_sha256=PLAN.digest(),
                readers={(A, 3): left, (B, 4): right},
                current=lambda: live,
            ) as agreement,
            pytest.raises(PermissionError, match="stale witness writer"),
        ):
            outbox.reserve(
                log,
                outbox.Writer(agreement.matches, LEDGER),
                agreement.draft,
                tick=2,
                generation=8,
                policy_sha256=PIN,
                destinations_sha256=PLAN.digest(),
            )
        assert tuple(log.iterdump()) == before


def test_lagging(journals: tuple[DB, DB, DB]) -> None:
    """Refuse a receiver missing committed events even with the correct roster."""
    source, left, right = journals
    from tests.test_journal import initialise

    with closing(sqlite3.connect(":memory:")) as lagging:
        initialise(lagging)
        lagging.backup(right)
    with (
        pytest.raises(ValueError, match="incomplete witness interval"),
        compare(
            source,
            START,
            3,
            policy_sha256=PIN,
            manifest=PLAN,
            expected_sha256=PLAN.digest(),
            readers={(A, 3): left, (B, 4): right},
            current=lambda: True,
        ),
    ):
        pytest.fail("lagging destination admitted")


def test_divergent(journals: tuple[DB, DB, DB]) -> None:
    """A valid journal of equal length cannot substitute different events."""
    from ordinantia import journal
    from tests.test_journal import NOW, REQ, claim, initialise

    source, left, _ = journals
    with closing(sqlite3.connect(":memory:")) as other:
        initialise(other)
        for i, item in enumerate(("ABC-1", "DEF-1", "ABC-2")):
            journal.commit(
                other,
                replace(REQ, key=f"alternate{i}", namespace=item[:3], subject=item),
                NOW,
                claim,
            )
        alternate = witness.reconstruct(other, START, 3, PIN)
        assert alternate.boundary.seq == 3
        assert alternate.frame != witness.reconstruct(source, START, 3, PIN).frame
        with (
            pytest.raises(ValueError, match="witness frame mismatch"),
            compare(
                source,
                START,
                3,
                policy_sha256=PIN,
                manifest=PLAN,
                expected_sha256=PLAN.digest(),
                readers={(A, 3): left, (B, 4): other},
                current=lambda: True,
            ),
        ):
            pytest.fail("divergent receiver admitted")
