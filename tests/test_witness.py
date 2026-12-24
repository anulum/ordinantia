# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — unsigned witness rehearsal
"""Exercise real journal boundaries and durable offline retry evidence."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from ordinantia import journal, witness
from ordinantia.jcs import jcs_sha256
from tests.hang_guard import HANG_GUARD_SECONDS
from tests.test_journal import NOW, REQ, claim, initialise

PIN = "a" * 64
START = witness.genesis("test", 1)


def pair(db: sqlite3.Connection) -> tuple[witness.Draft, witness.Draft]:
    """Build a real three-event journal with unequal intervals."""
    initialise(db)
    for i, item in enumerate(("ABC-1", "DEF-1", "ABC-2")):
        journal.commit(
            db, replace(REQ, key=f"req{i}", namespace=item[:3], subject=item), NOW, claim
        )
    one = witness.reconstruct(db, START, 1, PIN)
    return one, witness.reconstruct(db, one.boundary, 3, PIN)


def test_frames() -> None:
    """Verify canonical frames and refuse substitutions and broken continuity."""
    with closing(sqlite3.connect(":memory:")) as db:
        one, two = pair(db)
        p = json.loads(two.frame)["payload"]
        assert p["namespaces"] == ["ABC", "DEF"] and p["root"] != p["interval_root"]
        assert p["previous_sha256"] == one.boundary.sha256
        assert p["signature_status"] == "unsigned_pre_k2_dry_run"
        assert jcs_sha256(p) == two.boundary.sha256
        assert witness.verify_draft(db, one.boundary, 3, PIN, two.frame) == two.boundary
        with pytest.raises(ValueError, match="frame mismatch"):
            witness.verify_draft(db, one.boundary, 3, PIN, two.frame + b" ")
        for prior, end, pin in (
            (START, 4, PIN),
            (START, True, PIN),
            (START, 1, "bad"),
            (replace(START, sha256=PIN), 1, PIN),
            (replace(one.boundary, root=PIN), 3, PIN),
            (replace(START, seq=True), 2, PIN),
            (START, 0, PIN),
        ):
            with pytest.raises(ValueError):
                witness.reconstruct(db, prior, end, pin)
        db.execute("BEGIN")
        with pytest.raises(ValueError, match="uncommitted"):
            witness.reconstruct(db, START, 1, PIN)
    for name, epoch in ((" ", 1), ("ok", True), ("ok", 0)):
        with pytest.raises(ValueError, match="identity"):
            witness.genesis(name, epoch)


def test_replay_with_changed_proof() -> None:
    """A matching payload digest cannot excuse divergent proof bytes."""
    with closing(sqlite3.connect(":memory:")) as db, closing(sqlite3.connect(":memory:")) as log:
        one, two = pair(db)
        log.executescript(witness.RETRY_SCHEMA)
        for tick, item in enumerate((one, two)):
            assert witness.rehearse_attempt(log, item, tick=tick, available=True) == "RECORDED"
        frame = json.loads(two.frame)
        assert frame["proof"]
        frame["proof"] = []
        altered = replace(
            two, frame=json.dumps(frame, sort_keys=True, separators=(",", ":")).encode()
        )
        assert altered.boundary == two.boundary and altered.frame != two.frame
        assert witness.rehearse_attempt(log, altered, tick=2, available=True) == "SPLIT_VIEW"


def test_reopen(tmp_path: Path, request: pytest.FixtureRequest) -> None:
    """Replay older identical bytes without rewinding or allowing a split view."""
    path = tmp_path / "retry.db"
    with closing(sqlite3.connect(":memory:")) as db:
        one, two = pair(db)
        other = witness.reconstruct(db, START, 1, "b" * 64)
    with closing(sqlite3.connect(path)) as log:
        log.executescript(witness.RETRY_SCHEMA)
        assert witness.rehearse_attempt(log, one, tick=0, available=False) == "UNAVAILABLE"
    with closing(sqlite3.connect(path)) as log:
        for tick, draft, result in (
            (59, one, "RECORDED"),
            (60, two, "RECORDED"),
            (61, one, "REPLAY"),
            (62, two, "REPLAY"),
            (63, other, "SPLIT_VIEW"),
            (64, two, "HELD"),
        ):
            assert witness.rehearse_attempt(log, draft, tick=tick, available=True) == result
        assert log.execute("SELECT attempt FROM witness_attempts ORDER BY id").fetchall() == [
            (1,),
            (2,),
            (1,),
            (2,),
            (1,),
            (2,),
            (1,),
        ]
        for bad in (-1, True):
            with pytest.raises(ValueError):
                witness.rehearse_attempt(log, one, tick=bad, available=False)
        # Instrumentation rejects the invalid argument before the function body.
        error: type[Exception] = ValueError
        if request.config.getoption("typeguard_packages", default=None) == "ordinantia":
            from typeguard import TypeCheckError

            error = TypeCheckError
        with pytest.raises(error):
            witness.rehearse_attempt(log, one, tick=1, available=json.loads("1"))
        log.execute("BEGIN")
        with pytest.raises(ValueError):
            witness.rehearse_attempt(log, one, tick=1, available=True)


def test_bounds() -> None:
    """Hold on missing predecessors, pending work, clock regression and exhaustion."""
    with closing(sqlite3.connect(":memory:")) as db:
        one, two = pair(db)
    for ticks, final, result in (
        ([], two, "HELD"),
        ([1], two, "HELD"),
        ([2], one, "HELD"),
        ([-59], one, "EXHAUSTED"),
        ([-2, -1], one, "EXHAUSTED"),
    ):
        with closing(sqlite3.connect(":memory:")) as log:
            log.executescript(witness.RETRY_SCHEMA)
            for t in ticks:
                assert (
                    witness.rehearse_attempt(log, one, tick=t + 60, available=False)
                    == "UNAVAILABLE"
                )
            assert witness.rehearse_attempt(log, final, tick=61, available=False) == result
            assert witness.rehearse_attempt(log, one, tick=62, available=True) == "HELD"


def test_affected_namespaces_are_interval_local() -> None:
    """Exclude both a witnessed prefix and later events from each interval."""
    with closing(sqlite3.connect(":memory:")) as db:
        first, _ = pair(db)
        second = witness.reconstruct(db, first.boundary, 2, PIN)
        third = witness.reconstruct(db, second.boundary, 3, PIN)
        assert json.loads(second.frame)["payload"]["namespaces"] == ["DEF"]
        assert json.loads(third.frame)["payload"]["namespaces"] == ["ABC"]


def test_autocommit_retry_survives_reopen(tmp_path: Path) -> None:
    """Publish the reservation to other readers before reporting an outcome."""
    path = tmp_path / "attempts.sqlite"
    with closing(sqlite3.connect(":memory:")) as db:
        first, _ = pair(db)
    with closing(sqlite3.connect(path, autocommit=True)) as log:
        log.executescript(witness.RETRY_SCHEMA)
        assert witness.rehearse_attempt(log, first, tick=0, available=False) == "UNAVAILABLE"
        with closing(sqlite3.connect(path)) as reader:
            assert reader.execute("SELECT attempt FROM witness_attempts").fetchall() == [(1,)]
    with closing(sqlite3.connect(path, autocommit=True)) as log:
        assert witness.rehearse_attempt(log, first, tick=59, available=False) == "UNAVAILABLE"
    with closing(sqlite3.connect(path, autocommit=True)) as log:
        assert witness.rehearse_attempt(log, first, tick=60, available=True) == "EXHAUSTED"
        assert not log.in_transaction
    with closing(sqlite3.connect(path)) as reader:
        assert reader.execute("SELECT attempt FROM witness_attempts ORDER BY id").fetchall() == [
            (1,),
            (2,),
            (2,),
        ]


def test_failed_attempt_commit_releases_writer(tmp_path: Path) -> None:
    """A locked commit must release its transaction without spending the retry budget."""
    path = tmp_path / "busy.sqlite"
    with closing(sqlite3.connect(":memory:")) as db:
        first, _ = pair(db)
    with closing(sqlite3.connect(path, timeout=0, autocommit=True)) as log:
        assert log.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
        log.executescript(witness.RETRY_SCHEMA)
        with closing(sqlite3.connect(path)) as reader:
            reader.execute("BEGIN")
            assert reader.execute("SELECT * FROM witness_attempts").fetchall() == []
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                witness.rehearse_attempt(log, first, tick=0, available=True)
            assert not log.in_transaction
        assert witness.rehearse_attempt(log, first, tick=1, available=True) == "RECORDED"
    with closing(sqlite3.connect(path)) as reader:
        assert reader.execute("SELECT tick,attempt FROM witness_attempts").fetchall() == [(1, 1)]


@pytest.mark.parametrize("available", [True, False])
def test_concurrent_dispatch_evidence(tmp_path: Path, available: bool) -> None:
    """One journal has one send budget across concurrent independent SQLite writers."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    path = tmp_path / "writers.sqlite"
    with closing(sqlite3.connect(":memory:")) as db:
        first, _ = pair(db)
    with closing(sqlite3.connect(path)) as log:
        log.executescript(witness.RETRY_SCHEMA)
    barrier = Barrier(6, timeout=HANG_GUARD_SECONDS)

    def run() -> str:
        with closing(
            sqlite3.connect(path, timeout=HANG_GUARD_SECONDS, autocommit=True)
        ) as connection:
            barrier.wait()
            try:
                return witness.rehearse_attempt(connection, first, tick=5, available=available)
            except witness.PendingAttempt:
                return "PENDING"

    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs = [pool.submit(run) for _ in range(6)]
        results = [job.result() for job in jobs]
    expected = (
        ["RECORDED"] + ["REPLAY"] * 5
        if available
        else ["UNAVAILABLE", "UNAVAILABLE", "EXHAUSTED"] + ["HELD"] * 3
    )
    with closing(sqlite3.connect(path)) as writer:
        # A racing writer can observe the committed reservation. Only resubmit
        # after all original workers returned and a complete outcome is visible.
        assert witness.attempt_trace(writer, "test")
        results = [
            witness.rehearse_attempt(writer, first, tick=5, available=available)
            if result == "PENDING"
            else result
            for result in results
        ]
    assert sorted(results) == sorted(expected)
    with closing(sqlite3.connect(path)) as reader:
        assert witness.attempt_trace(reader, "another") == ()
        trace = witness.attempt_trace(reader, "test")
        assert trace == tuple(
            {
                "key": ["test", 1, 1],
                "time": 5,
                "attempt": min(index + 1, 1 if available else 3),
                "sent": index < (1 if available else 3),
                "result": verdict,
                "digest": first.boundary.sha256,
            }
            for index, verdict in enumerate(expected)
        )
        assert all(type(row["sent"]) is bool for row in trace)


def test_elapsed_budget_and_legacy_evidence(tmp_path: Path) -> None:
    """Distinguish a timer refusal from dispatch and preserve pre-upgrade counters."""
    with closing(sqlite3.connect(":memory:")) as db:
        first, _ = pair(db)
    with closing(sqlite3.connect(tmp_path / "elapsed.sqlite")) as log:
        log.executescript(witness.RETRY_SCHEMA)
        assert witness.rehearse_attempt(log, first, tick=1, available=False) == "UNAVAILABLE"
        assert witness.rehearse_attempt(log, first, tick=61, available=True) == "EXHAUSTED"
        assert [row["sent"] for row in witness.attempt_trace(log, "test")] == [True, False]
        log.execute("BEGIN")
        with pytest.raises(ValueError, match="uncommitted"):
            witness.attempt_trace(log, "test")
    path = tmp_path / "previous.sqlite"
    with closing(sqlite3.connect(path)) as log:
        log.executescript(witness.RETRY_SCHEMA)
        witness.rehearse_attempt(log, first, tick=1, available=False)
        log.execute("ALTER TABLE witness_attempts DROP COLUMN sent")
        with pytest.raises(ValueError, match="missing dispatch evidence"):
            witness.attempt_trace(log, "test")
    with closing(sqlite3.connect(path)) as log:
        assert witness.rehearse_attempt(log, first, tick=2, available=True) == "RECORDED"
        assert log.execute("SELECT attempt,sent FROM witness_attempts ORDER BY id").fetchall() == [
            (1, None),
            (2, 1),
        ]
        with pytest.raises(ValueError, match="missing dispatch evidence"):
            witness.attempt_trace(log, "test")


@pytest.mark.parametrize("silent", [False, True])
def test_interrupted_outcome_holds_journal(tmp_path: Path, silent: bool) -> None:
    """Abort outcome insertion after reservation and reopen without losing the barrier."""
    path = tmp_path / "interrupted.sqlite"
    with closing(sqlite3.connect(":memory:")) as db:
        first, second = pair(db)
        other = witness.reconstruct(db, witness.genesis("other", 1), 1, PIN)
    with closing(sqlite3.connect(path, autocommit=True)) as log:
        log.executescript(witness.RETRY_SCHEMA)
        assert witness.attempt_trace(log, "test") == ()
        assert witness.rehearse_attempt(log, first, tick=0, available=False) == "UNAVAILABLE"
        refusal = "IGNORE" if silent else "ABORT, 'interrupt'"
        log.execute(
            "CREATE TEMP TRIGGER interrupt BEFORE INSERT ON witness_attempts "
            f"BEGIN SELECT RAISE({refusal}); END"
        )
        with pytest.raises(witness.PendingAttempt if silent else sqlite3.IntegrityError):
            witness.rehearse_attempt(log, first, tick=59, available=True)
        assert not log.in_transaction
    with closing(sqlite3.connect(path)) as log:
        assert log.execute(
            "SELECT journal,epoch,seq,digest,frame,tick,attempt FROM witness_pending"
        ).fetchall() == [("test", 1, 1, first.boundary.sha256, first.frame, 59, 2)]
        for candidate in (first, second):
            with pytest.raises(witness.PendingAttempt):
                witness.rehearse_attempt(log, candidate, tick=60, available=True)
        with pytest.raises(sqlite3.IntegrityError, match="pending"):
            log.execute(
                "INSERT INTO witness_attempts(journal,epoch,seq,digest,frame,tick,attempt,verdict) "
                "SELECT journal,epoch,seq,digest,frame,tick,attempt,'RECORDED' FROM witness_pending"
            )
        log.rollback()
        assert witness.rehearse_attempt(log, other, tick=0, available=True) == "RECORDED"
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as reader:
        with pytest.raises(witness.PendingAttempt):
            witness.attempt_trace(reader, "test")
        assert not reader.in_transaction
        assert witness.attempt_trace(reader, "other")[0]["sent"] is True


@pytest.mark.parametrize("missing", ["table", "guard"])
def test_partial_reservation_schema_fails_closed(missing: str) -> None:
    """A lost table or guard must never turn an ambiguous attempt into a fresh budget."""
    with closing(sqlite3.connect(":memory:")) as db, closing(sqlite3.connect(":memory:")) as log:
        first, _ = pair(db)
        log.executescript(witness.RETRY_SCHEMA)
        assert witness.rehearse_attempt(log, first, tick=0, available=False) == "UNAVAILABLE"
        if missing == "table":
            log.execute("DROP TABLE witness_pending")
        else:
            log.execute("DROP TRIGGER witness_pending_guard")
        with pytest.raises(witness.PendingAttempt, match="incomplete"):
            witness.attempt_trace(log, "test")
        with pytest.raises(witness.PendingAttempt, match="incomplete"):
            witness.rehearse_attempt(log, first, tick=1, available=True)
        assert not log.in_transaction
        assert log.execute("SELECT verdict FROM witness_attempts").fetchall() == [("UNAVAILABLE",)]


def test_pending_delivery_comparison(tmp_path: Path) -> None:
    """Compare every affected namespace without claiming which attempt delivered it."""
    path = tmp_path / "pending.sqlite"
    with closing(sqlite3.connect(":memory:")) as db, closing(sqlite3.connect(path)) as log:
        first, second = pair(db)
        log.executescript(witness.RETRY_SCHEMA)
        with pytest.raises(ValueError, match="missing reservation"):
            witness.check_pending_delivery(
                db,
                log,
                START,
                1,
                PIN,
                tick=0,
                attempt=1,
                observed_head=first.frame,
                received={"ABC": first.frame},
            )
        assert witness.rehearse_attempt(log, first, tick=0, available=True) == "RECORDED"
        assert witness.rehearse_attempt(log, second, tick=1, available=False) == "UNAVAILABLE"
        log.execute(
            "CREATE TEMP TRIGGER stop BEFORE INSERT ON witness_attempts "
            "BEGIN SELECT RAISE(ABORT, 'stop'); END"
        )
        with pytest.raises(sqlite3.IntegrityError, match="stop"):
            witness.rehearse_attempt(log, second, tick=60, available=True)
        raw = second.frame
        both = {"ABC": raw, "DEF": raw}
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as reader:

            def check(
                head: bytes = raw,
                receipts: dict[str, bytes] | None = None,
                tick: int = 60,
                attempt: int = 2,
                policy: str = PIN,
            ) -> None:
                witness.check_pending_delivery(
                    db,
                    reader,
                    first.boundary,
                    3,
                    policy,
                    tick=tick,
                    attempt=attempt,
                    observed_head=head,
                    received=both if receipts is None else receipts,
                )

            check()
            for changed in (raw + b" ", b"\xff", first.frame):
                with pytest.raises(ValueError, match="delivery"):
                    check(head=changed)
                with pytest.raises(ValueError, match="delivery"):
                    check(receipts=dict(both, DEF=changed))
            for partial in ({}, {"ABC": raw}, dict(both, XYZ=raw)):
                with pytest.raises(ValueError, match="delivery"):
                    check(receipts=partial)
            with pytest.raises(ValueError, match="reservation"):
                check(attempt=1)
            with pytest.raises(ValueError, match="reservation"):
                check(tick=59)
            with pytest.raises(ValueError, match="reservation"):
                check(policy="b" * 64)
            reader.execute("BEGIN")
            with pytest.raises(ValueError, match="invalid"):
                check()
            assert reader.in_transaction
            reader.rollback()
            assert reader.total_changes == 0
            with pytest.raises(witness.PendingAttempt):
                witness.attempt_trace(reader, "test")
            with log:
                log.execute("UPDATE witness_attempts SET tick=61 WHERE seq=3")
            with pytest.raises(ValueError, match="inconsistent retry budget"):
                check()
            with log:
                log.execute("UPDATE witness_attempts SET tick=0 WHERE seq=3")
            with pytest.raises(ValueError, match="budget"):
                check()
            with log:
                log.execute("DELETE FROM witness_attempts WHERE seq=3")
            with pytest.raises(ValueError, match="counter"):
                check()
            with log:
                log.execute("DELETE FROM witness_attempts WHERE seq=1")
            with pytest.raises(ValueError, match="prior"):
                check()
