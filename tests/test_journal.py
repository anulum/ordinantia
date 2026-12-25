# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — durable mutation tests
"""Exercise atomic task storage across lost responses and restart."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest

from ordinantia import delivery, journal, leases
from ordinantia.crypto import compute_merkle_root
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.journal import Outcome, Request, audit, commit, prune
from ordinantia.recovery import (
    Checkpoint,
    NotificationPlan,
    Watermark,
    capture_dry_run,
    manifest_digest,
    rehearse_notifications,
    rehearse_recovery,
    rehearse_tree_heads,
)
from ordinantia.validator import validate_work_bundle
from tests.hang_guard import HANG_GUARD_NS, HANG_GUARD_SECONDS

DEST = delivery.Destination("test-hub", "seat-a")
NOW = datetime(2026, 12, 15, tzinfo=UTC)
REQ = Request("worker-a", "first", "ABC", "ABC-1", "work.claim_exec", {"a": 1, "b": 2})


def initialise(db: sqlite3.Connection) -> None:
    """Prepare admitted tasks in two namespaces."""
    leases.configure(db)
    db.executescript(leases.SCHEMA + journal.SCHEMA)
    with leases.transaction(db):
        for item in ("ABC-1", "DEF-1", "ABC-2"):
            db.execute(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES (?,?,'ready',?)",
                (item, item[:3], "a" * 64),
            )


def claim(db: sqlite3.Connection, req: Request) -> Outcome:
    """Store an execution grant, advance the item and return its token."""
    lease = leases.Lease(
        req.subject, "exec", req.caller, "vendor-a", "build", NOW + timedelta(hours=1)
    )
    epoch = leases.grant(db, lease, NOW)
    db.execute("UPDATE uwg_items SET state='claimed' WHERE item_id=?", (req.subject,))
    return Outcome(epoch, {"state": "claimed"}, {"epoch": epoch, "item": req.subject})


def test_lost_response(tmp_path: Path) -> None:
    """Recover the exact response after restart without repeating the transition."""
    path = tmp_path / "events.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        initialise(db)
        first = commit(db, REQ, NOW, claim)
        assert not first.replayed
    with closing(sqlite3.connect(path)) as db:
        leases.configure(db)
        retry = commit(db, replace(REQ, params={"b": 2, "a": 1}), NOW + timedelta(minutes=5), claim)
        assert retry.replayed and retry.response_jcs == first.response_jcs
        assert json.loads(first.response_jcs) == {"item": "ABC-1", "epoch": 1}
        for conflict in (
            replace(REQ, params={"a": 1}),
            replace(REQ, method="work.start"),
            replace(REQ, subject="ABC-2"),
            replace(REQ, namespace="DEF"),
        ):
            with pytest.raises(ValueError, match="IDEMPOTENCY_CONFLICT"):
                commit(db, conflict, NOW, claim)
        assert db.execute("SELECT count(*) FROM uwg_events").fetchone() == (1,)
        assert prune(db, NOW + timedelta(days=1)) == 0
        assert prune(db, NOW + timedelta(days=1, microseconds=1)) == 1
        assert set(audit(db)) == {"ABC"}


def test_namespace_links() -> None:
    """Validate interleaved namespace chains and caller-scoped keys."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        commit(db, REQ, NOW, claim)
        commit(db, replace(REQ, caller="worker-b", namespace="DEF", subject="DEF-1"), NOW, claim)
        commit(db, replace(REQ, key="second", subject="ABC-2"), NOW, claim)
        rows = db.execute(
            "SELECT prevsha256,event_sha256 FROM uwg_events ORDER BY uwgseq"
        ).fetchall()
        assert rows[0][0] == hashlib.sha256(b"ordinantia.uwg.genesis.v1:ABC").hexdigest()
        assert rows[1][0] == hashlib.sha256(b"ordinantia.uwg.genesis.v1:DEF").hexdigest()
        assert rows[2][0] == rows[0][1]
        assert audit(db) == {"ABC": rows[2][1], "DEF": rows[1][1]}
        for sql in (
            "DELETE FROM uwg_events",
            "UPDATE uwg_events SET subject='ABC-2'",
            "INSERT OR REPLACE INTO uwg_events SELECT * FROM uwg_events",
        ):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(sql)


def test_atomic_failure() -> None:
    """A rejected receipt must roll back even an already inserted event."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        with pytest.raises(ValueError, match="missing request"):
            commit(db, replace(REQ, key=" "), NOW, claim)
        with pytest.raises(ValueError, match="timezone"):
            commit(db, REQ, NOW.replace(tzinfo=None), claim)
        with pytest.raises(ValueError, match="invalid event"):
            commit(db, replace(REQ, method="bad method"), NOW, claim)
        db.execute(
            "CREATE TRIGGER reject BEFORE INSERT ON uwg_idempotency "
            "BEGIN SELECT RAISE(ABORT,'receipt failure'); END;"
        )
        with pytest.raises(sqlite3.IntegrityError, match="receipt failure"):
            commit(db, REQ, NOW, claim)
        assert audit(db) == {}
        assert db.execute("SELECT count(*) FROM uwg_leases").fetchone() == (0,)
        assert db.execute(
            "SELECT state,current_epoch FROM uwg_items WHERE item_id='ABC-1'"
        ).fetchone() == ("ready", 0)
        db.execute("DROP TRIGGER reject")
        commit(db, REQ, NOW, claim)
        assert set(audit(db)) == {"ABC"}


@pytest.mark.parametrize("field", ["subject", "seq", "prev_event_sha256", "jcs_sha256", "epoch"])
def test_corrupt_envelope(field: str) -> None:
    """Detect damaged stored records even after recomputation of the outer digest."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        commit(db, REQ, NOW, claim)
        db.execute("DROP TRIGGER immutable_events")
        event = json.loads(db.execute("SELECT payload_jcs FROM uwg_events").fetchone()[0])
        event[field] = {"subject": "ABC-2", "seq": 2, "epoch": 0}.get(field, "0" * 64)
        db.execute(
            "UPDATE uwg_events SET payload_jcs=?,event_sha256=?",
            (canonicalise_jcs(event), jcs_sha256(event)),
        )
        with pytest.raises(ValueError, match="invalid stored event|integrity failure"):
            audit(db)


def test_bounded_pruning() -> None:
    """Age a backlog of committed claims and clean it in bounded batches."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        with leases.transaction(db):
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES (?,'ABC','ready',?)",
                ((f"ABC-{n}", "a" * 64) for n in range(3, 1004)),
            )
        for n in range(3, 1004):
            commit(db, replace(REQ, subject=f"ABC-{n}", key=str(n)), NOW, claim)
        later = NOW + timedelta(days=2)
        assert prune(db, later) == 1000
        assert prune(db, later) == 1
        assert db.execute("SELECT count(*) FROM uwg_events").fetchone() == (1001,)


def test_offline_history_from_live_rows() -> None:
    """Check an interleaved export through the public offline validator."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        commit(db, REQ, NOW, claim)
        commit(db, replace(REQ, caller="b", namespace="DEF", subject="DEF-1"), NOW, claim)
        commit(db, replace(REQ, key="third", subject="ABC-2"), NOW, claim)
        events = [
            json.loads(row[0])
            for row in db.execute("SELECT payload_jcs FROM uwg_events ORDER BY uwgseq")
        ]
    assert validate_work_bundle({"events": events}) == ()
    first, second, third = events
    legacy = {"id": "legacy", "uwgseq": 1}
    bad: object
    for bad in (
        None,
        [None],
        [first, third],
        [first, legacy],
        [legacy, first],
        [dict(first, uwgseq=1)],
        [dict(first, prev_event_sha256="0" * 64)],
        [dict(first, data={})],
        [dict(first, data={"namespace": " "})],
        [first, dict(second, id=first["id"])],
        [first, second, dict(third, prev_event_sha256=jcs_sha256(second))],
        [dict(first, data={**first["data"], "seat": "changed"})],
        [legacy, {"uwgseq": 2, "prevsha256": "0" * 64}],
        [{"uwgseq": True}],
    ):
        assert [f.rule for f in validate_work_bundle({"events": bad})] == ["VAL-12"]


def test_recovery_from_pinned_ranges(tmp_path: Path) -> None:
    """Check persisted intervals after reconnect and report later unpinned rows."""
    path = tmp_path / "recovery.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        initialise(db)
        with pytest.raises(ValueError, match="no new"):
            capture_dry_run(db)
        with pytest.raises(ValueError, match="boundary"):
            capture_dry_run(db, after=True)
        commit(db, REQ, NOW, claim)
        first = capture_dry_run(db)
        assert first.signature_status == "unsigned_pre_k2_dry_run"
        commit(db, replace(REQ, caller="b", namespace="DEF", subject="DEF-1"), NOW, claim)
        second = capture_dry_run(db, after=first.last)
        checkpoints = (first, second)
        pin = manifest_digest(checkpoints)
        commit(db, replace(REQ, key="k3", subject="ABC-2"), NOW, claim)
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        result = rehearse_recovery(db, checkpoints, expected_manifest_sha256=pin)
        assert result.pinned_through == 2 and result.observed_through == 3
        assert result.namespace_tips == audit(db)
        with pytest.raises(ValueError, match="manifest"):
            rehearse_recovery(db, [first], expected_manifest_sha256=pin)
        for bad in (
            replace(second, first=1),
            replace(second, last=1),
            replace(second, signature_status="signed"),
            replace(second, last=True),
        ):
            mixed = [first, bad]
            with pytest.raises(ValueError, match="interval"):
                rehearse_recovery(db, mixed, expected_manifest_sha256=manifest_digest(mixed))
        db.execute("BEGIN")
        with pytest.raises(ValueError, match="committed"):
            capture_dry_run(db)


def test_truncation_and_alternate_history() -> None:
    """Detect a missing suffix and a consistent but different database of equal length."""
    with (
        closing(sqlite3.connect(":memory:")) as original,
        closing(sqlite3.connect(":memory:")) as restored,
    ):
        for db in (original, restored):
            initialise(db)
        commit(original, REQ, NOW, claim)
        original.backup(restored)
        commit(original, replace(REQ, key="second", subject="ABC-2"), NOW, claim)
        checkpoint = capture_dry_run(original)
        pin = manifest_digest([checkpoint])
        assert audit(restored)
        with pytest.raises(ValueError, match="truncated"):
            rehearse_recovery(restored, [checkpoint], expected_manifest_sha256=pin)
        commit(restored, replace(REQ, key="other", subject="ABC-2", caller="seat-c"), NOW, claim)
        assert audit(restored)
        with pytest.raises(ValueError, match="root mismatch"):
            rehearse_recovery(restored, [checkpoint], expected_manifest_sha256=pin)


def test_cumulative_heads_exclude_tail_and_require_verified_intervals() -> None:
    """Check prefix proofs against actual committed events and an unpinned tail."""
    from ordinantia.crypto import generate_consistency_proof, verify_consistency_proof

    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        with leases.transaction(db):
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES (?,'ABC','ready',?)",
                ((f"ABC-{n}", "a" * 64) for n in range(3, 10)),
            )
        intervals: list[Checkpoint] = []
        for n in range(1, 10):
            commit(db, replace(REQ, subject=f"ABC-{n}", key=str(n)), NOW, claim)
            if n in (2, 5, 8):
                intervals.append(capture_dry_run(db, intervals[-1].last if intervals else 0))
        pin = manifest_digest(intervals)
        heads = rehearse_tree_heads(db, iter(intervals), expected_manifest_sha256=pin)
        leaves = [
            bytes.fromhex(row[0])
            for row in db.execute("SELECT event_sha256 FROM uwg_events ORDER BY uwgseq")
        ]
        assert len(leaves) == 9
        assert [(h.first, h.last) for h in heads] == [(1, 2), (1, 5), (1, 8)]
        for h in heads:
            assert h.root == compute_merkle_root(leaves[: h.last]).hex()
            assert h.signature_status == "unsigned_pre_k2_dry_run"
        for left, right in zip(heads[:-1], heads[1:], strict=True):
            verify_consistency_proof(
                bytes.fromhex(left.root),
                bytes.fromhex(right.root),
                generate_consistency_proof(leaves[: right.last], left.last),
            )
        with pytest.raises(ValueError, match="invalid dry-run interval"):
            rehearse_recovery(db, heads, expected_manifest_sha256=manifest_digest(heads))
        intervals[-1] = replace(intervals[-1], root=heads[-1].root)
        with pytest.raises(ValueError, match="checkpoint root mismatch"):
            rehearse_tree_heads(db, intervals, expected_manifest_sha256=manifest_digest(intervals))


def test_streaming_roots_match_reference() -> None:
    """Compare uneven and power-of-two interval roots to the existing crypto implementation."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        with leases.transaction(db):
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES (?,'ABC','ready',?)",
                ((f"ABC-{n}", "a" * 64) for n in range(3, 18)),
            )
        for n in range(1, 18):
            commit(db, replace(REQ, subject=f"ABC-{n}", key=str(n)), NOW, claim)
        hashes = [
            bytes.fromhex(row[0])
            for row in db.execute("SELECT event_sha256 FROM uwg_events ORDER BY uwgseq")
        ]
        for start in (0, 1, 2, 4, 9, 16):
            assert capture_dry_run(db, start).root == compute_merkle_root(hashes[start:]).hex()


def test_notification_replay_after_restart(tmp_path: Path) -> None:
    """Reconcile two acknowledgement streams without changing committed work."""
    path = tmp_path / "notify.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        initialise(db)
        commit(db, REQ, NOW, claim)
        checkpoint = capture_dry_run(db)
        pin = manifest_digest([checkpoint])
        commit(db, replace(REQ, caller="b", namespace="DEF", subject="DEF-1"), NOW, claim)
        commit(db, replace(REQ, key="third", subject="ABC-2"), NOW, claim)
        marks = [
            Watermark(*row)
            for row in db.execute("SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq")
        ]

    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:

        def plan(
            events: Watermark | None, board: Watermark | None, limit: int = 2
        ) -> NotificationPlan:
            return rehearse_notifications(
                db,
                [checkpoint],
                expected_manifest_sha256=pin,
                events_ack=events,
                board_ack=board,
                limit=limit,
            )

        first = plan(None, None)
        assert first.history.pinned_through == 1
        assert first.history.observed_through == 3
        assert first.events == tuple(marks[:2]) and first.board_refresh is None
        assert plan(None, None) == first
        last = plan(marks[1], None)
        assert last.events == (marks[2],) and last.board_refresh == marks[2]
        board_only = plan(marks[2], marks[0])
        assert board_only.events == () and board_only.board_refresh == marks[2]
        assert plan(None, marks[2], 3).events == tuple(marks)
        complete = plan(marks[2], marks[2])
        assert complete.events == () and complete.board_refresh is None
        assert db.total_changes == 0
        for mark in (
            Watermark(True, "x"),
            Watermark(0, "x"),
            Watermark(4, "x"),
            Watermark(3, marks[0].event_sha256),
        ):
            with pytest.raises(ValueError, match="watermark"):
                plan(mark, None)
            with pytest.raises(ValueError, match="watermark"):
                plan(None, mark)
        for limit in (True, 0, 101):
            with pytest.raises(ValueError, match="limit"):
                plan(None, None, limit)


def test_notification_batch_requires_valid_suffix() -> None:
    """Never return even a valid first page if a later interval fails verification."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        commit(db, REQ, NOW, claim)
        first = capture_dry_run(db)
        commit(db, replace(REQ, key="next", subject="ABC-2"), NOW, claim)
        second = replace(capture_dry_run(db, after=1), root="0" * 64)
        with pytest.raises(ValueError, match="root mismatch"):
            rehearse_notifications(
                db,
                [first, second],
                expected_manifest_sha256=manifest_digest([first, second]),
                events_ack=None,
                board_ack=None,
                limit=1,
            )


def test_durable_notification_progress(tmp_path: Path) -> None:
    """Resume at the first unacknowledged event after two independent reconnects."""
    path = tmp_path / "progress.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        commit(db, replace(REQ, key="second", subject="ABC-2"), NOW, claim)
        cp = capture_dry_run(db)
        pin = manifest_digest([cp])
        plan = delivery.pending(db, [cp], expected_manifest_sha256=pin, destination=DEST)
        first, second = plan.events
        assert plan.board_refresh == second
        with pytest.raises(ValueError, match="noncontiguous"):
            delivery.record_ack(
                db, "work.event_published", second, destination=DEST, authenticated=DEST
            )
        with pytest.raises(ValueError, match="board ahead"):
            delivery.record_ack(
                db, "work.board_summary", first, destination=DEST, authenticated=DEST
            )
        assert delivery.record_ack(
            db, "work.event_published", first, destination=DEST, authenticated=DEST
        )
        assert not delivery.record_ack(
            db, "work.event_published", first, destination=DEST, authenticated=DEST
        )
    with closing(sqlite3.connect(path)) as db, closing(sqlite3.connect(path)) as delayed:
        leases.configure(db)
        leases.configure(delayed)
        retry = delivery.pending(db, [cp], expected_manifest_sha256=pin, destination=DEST)
        assert retry.events == (second,)
        assert delivery.record_ack(
            db, "work.event_published", second, destination=DEST, authenticated=DEST
        )
        assert not delivery.record_ack(
            delayed, "work.event_published", first, destination=DEST, authenticated=DEST
        )
        with pytest.raises(ValueError, match="does not match"):
            delivery.record_ack(
                delayed,
                "work.event_published",
                replace(first, event_sha256="0" * 64),
                destination=DEST,
                authenticated=DEST,
            )
    with closing(sqlite3.connect(path)) as db:
        leases.configure(db)
        refresh = delivery.pending(db, [cp], expected_manifest_sha256=pin, destination=DEST)
        assert refresh.events == () and refresh.board_refresh == second
        assert delivery.record_ack(
            db, "work.board_summary", second, destination=DEST, authenticated=DEST
        )
        assert not delivery.record_ack(
            db, "work.board_summary", first, destination=DEST, authenticated=DEST
        )
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        done = delivery.pending(db, [cp], expected_manifest_sha256=pin, destination=DEST)
        assert done.events == () and done.board_refresh is None
        assert done.history == plan.history


def test_invalid_delivery_progress(request: pytest.FixtureRequest) -> None:
    """Reject unknown references and preserve evidence of damaged stored progress."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        cp = capture_dry_run(db)
        pin = manifest_digest([cp])
        (first,) = delivery.pending(db, [cp], expected_manifest_sha256=pin, destination=DEST).events
        for seq in (True, 0, 2**63, 2):
            with pytest.raises(ValueError, match="acknowledgement"):
                delivery.record_ack(
                    db,
                    "work.event_published",
                    Watermark(seq, first.event_sha256),
                    destination=DEST,
                    authenticated=DEST,
                )
        error: type[Exception] = ValueError
        message = "unknown delivery"
        if request.config.getoption("typeguard_packages", default=None) == "ordinantia":
            from typeguard import TypeCheckError

            error = TypeCheckError
            message = 'argument "topic"'
        with pytest.raises(error, match=message):
            delivery.record_ack(
                db, cast(delivery.Topic, "chat"), first, destination=DEST, authenticated=DEST
            )
        with leases.transaction(db):
            db.execute(
                "INSERT INTO uwg_delivery_v2 VALUES ('test-hub','seat-a','work.board_summary',1,?)",
                (first.event_sha256,),
            )
        with pytest.raises(ValueError, match="board ahead"):
            delivery.pending(db, [cp], expected_manifest_sha256=pin, destination=DEST)
        with leases.transaction(db):
            db.execute(
                "INSERT INTO uwg_delivery_v2 VALUES "
                "('test-hub','seat-a','work.event_published',1,?)",
                ("0" * 64,),
            )
        with pytest.raises(ValueError, match="does not match"):
            delivery.record_ack(
                db, "work.event_published", first, destination=DEST, authenticated=DEST
            )
        with pytest.raises(ValueError, match="digest mismatch"):
            delivery.pending(db, [cp], expected_manifest_sha256=pin, destination=DEST)


def test_destination_bound_restarts(tmp_path: Path) -> None:
    """Never inherit another hub's, receiver's or unattributed delivery state."""
    path = tmp_path / "destinations.sqlite"
    other = replace(DEST, receiver="seat-b")
    moved = replace(DEST, hub="other-hub")
    with closing(sqlite3.connect(path)) as db:
        initialise(db)
        commit(db, REQ, NOW, claim)
        cp = capture_dry_run(db)
        pin = manifest_digest([cp])
        db.execute(
            "CREATE TABLE uwg_delivery(topic TEXT PRIMARY KEY,uwgseq INTEGER,event_sha256 TEXT)"
        )
        with leases.transaction(db):
            db.execute(
                "INSERT INTO uwg_delivery SELECT 'work.event_published',"
                "uwgseq,event_sha256 FROM uwg_events"
            )
        db.executescript(delivery.SCHEMA)
        (first,) = delivery.pending(db, [cp], destination=DEST, expected_manifest_sha256=pin).events
        for peer in (other, moved):
            with pytest.raises(ValueError, match="destination mismatch"):
                delivery.record_ack(
                    db, "work.event_published", first, destination=DEST, authenticated=peer
                )
        assert db.execute("SELECT count(*) FROM uwg_delivery_v2").fetchone() == (0,)
        for topic in ("work.event_published", "work.board_summary"):
            assert delivery.record_ack(db, topic, first, destination=DEST, authenticated=DEST)
        with pytest.raises(ValueError, match="board ahead"):
            delivery.record_ack(
                db, "work.board_summary", first, destination=other, authenticated=other
            )
        assert delivery.record_ack(
            db, "work.event_published", first, destination=other, authenticated=other
        )
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        plans = [
            delivery.pending(db, [cp], destination=dest, expected_manifest_sha256=pin)
            for dest in (DEST, other, moved)
        ]
        assert [(p.events, p.board_refresh) for p in plans] == [
            ((), None),
            ((), first),
            ((first,), first),
        ]
        assert db.execute("SELECT event_sha256 FROM uwg_delivery").fetchone() == (
            first.event_sha256,
        )


@pytest.mark.parametrize("identity", ["", " seat-a", "seat-a\n", "seat-a\x00"])
def test_reject_ambiguous_delivery_identity(identity: str) -> None:
    """Refuse ambiguous identifiers before touching delivery positions."""
    with pytest.raises(ValueError, match="identity"):
        delivery.Destination(identity, "peer")
    with pytest.raises(ValueError, match="identity"):
        delivery.Destination("hub", identity)


def test_forwarded_ack_binding() -> None:
    """Reject cross-session, cross-topic and stale replies before persisting progress."""
    session = delivery.SessionIdentity(DEST, "test-key", "operator")
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        cp = capture_dry_run(db)
        pin = manifest_digest([cp])
        plan = delivery.pending(db, [cp], destination=DEST, expected_manifest_sha256=pin)
        (mark,) = plan.events
        topic: delivery.Topic = "work.event_published"
        payload: dict[str, object] = {"type": topic, "uwgseq": 1, "event_sha256": mark.event_sha256}
        attempt = delivery.prepare_attempt(session, topic, mark, payload)
        body = attempt.acknowledgement()
        assert body["payload_sha256"] == jcs_sha256(payload)
        for wrong in (
            replace(session, pinned_key_id="other"),
            replace(session, posture="tofu"),
            replace(session, destination=replace(DEST, receiver="other")),
        ):
            with pytest.raises(ValueError, match="identity"):
                delivery.record_forwarded_ack(db, attempt, verified_session=wrong, body=body)
        retry = delivery.prepare_attempt(session, topic, mark, payload)
        assert retry.attempt_id != attempt.attempt_id
        for bad in (
            dict(body, delivered=False),
            dict(body, delivered=1),
            dict(body, uwgseq=True),
            dict(body, uwgseq=1.0),
            dict(body, topic="work.board_summary"),
            dict(body, attempt_id=retry.attempt_id),
            dict(body, event_sha256="0" * 64),
            dict(body, sender="other"),
            dict(body, hub_id="other"),
            dict(body, identity="operator"),
            {k: v for k, v in body.items() if k != "payload_sha256"},
        ):
            with pytest.raises(ValueError, match="body"):
                delivery.record_forwarded_ack(db, attempt, verified_session=session, body=bad)
        assert db.execute("SELECT count(*) FROM uwg_delivery_v2").fetchone() == (0,)
        assert delivery.record_forwarded_ack(db, attempt, verified_session=session, body=body)
        assert not delivery.record_forwarded_ack(db, attempt, verified_session=session, body=body)
        board = delivery.prepare_attempt(
            session,
            "work.board_summary",
            mark,
            dict(payload, type="work.board_summary", counts={"ABC": 1}),
        )
        changed = board.acknowledgement()
        changed["payload_sha256"] = jcs_sha256(
            dict(payload, type="work.board_summary", counts={"ABC": 2})
        )
        with pytest.raises(ValueError, match="body"):
            delivery.record_forwarded_ack(db, board, verified_session=session, body=changed)
        assert delivery.record_forwarded_ack(
            db, board, verified_session=session, body=board.acknowledgement()
        )
        done = delivery.pending(db, [cp], destination=DEST, expected_manifest_sha256=pin)
        assert done.events == () and done.board_refresh is None


def test_reject_inconsistent_notification() -> None:
    """Refuse a mismatched notification before issuing its correlation token."""
    with pytest.raises(ValueError, match="identity"):
        delivery.SessionIdentity(DEST, " ", "operator")
    session = delivery.SessionIdentity(DEST, "test-key", "operator")
    mark = Watermark(1, "a" * 64)
    good = {"type": "work.event_published", "uwgseq": 1, "event_sha256": mark.event_sha256}
    changes: list[dict[str, object]] = [
        {"type": "chat"},
        {"uwgseq": True},
        {"event_sha256": "b" * 64},
    ]
    for change in changes:
        with pytest.raises(ValueError, match="notification"):
            delivery.prepare_attempt(session, "work.event_published", mark, {**good, **change})


def test_session_reconnect_and_supersession() -> None:
    """Reject old frames even when a returning receiver has the same identity."""
    identity = delivery.SessionIdentity(DEST, "key", "operator")
    with pytest.raises(ValueError, match="nonce"):
        delivery.DeliverySession(identity, " ")
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        cp = capture_dry_run(db)
        plan = delivery.pending(
            db, [cp], destination=DEST, expected_manifest_sha256=manifest_digest([cp])
        )
        (mark,) = plan.events
        topic: delivery.Topic = "work.event_published"
        payload: dict[str, object] = {"type": topic, "uwgseq": 1, "event_sha256": mark.event_sha256}
        session = delivery.DeliverySession(identity, "first")
        previous = session.begin(topic, mark, payload, timeout_ns=HANG_GUARD_NS)
        session.close()
        with pytest.raises(ValueError, match="closed"):
            session.begin(topic, mark, payload, timeout_ns=HANG_GUARD_NS)
        with pytest.raises(ValueError, match="inactive"):
            session.acknowledge(
                db,
                topic,
                verified_session=identity,
                verified_nonce="",
                body=previous.acknowledgement(),
            )
        session = delivery.DeliverySession(identity, "second")

        def accept(attempt: delivery.DeliveryAttempt, nonce: str = "second") -> bool:
            return session.acknowledge(
                db,
                topic,
                verified_session=identity,
                verified_nonce=nonce,
                body=attempt.acknowledgement(),
            )

        with pytest.raises(ValueError, match="timeout"):
            session.begin(topic, mark, payload, timeout_ns=True)
        with pytest.raises(ValueError, match="outstanding"):
            accept(previous)
        expired = session.begin(topic, mark, payload, timeout_ns=1)
        with pytest.raises(TimeoutError, match="expired"):
            accept(expired)
        with pytest.raises(ValueError, match="outstanding"):
            accept(expired)
        old = session.begin(topic, mark, payload, timeout_ns=HANG_GUARD_NS)
        current = session.begin(topic, mark, payload, timeout_ns=HANG_GUARD_NS)
        with pytest.raises(ValueError, match="inactive"):
            accept(current, "first")
        for stale in (old, previous):
            with pytest.raises(ValueError, match="body"):
                accept(stale)
        assert db.execute("SELECT COUNT(*) FROM uwg_delivery_v2").fetchone() == (0,)
        assert accept(current)
        with pytest.raises(ValueError, match="outstanding"):
            accept(current)
        assert not accept(session.begin(topic, mark, payload, timeout_ns=HANG_GUARD_NS))


def test_session_retry_after_rollback() -> None:
    """A failed board write must leave both attempts available for ordered retry."""
    identity = delivery.SessionIdentity(DEST, "key", "operator")
    session = delivery.DeliverySession(identity, "session")
    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        mark = Watermark(1, audit(db)["ABC"])

        def issue(topic: delivery.Topic) -> delivery.DeliveryAttempt:
            return session.begin(
                topic,
                mark,
                {"type": topic, "uwgseq": 1, "event_sha256": mark.event_sha256},
                timeout_ns=HANG_GUARD_NS,
            )

        def accept(attempt: delivery.DeliveryAttempt) -> bool:
            return session.acknowledge(
                db,
                attempt.topic,
                verified_session=identity,
                verified_nonce="session",
                body=attempt.acknowledgement(),
            )

        event = issue("work.event_published")
        board = issue("work.board_summary")
        with pytest.raises(ValueError, match="board ahead"):
            accept(board)
        assert accept(event)
        assert accept(board)


def test_receipt_expires_during_position_write(tmp_path: Path) -> None:
    """A slow SQLite write must not consume a delivery position after timeout."""
    from time import monotonic_ns, sleep

    identity = delivery.SessionIdentity(DEST, "key", "operator")
    session = delivery.DeliverySession(identity, "session")
    path = tmp_path / "delayed.sqlite"
    topic: delivery.Topic = "work.event_published"
    with closing(sqlite3.connect(path)) as db:
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        cp = capture_dry_run(db)
        mark = Watermark(1, audit(db)["ABC"])
        payload: dict[str, object] = {"type": topic, "uwgseq": 1, "event_sha256": mark.event_sha256}
        inserted: list[tuple[str, int, str]] = []
        window = HANG_GUARD_NS // 60

        def slow_receipt(name: str, sequence: int, digest: str) -> None:
            inserted.append((name, sequence, digest))
            while monotonic_ns() <= over:
                sleep(0.01)

        db.create_function("slow_receipt", 3, slow_receipt)
        db.execute(
            "CREATE TEMP TRIGGER delay_ack AFTER INSERT ON uwg_delivery_v2 "
            "BEGIN SELECT slow_receipt(NEW.topic, NEW.uwgseq, NEW.event_sha256); END"
        )

        def accept(conn: sqlite3.Connection, attempt: delivery.DeliveryAttempt) -> bool:
            return session.acknowledge(
                conn,
                topic,
                verified_session=identity,
                verified_nonce="session",
                body=attempt.acknowledgement(),
            )

        expired = session.begin(topic, mark, payload, timeout_ns=window)
        over = monotonic_ns() + window
        with pytest.raises(TimeoutError, match="expired"):
            accept(db, expired)
        # A timeout before the first write would otherwise look like a rollback.
        assert inserted == [(topic, mark.uwgseq, mark.event_sha256)]
        assert not db.in_transaction
        with pytest.raises(ValueError, match="outstanding"):
            accept(db, expired)

    with closing(sqlite3.connect(path)) as reopened:
        leases.configure(reopened)
        plan = delivery.pending(
            reopened, [cp], destination=DEST, expected_manifest_sha256=manifest_digest([cp])
        )
        assert plan.events == (mark,)
        assert accept(reopened, session.begin(topic, mark, payload, timeout_ns=HANG_GUARD_NS))


def test_committed_top_board() -> None:
    """Keep the ranked projection bounded and bound to the journal head."""
    from ordinantia.board import board_summary, rank_candidates
    from ordinantia.validator import explain_priority

    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        items: list[dict[str, object]] = [
            {
                "id": f"ABC-{n}",
                "severity": "P2",
                "claimable": True,
                "kind": "task",
                "estimate_hours": 2 if n == 2 else 1,
            }
            for n in range(1, 104)
        ]
        items.append(
            {
                "id": "DEF-1",
                "severity": "P0",
                "claimable": False,
                "edges": [{"kind": "depends_on", "target": "ABC-99"}],
            }
        )
        pins = {str(item["id"]): jcs_sha256(item) for item in items}
        with leases.transaction(db):
            db.executemany(
                "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                "VALUES (?,'ABC','ready',?)",
                [(f"ABC-{n}", "a" * 64) for n in range(3, 104)],
            )
            db.executemany(
                "UPDATE uwg_items SET definition_sha256=? WHERE item_id=?",
                [(digest, uid) for uid, digest in pins.items()],
            )
            leases.grant(
                db,
                leases.Lease(
                    "ABC-3", "exec", "worker", "vendor-a", "build", NOW + timedelta(minutes=5)
                ),
                NOW,
            )
        commit(db, REQ, NOW, claim)
        seq, digest = db.execute("SELECT uwgseq,event_sha256 FROM uwg_events").fetchone()
        mark = Watermark(seq, digest)
        admitted = frozenset(f"ABC-{n}" for n in range(1, 103))
        ranks = rank_candidates(items, mark, definition_pins=pins, admitted=admitted)
        assert rank_candidates(items[::-1], mark, definition_pins=pins, admitted=admitted) == ranks
        score = explain_priority("ABC-99", items)
        assert ranks["ABC-99"].wsjf_score == score["wsjf_score"]
        assert ranks["ABC-99"].inherited_band == "P0"
        assert "DEF-1" not in ranks
        summary = board_summary(db, "ABC", mark, ranks)
        assert summary["counts"] == {"total": 103, "ready": 102, "claimable": 100}
        records = cast(list[dict[str, object]], summary["records"])
        expected = ["ABC-99", *sorted(f"ABC-{n}" for n in range(4, 103) if n != 99)[:24]]
        assert [r["id"] for r in records] == expected
        assert set(records[0]) == {"id", "inherited_band", "wsjf_score"}
        assert board_summary(db, "ZZ", mark, ranks)["records"] == []
        assert len(json.dumps(summary).encode()) < 65536
        session = delivery.SessionIdentity(DEST, "key", "operator")
        assert delivery.prepare_attempt(session, "work.board_summary", mark, summary).mark == mark
        for bad in [
            replace(ranks["ABC-2"], mark=Watermark(2, digest)),
            replace(ranks["ABC-2"], definition_sha256="b" * 64),
            replace(ranks["ABC-2"], wsjf_score=float("nan")),
        ]:
            with pytest.raises(ValueError, match="candidate"):
                board_summary(db, "ABC", mark, {"ABC-2": bad})
        with pytest.raises(ValueError, match="namespace"):
            board_summary(db, "*", mark, ranks)
        with pytest.raises(ValueError, match="watermark"):
            board_summary(db, "ABC", Watermark(0, digest), ranks)
        with leases.transaction(db), pytest.raises(ValueError, match="committed"):
            board_summary(db, "ABC", mark, ranks)
        commit(db, replace(REQ, subject="ABC-2", key="second"), NOW, claim)
        with pytest.raises(ValueError, match="journal head"):
            board_summary(db, "ABC", mark, ranks)


def test_scheduler_snapshot_refusals() -> None:
    """An excluded consumer must not be able to change another item's score."""
    from ordinantia.board import rank_candidates

    mark = Watermark(1, "b" * 64)
    row: dict[str, object] = {"id": "ABC-1", "claimable": True}
    consumer: dict[str, object] = {"id": "DEF-1", "claimable": False, "severity": "P0"}
    pins = {"ABC-1": jcs_sha256(row), "DEF-1": jcs_sha256(consumer)}
    ids = frozenset({"ABC-1"})
    with pytest.raises(ValueError, match="snapshot"):
        rank_candidates([row], mark, definition_pins=pins, admitted=ids)
    with pytest.raises(ValueError, match="changed"):
        rank_candidates(
            [row, dict(consumer, severity="P4")], mark, definition_pins=pins, admitted=ids
        )
    with pytest.raises(ValueError, match="ineligible"):
        rank_candidates([row, consumer], mark, definition_pins=pins, admitted=frozenset({"DEF-1"}))
    for kind in ("blocks", "depends_on"):
        for targets in (("ZZ-1",), ("ABC-1", "ZZ-1")):
            consumer["edges"] = [{"kind": kind, "target": target} for target in targets]
            pins["DEF-1"] = jcs_sha256(consumer)
            with pytest.raises(ValueError, match="unresolved"):
                rank_candidates([row, consumer], mark, definition_pins=pins, admitted=ids)


def test_board_admission_lifetime() -> None:
    """Reject stale policy even when the next event concerns another namespace."""
    from time import monotonic_ns

    from ordinantia.board import BoardAdmission, project_admitted_board

    with closing(sqlite3.connect(":memory:")) as db:
        initialise(db)
        items: list[dict[str, object]] = [
            {
                "id": "ABC-2",
                "kind": "task",
                "claimable": True,
                "severity": "P1",
                "estimate_hours": 1,
            }
        ]
        pins = {"ABC-2": jcs_sha256(items[0])}
        with leases.transaction(db):
            db.execute(
                "UPDATE uwg_items SET definition_sha256=? WHERE item_id='ABC-2'", (pins["ABC-2"],)
            )
        commit(db, REQ, NOW, claim)
        mark = Watermark(*db.execute("SELECT uwgseq,event_sha256 FROM uwg_events").fetchone())
        decision = BoardAdmission(
            "ABC", mark, pins, frozenset({"ABC-2"}), monotonic_ns() + HANG_GUARD_NS
        )
        pins.clear()

        def project(*checks: BoardAdmission | None) -> dict[str, object]:
            return project_admitted_board(db, "ABC", items, current=iter(checks).__next__)

        assert project(decision, decision)["counts"] == {"total": 2, "ready": 1, "claimable": 1}
        with db:
            db.execute("UPDATE uwg_items SET unclean_attempt_count=2 WHERE item_id='ABC-2'")
        assert project(decision, decision)["records"] == []
        caps = {"ABC-2": 1}
        denied = replace(decision, attempt_caps=caps)
        caps["ABC-2"] = 2
        assert project(denied, denied)["records"] == []
        allowed = replace(decision, attempt_caps=caps)
        assert project(allowed, allowed)["counts"] == {"total": 2, "ready": 1, "claimable": 1}
        for cap in (True, -1):
            invalid = replace(decision, attempt_caps={"ABC-2": cap})
            with pytest.raises(ValueError, match="invalid attempt cap"):
                project(invalid, invalid)
        with pytest.raises(ValueError, match="invalid board admission"):
            replace(decision, admitted=frozenset({"DEF-1"}))
        with pytest.raises(ValueError, match="missing"):
            project(None)
        with pytest.raises(ValueError, match="missing"):
            project(replace(decision, namespace="DEF", admitted=frozenset()))
        with pytest.raises(ValueError, match="inactive"):
            project(replace(decision, expires_ns=monotonic_ns()))
        with pytest.raises(ValueError, match="withdrawn"):
            project(decision, None)
        with pytest.raises(ValueError, match="withdrawn"):
            project(decision, replace(decision))
        with leases.transaction(db), pytest.raises(ValueError, match="inactive"):
            project(decision)

        def policy() -> Iterator[BoardAdmission]:
            yield decision
            commit(db, replace(REQ, key="other", namespace="DEF", subject="DEF-1"), NOW, claim)
            yield decision

        with pytest.raises(ValueError, match="stale"):
            project_admitted_board(db, "ABC", items, current=policy().__next__)
        with pytest.raises(ValueError, match="stale"):
            project(decision)


def test_board_channel_receipts(tmp_path: Path) -> None:
    """Keep namespaces independent across rejection, acknowledgement and restart."""
    from time import monotonic_ns

    from ordinantia.board import BoardAdmission

    path = tmp_path / "journal.sqlite"
    identity = delivery.SessionIdentity(DEST, "operator-key", "operator")
    with closing(sqlite3.connect(path)) as db:
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        mark = Watermark(1, audit(db)["ABC"])
        cp = capture_dry_run(db)
        pin = manifest_digest([cp])
        grants = {
            ns: BoardAdmission(ns, mark, {}, frozenset(), monotonic_ns() + HANG_GUARD_NS)
            for ns in ("ABC", "DEF")
        }

        def lookup(peer: delivery.SessionIdentity, ns: str) -> BoardAdmission | None:
            assert peer == identity
            return grants.get(ns)

        def channel(ns: str) -> delivery.BoardChannel:
            return delivery.BoardChannel(identity, "session", ns, current=lookup)

        with pytest.raises(ValueError, match="invalid board channel"):
            channel("*")
        a, b = channel("ABC"), channel("DEF")
        sent: list[delivery.DeliveryAttempt] = []

        def enqueue(attempt: delivery.DeliveryAttempt, wire: bytes) -> bool:
            assert jcs_sha256(json.loads(wire)) == attempt.payload_sha256
            sent.append(attempt)
            return True

        def accept(
            ch: delivery.BoardChannel, attempt: delivery.DeliveryAttempt, nonce: str = "session"
        ) -> bool:
            return ch.acknowledge(
                db, verified_session=identity, verified_nonce=nonce, body=attempt.acknowledgement()
            )

        def refresh(ns: str) -> Watermark | None:
            return delivery.pending(
                db, [cp], destination=DEST, expected_manifest_sha256=pin, namespace=ns
            ).board_refresh

        with pytest.raises(ValueError, match="invalid board namespace"):
            refresh("*")
        original = grants["ABC"]
        decisions = iter((original, original, original, None))
        withdrawn = delivery.BoardChannel(
            identity, "session", "ABC", current=lambda *_: next(decisions)
        )
        with pytest.raises(ValueError, match="inactive"):
            withdrawn.dispatch(db, [], enqueue=enqueue)
        assert not sent
        a.dispatch(db, [], enqueue=enqueue)
        first = sent[-1]
        with pytest.raises(ValueError, match="board ahead"):
            accept(a, first)
        assert delivery.record_ack(
            db, "work.event_published", mark, destination=DEST, authenticated=DEST
        )
        assert delivery.record_ack(
            db, "work.board_summary", mark, destination=DEST, authenticated=DEST
        )
        assert refresh("ABC") == refresh("DEF") == mark
        with pytest.raises(RuntimeError, match="handoff"):
            a.dispatch(db, [], enqueue=lambda *_: False)
        with pytest.raises(ValueError, match="no matching"):
            accept(a, first)
        a.dispatch(db, [], enqueue=enqueue)
        second = sent[-1]
        grants["ABC"] = replace(grants["ABC"])
        with pytest.raises(ValueError, match="permission changed"):
            accept(a, second)
        assert not db.in_transaction and refresh("ABC") == mark
        grants["ABC"] = original
        with pytest.raises(ValueError, match="no matching"):
            accept(a, second)
        assert refresh("ABC") == mark
        a.dispatch(db, [], enqueue=enqueue)
        interrupted = sent[-1]

        def withdraw() -> None:
            del grants["ABC"]

        db.create_function("withdraw_board", 0, withdraw)
        db.execute(
            "CREATE TEMP TRIGGER withdraw_on_ack AFTER INSERT ON uwg_board_delivery "
            "BEGIN SELECT withdraw_board(); END"
        )
        try:
            with pytest.raises(ValueError, match="inactive"):
                accept(a, interrupted)
        finally:
            db.execute("DROP TRIGGER withdraw_on_ack")
            db.create_function("withdraw_board", 0, None)
        assert not db.in_transaction and refresh("ABC") == mark
        grants["ABC"] = original
        with pytest.raises(ValueError, match="no matching"):
            accept(a, interrupted)
        a.dispatch(db, [], enqueue=enqueue)
        third = sent[-1]
        b.dispatch(db, [], enqueue=enqueue)
        other = sent[-1]
        with pytest.raises(ValueError, match="body"):
            accept(a, other)
        with pytest.raises(ValueError, match="no matching"):
            accept(a, third, "old")
        assert accept(a, third)
        assert refresh("ABC") is None and refresh("DEF") == mark
        a.dispatch(db, [], enqueue=enqueue)
        assert not accept(a, sent[-1])
        saved = grants.pop("DEF")
        with pytest.raises(ValueError, match="inactive"):
            accept(b, other)
        grants["DEF"] = saved
        with pytest.raises(ValueError, match="no matching"):
            accept(b, other)
        assert refresh("ABC") is None and refresh("DEF") == mark
        b.close()
        with pytest.raises(ValueError, match="no matching"):
            accept(b, other)
        with pytest.raises(ValueError, match="inactive"):
            b.dispatch(db, [], enqueue=enqueue)
        assert len(sent) == 6
    with closing(sqlite3.connect(path)) as db:
        assert refresh("ABC") is None and refresh("DEF") == mark


def test_deferred_board_delivery(tmp_path: Path) -> None:
    """A slow reader cannot consume another reader's board or a withdrawn grant."""
    from time import monotonic_ns

    from ordinantia.board import BoardAdmission

    with closing(sqlite3.connect(tmp_path / "queue.sqlite")) as db:
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        mark = Watermark(1, audit(db)["ABC"])
        alice = delivery.SessionIdentity(DEST, "a", "operator")
        bob = replace(alice, destination=replace(DEST, receiver="bob"), pinned_key_id="b")
        grant = BoardAdmission("ABC", mark, {}, frozenset(), monotonic_ns() + HANG_GUARD_NS)
        grants = {alice: grant, bob: replace(grant)}

        def lookup(peer: delivery.SessionIdentity, ns: str) -> BoardAdmission | None:
            assert ns == "ABC"
            return grants.get(peer)

        a = delivery.BoardChannel(alice, "s1", "ABC", current=lookup)
        b = delivery.BoardChannel(bob, "s2", "ABC", current=lookup)
        sent: list[delivery.DeliveryAttempt] = []

        def write(attempt: delivery.DeliveryAttempt, wire: bytes) -> bool:
            assert jcs_sha256(json.loads(wire)) == attempt.payload_sha256
            sent.append(attempt)
            return True

        old = a.reserve()
        slow, fast = a.reserve(), b.reserve()
        for ticket in (old, fast, delivery.BoardTicket()):
            with pytest.raises(ValueError, match="ticket"):
                a.release(ticket, db, [], write=write)
        grants[alice] = replace(grant)
        with pytest.raises(ValueError, match="permission changed"):
            a.release(slow, db, [], write=write)
        grants[alice] = grant
        with pytest.raises(ValueError, match="ticket"):
            a.release(slow, db, [], write=write)
        assert not sent
        b.release(fast, db, [], write=write)
        with pytest.raises(ValueError, match="ticket"):
            b.release(fast, db, [], write=write)
        assert delivery.record_ack(
            db,
            "work.event_published",
            mark,
            destination=bob.destination,
            authenticated=bob.destination,
        )
        assert b.acknowledge(
            db, verified_session=bob, verified_nonce="s2", body=sent[0].acknowledgement()
        )
        grants[alice] = replace(grant, expires_ns=0)
        with pytest.raises(ValueError, match="expired"):
            a.reserve()
        grants[alice] = grant
        delayed = a.reserve()
        commit(db, replace(REQ, key="other", namespace="DEF", subject="DEF-1"), NOW, claim)
        with pytest.raises(ValueError, match="stale"):
            a.release(delayed, db, [], write=write)
        closed = b.reserve()
        b.close()
        with pytest.raises(ValueError, match="ticket"):
            b.release(closed, db, [], write=write)
        assert len(sent) == 1


def test_signed_withdrawal_between_board_destinations(tmp_path: Path) -> None:
    """A signed withdrawal stops a delayed handoff and retires an outstanding receipt."""
    from time import monotonic_ns

    from ordinantia.board import BoardAdmission
    from ordinantia.crypto import CryptoVerificationError, verify_delegation_chain
    from tests.test_admission import Pilot, Signer

    pilot = Pilot(tmp_path)
    first = Signer("committer_seat")
    alice = delivery.SessionIdentity(replace(DEST, receiver="TEST/alice"), first.stem, "operator")
    bob = delivery.SessionIdentity(replace(DEST, receiver=pilot.name), pilot.seat.stem, "operator")
    certificates = {
        alice: pilot.certificate(first, scope=alice.destination.receiver),
        bob: pilot.certificate(pilot.seat),
    }
    original = pilot.proof.revocations
    listing = original
    withdrawn = pilot.revocations(
        issued=-6,
        entries=(
            dict(
                revoked_stem=pilot.seat.stem,
                revoked_scope=pilot.name,
                reason="withdrawn",
                effective_at_utc=pilot.at(-6),
            ),
        ),
    )
    path = tmp_path / "delivery.sqlite"
    with closing(sqlite3.connect(path)) as db:
        initialise(db)
        db.executescript(delivery.SCHEMA)
        commit(db, REQ, NOW, claim)
        mark = Watermark(1, audit(db)["ABC"])
        cp = capture_dry_run(db)
        grants = {
            peer: BoardAdmission("ABC", mark, {}, frozenset(), monotonic_ns() + HANG_GUARD_NS)
            for peer in certificates
        }

        def current(peer: delivery.SessionIdentity, namespace: str) -> BoardAdmission:
            assert namespace == "ABC"
            try:
                verify_delegation_chain(
                    pilot.proof.root,
                    [certificates[peer]],
                    leaf_role="committer_seat",
                    target_scope=peer.destination.receiver,
                    anchored_time=pilot.decision.anchor,
                    revocation_lists=[(listing, ())],
                )
            except CryptoVerificationError as exc:
                raise PermissionError("board access denied") from exc
            return grants[peer]

        sent: list[delivery.DeliveryAttempt] = []

        def write(attempt: delivery.DeliveryAttempt, wire: bytes) -> bool:
            assert jcs_sha256(json.loads(wire)) == attempt.payload_sha256
            sent.append(attempt)
            return True

        for peer in grants:
            assert delivery.record_ack(
                db,
                "work.event_published",
                mark,
                destination=peer.destination,
                authenticated=peer.destination,
            )
        a = delivery.BoardChannel(alice, "a", "ABC", current=current)
        b = delivery.BoardChannel(bob, "b", "ABC", current=current)
        queued = b.reserve()
        a.dispatch(db, [], enqueue=write)
        assert a.acknowledge(
            db, verified_session=alice, verified_nonce="a", body=sent[0].acknowledgement()
        )
        listing = withdrawn
        with pytest.raises(PermissionError, match="denied") as denied:
            b.release(queued, db, [], write=write)
        assert "was revoked" in str(denied.value.__cause__)
        assert len(sent) == 1
        # Reproduce a stale host snapshot for a separate in-flight acknowledgement.
        listing = original
        b.dispatch(db, [], enqueue=write)
        reply = sent[-1].acknowledgement()
        listing = withdrawn
        with pytest.raises(PermissionError, match="denied"):
            b.acknowledge(db, verified_session=bob, verified_nonce="b", body=reply)
        listing = original
        with pytest.raises(ValueError, match="no matching"):
            b.acknowledge(db, verified_session=bob, verified_nonce="b", body=reply)

    with closing(sqlite3.connect(path)) as db:
        for peer, expected in ((alice, None), (bob, mark)):
            plan = delivery.pending(
                db,
                [cp],
                destination=peer.destination,
                expected_manifest_sha256=manifest_digest([cp]),
                namespace="ABC",
            )
            assert not plan.events and plan.board_refresh == expected


def test_guarded_storage_admission(tmp_path: Path) -> None:
    """Preserve release and retry while blocking new writes at either hard limit."""
    from ordinantia.storage import Capacity, StoragePolicy, guarded_commit, measure

    index = tmp_path / "index.sqlite"
    with closing(sqlite3.connect(index)) as idx:
        idx.execute("CREATE TABLE idx (id TEXT)")
    with closing(sqlite3.connect(tmp_path / "uwg.sqlite")) as db:
        initialise(db)
        actual = measure(db, index, critical_bytes=0)
        assert actual.index_bytes == index.stat().st_size
        assert actual.journal_bytes == (tmp_path / "uwg.sqlite").stat().st_size
        assert actual.free_bytes > 0
        for invalid in (tmp_path, tmp_path / "uwg.sqlite"):
            with pytest.raises(ValueError, match="distinct stores"):
                measure(db, invalid, critical_bytes=0)
        with (
            closing(sqlite3.connect(":memory:")) as memory,
            pytest.raises(ValueError, match="distinct stores"),
        ):
            measure(memory, index, critical_bytes=0)
        with pytest.raises(ValueError, match="measurement"):
            replace(actual, free_bytes=-1)

        notices: list[tuple[str, Capacity]] = []
        samples: list[Capacity] = []
        usage = Capacity(60, 40, 200, 0)

        def sample(conn: sqlite3.Connection) -> Capacity:
            assert conn is db and conn.in_transaction
            samples.append(usage)
            return usage

        policy = StoragePolicy(10, 10, sample, lambda code, info: notices.append((code, info)))
        with pytest.raises(ValueError, match="burst"):
            replace(policy, autonomy_seconds=True)

        def release(conn: sqlite3.Connection, req: Request) -> Outcome:
            leases.release(conn, req.subject, "exec", req.caller, 1, NOW)
            conn.execute("UPDATE uwg_items SET state='ready' WHERE item_id=?", (req.subject,))
            return Outcome(2, {"state": "ready"}, {"released": True})

        handlers = {
            "work.claim_exec": claim,
            "work.publish_changeset": claim,
            "work.yield": release,
            "work.preempt": release,
            "work.host_reaped": release,
        }

        def write(request: Request) -> journal.Receipt:
            return guarded_commit(db, request, NOW, handlers, policy=policy)

        with pytest.raises(PermissionError, match="DISK_PRESSURE_HARD_WATERMARK"):
            write(REQ)
        assert notices == [("UWG_STORAGE_PRESSURE_WARN", usage)]
        assert not db.in_transaction and audit(db) == {}
        assert db.execute("SELECT count(*) FROM uwg_idempotency").fetchone()[0] == 0
        usage = replace(usage, free_bytes=400)
        receipt = write(REQ)
        assert len(notices) == 2 and not receipt.replayed
        usage = replace(usage, free_bytes=0)
        assert write(REQ) == replace(receipt, replayed=True)
        with pytest.raises(ValueError, match="IDEMPOTENCY_CONFLICT"):
            write(replace(REQ, method="work.yield"))
        assert len(samples) == 2
        assert not write(replace(REQ, key="yield", method="work.yield")).replayed
        assert len(samples) == 2
        policy = replace(policy, peak_bytes_per_second=50)
        usage = replace(usage, free_bytes=500)
        second = replace(REQ, key="next", subject="ABC-2")
        with pytest.raises(PermissionError, match="HARD_WATERMARK"):
            write(replace(second, method="work.publish_changeset"))
        usage = replace(usage, free_bytes=1001, critical_bytes=1001)
        with pytest.raises(PermissionError, match="HARD_WATERMARK"):
            write(second)
        usage = replace(usage, critical_bytes=0)
        assert not write(second).replayed
        assert len(notices) == 4
        usage = replace(usage, free_bytes=1)
        assert not write(replace(second, key="preempt", method="work.preempt")).replayed
        assert len(samples) == 5
        assert len(list(journal.verified_digests(db))) == 4

        usage = replace(usage, free_bytes=1001)
        third = replace(REQ, key="third", subject="DEF-1", namespace="DEF")
        assert not write(third).replayed
        policy = replace(
            policy, sample=lambda conn: measure(conn, tmp_path / "missing", critical_bytes=0)
        )
        with pytest.raises(FileNotFoundError):
            write(replace(REQ, key="fail"))
        assert not db.in_transaction
        assert not write(replace(third, key="reap", method="work.host_reaped")).replayed
        assert len(list(journal.verified_digests(db))) == 6


def test_storage_wal_footprint(tmp_path: Path) -> None:
    """Account for both write-ahead logs before checkpointing."""
    from ordinantia.storage import measure

    paths = [tmp_path / name for name in ("uwg.sqlite", "index.sqlite")]
    with closing(sqlite3.connect(paths[0])) as db, closing(sqlite3.connect(paths[1])) as index:
        for conn in (db, index):
            assert conn.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            conn.execute("CREATE TABLE pages (data BLOB)")
            with conn:
                conn.execute("INSERT INTO pages VALUES (zeroblob(65536))")
        sample = measure(db, paths[1], critical_bytes=0)
        for path, size in zip(paths, (sample.journal_bytes, sample.index_bytes), strict=True):
            wal = Path(str(path) + "-wal")
            assert wal.stat().st_size > 0
            assert size == path.stat().st_size + wal.stat().st_size


def test_pressure_queue_after_transaction(tmp_path: Path) -> None:
    """A rolled-back claim still warns, and one failed consumer cannot starve the others."""
    from ordinantia.storage import (
        Capacity,
        PressureAlert,
        PressureQueue,
        StoragePolicy,
        guarded_commit,
    )

    with closing(sqlite3.connect(tmp_path / "pressure.sqlite")) as db:
        initialise(db)
        usage = Capacity(30, 20, 100, 0)
        calls: list[tuple[str, int]] = []
        accepted = False

        def consume(lane: str, alert: PressureAlert) -> bool:
            assert not db.in_transaction
            assert alert.code == "UWG_STORAGE_PRESSURE_WARN"
            calls.append((lane, alert.observation.free_bytes))
            if lane == "ops":
                with pytest.raises(RuntimeError, match="already running"):
                    queue.drain(db)
                return True
            if not accepted and lane == "compact":
                raise OSError("cold store busy")
            return accepted

        queue = PressureQueue(
            operations=lambda a: consume("ops", a),
            compact_cold=lambda a: consume("compact", a),
            audit_scratch=lambda a: consume("audit", a),
        )
        policy = StoragePolicy(5, 10, lambda conn: usage, queue.notify)
        for free in (100, 90, 80):
            usage = replace(usage, free_bytes=free)
            with pytest.raises(PermissionError, match="HARD_WATERMARK"):
                guarded_commit(db, REQ, NOW, {REQ.method: claim}, policy=policy)
        assert calls == [] and audit(db) == {}
        with leases.transaction(db), pytest.raises(ValueError, match="completed transaction"):
            queue.drain(db)
        assert queue.drain(db) == ("compact_cold", "audit_scratch")
        assert calls == [("ops", 80), ("compact", 80), ("audit", 80)]
        accepted = True
        assert queue.drain(db) == queue.drain(db) == ()
        assert calls[3:] == [("compact", 80), ("audit", 80)]
        usage = replace(usage, free_bytes=200)
        assert not guarded_commit(db, REQ, NOW, {REQ.method: claim}, policy=policy).replayed
        assert len(calls) == 5
        assert queue.drain(db) == ()
        assert calls[5:] == [("ops", 200), ("compact", 200), ("audit", 200)]
        accepted = False
        queue.notify("UWG_STORAGE_PRESSURE_WARN", usage)
        assert queue.drain(db) == ("compact_cold", "audit_scratch")
        queue.notify("UWG_STORAGE_PRESSURE_WARN", replace(usage, free_bytes=1))
        accepted = True
        assert queue.drain(db) == ()
        assert calls[-3:] == [("ops", 1), ("compact", 1), ("audit", 1)]


def test_pressure_queue_concurrent_warning(tmp_path: Path) -> None:
    """A second identical observation must survive acknowledgement of the first."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from ordinantia.storage import Capacity, PressureAlert, PressureQueue

    started, resume = Event(), Event()
    usage = Capacity(10, 10, 1, 0)

    def slow(alert: PressureAlert) -> bool:
        started.set()
        assert resume.wait(HANG_GUARD_SECONDS)
        return True

    queue = PressureQueue(
        operations=slow, compact_cold=lambda a: True, audit_scratch=lambda a: True
    )
    queue.notify("UWG_STORAGE_PRESSURE_WARN", usage)

    def run() -> tuple[str, ...]:
        with closing(sqlite3.connect(tmp_path / "worker.sqlite")) as db:
            return queue.drain(db)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(run)
        assert started.wait(HANG_GUARD_SECONDS)
        queue.notify("UWG_STORAGE_PRESSURE_WARN", usage)
        resume.set()
        assert future.result(timeout=HANG_GUARD_SECONDS) == (
            "operations",
            "compact_cold",
            "audit_scratch",
        )
    assert run() == ()


def test_monitor_restart_and_idle_recovery(tmp_path: Path) -> None:
    """Restore current pressure without a new request, then recover during idle time."""
    from ordinantia.storage import Capacity, PressureQueue, StorageMonitor, guarded_commit

    store = tmp_path / "journal.sqlite"
    usage = Capacity(60, 40, 200, 0)
    calls: list[str] = []
    failed = {"compact"}

    def accept(lane: str) -> bool:
        calls.append(lane)
        return lane not in failed

    def start(conn: sqlite3.Connection) -> StorageMonitor:
        return StorageMonitor(
            conn,
            peak_bytes_per_second=10,
            autonomy_seconds=10,
            sample=lambda db: usage,
            queue=PressureQueue(
                operations=lambda _: accept("ops"),
                compact_cold=lambda _: accept("compact"),
                audit_scratch=lambda _: accept("audit"),
            ),
        )

    with closing(sqlite3.connect(store)) as db:
        initialise(db)
        first = start(db)
        assert first.startup.level == "critical"
        assert first.startup.pending == ("compact_cold",)
        assert calls == ["ops", "compact", "audit"]
        assert audit(db) == {}
    calls.clear()
    with closing(sqlite3.connect(store)) as db:
        leases.configure(db)
        monitor = start(db)
        assert monitor.startup == first.startup
        assert calls == ["ops", "compact", "audit"]
        failed.clear()
        assert monitor.poll().pending == ()
        assert monitor.poll().level == "critical"
        assert calls[3:] == ["compact"]
        with leases.transaction(db), pytest.raises(ValueError, match="completed transaction"):
            monitor.poll()
        usage = replace(usage, free_bytes=400)
        assert monitor.poll().level == "warning"
        assert calls[4:] == ["ops", "compact", "audit"]
        usage = replace(usage, free_bytes=199)
        failed.update(("ops", "compact", "audit"))
        assert monitor.poll().pending == ("operations", "compact_cold", "audit_scratch")
        usage = replace(usage, free_bytes=401)
        assert monitor.poll().pending == ("operations",)
        failed.clear()
        assert monitor.poll().level == "normal"
        assert calls[10:] == ["ops", "ops"]
        usage = replace(usage, free_bytes=0)
        with pytest.raises(PermissionError, match="HARD_WATERMARK"):
            guarded_commit(db, REQ, NOW, {REQ.method: claim}, policy=monitor.policy)
        usage = replace(usage, free_bytes=401)
        assert monitor.poll().pending == ()
        assert calls[12:] == ["ops"]
        assert audit(db) == {}


def test_monitored_writer_lifecycle(tmp_path: Path) -> None:
    """A real event loop checks idle pressure, flushes refusals and stops on close."""
    import asyncio

    from ordinantia.storage import Capacity, PressureAlert, PressureQueue, StorageMonitor
    from ordinantia.writer import JournalWriter

    async def exercise(db: sqlite3.Connection) -> None:
        usage = Capacity(10, 10, 500, 0)
        sampled = asyncio.Event()
        samples: list[int] = []
        notices: list[int] = []
        broken = False

        def sample(conn: sqlite3.Connection) -> Capacity:
            assert conn is db
            samples.append(usage.free_bytes)
            if not conn.in_transaction:
                sampled.set()
            if broken:
                raise OSError("sample failed")
            return usage

        def notify(alert: PressureAlert) -> bool:
            notices.append(alert.observation.free_bytes)
            return True

        queue = PressureQueue(
            operations=notify,
            compact_cold=lambda _: True,
            audit_scratch=lambda _: True,
        )
        monitor = StorageMonitor(
            db, peak_bytes_per_second=1, autonomy_seconds=1, sample=sample, queue=queue
        )
        handlers = {REQ.method: claim}
        with pytest.raises(ValueError, match="interval"):
            JournalWriter(handlers, monitor, 0)
        writer = JournalWriter(handlers, monitor, 10)
        handlers.clear()
        with pytest.raises(RuntimeError, match="inactive"):
            writer.write(REQ, NOW)
        with writer.running():
            with pytest.raises(RuntimeError, match="already used"), writer.running():
                pytest.fail("nested writer")
            sampled.clear()
            usage = replace(usage, free_bytes=40)
            await asyncio.wait_for(sampled.wait(), timeout=HANG_GUARD_SECONDS)
            assert (writer.report.level, notices) == ("critical", [40])
            usage = replace(usage, free_bytes=500)
            receipt = writer.write(REQ, NOW)
            assert not receipt.replayed
            broken = True
            assert writer.write(REQ, NOW) == replace(receipt, replayed=True)
            await asyncio.sleep(0)
            error = writer.sample_error
            assert error == "OSError"
            other = replace(REQ, key="second", subject="ABC-2")
            with pytest.raises(OSError, match="sample failed"):
                writer.write(other, NOW)
            broken = False
            await asyncio.sleep(0)
            assert (writer.sample_error, writer.report.level) == (None, "normal")
            usage = replace(usage, free_bytes=0)
            with pytest.raises(PermissionError, match="HARD_WATERMARK"):
                writer.write(other, NOW)
            assert notices == [40]
        assert notices == [40, 0]
        with pytest.raises(RuntimeError, match="inactive"):
            writer.write(other, NOW)
        before = len(samples)
        await asyncio.sleep(0.03)
        assert len(samples) == before
        with JournalWriter({}, monitor, 1000).running():
            assert len(list(journal.verified_digests(db))) == 1

    with closing(sqlite3.connect(tmp_path / "monitored.sqlite")) as db:
        initialise(db)
        asyncio.run(exercise(db))


def test_signed_registration_before_receipt(tmp_path: Path) -> None:
    """A captured registration or cached claim must not authenticate a new connection."""
    import asyncio

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ordinantia.seats import SCHEMA, SeatBinding, SeatGate, registration_scope
    from ordinantia.storage import Capacity, PressureQueue, StorageMonitor
    from ordinantia.writer import JournalWriter

    key = Ed25519PrivateKey.generate()
    peer = delivery.SessionIdentity(delivery.Destination("loop", REQ.caller), "machine", "operator")
    first = SeatBinding(
        peer,
        "socket-one",
        "project",
        "vendor",
        "model",
        "host",
        "a" * 64,
        key.public_key().public_bytes_raw(),
    )
    with pytest.raises(ValueError, match="operator"):
        replace(first, peer=replace(peer, posture="tofu"))
    with pytest.raises(ValueError, match="commitment"):
        replace(first, transcript_commitment_sha256="bad")
    with pytest.raises(ValueError, match="metadata"):
        replace(first, connection_tag=" ")
    current: SeatBinding | None = first
    now = NOW

    def signed(binding: SeatBinding, hours: int = 4) -> Request:
        issued = now.isoformat().replace("+00:00", "Z")
        expires = (now + timedelta(hours=hours)).isoformat().replace("+00:00", "Z")
        req = replace(
            REQ,
            method="work.register_seat",
            subject=journal.seat_subject(REQ.namespace, REQ.caller),
            key=jcs_sha256([binding.connection_tag, issued]),
        )
        statement = binding.statement(issued, expires, registration_scope(req))
        signature = key.sign(canonicalise_jcs(statement).encode()).hex()
        return replace(
            req,
            params={"issued": issued, "expires": expires, "signature": signature},
        )

    original = signed(first)
    path = tmp_path / "seats.sqlite"

    def writer(db: sqlite3.Connection, binding: SeatBinding) -> JournalWriter:
        gate = SeatGate(binding, lambda: current, lambda: now)
        monitor = StorageMonitor(
            db,
            peak_bytes_per_second=1,
            autonomy_seconds=1,
            sample=lambda _: Capacity(1, 1, 100, 0),
            queue=PressureQueue(
                operations=lambda _: True, compact_cold=lambda _: True, audit_scratch=lambda _: True
            ),
        )
        return JournalWriter(
            {REQ.method: claim, original.method: gate.register}, monitor, 1000, admit=gate.admit
        )

    async def exercise() -> None:
        nonlocal current, now
        with closing(sqlite3.connect(path)) as db:
            leases.configure(db)
            db.executescript(leases.SCHEMA + journal.SCHEMA + SCHEMA)
            with pytest.raises(ValueError, match="transaction"):
                SeatGate(first, lambda: current, lambda: now).register(db, original)
            with writer(db, first).running() as active:
                with pytest.raises(PermissionError, match="UNREGISTERED"):
                    active.write(REQ, now)
                with pytest.raises(ValueError, match="fields"):
                    active.write(
                        replace(original, params={**original.params, "seat_id": "other"}), now
                    )
                with pytest.raises(PermissionError, match="EXPIRED"):
                    active.write(signed(first, 5), now)
                for signature in ("bad", "0" * 128):
                    with pytest.raises(PermissionError, match="signature"):
                        active.write(
                            replace(original, params={**original.params, "signature": signature}),
                            now,
                        )
                for spoof in (
                    replace(first, project="other"),
                    replace(first, peer=replace(peer, pinned_key_id="other")),
                ):
                    with pytest.raises(PermissionError, match="signature"):
                        active.write(signed(spoof), now)
                assert audit(db) == {}
                assert not active.write(original, now).replayed
                assert active.write(original, now).replayed
                assert db.execute("SELECT count(*) FROM uwg_items").fetchone() == (0,)
                assert audit(db).keys() == {"ABC"}
                db.execute(
                    "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                    "VALUES ('ABC-1','ABC','ready',?)",
                    ("a" * 64,),
                )
                db.commit()
                with pytest.raises(PermissionError, match="signature"):
                    active.write(replace(original, key="other"), now)
                for altered in (
                    replace(original, subject="ABC-2"),
                    replace(original, namespace="DEF"),
                ):
                    with pytest.raises(ValueError, match="subject mismatch"):
                        active.write(altered, now)
                assert not active.write(REQ, now).replayed
                current = None
                with pytest.raises(PermissionError, match="inactive"):
                    active.write(REQ, now)
        second = replace(first, connection_tag="socket-two")
        current = second
        with closing(sqlite3.connect(path)) as db, writer(db, second).running() as live:
            for req in (original, REQ):
                with pytest.raises(PermissionError, match="signature"):
                    live.write(req, now)
            with pytest.raises(PermissionError, match="inactive"):
                live.write(replace(REQ, caller="other"), now)
            with pytest.raises(PermissionError, match="stale"):
                live.write(signed(second), now)
            now += timedelta(seconds=1)
            fresh = signed(second)
            assert not live.write(fresh, now).replayed
            assert live.write(REQ, now).replayed
            now += timedelta(seconds=1)
            assert not live.write(signed(second), now).replayed
            with pytest.raises(PermissionError, match="stale"):
                live.write(fresh, now)
            now += timedelta(hours=4)
            with pytest.raises(PermissionError, match="EXPIRED"):
                live.write(REQ, now)
            assert len(list(journal.verified_digests(db))) == 4
            assert db.execute("SELECT generation FROM uwg_registered_seats").fetchone() == (3,)
            assert not db.in_transaction

    asyncio.run(exercise())


def test_registration_subject_replay(tmp_path: Path) -> None:
    """Only registration events may use a seat subject. Keep legacy history readable."""
    from ordinantia.schema_validation import valid_event

    with closing(sqlite3.connect(tmp_path / "replay.sqlite")) as db:
        initialise(db)
        commit(db, REQ, NOW, claim)
        event = json.loads(db.execute("SELECT payload_jcs FROM uwg_events").fetchone()[0])
        event["type"] = "li.anulum.uwg.work.register_seat"
        assert journal.check_envelope(event, 1, {}) == "ABC"
        event["subject"] = journal.seat_subject("ABC", "other")
        with pytest.raises(ValueError, match="stored registration subject"):
            journal.check_envelope(event, 1, {})
        event["subject"] = journal.seat_subject("ABC", REQ.caller)
        assert journal.check_envelope(event, 1, {}) == "ABC"
        assert not valid_event({**event, "type": "li.anulum.uwg.work.claim_exec"})
        assert not valid_event({**event, "subject": "seat:garbage"})


@pytest.mark.parametrize("first_review", ["ordinary", "interface", "blind"])
def test_shared_work_service(tmp_path: Path, first_review: str) -> None:
    """One writer checks the live caller, item and policy even on receipt replay."""
    import asyncio
    from functools import partial

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ordinantia.core_transport import OperatorLease
    from ordinantia.seats import SCHEMA, SeatBinding, registration_scope
    from ordinantia.service import BuildPermit, ExecutionService, ResourceBudget, WorkService
    from ordinantia.storage import Capacity, PressureQueue, StorageMonitor

    seats: dict[str, SeatBinding] = {}
    allowed = True

    signing_keys: dict[str, Ed25519PrivateKey] = {}

    def join(name: str, vendor: str = "vendor", second: int = 0) -> dict[str, object]:
        key = Ed25519PrivateKey.generate()
        signing_keys[name] = key
        peer = delivery.SessionIdentity(delivery.Destination("loop", name), name, "operator")
        binding = SeatBinding(
            peer,
            "tag-" + name + vendor,
            "project",
            vendor,
            "model",
            "host",
            "a" * 64,
            key.public_key().public_bytes_raw(),
        )
        seats[name] = binding
        req = replace(
            REQ, caller=name, subject=journal.seat_subject("ABC", name), key=f"reg{second}"
        )
        start, end = f"2026-12-15T00:00:0{second}Z", "2026-12-15T01:00:00Z"
        statement = binding.statement(start, end, registration_scope(req))
        signature = key.sign(canonicalise_jcs(statement).encode()).hex()
        return {
            "type": "service.forward",
            "prefix": "work",
            "method": "register_seat",
            "identity": {"bound_name": name, "key_source": "bundle", "pinned_key_id": name},
            "connection_tag": binding.connection_tag,
            "body": {
                "key": req.key,
                "params": {"issued": start, "expires": end, "signature": signature},
            },
        }

    async def exercise(db: sqlite3.Connection) -> None:
        nonlocal allowed
        monitor = StorageMonitor(
            db,
            peak_bytes_per_second=1,
            autonomy_seconds=1,
            sample=lambda _: Capacity(1, 1, 100, 0),
            queue=PressureQueue(
                operations=lambda _: True, compact_cold=lambda _: True, audit_scratch=lambda _: True
            ),
        )
        ref = "ABC-1/ob-01"
        graph: dict[str, dict[str, object]] = {
            "ABC-1": {
                "id": "ABC-1",
                "obligations": [ref],
                "acceptance": [
                    {
                        "gate_id": "tests",
                        "kind": "command",
                        "required_verification": "verified_exact",
                    }
                ],
                "edges": [
                    {"kind": "depends_on", "target": "EXT-1"},
                    {"kind": "needs_artifact", "target": "EXT-2"},
                    {"kind": "constrains_only", "target": "XYZ-1"},
                ],
            },
            "EXT-1": {"id": "EXT-1"},
            "EXT-2": {"id": "EXT-2"},
            "EXT-3": {"id": "EXT-3", "edges": [{"kind": "blocks", "target": "ABC-1"}]},
            "ABC-3": {"id": "ABC-3", "parent": "ABC-1"},
            "DEF-1": {"id": "DEF-1", "fulfils": [ref]},
            "XYZ-1": {"id": "XYZ-1", "obligations": ["XYZ-1/ob-01"]},
        }
        pin = jcs_sha256(graph["ABC-1"])
        with db:
            db.execute("UPDATE uwg_items SET definition_sha256=? WHERE namespace='ABC'", (pin,))
            db.execute(
                "UPDATE uwg_items SET definition_sha256=? WHERE item_id='DEF-1'",
                (jcs_sha256(graph["DEF-1"]),),
            )
        budget = ResourceBudget(10, 2, 12, 4, 8)
        permit = BuildPermit(
            "worker-a", "ABC-1", pin, "standard", 0, NOW + timedelta(minutes=10), (budget,)
        )
        decision: BuildPermit | None = None

        def policy(
            conn: sqlite3.Connection, binding: SeatBinding, item_id: str
        ) -> BuildPermit | None:
            assert conn is db and conn.in_transaction
            assert binding is seats[binding.peer.destination.receiver]
            return decision

        with pytest.raises(ValueError, match="measurement"):
            replace(budget, reserved=-1).fits()
        assert not replace(budget, observed_free=9).fits()
        assert not replace(budget, reserved=5).fits()
        assert not replace(budget, requested=0).fits()
        restricted = replace(permit, lane="security_non_openai", non_openai_verified=True)
        pinned = replace(REQ, params={"definition_sha256": pin})
        restricted.check(pinned, "gemini")
        for vendor in (" OpenAI ", "codex"):
            with pytest.raises(PermissionError, match="lane"):
                restricted.check(pinned, vendor)

        def session() -> WorkService:
            return WorkService(
                "loop",
                "ABC",
                monitor,
                1000,
                current=seats.get,
                authorize=lambda binding, req: True,
                clock=lambda: NOW,
                claim_exec=claim,
            )

        custom = session()
        with pytest.raises(ValueError, match="unsupported"):
            custom.dispatch({"type": "service.forward", "prefix": "work", "method": "start"})
        instant = NOW + timedelta(seconds=5)
        host = ExecutionService(
            "loop",
            "ABC",
            monitor,
            1000,
            current=seats.get,
            authorize=lambda binding, req: allowed and db.in_transaction,
            clock=lambda: instant,
            build_policy=policy,
        )
        a, b = join("worker-a"), join("worker-b")
        item = {"key": "first", "subject": "ABC-1", "params": {"definition_sha256": pin}}
        call = dict(a, method="claim_exec", body=item)
        ack: dict[str, object] = {"type": "service.registered", "prefix": "work"}
        forward = dict(a, token_id="a" * 48)
        sent: list[dict[str, object]] = []

        async def stream(*frames: dict[str, object]) -> AsyncIterator[dict[str, object]]:
            for message in frames:
                yield message

        async def send(message: dict[str, object]) -> None:
            sent.append(message)

        for messages in (
            (),
            (forward,),
            (dict(ack, prefix="other"),),
            (ack, dict(forward, type="chat")),
            (ack, dict(forward, prefix="other")),
            (ack, a),
            (ack, dict(forward, token_id="a" * 47)),
        ):
            with pytest.raises(PermissionError):
                await session().serve(stream(*messages), send)
        service_registration = {"type": "service.register", "prefix": "work"}
        assert sent == [service_registration] * 7

        async def disconnect(message: dict[str, object]) -> None:
            if message["type"] == "service.reply":
                assert cast(dict[str, object], message["body"])["status"] == "fresh"
                raise ConnectionError

        with pytest.raises(ConnectionError):
            await custom.serve(stream(ack, forward), disconnect)
        with pytest.raises(RuntimeError, match="inactive"):
            custom.dispatch(a)
        ready = asyncio.Event()
        closed = 0

        async def close() -> None:
            nonlocal closed
            assert not ready.is_set()
            closed += 1

        async def connection(*messages: str | bytes, hub: str = "loop") -> None:
            pending = iter(messages)

            async def receive() -> str | bytes:
                value = next(pending, None)
                if value is None:
                    assert ready.is_set()
                    raise EOFError
                return value

            await session().serve_connection(
                authenticated_hub=hub, receive=receive, send_signed=send, close=close, ready=ready
            )

        sent.clear()
        with pytest.raises(PermissionError):
            await connection(hub="foreign")
        ready.set()
        with pytest.raises(PermissionError):
            await connection()
        assert not sent
        for raw in (b"{}", "{}", '{"type":"chat","type":"service.registered"}'):
            with pytest.raises(ValueError):
                await connection(raw)
        with pytest.raises(PermissionError):
            await connection(json.dumps(dict(ack, sender="worker-a")))
        with pytest.raises(PermissionError):
            await connection(json.dumps(ack), json.dumps(dict(forward, sender="worker-a")))
        assert sent == [service_registration] * 5
        sent.clear()
        with pytest.raises(EOFError):
            await connection(
                json.dumps(ack),
                json.dumps({"type": "chat", "payload": forward}),
                json.dumps(forward),
            )
        assert closed == 8 and not ready.is_set()
        assert sent[0] == service_registration and len(sent) == 2
        assert cast(dict[str, object], sent[1]["body"])["status"] == "replay"
        sent.clear()
        await session().serve(
            stream(
                ack,
                dict(forward, identity=None),
                dict(forward, method="unknown"),
                dict(forward, token_id="b" * 48),
            ),
            send,
        )
        assert sent[:3] == [
            service_registration,
            {"type": "service.reply", "token_id": "a" * 48, "body": {"status": "denied"}},
            {"type": "service.reply", "token_id": "a" * 48, "body": {"status": "invalid"}},
        ]
        with host.running():
            for frame in (
                dict(a, prefix="other"),
                dict(a, type="chat"),
                dict(a, method="preempt"),
                dict(a, body=None),
                dict(a, body=item),
                dict(a, body={"key": 1, "params": {"definition_sha256": pin}}),
                dict(call, body=dict(item, subject=None)),
                dict(call, body=dict(item, params=[])),
                dict(call, body=dict(item, caller="worker-b")),
            ):
                with pytest.raises(ValueError):
                    host.dispatch(frame)
            for frame in (
                dict(a, identity=None),
                dict(a, identity={}),
                dict(a, connection_tag="stale"),
                dict(a, identity=b["identity"]),
                dict(a, identity={"bound_name": "worker-a", "key_source": "pin"}),
                dict(a, identity={"bound_name": "worker-a", "key_source": "bundle"}),
                call,
            ):
                with pytest.raises(PermissionError):
                    host.dispatch(frame)
            original = seats["worker-a"]
            seats["worker-a"] = seats["worker-b"]
            with pytest.raises(PermissionError):
                host.dispatch(a)
            seats["worker-a"] = replace(
                original,
                peer=replace(original.peer, destination=delivery.Destination("other", "worker-a")),
            )
            with pytest.raises(PermissionError):
                host.dispatch(a)
            seats["worker-a"] = original
            replay = host.dispatch(a)
            assert replay.replayed
            assert sent[3:] == [
                {
                    "type": "service.reply",
                    "token_id": "b" * 48,
                    "body": {"status": "replay", "result": json.loads(replay.response_jcs)},
                }
            ]
            assert not host.dispatch(b).replayed
            with pytest.raises(PermissionError, match="completion authority"):
                host.dispatch(
                    dict(a, method="complete", body=dict(item, params={"receipt_sha256": pin}))
                )
            with pytest.raises(PermissionError, match="capability"):
                host.dispatch(call)
            for refused in (
                replace(permit, seat="other"),
                replace(permit, item="ABC-2"),
                replace(permit, definition_sha256="unverified"),
                replace(permit, max_unclean_attempts=-1),
                replace(permit, budgets=()),
                replace(permit, budgets=(budget, replace(budget, reserved=6))),
                replace(permit, lane="security_non_openai"),
                replace(permit, lane="unknown"),
                replace(permit, expires=NOW),
            ):
                decision = refused
                with pytest.raises((PermissionError, ValueError)):
                    host.dispatch(call)
            decision = permit
            with pytest.raises(ValueError, match="digest"):
                host.dispatch(dict(call, body=dict(item, params={"vendor": "other"})))
            with db:
                db.execute("UPDATE uwg_items SET unclean_attempt_count=1 WHERE item_id='ABC-1'")
            with pytest.raises(PermissionError, match="not claimable"):
                host.dispatch(call)
            with db:
                db.execute("UPDATE uwg_items SET unclean_attempt_count=0 WHERE item_id='ABC-1'")
            assert db.execute("SELECT count(*) FROM uwg_leases").fetchone() == (0,)
            assert db.execute(
                "SELECT state,current_epoch FROM uwg_items WHERE item_id='ABC-1'"
            ).fetchone() == ("ready", 0)

            @contextmanager
            def at_receipt(change: Callable[[], None]) -> Iterator[None]:
                before = tuple(db.iterdump())
                db.create_function("interrupt_write", 0, change)
                db.execute(
                    "CREATE TEMP TRIGGER withdraw AFTER INSERT ON uwg_idempotency "
                    "BEGIN SELECT interrupt_write(); END"
                )
                try:
                    yield
                finally:
                    db.execute("DROP TRIGGER withdraw")
                    db.create_function("interrupt_write", 0, None)
                assert not db.in_transaction and tuple(db.iterdump()) == before

            operator = OperatorLease()
            bound = session()
            bound.bind_operator(operator.require_current)
            with pytest.raises(PermissionError, match="already bound"):
                bound.bind_operator(OperatorLease().require_current)
            with bound.running():
                with at_receipt(operator.revoke), pytest.raises(PermissionError, match="withdrawn"):
                    bound.dispatch(call)
                with pytest.raises(PermissionError, match="withdrawn"):
                    bound.dispatch(a)

            def withdraw_authority(action: str) -> None:
                nonlocal allowed, instant
                if action == "deny":
                    allowed = False
                elif action == "replace":
                    seats["worker-a"] = replace(original)
                elif action == "expire":
                    instant = NOW + timedelta(hours=1)
                else:
                    instant = permit.expires

            for action, reason in (
                ("deny", "permission denied"),
                ("replace", "inactive seat"),
                ("expire", "EXPIRED_SEAT"),
                ("deadline", "LEASE_OUTSIDE_VALIDITY"),
            ):
                with (
                    at_receipt(partial(withdraw_authority, action)),
                    pytest.raises(PermissionError, match=reason),
                ):
                    host.dispatch(call)
                allowed = True
                instant = NOW + timedelta(seconds=5)
                seats["worker-a"] = original
            grant = host.dispatch(call)
            assert not grant.replayed and json.loads(grant.response_jcs)["epoch"] == 1
            decision = replace(permit, seat="worker-b", item="ABC-2")
            assert not host.dispatch(
                dict(b, method="claim_exec", body=dict(item, subject="ABC-2"))
            ).replayed
            with pytest.raises(PermissionError, match="namespace"):
                host.dispatch(dict(call, body=dict(item, key="other", subject="DEF-1")))
            start = dict(a, method="start", body=dict(item, key="start", params={"epoch": 1}))
            for bad in (True, "1"):
                with pytest.raises(ValueError, match="fencing"):
                    host.dispatch(dict(start, body=dict(item, key="start", params={"epoch": bad})))
            with pytest.raises(PermissionError, match="STALE"):
                host.dispatch(dict(start, body=dict(item, key="start", params={"epoch": 2})))
            with pytest.raises(PermissionError, match="HOLDER"):
                host.dispatch(dict(b, method="start", body=start["body"]))
            assert not host.dispatch(start).replayed
            assert host.dispatch(start).replayed
            with pytest.raises(PermissionError, match="awaiting"):
                host.dispatch(dict(start, body=dict(item, key="start2", params={"epoch": 1})))
            assert db.execute("SELECT state FROM uwg_items WHERE item_id='ABC-1'").fetchone() == (
                "in_progress",
            )
            allowed = False
            with pytest.raises(PermissionError, match="permission"):
                host.dispatch(call)
            allowed = True
            assert host.dispatch(call).replayed
            swapped = join("worker-b", "other", 1)
            assert not host.dispatch(swapped).replayed
            with pytest.raises(PermissionError, match="awaiting"):
                host.dispatch(
                    dict(
                        swapped,
                        method="start",
                        body=dict(item, subject="ABC-2", key="other-start", params={"epoch": 1}),
                    )
                )
            with pytest.raises(PermissionError, match="authority unavailable"):
                host.dispatch(
                    dict(
                        a,
                        method="yield",
                        body=dict(
                            item, key="yield", params={"epoch": 1, "checkpoint_sha256": "b" * 64}
                        ),
                    )
                )
            del seats["worker-a"]
            with pytest.raises(PermissionError):
                host.dispatch(call)
        with pytest.raises(RuntimeError, match="inactive"):
            host.dispatch(swapped)
        assert len(list(journal.verified_digests(db))) == 6
        assert db.execute("SELECT item_id,seat_id FROM uwg_leases ORDER BY item_id").fetchall() == [
            ("ABC-1", "worker-a"),
            ("ABC-2", "worker-b"),
        ]
        assert not db.in_transaction

        from ordinantia.maintenance import CheckpointProof, Cleanup

        record: dict[str, object] = dict(
            schema_version="checkpoint.v1",
            item_id="ABC-1",
            seat="worker-a",
            lease_ref="ABC-1@e1.a1",
            ended_by="quota_yield",
            tree_sha1="3" * 40,
            recorded_at_utc="2026-12-15T00:00:06Z",
            scratch_reaped_bytes_remaining=0,
            resume_notes="private resume text",
        )
        proof = CheckpointProof(record, 0)
        current = join("worker-a", second=2)

        def yielding(data: dict[str, object]) -> dict[str, object]:
            return dict(current, method="yield", body=dict(item, key="yield", params=data))

        params: dict[str, object] = {"epoch": 1, "checkpoint_sha256": jcs_sha256(record)}
        from ordinantia.service import Preemption

        priority: Preemption | None = None

        def scheduler(conn: sqlite3.Connection, active: str, epoch: int) -> Preemption | None:
            assert conn.in_transaction and active == "ABC-1" and epoch == 5
            return priority

        candidate = hashlib.sha256(b"candidate bundle").hexdigest()
        transcript = hashlib.sha256(b"native transcript").hexdigest()
        retained = False

        def evidence(binding: SeatBinding, subject: str, epoch: int, digest: str, log: str) -> bool:
            assert db.in_transaction and binding == seats["worker-b"]
            return retained and (subject, epoch, digest, log) == ("ABC-1", 7, candidate, transcript)

        from ordinantia import verification
        from ordinantia.service import ReviewPermit

        authorisation: verification.ReviewEvidence | None = None
        attested: str | None = None
        from ordinantia import completion, landing, receipts

        closure: completion.Permit | None = None
        decisions: list[completion.Permit | None] = []

        def completion_policy(*_: object) -> completion.Permit | None:
            return decisions.pop(0) if decisions else closure

        local: receipts.LocalEvidence | None = None
        authority: landing.Permit | None = None
        approval: ReviewPermit | None = None
        clock = NOW + timedelta(seconds=7)
        resumed = ExecutionService(
            "loop",
            "ABC",
            monitor,
            1000,
            current=seats.get,
            authorize=lambda *_: True,
            clock=lambda: clock,
            build_policy=policy,
            review_policy=lambda *_: approval,
            verification_evidence=lambda *_: authorisation,
            landing_policy=lambda *_: authority,
            local_landing=lambda *_: local,
            completion_policy=completion_policy,
            blind_attestation=lambda binding, subject, epoch, digest: digest == attested,
            checkpoint=lambda *_: proof,
            preemption=scheduler,
            evidence=evidence,
        )
        with resumed.running():
            assert not resumed.dispatch(current).replayed
            for malformed in (
                {},
                dict(params, epoch=True),
                dict(params, checkpoint_sha256=1),
                dict(params, checkpoint_sha256="short"),
            ):
                with pytest.raises(ValueError, match="checkpoint"):
                    resumed.dispatch(yielding(malformed))
            with pytest.raises(PermissionError, match="STALE"):
                resumed.dispatch(yielding(dict(params, epoch=2)))
            with pytest.raises(PermissionError, match="HOLDER"):
                resumed.dispatch(dict(swapped, method="yield", body=yielding(params)["body"]))
            for rejected in (
                replace(proof, remaining_bytes=1),
                CheckpointProof(dict(record, seat="worker-b"), 0),
                CheckpointProof(dict(record, lease_ref="ABC-1@e2.a1"), 0),
                CheckpointProof(dict(record, recorded_at_utc="2026-12-15T00:00:04Z"), 0),
                CheckpointProof(dict(record, ended_by="preempted"), 0),
                CheckpointProof(dict(record, scratch_reaped_bytes_remaining=4), 0),
            ):
                proof = rejected
                with pytest.raises(PermissionError, match="checkpoint"):
                    resumed.dispatch(
                        yielding(dict(params, checkpoint_sha256=jcs_sha256(proof.record)))
                    )
            proof = CheckpointProof(record, 0)
            with db:
                db.execute("UPDATE uwg_items SET state='submitted' WHERE item_id='ABC-1'")
            with pytest.raises(PermissionError, match="cannot yield"):
                resumed.dispatch(yielding(params))
            with db:
                db.execute("UPDATE uwg_items SET state='in_progress' WHERE item_id='ABC-1'")
            result = resumed.dispatch(yielding(params))
            assert not result.replayed and json.loads(result.response_jcs)["epoch"] == 2
            assert db.execute(
                "SELECT state,unclean_attempt_count FROM uwg_items WHERE item_id='ABC-1'"
            ).fetchone() == ("ready", 0)
            assert db.execute("SELECT vendor,record_jcs FROM uwg_checkpoints").fetchone() == (
                "vendor",
                canonicalise_jcs(record),
            )
            decision = replace(permit, seat="worker-b")
            next_grant = resumed.dispatch(
                dict(swapped, method="claim_exec", body=dict(item, key="resume"))
            )
            response = json.loads(next_grant.response_jcs)
            assert response["epoch"] == 3 and response["resume_checkpoint_sha256"] == jcs_sha256(
                record
            )
            assert resumed.dispatch(yielding(params)).replayed
            assert db.execute(
                "SELECT seat_id FROM uwg_leases WHERE item_id='ABC-1'"
            ).fetchone() == ("worker-b",)
            job = Cleanup("ABC", "ABC-1", 3, "worker-b")
            saved = CheckpointProof(
                dict(
                    record,
                    seat="worker-b",
                    lease_ref="ABC-1@e3.a1",
                    recorded_at_utc="2026-12-15T00:00:07Z",
                    ended_by="host_reaped",
                ),
                0,
            )
            with pytest.raises(ValueError, match="unsupported"):
                resumed.dispatch(dict(swapped, method="host_reaped"))
            with pytest.raises(ValueError, match="foreign"):
                resumed.host_reaped(replace(job, namespace="XYZ"), "other", saved)
            with pytest.raises(PermissionError, match="checkpoint"):
                resumed.host_reaped(job, "other", replace(saved, remaining_bytes=1))
            with pytest.raises(PermissionError, match="checkpoint"):
                resumed.host_reaped(job, "wrong", saved)
            with pytest.raises(PermissionError, match="HOLDER"):
                resumed.host_reaped(
                    replace(job, holder="worker-a"),
                    "other",
                    CheckpointProof(dict(saved.record, seat="worker-a"), 0),
                )
            assert not resumed.host_reaped(job, "other", saved).replayed
            assert resumed.host_reaped(job, "other", saved).replayed
            assert db.execute(
                "SELECT state,current_epoch,unclean_attempt_count FROM uwg_items "
                "WHERE item_id='ABC-1'"
            ).fetchone() == ("ready", 4, 0)
            with db:
                db.execute(
                    "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                    "VALUES ('ABC-3','ABC','ready',?)",
                    ("b" * 64,),
                )
            resumed.dispatch(dict(swapped, method="claim_exec", body=dict(item, key="third")))
            proof = CheckpointProof(
                dict(saved.record, lease_ref="ABC-1@e5.a1", ended_by="preempted"), 0
            )

            def interrupt(contender: str) -> dict[str, object]:
                args = dict(
                    epoch=5, checkpoint_sha256=jcs_sha256(proof.record), contender=contender
                )
                return dict(
                    swapped, method="preempt", body=dict(item, key="interrupt", params=args)
                )

            urgent = Preemption("ABC-3", "P0", "P2", NOW + timedelta(seconds=8))
            with pytest.raises(PermissionError, match="authority"):
                resumed.dispatch(interrupt("ABC-3"))
            priority = urgent
            with pytest.raises(PermissionError, match="denied"):
                resumed.dispatch(interrupt("ABC-3"))
            resumed.dispatch(
                dict(swapped, method="start", body=dict(item, key="go", params={"epoch": 5}))
            )
            for priority in (
                replace(urgent, contender_band="P1"),
                replace(urgent, active_band="P0"),
                replace(urgent, active_band="unknown"),
                replace(urgent, protected_from=NOW + timedelta(seconds=7)),
                replace(urgent, protected_from=NOW.replace(tzinfo=None)),
                replace(urgent, contender="DEF-1"),
                replace(urgent, contender="ABC-2"),
            ):
                with pytest.raises(PermissionError, match="denied"):
                    resumed.dispatch(interrupt(priority.contender))
            priority = urgent
            with pytest.raises(PermissionError, match="denied"):
                resumed.dispatch(interrupt("DEF-1"))
            with pytest.raises(PermissionError, match="HOLDER"):
                resumed.dispatch(
                    dict(
                        interrupt("ABC-3"),
                        identity=current["identity"],
                        connection_tag=current["connection_tag"],
                    )
                )
            preempt = interrupt("ABC-3")
            with db:
                db.execute("UPDATE uwg_items SET unclean_attempt_count=2 WHERE item_id='ABC-3'")
            for cap in (0, 1, True, -1):
                priority = replace(urgent, max_unclean_attempts=cap)
                with pytest.raises(PermissionError, match="denied"):
                    resumed.dispatch(preempt)
            priority = replace(urgent, max_unclean_attempts=2)
            assert not resumed.dispatch(preempt).replayed
            priority = None
            assert resumed.dispatch(preempt).replayed
            assert db.execute(
                "SELECT state,current_epoch,unclean_attempt_count FROM uwg_items "
                "WHERE item_id='ABC-1'"
            ).fetchone() == ("ready", 6, 0)
            from ordinantia import submission

            resumed.dispatch(dict(swapped, method="claim_exec", body=dict(item, key="fourth")))
            registration = db.execute(
                "SELECT registration_sha256 FROM uwg_registered_seats WHERE seat_id='worker-b'"
            ).fetchone()[0]
            payload: dict[str, object] = dict(
                epoch=7,
                definition_sha256=pin,
                candidate_bundle_sha256=candidate,
                transcript_sha256=transcript,
            )
            request = Request("worker-b", "submit-7", "ABC", "ABC-1", "work.submit", payload)
            message = canonicalise_jcs(submission.statement(request, registration))
            payload["signature"] = signing_keys["worker-b"].sign(message.encode()).hex()

            def submitting(data: dict[str, object]) -> dict[str, object]:
                return dict(swapped, method="submit", body=dict(item, key=request.key, params=data))

            for invalid_submission in (
                dict(payload, epoch=True),
                dict(payload, signature="bad"),
                dict(payload, candidate_bundle_sha256="bad"),
                dict(payload, extra=True),
            ):
                with pytest.raises(ValueError, match="submission"):
                    resumed.dispatch(submitting(invalid_submission))
            with pytest.raises(PermissionError, match="STALE"):
                resumed.dispatch(submitting(dict(payload, epoch=5)))
            with pytest.raises(PermissionError, match="HOLDER"):
                resumed.dispatch(
                    dict(
                        submitting(payload),
                        identity=current["identity"],
                        connection_tag=current["connection_tag"],
                    )
                )
            for field in ("candidate_bundle_sha256", "transcript_sha256"):
                with pytest.raises(PermissionError, match="signature"):
                    resumed.dispatch(submitting({**payload, field: "d" * 64}))
            with db:
                db.execute(
                    "UPDATE uwg_items SET definition_sha256=? WHERE item_id='ABC-1'", ("c" * 64,)
                )
            with pytest.raises(PermissionError, match="definition"):
                resumed.dispatch(submitting(dict(payload, definition_sha256="c" * 64)))
            with db:
                db.execute("UPDATE uwg_items SET definition_sha256=? WHERE item_id='ABC-1'", (pin,))
            with pytest.raises(PermissionError, match="unverified"):
                resumed.dispatch(submitting(payload))
            retained = True
            result = resumed.dispatch(submitting(payload))
            assert not result.replayed and json.loads(result.response_jcs)["epoch"] == 8
            assert resumed.dispatch(submitting(payload)).replayed
            assert db.execute(
                "SELECT state,current_epoch FROM uwg_items WHERE item_id='ABC-1'"
            ).fetchone() == ("submitted", 8)
            assert db.execute(
                "SELECT candidate_bundle_sha256,statement_jcs FROM uwg_submissions"
            ).fetchall() == [(candidate, message)]
            assert not db.execute(
                "SELECT 1 FROM uwg_events WHERE payload_jcs LIKE ?", ("%" + transcript + "%",)
            ).fetchone()
            assert len(list(journal.verified_digests(db))) == 15

            reviewer = join("reviewer", "independent")
            resumed.dispatch(reviewer)
            review_args = dict(definition_sha256=pin, candidate_bundle_sha256=candidate)

            def review(
                frame: dict[str, object], key: str = "review", **params: str
            ) -> dict[str, object]:
                return dict(
                    frame,
                    method="claim_review",
                    body=dict(item, key=key, params={**review_args, **params}),
                )

            approved = ReviewPermit(
                "reviewer",
                "ABC-1",
                pin,
                candidate,
                "standard",
                clock + timedelta(seconds=1),
                (budget,),
            )
            with pytest.raises(PermissionError, match="capability"):
                resumed.dispatch(review(reviewer))
            for invalid_approval in (
                replace(approved, item="ABC-2"),
                replace(approved, budgets=()),
                replace(approved, lane="security_non_openai"),
            ):
                approval = invalid_approval
                with pytest.raises(PermissionError):
                    resumed.dispatch(review(reviewer))
            approval = approved
            with pytest.raises(ValueError, match="digests"):
                resumed.dispatch(review(reviewer, vendor="spoofed"))
            approval = replace(approved, candidate_bundle_sha256="c" * 64)
            with pytest.raises(PermissionError, match="not reviewable"):
                resumed.dispatch(review(reviewer, candidate_bundle_sha256="c" * 64))
            for name, actor in (
                ("worker-a", "new-provider"),
                ("peer", " VENDOR "),
                ("last", "other"),
            ):
                conflict = join(name, actor, 3)
                resumed.dispatch(conflict)
                approval = replace(approved, seat=name)
                with pytest.raises(PermissionError, match="independent"):
                    resumed.dispatch(review(conflict))
            approval = approved
            with db:
                db.execute("DELETE FROM uwg_build_history WHERE item_id='ABC-1' AND grant_epoch=1")
            with pytest.raises(PermissionError, match="incomplete"):
                resumed.dispatch(review(reviewer))
            with db:
                db.execute(
                    "INSERT INTO uwg_build_history VALUES ('ABC-1',1,'worker-a','vendor',?)",
                    (pin,),
                )

            def expire_review() -> None:
                nonlocal clock
                clock = approved.expires

            previous_clock = clock
            with (
                at_receipt(expire_review),
                pytest.raises(PermissionError, match="LEASE_OUTSIDE_VALIDITY"),
            ):
                resumed.dispatch(review(reviewer))
            clock = previous_clock
            interface_first = first_review == "interface"
            if first_review == "blind":
                approval = replace(approved, blind_review=True)
            claimed = resumed.dispatch(review(reviewer))
            assert json.loads(claimed.response_jcs)["epoch"] == 9
            assert resumed.dispatch(review(reviewer)).replayed
            with pytest.raises(PermissionError, match="not reviewable"):
                resumed.dispatch(review(reviewer, "duplicate"))
            from ordinantia.blind import commitment

            def blinded(method: str, **fields: object) -> dict[str, object]:
                return dict(reviewer, method=method, body=dict(item, key=method, params=fields))

            from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

            from ordinantia.crypto import build_key_bundle, sign_hybrid_dsse

            ed, pq = Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate()
            bundle = build_key_bundle("reviewer", 1, ed.public_key(), pq.public_key())
            report: dict[str, object] = dict(
                definition_sha256=pin,
                candidate_bundle_sha256=candidate,
                disposition="verified_exact",
                qualification=None,
                transcripts=[
                    dict(
                        provider="independent",
                        model_id="model",
                        session_id="private-review",
                        transcript_sha256="c" * 64,
                    )
                ],
            )
            result_digest, nonce = jcs_sha256(report), "e" * 64

            def verification_frame(grant: int, sha: str) -> dict[str, object]:
                return blinded("verify", epoch=grant, review_record_sha256=sha)

            if first_review != "blind":
                for invalid_report in (
                    dict(report, transcripts=[]),
                    dict(report, transcripts=[{}]),
                    dict(report, candidate_bundle_sha256="c" * 64),
                    dict(report, disposition="verified_qualified", qualification=" "),
                    dict(report, disposition="changes_requested"),
                    dict(report, qualification="unexpected"),
                ):
                    authorisation = verification.ReviewEvidence(
                        invalid_report, {}, bundle, str(invalid_report["disposition"])
                    )
                    with pytest.raises(PermissionError, match="evidence|disposition"):
                        resumed.dispatch(verification_frame(9, jcs_sha256(invalid_report)))
            authorisation = None
            digest = commitment(
                "ABC", "ABC-1", "reviewer", 11, pin, candidate, result_digest, nonce
            )
            if first_review != "blind":
                with pytest.raises(PermissionError, match="inactive blind"):
                    resumed.dispatch(blinded("blind_commit", epoch=9, blind_commit_sha256=digest))
            # One verification replaces expiry and cleanup in the interface path.
            fewer_events = int(interface_first)
            if interface_first:
                registration = db.execute(
                    "SELECT registration_sha256 FROM uwg_registered_seats WHERE seat_id='reviewer'"
                ).fetchone()[0]
                # A qualified decision cannot consume a review that needs exact proof.
                weak = dict(
                    report, disposition="verified_qualified", qualification="partial checks"
                )
                weak_params: dict[str, object] = dict(
                    epoch=9, review_record_sha256=jcs_sha256(weak)
                )
                weak_request = Request(
                    "reviewer", "weak", "ABC", "ABC-1", "work.verify", weak_params
                )
                weak_signed = sign_hybrid_dsse(
                    verification.DOMAIN,
                    verification.statement(weak_request, registration),
                    bundle,
                    ed,
                    pq,
                )
                authorisation = verification.ReviewEvidence(
                    weak, weak_signed, bundle, "verified_qualified", definition=graph["ABC-1"]
                )
                weak_frame = dict(
                    reviewer, method="verify", body=dict(item, key="weak", params=weak_params)
                )
                weak_evidence = authorisation
                for bad_definition in (
                    None,
                    graph["EXT-1"],
                    dict(graph["ABC-1"], definition_sha256="0" * 64),
                ):
                    authorisation = replace(weak_evidence, definition=bad_definition)
                    with pytest.raises(PermissionError, match="acceptance definition"):
                        resumed.dispatch(weak_frame)
                authorisation = weak_evidence
                with pytest.raises(PermissionError, match="insufficient acceptance review"):
                    resumed.dispatch(weak_frame)
                assert not db.execute(
                    "SELECT 1 FROM uwg_verifications WHERE item_id='ABC-1' AND grant_epoch=9"
                ).fetchone()
                preliminary = dict(report, disposition="verified_interface")
                interface_digest = jcs_sha256(preliminary)
                interface_params: dict[str, object] = dict(
                    epoch=9, review_record_sha256=interface_digest
                )
                request = Request(
                    "reviewer", "interface", "ABC", "ABC-1", "work.verify", interface_params
                )
                signed = sign_hybrid_dsse(
                    verification.DOMAIN,
                    verification.statement(request, registration),
                    bundle,
                    ed,
                    pq,
                )
                authorisation = verification.ReviewEvidence(
                    preliminary, signed, bundle, "verified_interface"
                )
                first = dict(
                    reviewer,
                    method="verify",
                    body=dict(item, key="interface", params=interface_params),
                )
                result = resumed.dispatch(first)
                assert json.loads(result.response_jcs)["epoch"] == 10
                assert resumed.dispatch(first).replayed
                authorisation = None
                approval = replace(approved, blind_review=True)
                with pytest.raises(PermissionError, match="not reviewable"):
                    resumed.dispatch(review(reviewer, "next"))
                for wrong in ((9, interface_digest), (10, "f" * 64)):
                    approval = replace(approved, blind_review=True, after_interface=wrong)
                    with pytest.raises(PermissionError, match="not reviewable"):
                        resumed.dispatch(review(reviewer, "next"))
                approval = replace(
                    approved, blind_review=True, after_interface=(10, interface_digest)
                )
            else:
                clock += timedelta(seconds=1)
                assert resumed.expire_due() == 1
                assert db.execute(
                    "SELECT state,current_epoch,unclean_attempt_count FROM uwg_items "
                    "WHERE item_id='ABC-1'"
                ).fetchone() == ("submitted", 10, 0)
                approval = replace(
                    approved, expires=clock + timedelta(seconds=60), blind_review=True
                )
                with pytest.raises(PermissionError, match="not reviewable"):
                    resumed.dispatch(review(reviewer, "next"))
                assert resumed.cleanup_queue() == [Cleanup("ABC", "ABC-1", 9, "reviewer")]
                resumed.confirm_cleanup(resumed.cleanup_queue()[0], remaining_bytes=0)
                if first_review == "blind":
                    retry = approval
                    approval = replace(retry, blind_review=False)
                    with pytest.raises(PermissionError, match="not reviewable"):
                        resumed.dispatch(review(reviewer, "downgrade"))
                    approval = retry
            assert not resumed.dispatch(review(reviewer, "next")).replayed
            assert db.execute(
                "SELECT lease_kind,seat_id,capability,fencing_epoch FROM uwg_leases "
                "WHERE item_id='ABC-1'"
            ).fetchone() == ("review", "reviewer", "review", 11)
            assert len(list(journal.verified_digests(db))) == 23 - fewer_events
            seal = blinded("blind_commit", epoch=11, blind_commit_sha256=digest)
            opening = blinded("blind_reveal", epoch=11, result_sha256=result_digest, nonce=nonce)
            with pytest.raises(ValueError, match="blind review fields"):
                resumed.dispatch(blinded("blind_commit", epoch=11, blind_commit_sha256="x"))
            with pytest.raises(PermissionError, match="mismatch"):
                resumed.dispatch(opening)
            with pytest.raises(PermissionError, match="attestation"):
                resumed.dispatch(seal)
            attested = digest
            assert not resumed.dispatch(seal).replayed
            assert resumed.dispatch(seal).replayed
            with pytest.raises(PermissionError, match="already committed"):
                resumed.dispatch(
                    dict(
                        seal,
                        body=dict(
                            item, key="again", params=dict(epoch=11, blind_commit_sha256=digest)
                        ),
                    )
                )
            with pytest.raises(PermissionError, match="must follow"):
                resumed.dispatch(opening)
            clock += timedelta(microseconds=1)
            with pytest.raises(PermissionError, match="mismatch"):
                resumed.dispatch(
                    blinded("blind_reveal", epoch=11, result_sha256=result_digest, nonce="1" * 64)
                )
            attested = None
            with pytest.raises(PermissionError, match="attestation"):
                resumed.dispatch(opening)
            attested = digest
            assert not resumed.dispatch(opening).replayed
            assert resumed.dispatch(opening).replayed
            assert db.execute(
                "SELECT state,opening_nonce,result_sha256 FROM uwg_items JOIN uwg_review_grants "
                "USING(item_id) WHERE grant_epoch=11"
            ).fetchone() == ("revealed", nonce, result_digest)
            assert not db.execute(
                "SELECT 1 FROM uwg_events WHERE payload_jcs LIKE ?", ("%" + nonce + "%",)
            ).fetchone()
            assert len(list(journal.verified_digests(db))) == 25 - fewer_events
            verify_frame = verification_frame(11, result_digest)
            with pytest.raises(ValueError, match="verification fields"):
                resumed.dispatch(verification_frame(11, "bad"))
            with pytest.raises(PermissionError, match="opening"):
                resumed.dispatch(verification_frame(11, "f" * 64))
            with pytest.raises(PermissionError, match="missing"):
                resumed.dispatch(verify_frame)
            registration = db.execute(
                "SELECT registration_sha256 FROM uwg_registered_seats WHERE seat_id='reviewer'"
            ).fetchone()[0]
            review_req = Request(
                "reviewer",
                "verify",
                "ABC",
                "ABC-1",
                "work.verify",
                dict(epoch=11, review_record_sha256=result_digest),
            )

            def signed_decision(reg: str) -> verification.ReviewEvidence:
                envelope = sign_hybrid_dsse(
                    verification.DOMAIN, verification.statement(review_req, reg), bundle, ed, pq
                )
                return verification.ReviewEvidence(report, envelope, bundle, "verified_exact")

            authorisation = signed_decision("b" * 64)
            with pytest.raises(PermissionError, match="scope"):
                resumed.dispatch(verify_frame)
            authorisation = signed_decision(registration)
            with pytest.raises(PermissionError, match="follow reveal"):
                resumed.dispatch(verify_frame)
            clock += timedelta(microseconds=1)
            verified = resumed.dispatch(verify_frame)
            assert json.loads(verified.response_jcs)["epoch"] == 12
            assert resumed.dispatch(verify_frame).replayed
            assert db.execute(
                "SELECT state,disposition FROM uwg_items JOIN uwg_verifications USING(item_id) "
                "ORDER BY grant_epoch"
            ).fetchall() == ([("verified", "verified_interface")] if interface_first else []) + [
                ("verified", "verified_exact")
            ]
            approval = replace(
                approved,
                expires=clock + timedelta(seconds=60),
                blind_review=True,
                after_interface=(12, result_digest),
            )
            with pytest.raises(PermissionError, match="not reviewable"):
                resumed.dispatch(review(reviewer, "after-final"))
            assert not db.execute(
                "SELECT 1 FROM uwg_events WHERE payload_jcs LIKE '%private-review%'"
            ).fetchone()
            assert len(list(journal.verified_digests(db))) == 26 - fewer_events
            lander = join("lander", "operator")
            resumed.dispatch(lander)
            import subprocess

            from ordinantia.history import HistoryPin

            env = {
                "HOME": str(tmp_path),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Test",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
            }
            ssh_key = tmp_path / "disposable"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key)],
                check=True,
                env=env,
            )
            allowed_signers = tmp_path / "allowed"
            allowed_signers.write_text(
                "test@example.invalid " + ssh_key.with_suffix(".pub").read_text()
            )

            def git(path: Path, *args: str) -> str:
                return subprocess.check_output(
                    [
                        "git",
                        "-c",
                        "gpg.format=ssh",
                        "-c",
                        f"user.signingkey={ssh_key}",
                        "-c",
                        f"gpg.ssh.allowedSignersFile={allowed_signers}",
                        *args,
                    ],
                    cwd=path,
                    env=env,
                    text=True,
                ).strip()

            sources: dict[str, landing.Inspection] = {}

            def repository(name: str) -> landing.Target:
                path = tmp_path / name
                path.mkdir()
                git(path, "init", "-q")
                git(path, "commit", "-qm", "base", "--allow-empty")
                base = git(path, "rev-parse", "HEAD")
                (path / "code").write_text(name)
                git(path, "add", "code")
                git(path, "commit", "-S", "-qm", "approved", "-m", "Seat: lander")
                sources[name] = landing.Inspection(
                    HistoryPin(path, git(path, "rev-parse", "HEAD"), base)
                )
                return landing.Target(name, base, git(path, "rev-parse", "HEAD^{tree}"))

            target = repository("repo")
            other_target = repository("second")
            designated = landing.Permit(
                "lander",
                "ABC-1",
                pin,
                candidate,
                result_digest,
                "verified_exact",
                (target, other_target),
                clock + timedelta(seconds=1),
            )

            def reserve(key: str, **extra: str) -> dict[str, object]:
                args = {**review_args, "review_record_sha256": result_digest, **extra}
                return dict(lander, method="claim_land", body=dict(item, key=key, params=args))

            first_land = reserve("first-land")
            with pytest.raises(PermissionError, match="designated"):
                resumed.dispatch(first_land)
            authority = designated
            with pytest.raises(PermissionError, match="designated"):
                resumed.dispatch(dict(reviewer, method="claim_land", body=first_land["body"]))
            with pytest.raises(ValueError, match="digests"):
                resumed.dispatch(reserve("first-land", receipt="forged"))
            for invalid_targets in (
                (),
                (target, replace(target, repository="REPO")),
                (target, replace(other_target, tree="0" * 40)),
            ):
                authority = replace(designated, targets=invalid_targets)
                with pytest.raises(ValueError, match="landing"):
                    resumed.dispatch(first_land)
            authority = replace(designated, required_disposition="verified_interface")
            with pytest.raises(PermissionError, match="final review"):
                resumed.dispatch(first_land)
            authority = replace(designated, required_disposition="verified_qualified")
            with pytest.raises(PermissionError, match="unavailable"):
                resumed.dispatch(first_land)
            authority = designated
            reserved = resumed.dispatch(first_land)
            assert json.loads(reserved.response_jcs)["epoch"] == 13
            assert resumed.dispatch(first_land).replayed
            with pytest.raises(PermissionError, match="unavailable"):
                resumed.dispatch(reserve("next-land"))
            clock += timedelta(seconds=1)
            assert resumed.expire_due() == 1
            assert db.execute(
                "SELECT state,current_epoch,unclean_attempt_count FROM uwg_items "
                "WHERE item_id='ABC-1'"
            ).fetchone() == ("verified", 14, 0)
            authority = replace(designated, expires=clock + timedelta(seconds=60))
            with pytest.raises(PermissionError, match="unavailable"):
                resumed.dispatch(reserve("next-land"))
            resumed.confirm_cleanup(Cleanup("ABC", "ABC-1", 13, "lander"), remaining_bytes=0)
            authority = replace(authority, targets=(target,))
            with pytest.raises(PermissionError, match="unavailable"):
                resumed.dispatch(reserve("next-land"))
            authority = replace(authority, targets=(other_target, target))
            assigned = resumed.dispatch(reserve("next-land"))
            assert json.loads(assigned.response_jcs)["epoch"] == 15
            assert db.execute(
                "SELECT capability,seat_id FROM uwg_leases WHERE item_id='ABC-1'"
            ).fetchone() == ("land", "lander")
            assert len(list(journal.verified_digests(db))) == 31 - fewer_events

            land = dict(lander, method="land", body=dict(item, key="land", params={"epoch": 15}))
            with pytest.raises(ValueError, match="only a landing"):
                resumed.dispatch(
                    dict(land, body=dict(item, key="land", params={"epoch": 15, "receipt": {}}))
                )
            with pytest.raises(PermissionError, match="unavailable"):
                resumed.dispatch(land)
            authorised = authority
            authority = None
            with pytest.raises(PermissionError, match="designated"):
                resumed.dispatch(land)
            svc_ed, svc_pq = Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate()
            svc_key = build_key_bundle("uwg_service", 1, svc_ed.public_key(), svc_pq.public_key())

            def sign_receipt(raw: bytes) -> dict[str, object]:
                return sign_hybrid_dsse(receipts.DOMAIN, raw, svc_key, svc_ed, svc_pq)

            def signature(name: str, pin: HistoryPin) -> bool:
                git(pin.repository, "verify-commit", pin.measured)
                return True

            pointer: dict[str, object] = dict(
                provider="vendor",
                model_id="model",
                session_id="test-native",
                transcript_sha256=transcript,
            )
            facts = receipts.LocalEvidence(
                "local_code",
                sources,
                signature,
                {
                    i: receipts.Execution("host", (pointer,), {"wall_seconds": 1})
                    for i in (1, 3, 5, 7)
                },
                (pointer,),
                ("tests",),
                0,
                svc_key,
                sign_receipt,
                definition=graph["ABC-1"],
            )
            local = facts
            authority = replace(authorised, targets=(target,))
            with pytest.raises(PermissionError, match="stale landing"):
                resumed.dispatch(land)
            authority = replace(authorised, required_disposition="verified_interface")
            with pytest.raises(PermissionError, match="invalid final"):
                resumed.dispatch(land)
            authority = authorised
            for rejected_landing, reason in (
                (replace(facts, action="release"), "unavailable"),
                (replace(facts, remaining_bytes=1), "unavailable"),
                (replace(facts, executions={}), "measurements"),
                (replace(facts, sign=lambda _: sign_receipt(b"{}")), "scope"),
            ):
                local = rejected_landing
                with pytest.raises(PermissionError, match=reason):
                    resumed.dispatch(land)
            local = replace(facts, lander_transcripts=())
            with pytest.raises(ValueError, match="invalid synthesized"):
                resumed.dispatch(land)

            def withdraw(raw: bytes) -> dict[str, object]:
                nonlocal authority
                authority = None
                return sign_receipt(raw)

            local = replace(facts, sign=withdraw)
            with pytest.raises(PermissionError, match="authority changed"):
                resumed.dispatch(land)
            assert not db.execute("SELECT 1 FROM uwg_receipts").fetchone()
            authority = authorised
            local = facts
            before = journal.audit(db)["ABC"]
            if first_review == "blind":
                # Alter projections only. The audited event stream remains intact.
                key_filter = " WHERE item_id='ABC-1' AND grant_epoch=11"
                verification_sql = "UPDATE uwg_verifications SET verified_at_utc=?" + key_filter
                commit_sql = "UPDATE uwg_review_grants SET blind_commit_sha256=?" + key_filter
                opening_sql = "UPDATE uwg_review_grants SET opening_nonce=?" + key_filter
                instant = db.execute(
                    "SELECT verified_at_utc FROM uwg_verifications" + key_filter
                ).fetchone()[0]
                seal_time_sql = "UPDATE uwg_review_grants SET blind_committed_at_utc=?" + key_filter
                seal_time = db.execute(
                    "SELECT blind_committed_at_utc FROM uwg_review_grants" + key_filter
                ).fetchone()[0]
                opened_sql = "UPDATE uwg_review_grants SET revealed_at_utc=?" + key_filter
                opened = db.execute(
                    "SELECT revealed_at_utc FROM uwg_review_grants" + key_filter
                ).fetchone()[0]
                with db:
                    db.execute(opened_sql, ("2031-01-01T00:00:00.000000Z",))
                with pytest.raises(PermissionError, match="incomplete blind review timeline"):
                    resumed.dispatch(land)
                with db:
                    db.execute(opened_sql, (opened,))
                for update, bad_value, prior_value in (
                    (seal_time_sql, "2001-01-01T00:00:00.000000Z", seal_time),
                    (verification_sql, "2031-01-01T00:00:00.000000Z", instant),
                    (commit_sql, "a" * 64, digest),
                    (opening_sql, "b" * 64, nonce),
                ):
                    with db:
                        db.execute(update, (bad_value,))
                    with pytest.raises(PermissionError, match="review"):
                        resumed.dispatch(land)
                    assert not db.execute("SELECT 1 FROM uwg_receipts").fetchone()
                    assert journal.audit(db)["ABC"] == before
                    with db:
                        db.execute(update, (prior_value,))
            landed = resumed.dispatch(land)
            assert not landed.replayed and resumed.dispatch(land).replayed
            receipt = json.loads(db.execute("SELECT receipt_jcs FROM uwg_receipts").fetchone()[0])
            assert jcs_sha256(receipt) == json.loads(landed.response_jcs)["receipt_sha256"]
            receipts.verify_receipt(receipt, svc_key)
            swapped_algorithms = json.loads(canonicalise_jcs(receipt))
            s1, s2 = swapped_algorithms["dsse_envelope"]["signatures"]
            s1["algorithm"], s2["algorithm"] = s2["algorithm"], s1["algorithm"]
            with pytest.raises(PermissionError, match="algorithm mismatch"):
                receipts.verify_receipt(swapped_algorithms, svc_key)
            altered = json.loads(canonicalise_jcs(receipt))
            altered["statement"]["predicate"]["event_chain_head"] = "f" * 64
            with pytest.raises(PermissionError, match="scope mismatch"):
                receipts.verify_receipt(altered, svc_key)
            predicate = receipt["statement"]["predicate"]
            assert predicate["event_chain_head"] == before
            assert [x["ended_by"] for x in predicate["segments"]] == [
                "quota_yield",
                "host_reaped",
                "preempted",
                "submitted",
            ]
            expiries = db.execute(
                "SELECT count(*) FROM uwg_events WHERE subject='ABC-1' "
                "AND type='li.anulum.uwg.work.lease_expire'"
            ).fetchone()[0]
            assert expiries == 2 - fewer_events
            offline = {"id": "ABC-1", "state": "done", "receipt": predicate}
            findings = validate_work_bundle({"items": [offline]})
            assert not any(f.rule == "VAL-11" for f in findings)
            assert [x["repository"] for x in predicate["work"]] == ["repo", "second"]
            assert db.execute(
                "SELECT state,current_epoch FROM uwg_items WHERE item_id='ABC-1'"
            ).fetchone() == ("landed", 16)
            assert len(list(journal.verified_digests(db))) == 32 - fewer_events
            signed_digest = jcs_sha256(receipt)

            def closing_frame(sha: str, **extra: object) -> dict[str, object]:
                return dict(
                    lander,
                    method="complete",
                    body=dict(item, key="complete", params={"receipt_sha256": sha, **extra}),
                )

            done = closing_frame(signed_digest)
            with pytest.raises(ValueError, match="only a receipt"):
                resumed.dispatch(closing_frame(signed_digest, children=[]))
            with pytest.raises(PermissionError, match="authority"):
                resumed.dispatch(done)
            approved_closure = completion.Permit(
                "lander",
                "ABC-1",
                pin,
                "local_code",
                svc_key,
                (),
                {},
                None,
                graph,
                jcs_sha256(graph),
            )
            closure = replace(approved_closure, action="release")
            with pytest.raises(PermissionError, match="authority"):
                resumed.dispatch(done)
            closure = approved_closure
            with pytest.raises(PermissionError, match="matching"):
                resumed.dispatch(closing_frame("a" * 64))
            with pytest.raises(PermissionError, match="authority"):
                resumed.dispatch(dict(reviewer, method="complete", body=done["body"]))
            with pytest.raises(PermissionError, match="unfinished"):
                resumed.dispatch(done)
            with db:
                db.execute("UPDATE uwg_items SET state='done' WHERE item_id='ABC-3'")
            with pytest.raises(PermissionError, match="unfinished"):
                resumed.dispatch(done)
            with db:
                db.execute("UPDATE uwg_items SET state='done' WHERE item_id='DEF-1'")
            with pytest.raises(PermissionError, match="stale definition"):
                resumed.dispatch(done)
            with db:
                db.execute(
                    "UPDATE uwg_items SET definition_sha256=? WHERE item_id='ABC-3'",
                    (jcs_sha256(graph["ABC-3"]),),
                )
            for dependency in ("EXT-1", "EXT-2", "EXT-3"):
                with db:
                    db.execute(
                        "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                        "VALUES (?, 'EXT', 'landed', ?)",
                        (dependency, jcs_sha256(graph[dependency])),
                    )
                with pytest.raises(PermissionError, match="unfinished"):
                    resumed.dispatch(done)
                with db:
                    db.execute("UPDATE uwg_items SET state='done' WHERE item_id=?", (dependency,))
            closure = replace(approved_closure, definitions={"ABC-1": graph["ABC-1"]})
            with pytest.raises(PermissionError, match="unapproved"):
                resumed.dispatch(done)

            def revised(entries: dict[str, dict[str, object]]) -> completion.Permit:
                return replace(
                    approved_closure, definitions=entries, graph_sha256=jcs_sha256(entries)
                )

            closure = revised({**graph, "ABC-3": {"id": "ABC-2"}})
            with pytest.raises(PermissionError, match="invalid graph"):
                resumed.dispatch(done)
            closure = revised({**graph, "ABC-1": dict(graph["ABC-1"], parent=None)})
            with pytest.raises(PermissionError, match="stale completion"):
                resumed.dispatch(done)
            closure = revised({"ABC-1": {"id": "ABC-1", "children": "ABC-3"}})
            with pytest.raises(ValueError, match="invalid children"):
                resumed.dispatch(done)
            without = {key: val for key, val in graph.items() if key != "DEF-1"}
            closure = revised(without)
            with pytest.raises(PermissionError, match="unresolved"):
                resumed.dispatch(done)
            closure = replace(
                approved_closure,
                history={
                    ref: dict(
                        owner="operator",
                        initial_revision="a" * 64,
                        current_revision="a" * 64,
                        due_utc="2026-12-16T00:00:00Z",
                        events=[],
                    )
                },
            )
            with pytest.raises(PermissionError, match="unresolved"):
                resumed.dispatch(done)
            closure = replace(approved_closure, fulfils={ref: ("ABC-3",)})
            with pytest.raises(PermissionError, match="inconsistent fulfilment"):
                resumed.dispatch(done)
            closure = replace(approved_closure, service_key=bundle)
            with pytest.raises(ValueError, match="role mismatch"):
                resumed.dispatch(done)
            closure = replace(approved_closure, fulfils={ref: ("DEF-1",)})

            def replace_receipt(data: object, sha: str) -> None:
                with db:
                    db.execute(
                        "UPDATE uwg_receipts SET receipt_jcs=?,receipt_sha256=?",
                        (canonicalise_jcs(data), sha),
                    )

            replace_receipt(altered, signed_digest)
            with pytest.raises(PermissionError, match="digest mismatch"):
                resumed.dispatch(done)
            replacement = sign_receipt(canonicalise_jcs(altered["statement"]).encode())
            for signature_row in cast(list[dict[str, str]], replacement["signatures"]):
                signature_row["algorithm"] = signature_row["keyid"].split(":")[-1]
            altered["dsse_envelope"] = replacement
            replace_receipt(altered, jcs_sha256(altered))
            with pytest.raises(PermissionError, match="not bound"):
                resumed.dispatch(closing_frame(jcs_sha256(altered)))
            replace_receipt(receipt, signed_digest)
            for changed in (None, replace(approved_closure, graph_sha256="f" * 64)):
                decisions.extend([approved_closure, changed])
                with pytest.raises(PermissionError, match="authority changed"):
                    resumed.dispatch(done)
                assert not decisions
            assert db.execute("SELECT state FROM uwg_items WHERE item_id='ABC-1'").fetchone() == (
                "landed",
            )
            assert len(list(journal.verified_digests(db))) == 32 - fewer_events

        from concurrent.futures import ThreadPoolExecutor

        store = completion.Authority()
        trusted = approved_closure.graph_sha256
        entry = (seats["lander"], replace(approved_closure, fulfils={ref: ("DEF-1",)}))

        def guarded_session() -> ExecutionService:
            return ExecutionService(
                "loop",
                "ABC",
                monitor,
                1000,
                current=seats.get,
                authorize=lambda *_: True,
                clock=lambda: clock,
                build_policy=policy,
                completion_policy=store,
            )

        sent.clear()
        with store.hold():
            await guarded_session().serve(stream(ack, dict(done, token_id="c" * 48)), send)
        assert sent == [
            service_registration,
            {"type": "service.reply", "token_id": "c" * 48, "body": {"status": "busy"}},
        ]
        with guarded_session().running() as guarded:
            with pytest.raises(PermissionError, match="authority"):
                guarded.dispatch(done)
            for entries in ([entry, entry], [(seats["worker-b"], approved_closure)]):
                with pytest.raises(PermissionError, match="snapshot"):
                    store.install(trusted, entries)
            with pytest.raises(PermissionError, match="snapshot"):
                store.install("0" * 64, [entry])
            store.install(trusted, [entry])
            assert store(db, replace(seats["lander"], connection_tag="other"), "ABC-1") is None
            store.install(trusted, [])
            with pytest.raises(PermissionError, match="authority"):
                guarded.dispatch(done)
            assert len(list(journal.verified_digests(db))) == 32 - fewer_events
            store.install(trusted, [entry])
            with pytest.raises(PermissionError, match="unapproved"):
                store.install(trusted, [(entry[0], replace(approved_closure, definitions={}))])
            attempted: list[BaseException | None] = []
            with ThreadPoolExecutor(max_workers=1) as updates:

                def trace(sql: str) -> None:
                    if sql in {"COMMIT", "ROLLBACK"}:
                        attempted.append(
                            updates.submit(store.install, trusted, []).exception(
                                timeout=HANG_GUARD_SECONDS
                            )
                        )

                db.set_trace_callback(trace)
                try:
                    db.execute(
                        "CREATE TEMP TRIGGER deny_done BEFORE INSERT ON uwg_idempotency "
                        "BEGIN SELECT RAISE(ABORT, 'deny completion'); END"
                    )
                    with pytest.raises(sqlite3.IntegrityError, match="deny completion"):
                        guarded.dispatch(done)
                    db.execute("DROP TRIGGER deny_done")
                    assert db.execute(
                        "SELECT state FROM uwg_items WHERE item_id='ABC-1'"
                    ).fetchone() == ("landed",)
                    assert len(list(journal.verified_digests(db))) == 32 - fewer_events
                    completed = guarded.dispatch(done)
                finally:
                    db.set_trace_callback(None)
            assert len(attempted) == 2 and all(isinstance(e, BlockingIOError) for e in attempted)
            store.install(trusted, [])
            assert not completed.replayed and json.loads(completed.response_jcs)["state"] == "done"
            assert guarded.dispatch(done).replayed
            assert db.execute("SELECT state FROM uwg_items WHERE item_id='ABC-1'").fetchone() == (
                "done",
            )
            assert len(list(journal.verified_digests(db))) == 33 - fewer_events
            assert not db.execute(
                "SELECT 1 FROM uwg_events WHERE payload_jcs LIKE '%private resume text%'"
            ).fetchone()

    with closing(sqlite3.connect(tmp_path / "shared.sqlite")) as db:
        initialise(db)
        db.executescript(SCHEMA)
        asyncio.run(exercise(db))


def test_host_expiry_and_cleanup(tmp_path: Path) -> None:
    """Recover abandoned work exactly once, with no cleanup authority in client frames."""
    import asyncio

    from ordinantia import maintenance
    from ordinantia.service import ExecutionService
    from ordinantia.storage import Capacity, PressureQueue, StorageMonitor

    path = tmp_path / "expiry.sqlite"
    now = NOW
    free = 100

    def host(db: sqlite3.Connection) -> ExecutionService:
        monitor = StorageMonitor(
            db,
            peak_bytes_per_second=1,
            autonomy_seconds=1,
            sample=lambda _: Capacity(1, 1, free, 0),
            queue=PressureQueue(
                operations=lambda _: True, compact_cold=lambda _: True, audit_scratch=lambda _: True
            ),
        )
        return ExecutionService(
            "loop",
            "ABC",
            monitor,
            1000,
            current=lambda _: None,
            authorize=lambda *_: False,
            clock=lambda: now,
            build_policy=lambda *_: None,
        )

    def assign(db: sqlite3.Connection, item: str, state: str) -> int:
        with leases.transaction(db):
            epoch = leases.grant(
                db,
                leases.Lease(item, "exec", "worker", "vendor", "build", now + timedelta(minutes=1)),
                now,
            )
            db.execute("UPDATE uwg_items SET state=? WHERE item_id=?", (state, item))
            return epoch

    async def exercise() -> None:
        nonlocal now, free
        with closing(sqlite3.connect(path)) as db:
            initialise(db)
            db.executescript(leases.CLEANUP_SCHEMA)
            for item, state in (
                ("ABC-1", "claimed"),
                ("ABC-2", "in_progress"),
                ("DEF-1", "claimed"),
            ):
                assert assign(db, item, state) == 1
            with host(db).running() as active:
                for method in ("lease_expire", "scratch_reaped"):
                    with pytest.raises(ValueError, match="unsupported"):
                        active.dispatch(
                            {"type": "service.forward", "prefix": "work", "method": method}
                        )
                for limit in (0, 1001, True):
                    with pytest.raises(ValueError, match="batch"):
                        active.expire_due(limit)
                assert active.expire_due() == 0
                now += timedelta(minutes=1)
                with db:
                    db.execute("UPDATE uwg_items SET state='submitted' WHERE item_id='ABC-1'")
                with pytest.raises(PermissionError, match="inconsistent"):
                    active.expire_due()
                assert not active.cleanup_queue()
                assert db.execute("SELECT count(*) FROM uwg_leases").fetchone() == (3,)
                with db:
                    db.execute("UPDATE uwg_items SET state='claimed' WHERE item_id='ABC-1'")
                assert active.expire_due(1) == 1
                assert active.expire_due() == 1
                assert active.expire_due() == 0
                jobs = active.cleanup_queue()
                assert jobs == [
                    maintenance.Cleanup("ABC", name, 1, "worker") for name in ("ABC-1", "ABC-2")
                ]
                assert db.execute(
                    "SELECT state,current_epoch,unclean_attempt_count "
                    "FROM uwg_items ORDER BY item_id"
                ).fetchall() == [("ready", 2, 1), ("ready", 2, 1), ("claimed", 1, 0)]
                assert len(list(journal.verified_digests(db))) == 2
        with closing(sqlite3.connect(path)) as db, host(db).running() as restarted:
            assert restarted.cleanup_queue() == jobs
            from ordinantia.board import Rank, board_summary

            def check_board(expected: set[str]) -> None:
                mark = Watermark(
                    *db.execute(
                        "SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1"
                    ).fetchone()
                )
                ranks = {job.item: Rank(mark, "a" * 64, "P0", 1.0) for job in jobs}
                assert board_summary(db, "ABC", mark, ranks)["records"] == []
                summary = board_summary(
                    db, "ABC", mark, ranks, attempt_caps={job.item: 1 for job in jobs}
                )
                assert summary["counts"] == {"total": 2, "ready": 2, "claimable": len(expected)}
                assert {
                    row["id"] for row in cast(list[dict[str, str]], summary["records"])
                } == expected

            check_board(set())
            with pytest.raises(sqlite3.IntegrityError, match="cleanup pending"):
                assign(db, "ABC-1", "claimed")
            first, second = jobs
            for job, size in (
                (first, 1),
                (first, False),
                (replace(first, namespace="DEF"), 0),
                (replace(first, epoch=True), 0),
            ):
                with pytest.raises(ValueError):
                    restarted.confirm_cleanup(job, remaining_bytes=size)
            with pytest.raises(PermissionError, match="stale"):
                restarted.confirm_cleanup(replace(first, holder="other"), remaining_bytes=0)
            free = 0
            assert not restarted.confirm_cleanup(first, remaining_bytes=0).replayed
            free = 100
            check_board({"ABC-1"})
            assert assign(db, "ABC-1", "claimed") == 3
            assert restarted.confirm_cleanup(first, remaining_bytes=0).replayed
            with pytest.raises(PermissionError, match="no longer overdue"), leases.transaction(db):
                maintenance.expire(db, maintenance.request(first, "work.lease_expire", now))
            now += timedelta(minutes=1)
            assert restarted.expire_due() == 1
            assert restarted.confirm_cleanup(first, remaining_bytes=0).replayed
            assert restarted.cleanup_queue() == [replace(first, epoch=3), second]
            check_board(set())
            assert db.execute(
                "SELECT unclean_attempt_count FROM uwg_items WHERE item_id='ABC-1'"
            ).fetchone() == (2,)
            assert len(list(journal.verified_digests(db))) == 4
            assert not db.in_transaction

    asyncio.run(exercise())


def test_operator_reconnect(tmp_path: Path) -> None:
    """Lose a registration reply after commit and retry only when the client resends it."""
    import asyncio

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ordinantia.seats import SCHEMA, SeatBinding, registration_scope
    from ordinantia.service import WorkService
    from ordinantia.service_host import (
        OperatorConnection,
        ReconnectExhausted,
        TransportLost,
        supervise_core,
    )
    from ordinantia.storage import Capacity, PressureQueue, StorageMonitor

    key = Ed25519PrivateKey.generate()
    peer = delivery.SessionIdentity(delivery.Destination("loop", "worker-a"), "key", "operator")
    seat = SeatBinding(
        peer,
        "tag",
        "project",
        "vendor",
        "model",
        "host",
        "b" * 64,
        key.public_key().public_bytes_raw(),
    )
    issued, expires = "2026-12-15T00:00:00Z", "2026-12-15T01:00:00Z"
    req = replace(REQ, subject=journal.seat_subject("ABC", "worker-a"))
    payload = canonicalise_jcs(seat.statement(issued, expires, registration_scope(req))).encode()
    frame = dict(
        type="service.forward",
        prefix="work",
        method="register_seat",
        token_id="a" * 48,
        identity=dict(bound_name="worker-a", key_source="bundle", pinned_key_id="key"),
        connection_tag="tag",
        body=dict(
            key="first",
            params=dict(issued=issued, expires=expires, signature=key.sign(payload).hex()),
        ),
    )
    ack = json.dumps(dict(type="service.registered", prefix="work"))

    async def exercise(db: sqlite3.Connection) -> None:
        monitor = StorageMonitor(
            db,
            peak_bytes_per_second=1,
            autonomy_seconds=1,
            sample=lambda _: Capacity(1, 1, 100, 0),
            queue=PressureQueue(
                operations=lambda _: True, compact_cold=lambda _: True, audit_scratch=lambda _: True
            ),
        )
        results: list[str] = []
        closed: list[str] = []
        attempts: list[int] = []

        async def connect(*, repeat: bool = False, fail_close: bool = False) -> OperatorConnection:
            n = len(attempts)
            attempts.append(n)
            if n == 0:
                raise TransportLost
            assert n == len(closed) + 1
            service = WorkService(
                "loop",
                "ABC",
                monitor,
                1000,
                current=lambda _: seat,
                authorize=lambda *_: True,
                clock=lambda: NOW,
                claim_exec=claim,
            )
            incoming = iter([ack, json.dumps(frame)])

            async def receive() -> str:
                raw = next(incoming, None)
                if raw is None:
                    raise TransportLost
                assert connection.ready.is_set() == (raw != ack)
                return raw

            async def send(message: dict[str, object]) -> None:
                if message["type"] == "service.reply":
                    body = cast(dict[str, object], message["body"])
                    results.append(str(body["status"]))
                    if n == 1:
                        raise TransportLost

            async def close() -> None:
                assert not connection.ready.is_set()
                closed.append(str(n))

            connection = OperatorConnection(
                "loop",
                "same" if repeat else str(n),
                service,
                receive,
                send,
                broken_close if fail_close else close,
            )
            return connection

        with pytest.raises(ValueError, match="delays"):
            await supervise_core("loop", "ABC", connect, retry_delays_ms=(0,))
        assert not attempts
        with pytest.raises(ReconnectExhausted):
            await supervise_core("loop", "ABC", connect, retry_delays_ms=(1, 2))
        assert attempts == [0, 1, 2] and closed == ["1", "2"]
        assert results == ["fresh", "replay"]
        assert len(list(journal.verified_digests(db))) == 1

        async def fixed() -> OperatorConnection:
            return await connect(repeat=True)

        with pytest.raises(PermissionError, match="invalid operator"):
            await supervise_core("loop", "ABC", fixed, retry_delays_ms=(1, 1))
        assert closed == ["1", "2", "3", "4"]
        with pytest.raises(PermissionError, match="invalid operator"):
            await supervise_core("other", "ABC", connect, retry_delays_ms=(1,))
        assert len(closed) == 5
        with pytest.raises(PermissionError, match="invalid operator"):
            await supervise_core("loop", "DEF", connect, retry_delays_ms=(1,))

        async def malformed() -> OperatorConnection:
            return replace(await connect(), session_nonce=" ")

        with pytest.raises(PermissionError, match="invalid operator"):
            await supervise_core("loop", "ABC", malformed, retry_delays_ms=(1,))
        assert len(closed) == 7

        async def broken_close() -> None:
            raise TransportLost("cleanup failed")

        async def untrusted() -> OperatorConnection:
            return await connect(fail_close=True)

        with pytest.raises(TransportLost, match="cleanup failed"):
            await supervise_core("loop", "ABC", untrusted, retry_delays_ms=(1,))
        assert len(attempts) == 9

        async def refused() -> OperatorConnection:
            raise ConnectionError("identity refused")

        with pytest.raises(ConnectionError, match="identity refused"):
            await supervise_core("loop", "ABC", refused, retry_delays_ms=(1,))

        waiting = asyncio.Event()

        async def retry() -> OperatorConnection:
            waiting.set()
            raise TransportLost

        task = asyncio.create_task(supervise_core("loop", "ABC", retry, retry_delays_ms=(60000,)))
        await waiting.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    with closing(sqlite3.connect(tmp_path / "reconnect.sqlite")) as db:
        initialise(db)
        db.executescript(SCHEMA)
        asyncio.run(exercise(db))


def test_receipt_acceptance() -> None:
    """Only a complete set of successful checks can satisfy the pinned requirements."""
    from ordinantia.receipts import check_acceptance

    first = {"gate_id": "test", "required_verification": "verified_exact"}
    second = {"gate_id": "other", "required_verification": "verified_qualified"}
    definition: dict[str, object] = {"acceptance": [first, second]}
    exact = {"disposition": "verified_exact"}
    qualified = {"disposition": "verified_qualified", "qualification": "scope"}
    passed = {"gate_id": "test", "status": "pass"}
    other = {"gate_id": "other", "status": "pass"}
    result: dict[str, object] = {"gates": [other, passed], "reviews": [exact]}
    check_acceptance(definition, result)
    check_acceptance({"acceptance": [second]}, dict(result, reviews=[qualified]))
    for invalid in (
        dict(result, gates=[other]),
        dict(result, gates=[passed, passed, other]),
        dict(result, gates=[other, dict(passed, status="fail")]),
        dict(result, gates=[]),
        dict(result, reviews=[qualified]),
        dict(result, reviews=[]),
        dict(result, reviews=[{"disposition": "verified_interface"}]),
    ):
        with pytest.raises(PermissionError, match="acceptance"):
            check_acceptance(definition, invalid)
    for declarations in ([], [first, first], [{"gate_id": " "}], [None]):
        with pytest.raises(PermissionError, match="acceptance"):
            check_acceptance({"acceptance": declarations}, result)
