# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — journal provisioning and restart checks
"""Exercise service startup with on-disk journals."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ordinantia import delivery, journal, recovery
from ordinantia.service_store import open_journal


def test_restart(tmp_path: Path) -> None:
    """Retain admission fences and reapply connection settings after shutdown."""
    path = tmp_path / "journal?#1.db"
    with pytest.raises(sqlite3.OperationalError), open_journal(path):
        pytest.fail("restart created a store")
    assert not path.exists()
    with open_journal(path, provision=True) as db:
        with db:
            db.execute("INSERT INTO uwg_publications VALUES ('first','a','b','c')")
        db.execute("INSERT INTO uwg_publications VALUES ('unfinished','a','b','c')")
    with pytest.raises(ValueError, match="already initialised"), open_journal(path, provision=True):
        pytest.fail("existing journal accepted")
    with open_journal(path) as db:
        assert db.execute("SELECT changeset_id FROM uwg_publications").fetchall() == [("first",)]
        assert db.execute("PRAGMA foreign_keys").fetchone() == (1,)
        assert db.execute("PRAGMA recursive_triggers").fetchone() == (1,)
        assert db.execute("PRAGMA synchronous").fetchone() == (2,)
        assert db.execute("SELECT * FROM uwg_delivery_v2").fetchall() == []
        db.execute("DROP TRIGGER immutable_events")
    with pytest.raises(ValueError, match="incompatible"), open_journal(path):
        pytest.fail("missing event fence accepted")
    with closing(sqlite3.connect(path)) as check:
        assert not check.execute(
            "SELECT 1 FROM sqlite_schema WHERE name='immutable_events'"
        ).fetchall()
        assert check.execute("SELECT count(*) FROM uwg_publications").fetchone() == (1,)


def _append(db: sqlite3.Connection, key: str) -> recovery.Watermark:
    request = journal.Request("worker-a", key, "ABC", "ABC-1", "work.claim_exec", {})
    journal.commit(
        db,
        request,
        datetime(2026, 12, 15, tzinfo=UTC),
        lambda _db, _req: journal.Outcome(1, {"state": "claimed"}, {"epoch": 1}),
    )
    return recovery.Watermark(
        *db.execute(
            "SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1"
        ).fetchone()
    )


def test_restart_checks_history_and_external_pin(tmp_path: Path) -> None:
    """A valid older copy cannot satisfy a later independently retained checkpoint."""
    path = tmp_path / "active.db"
    older = tmp_path / "older.db"
    with open_journal(path, provision=True) as db:
        first = _append(db, "one")
        with closing(sqlite3.connect(older)) as backup:
            db.backup(backup)
        _append(db, "two")
        checkpoints = (recovery.capture_dry_run(db),)
        pin = recovery.manifest_digest(checkpoints)
        _append(db, "three")
        with pytest.raises(ValueError, match="startup transaction"):
            recovery.verify_restart(db, checkpoints, pin)
    with open_journal(path, checkpoints=checkpoints, expected_manifest_sha256=pin) as db:
        assert not db.in_transaction
        assert _append(db, "four").uwgseq == 4
    with (
        pytest.raises(ValueError, match="truncated"),
        open_journal(older, checkpoints=checkpoints, expected_manifest_sha256=pin),
    ):
        pytest.fail("accepted rollback")
    with open_journal(older) as db:
        assert journal.audit(db) == {"ABC": first.event_sha256}
    with (
        pytest.raises(ValueError, match="missing recovery"),
        open_journal(path, checkpoints=checkpoints),
    ):
        pytest.fail("unbound checkpoint accepted")
    with (
        pytest.raises(ValueError, match="manifest"),
        open_journal(path, expected_manifest_sha256=pin),
    ):
        pytest.fail("missing manifest accepted")


def test_restart_reconciles_all_routes(tmp_path: Path) -> None:
    """Validate independent receiver positions, including namespace boards."""
    path = tmp_path / "delivery.db"
    with open_journal(path, provision=True) as db:
        first = _append(db, "one")
        second = _append(db, "two")
        for receiver in ("a", "b"):
            dest = delivery.Destination("hub", receiver)
            for mark in (first, second):
                assert delivery.record_ack(
                    db, "work.event_published", mark, destination=dest, authenticated=dest
                )
        assert delivery.record_ack(
            db, "work.board_summary", first, destination=dest, authenticated=dest
        )
        with db:
            db.execute(
                "INSERT INTO uwg_board_delivery VALUES ('hub','a','ABC',2,?)",
                (second.event_sha256,),
            )
    with open_journal(path) as db, db:
        db.execute("UPDATE uwg_board_delivery SET event_sha256=?", ("0" * 64,))
    with pytest.raises(ValueError, match="does not match"), open_journal(path):
        pytest.fail("board digest mismatch accepted")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE uwg_board_delivery SET event_sha256=?", (second.event_sha256,))
        db.execute("DELETE FROM uwg_delivery_v2 WHERE receiver='a'")
    with pytest.raises(ValueError, match="board ahead"), open_journal(path):
        pytest.fail("board ahead of receiver accepted")


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        ("INSERT INTO uwg_cleanup VALUES ('ABC-1',1,'seat')", "orphaned"),
        ("UPDATE sqlite_sequence SET seq=123 WHERE name='uwg_events'", "sequence disagrees"),
        (
            "INSERT INTO uwg_events SELECT 2,'other',specversion,type,source,subject,"
            "time_utc,namespace,payload_jcs,prevsha256,'other' FROM uwg_events",
            "integrity failure",
        ),
    ],
)
def test_restart_refuses_inconsistent_store(tmp_path: Path, statement: str, reason: str) -> None:
    """Refuse damage without silently repairing or advancing the journal."""
    path = tmp_path / "broken.db"
    with open_journal(path, provision=True) as db:
        _append(db, "original")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(statement)
    before = path.read_bytes()
    with pytest.raises(ValueError, match=reason), open_journal(path):
        pytest.fail("inconsistent journal accepted")
    assert path.read_bytes() == before
