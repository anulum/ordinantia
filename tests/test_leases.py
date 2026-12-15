# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — lease storage tests
"""Exercise fencing under competing connections, transaction loss and stale clients."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ordinantia.leases import (
    SCHEMA,
    Lease,
    configure,
    expire,
    grant,
    release,
    require_holder,
    transaction,
)

NOW = datetime(2026, 12, 15, tzinfo=UTC)
END = NOW + timedelta(hours=1)
BUILD = Lease("work-1", "exec", "seat-a", "vendor-a", "build", END)


def initialize(db: sqlite3.Connection) -> None:
    """Initialize one admitted item in a fresh database."""
    configure(db)
    db.executescript(SCHEMA)
    with transaction(db):
        db.execute(
            "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
            "VALUES ('work-1','TEST','ready',?)",
            ("a" * 64,),
        )


def test_competing_writers_and_recovery(tmp_path: Path) -> None:
    """Reopen a committed grant after loss of a subsequent uncommitted release."""
    path = tmp_path / "tasks.sqlite"
    with closing(sqlite3.connect(path)) as a, closing(sqlite3.connect(path, timeout=0)) as b:
        a.execute("PRAGMA journal_mode=WAL")
        initialize(a)
        configure(b)
        with transaction(a):
            assert grant(a, BUILD, NOW) == 1
            with pytest.raises(sqlite3.OperationalError, match="locked"), transaction(b):
                grant(b, replace(BUILD, seat="seat-b"), NOW)
        with pytest.raises(sqlite3.IntegrityError, match="active lease"), transaction(b):
            grant(b, replace(BUILD, seat="seat-b"), NOW)
        a.execute("BEGIN IMMEDIATE")
        release(a, BUILD.item, BUILD.kind, BUILD.seat, 1, NOW)
    with closing(sqlite3.connect(path)) as db:
        configure(db)
        with transaction(db):
            for caller, token, code in [
                ("seat-b", 1, "CALLER_NOT_LEASE_HOLDER"),
                ("seat-a", True, "STALE_FENCING_EPOCH"),
                ("seat-a", 2, "STALE_FENCING_EPOCH"),
            ]:
                with pytest.raises(PermissionError, match=code):
                    release(db, BUILD.item, BUILD.kind, caller, token, NOW)
            release(db, BUILD.item, BUILD.kind, BUILD.seat, 1, NOW)
            assert grant(db, BUILD, NOW) == 3
            with pytest.raises(PermissionError, match="STALE_FENCING_EPOCH"):
                release(db, BUILD.item, BUILD.kind, BUILD.seat, 1, NOW)


def test_expiration_and_late_sweeper() -> None:
    """Reject expired tokens and prevent delayed cleanup from evicting a successor."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialize(db)
        with transaction(db):
            grant(db, BUILD, NOW)
            assert not expire(db, BUILD.item, BUILD.kind, 1, NOW)
            for when in (NOW - timedelta(seconds=1), END):
                with pytest.raises(PermissionError, match="LEASE_OUTSIDE_VALIDITY"):
                    require_holder(db, BUILD.item, BUILD.kind, BUILD.seat, 1, when)
            assert expire(db, BUILD.item, BUILD.kind, 1, END)
            assert grant(db, replace(BUILD, expires=END + timedelta(hours=1)), END) == 3
            assert not expire(db, BUILD.item, BUILD.kind, 1, END + timedelta(days=1))
            require_holder(db, BUILD.item, BUILD.kind, BUILD.seat, 3, END)


def test_structural_guards() -> None:
    """Keep identities and grants immutable even without optional connection pragmas."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialize(db)
        db.execute("PRAGMA foreign_keys=OFF")
        db.execute("PRAGMA recursive_triggers=OFF")
        with transaction(db):
            grant(db, BUILD, NOW)
            for sql in (
                "DELETE FROM uwg_items",
                "UPDATE uwg_items SET item_id='other'",
                "INSERT OR REPLACE INTO uwg_items SELECT * FROM uwg_items",
                "UPDATE uwg_leases SET seat_id='other'",
                "INSERT OR REPLACE INTO uwg_leases SELECT * FROM uwg_leases",
            ):
                with pytest.raises(sqlite3.IntegrityError):
                    db.execute(sql)
            release(db, BUILD.item, BUILD.kind, BUILD.seat, 1, NOW)
            with pytest.raises(sqlite3.IntegrityError):
                db.execute("UPDATE uwg_items SET current_epoch=0")
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(
                    "INSERT INTO uwg_leases VALUES ('work-1','exec','s','v','build',1,?,?,NULL)",
                    (NOW.isoformat(), END.isoformat()),
                )


def test_failed_grants() -> None:
    """Reject malformed requests and roll back the increment when insertion fails."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialize(db)
        with pytest.raises(RuntimeError, match="transaction required"):
            require_holder(db, BUILD.item, BUILD.kind, BUILD.seat, 1, NOW)
        with pytest.raises(ValueError, match="transaction"):
            expire(db, BUILD.item, BUILD.kind, 1, END)
        with pytest.raises(ValueError, match="transaction"):
            grant(db, BUILD, NOW)
        with pytest.raises(sqlite3.IntegrityError), transaction(db):
            grant(db, replace(BUILD, kind="unknown"), NOW)
        with transaction(db):
            with pytest.raises(RuntimeError, match="already in transaction"):
                configure(db)
            with pytest.raises(ValueError, match="timezone"):
                grant(db, BUILD, NOW.replace(tzinfo=None))
            with pytest.raises(ValueError, match="invalid lease"):
                grant(db, BUILD, END)
            with pytest.raises(LookupError, match="unknown item"):
                grant(db, replace(BUILD, item="missing"), NOW)
            review = Lease(BUILD.item, "review", "seat-b", "vendor-b", "review", END)
            assert grant(db, review, NOW) == 1
            require_holder(db, review.item, review.kind, review.seat, 1, NOW)


def test_engine_rollback_preserves_original_error() -> None:
    """Handle a constraint that aborts the entire transaction inside SQLite."""
    with closing(sqlite3.connect(":memory:")) as db:
        initialize(db)
        with pytest.raises(sqlite3.IntegrityError, match="NOT NULL"), transaction(db):
            grant(db, BUILD, NOW)
            db.execute("UPDATE OR ROLLBACK uwg_items SET state=NULL")
        with transaction(db):
            assert grant(db, BUILD, NOW) == 1
