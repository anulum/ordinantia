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
from pathlib import Path

import pytest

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
