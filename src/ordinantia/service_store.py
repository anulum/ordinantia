# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — service journal lifecycle
"""Open a dedicated local execution journal under an operator-controlled directory.

Provisioning and restart are separate operations. Never infer a migration from
a missing object or an empty file. Journal checks establish consistency.
The host remains responsible for provenance and the independent checkpoint pin.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from . import delivery, journal, leases, publication, recovery, seats

_SCHEMA = leases.SCHEMA + journal.SCHEMA + seats.SCHEMA + publication.SCHEMA + delivery.SCHEMA


def _definitions(db: sqlite3.Connection) -> tuple[str, ...]:
    rows = db.execute(
        "SELECT sql FROM main.sqlite_schema "
        "WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*' ORDER BY rowid"
    )
    return tuple(row[0] for row in rows)


@contextmanager
def open_journal(
    path: Path,
    *,
    provision: bool = False,
    checkpoints: tuple[recovery.Checkpoint, ...] = (),
    expected_manifest_sha256: str | None = None,
) -> Iterator[sqlite3.Connection]:
    """Configure a writer and check all service tables, indexes and fencing triggers.

    Only explicit provisioning may create a file or initialise an empty store.
    Verify the event chain, foreign keys and notification positions under
    the same writer lock as the schema check. Supply independently pinned
    rehearsal checkpoints to detect a valid-looking older copy of the journal.
    Unsigned checkpoints never grant production permissions.
    The caller owns transaction boundaries after startup. Closing the
    connection rolls back unfinished work.
    """
    uri = path.absolute().as_uri() + ("?mode=rwc" if provision else "?mode=rw")
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(_SCHEMA)
        expected = _definitions(reference)
    with closing(sqlite3.connect(uri, uri=True)) as db:
        leases.configure(db)
        with leases.transaction(db):
            if provision:
                if _definitions(db):
                    raise ValueError("journal already initialised")
                # SQLite supplies individual statements, including whole trigger bodies.
                # executescript would commit the writer transaction before running DDL.
                for statement in expected:
                    db.execute(statement)
            if sorted(_definitions(db)) != sorted(expected):
                raise ValueError("incompatible service journal schema")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ValueError("orphaned journal reference")
            recovery.verify_restart(db, checkpoints, expected_manifest_sha256)
            head = db.execute("SELECT coalesce(max(uwgseq),0) FROM uwg_events").fetchone()[0]
            sequence = db.execute(
                "SELECT seq FROM sqlite_sequence WHERE name='uwg_events'"
            ).fetchall()
            if sequence != ([(head,)] if head else []):
                raise ValueError("event sequence disagrees with journal head")
            delivery.audit_positions(db)
        yield db
