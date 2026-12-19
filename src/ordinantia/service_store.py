# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — service journal lifecycle
"""Open a dedicated local execution journal under an operator-controlled directory.

Provisioning and restart are separate operations. Never infer a migration from
a missing object or an empty file. This checks structure, not event provenance.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from . import delivery, journal, leases, publication, seats

_SCHEMA = leases.SCHEMA + journal.SCHEMA + seats.SCHEMA + publication.SCHEMA + delivery.SCHEMA


def _definitions(db: sqlite3.Connection) -> tuple[str, ...]:
    rows = db.execute(
        "SELECT sql FROM main.sqlite_schema "
        "WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*' ORDER BY rowid"
    )
    return tuple(row[0] for row in rows)


@contextmanager
def open_journal(path: Path, *, provision: bool = False) -> Iterator[sqlite3.Connection]:
    """Configure a writer and check all service tables, indexes and fencing triggers.

    Only explicit provisioning may create a file or initialise an empty store.
    Existing journals must match the current schema. The caller owns transaction
    boundaries after startup. Closing the connection rolls back unfinished work.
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
        yield db
