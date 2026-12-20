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
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import delivery, importers, journal, leases, publication, recovery, seats, storage

_SCHEMA = leases.SCHEMA + journal.SCHEMA + seats.SCHEMA + publication.SCHEMA + delivery.SCHEMA


def _definitions(db: sqlite3.Connection) -> tuple[str, ...]:
    rows = db.execute(
        "SELECT sql FROM main.sqlite_schema "
        "WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*' ORDER BY rowid"
    )
    return tuple(row[0] for row in rows)


def _require_empty(db: sqlite3.Connection) -> None:
    if _definitions(db):
        raise ValueError("journal already initialised")


@contextmanager
def open_journal(
    path: Path,
    *,
    provision: bool = False,
    checkpoints: tuple[recovery.Checkpoint, ...] = (),
    expected_manifest_sha256: str | None = None,
    positions: tuple[delivery.Position, ...] = (),
    expected_positions_sha256: str | None = None,
) -> Iterator[sqlite3.Connection]:
    """Configure a writer and check all service tables, indexes and fencing triggers.

    Only explicit provisioning may create a file or initialise an empty store.
    Provision in WAL mode. Refuse a mode change on restart without converting
    the existing journal. Verify the event chain, foreign keys and delivery positions under
    the same writer lock as the schema check. Supply independently pinned
    rehearsal checkpoints to detect a valid-looking older copy of the journal.
    Event checkpoints alone cannot detect lost receipts. Supply externally
    pinned delivery positions to refuse a missing or older acknowledgement
    while allowing newer progress. Neither pin grants production permissions.
    The caller owns transaction boundaries after startup. Closing the
    connection rolls back unfinished work.
    """
    uri = path.absolute().as_uri() + ("?mode=rwc" if provision else "?mode=rw")
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(_SCHEMA)
        expected = _definitions(reference)
    with closing(sqlite3.connect(uri, uri=True)) as db:
        leases.configure(db)
        if provision:
            # Changing journal mode requires autocommit. Check emptiness before
            # changing the file and again under the writer lock before any DDL.
            _require_empty(db)
            db.execute("PRAGMA journal_mode=WAL").fetchone()
        with leases.transaction(db):
            if db.execute("PRAGMA journal_mode").fetchone() != ("wal",):
                raise ValueError("service journal requires WAL mode")
            if provision:
                _require_empty(db)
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
            delivery.verify_positions(db, positions, expected_positions_sha256)
        yield db


@dataclass(frozen=True)
class ServiceVolume:
    """Host-selected persistent storage for a service and its companion index.

    Supply the allowlisted root and tags from trusted host configuration.
    The operator must control the directory tree throughout the session.
    This adapter only opens the service files, never a caller-selected path.
    """

    root: Path
    directory: Path
    storage_class: str
    os_root_device_excluded: bool
    ramfs_tmpfs_excluded: bool

    def _check(self) -> None:
        if (
            self.storage_class != "non_root_persistent"
            or self.os_root_device_excluded is not True
            or self.ramfs_tmpfs_excluded is not True
        ):
            raise ValueError("persistent service volume policy required")
        if self.root != self.root.resolve(strict=True) or self.directory != self.directory.resolve(
            strict=True
        ):
            raise ValueError("expected physical absolute storage paths")
        importers.validate_non_root_scratch_root(self.directory, allowed_scratch_roots=(self.root,))
        device = self.root.stat().st_dev
        if self.directory.stat().st_dev != device:
            raise ValueError("service directory crosses the allowed volume")
        for base in ("uwg.sqlite", "index.sqlite"):
            for suffix in ("", "-journal", "-wal", "-shm"):
                path = self.directory / (base + suffix)
                try:
                    info = path.lstat()
                except FileNotFoundError:
                    if base == "index.sqlite" and not suffix:
                        raise ValueError("existing service index required") from None
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != device:
                    raise ValueError("unsafe service file")

    @contextmanager
    def open(
        self,
        *,
        provision: bool = False,
        checkpoints: tuple[recovery.Checkpoint, ...] = (),
        expected_manifest_sha256: str | None = None,
        positions: tuple[delivery.Position, ...] = (),
        expected_positions_sha256: str | None = None,
    ) -> Iterator[sqlite3.Connection]:
        """Check placement before SQLite can create or change a file."""
        self._check()
        with open_journal(
            self.directory / "uwg.sqlite",
            provision=provision,
            checkpoints=checkpoints,
            expected_manifest_sha256=expected_manifest_sha256,
            positions=positions,
            expected_positions_sha256=expected_positions_sha256,
        ) as db:
            yield db

    def measure(self, db: sqlite3.Connection, *, critical_bytes: int) -> storage.Capacity:
        """Recheck placement for the host's storage monitor on the same journal."""
        self._check()
        main = next(path for _, name, path in db.execute("PRAGMA database_list") if name == "main")
        if Path(main) != self.directory / "uwg.sqlite":
            raise ValueError("different service journal")
        return storage.measure(db, self.directory / "index.sqlite", critical_bytes=critical_bytes)
