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

import hashlib
import json
import re
import sqlite3
import stat
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import delivery, importers, journal, leases, publication, recovery, seats, storage
from .board import BoardAdmission
from .jcs import canonicalise_jcs

_SCHEMA = leases.SCHEMA + journal.SCHEMA + seats.SCHEMA + publication.SCHEMA + delivery.SCHEMA


def _encode_restart(head: recovery.Checkpoint, positions: tuple[delivery.Position, ...]) -> bytes:
    return canonicalise_jcs(
        {
            "schema": "ordinantia.restart.unsigned_pre_k2_dry_run.v1",
            "through": str(head.last),
            "root": head.root,
            "positions": delivery.position_rows(positions),
        }
    ).encode()


def capture_restart(db: sqlite3.Connection) -> bytes:
    """Capture a nonempty journal and its receipts under one writer lock.

    Retain the bytes outside the journal and their SHA-256 independently.
    This cumulative rehearsal snapshot never replaces signed interval anchors.
    """
    with leases.transaction(db):
        head = recovery._capture_interval(db, 0)
        positions = delivery._read_positions(db)
    return _encode_restart(head, positions)


def _decode_restart(
    raw: bytes, pin: str
) -> tuple[recovery.Checkpoint, tuple[delivery.Position, ...]]:
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("mismatched restart pin")
    try:
        value = json.loads(raw)
        head = recovery.Checkpoint(1, int(value["through"]), value["root"])
        positions = tuple(
            delivery.Position(
                delivery.Destination(hub, receiver),
                topic,
                recovery.Watermark(int(seq), digest),
                namespace,
            )
            for hub, receiver, topic, namespace, seq, digest in value["positions"]
        )
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        raise ValueError("invalid restart bundle") from exc
    if (
        not 1 <= head.last < 2**53
        or not isinstance(head.root, str)
        or not re.fullmatch("[0-9a-f]{64}", head.root)
    ):
        raise ValueError("invalid restart checkpoint")
    routes = []
    for pos in positions:
        if (
            pos.topic not in ("work.event_published", "work.board_summary")
            or not 1 <= pos.mark.uwgseq <= head.last
            or not isinstance(pos.mark.event_sha256, str)
            or not re.fullmatch("[0-9a-f]{64}", pos.mark.event_sha256)
            or (
                pos.namespace is not None
                and (
                    pos.topic != "work.board_summary"
                    or not isinstance(pos.namespace, str)
                    or not re.fullmatch("[A-Z]{2,8}", pos.namespace)
                )
            )
        ):
            raise ValueError("invalid restart position")
        routes.append(
            (pos.destination.hub, pos.destination.receiver, pos.topic, pos.namespace or "")
        )
    if routes != sorted(set(routes)) or raw != _encode_restart(head, positions):
        raise ValueError("invalid restart encoding or schema")
    return head, positions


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

    def verify(db: sqlite3.Connection) -> None:
        recovery.verify_restart(db, checkpoints, expected_manifest_sha256)

    with _checked_connection(path, provision, verify, positions, expected_positions_sha256) as (
        db,
        _,
    ):
        yield db


@contextmanager
def _startup_transaction(db: sqlite3.Connection, *, reader: bool) -> Iterator[None]:
    """Keep a WAL snapshot for readers and reserve the writer for other startup checks."""
    if reader:
        with db:
            db.execute("BEGIN")
            yield
    else:
        with leases.transaction(db):
            yield


@contextmanager
def _checked_connection[T](
    path: Path,
    provision: bool,
    verify_history: Callable[[sqlite3.Connection], T],
    positions: tuple[delivery.Position, ...],
    expected_positions_sha256: str | None,
    *,
    exact_positions: bool = False,
    check_same_thread: bool = True,
) -> Iterator[tuple[sqlite3.Connection, T]]:
    """Release the startup lock only after history and receipts agree on one snapshot."""
    uri = path.absolute().as_uri() + ("?mode=rwc" if provision else "?mode=rw")
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(_SCHEMA)
        expected = _definitions(reference)
    with closing(sqlite3.connect(uri, uri=True, check_same_thread=check_same_thread)) as db:
        leases.configure(db)
        if provision:
            # Changing journal mode requires autocommit. Check emptiness before
            # changing the file and again under the writer lock before any DDL.
            _require_empty(db)
            db.execute("PRAGMA journal_mode=WAL").fetchone()
        with _startup_transaction(db, reader=exact_positions):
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
            result = verify_history(db)
            head = db.execute("SELECT coalesce(max(uwgseq),0) FROM uwg_events").fetchone()[0]
            sequence = db.execute(
                "SELECT seq FROM sqlite_sequence WHERE name='uwg_events'"
            ).fetchall()
            if sequence != ([(head,)] if head else []):
                raise ValueError("event sequence disagrees with journal head")
            if exact_positions:
                # The reader bundle was pinned as a whole before opening the volume.
                if delivery._read_positions(db) != positions:
                    raise ValueError("stale listing checkpoint receipts")
            else:
                delivery.verify_positions(db, positions, expected_positions_sha256)
        yield db, result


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

    def _check(self, *, allow_missing_index: bool = False) -> None:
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
                    if base == "index.sqlite" and not suffix and not allow_missing_index:
                        raise ValueError("existing service index required") from None
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != device:
                    raise ValueError("unsafe service file")

    @contextmanager
    def exclusive(self, *, allow_missing_index: bool = False) -> Iterator[None]:
        """Exclude cooperating service hosts and offline rebuilds on one local directory."""
        import fcntl
        import os

        self._check(allow_missing_index=allow_missing_index)
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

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

    def restart(
        self, raw: bytes, *, expected_sha256: str
    ) -> AbstractContextManager[sqlite3.Connection]:
        """Verify the externally pinned snapshot before opening an existing journal."""
        head, positions = _decode_restart(raw, expected_sha256)
        return self.open(
            checkpoints=(head,),
            expected_manifest_sha256=recovery.manifest_digest((head,)),
            positions=positions,
            expected_positions_sha256=delivery.position_digest(positions),
        )

    @contextmanager
    def reader_snapshot(
        self,
        raw: bytes,
        *,
        expected_sha256: str,
        check_same_thread: bool = True,
        allow_missing_index: bool = False,
    ) -> Iterator[tuple[sqlite3.Connection, int]]:
        """Pin the exact history, receipts and connection generation for a task view."""
        head, positions = _decode_restart(raw, expected_sha256)
        self._check(allow_missing_index=allow_missing_index)

        def verify(db: sqlite3.Connection) -> int:
            if recovery._capture_interval(db, 0) != head:
                raise ValueError("stale listing checkpoint")
            return int(db.execute("PRAGMA data_version").fetchone()[0])

        with _checked_connection(
            self.directory / "uwg.sqlite",
            False,
            verify,
            positions,
            None,
            exact_positions=True,
            check_same_thread=check_same_thread,
        ) as pair:
            yield pair

    def _replay(
        self,
        raw: bytes,
        expected_sha256: str,
        peer: delivery.SessionIdentity,
        namespace: str,
        limit: int,
    ) -> AbstractContextManager[tuple[sqlite3.Connection, recovery.NotificationPlan]]:
        if not isinstance(namespace, str) or not re.fullmatch("[A-Z]{2,8}", namespace):
            raise ValueError("invalid board namespace")
        head, positions = _decode_restart(raw, expected_sha256)
        self._check()

        def plan_replay(db: sqlite3.Connection) -> recovery.NotificationPlan:
            event, board = delivery._positions(db, peer.destination, namespace)
            return recovery._notification_plan(
                db,
                (head,),
                recovery.manifest_digest((head,)),
                event,
                board,
                limit,
            )

        return _checked_connection(
            self.directory / "uwg.sqlite",
            False,
            plan_replay,
            positions,
            delivery.position_digest(positions),
        )

    def replay_events(
        self,
        raw: bytes,
        *,
        expected_sha256: str,
        peer: delivery.SessionIdentity,
        session_nonce: str,
        exchange: Callable[
            [delivery.DeliveryAttempt, bytes],
            tuple[delivery.SessionIdentity, str, dict[str, object]],
        ],
        timeout_ns: int,
        namespace: str,
        limit: int = 100,
    ) -> recovery.NotificationPlan:
        """Rehearse one bounded catch-up batch on a trusted transport connection.

        The host must enforce an I/O timeout and return independently verified
        connection identity, nonce and acknowledgement body. Only references go
        on the wire. A failure preserves earlier commits and ends this batch.
        The returned board target still requires separate BoardChannel admission.
        """
        with self._replay(raw, expected_sha256, peer, namespace, limit) as (db, plan):
            session = delivery.DeliverySession(peer, session_nonce)
            topic: delivery.Topic = "work.event_published"
            try:
                for mark in plan.events:
                    payload: dict[str, object] = {
                        "type": topic,
                        "uwgseq": mark.uwgseq,
                        "event_sha256": mark.event_sha256,
                    }
                    attempt = session.begin(topic, mark, payload, timeout_ns=timeout_ns)
                    identity, nonce, body = exchange(attempt, canonicalise_jcs(payload).encode())
                    session.acknowledge(
                        db, topic, verified_session=identity, verified_nonce=nonce, body=body
                    )
            finally:
                session.close()
            return plan

    def replay_board(
        self,
        raw: bytes,
        *,
        expected_sha256: str,
        peer: delivery.SessionIdentity,
        session_nonce: str,
        namespace: str,
        items: list[dict[str, object]],
        current: Callable[[delivery.SessionIdentity, str], BoardAdmission | None],
        exchange: Callable[
            [delivery.DeliveryAttempt, bytes],
            tuple[delivery.SessionIdentity, str, dict[str, object]],
        ],
    ) -> bool:
        """Rehearse a namespace refresh after all event receipts are durable.

        Recompute the target on restart. Never trust a prior batch hint. The
        trusted host supplies bounded I/O, independent session verification
        and a live, expiring grant. Return whether the receipt advanced.
        """
        with self._replay(raw, expected_sha256, peer, namespace, 1) as (db, plan):
            if plan.events:
                raise ValueError("event catch-up required before board replay")
            target = plan.board_refresh
            if target is None:
                return False

            def admission(identity: delivery.SessionIdentity, scope: str) -> BoardAdmission | None:
                grant = current(identity, scope)
                if grant is None or grant.mark != target:
                    raise ValueError("missing or changed board replay grant")
                return grant

            responses: list[tuple[delivery.SessionIdentity, str, dict[str, object]]] = []

            def write(attempt: delivery.DeliveryAttempt, wire: bytes) -> bool:
                responses.append(exchange(attempt, wire))
                return True

            channel = delivery.BoardChannel(peer, session_nonce, namespace, current=admission)
            try:
                channel.dispatch(db, items, enqueue=write)
                ((identity, nonce, body),) = responses
                return channel.acknowledge(
                    db, verified_session=identity, verified_nonce=nonce, body=body
                )
            finally:
                channel.close()

    def measure(self, db: sqlite3.Connection, *, critical_bytes: int) -> storage.Capacity:
        """Recheck placement for the host's storage monitor on the same journal."""
        self._check()
        main = next(path for _, name, path in db.execute("PRAGMA database_list") if name == "main")
        if Path(main) != self.directory / "uwg.sqlite":
            raise ValueError("different service journal")
        return storage.measure(db, self.directory / "index.sqlite", critical_bytes=critical_bytes)
