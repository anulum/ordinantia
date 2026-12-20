# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — scoped offline task listing
"""Rebuild a disposable read projection from a verified service snapshot.

Keep one dedicated companion database per rehearsal. No persisted row or
cursor is trusted on startup. The trusted host binds current to one verified
reader and connection and supplies complete, validated work definitions.
"""

from __future__ import annotations

import asyncio
import math
import re
import secrets
import sqlite3
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Iterator, Mapping
from contextlib import ExitStack, aclosing, asynccontextmanager, closing, contextmanager
from copy import deepcopy
from dataclasses import dataclass
from time import monotonic_ns
from types import MappingProxyType
from typing import cast

from .jcs import jcs_sha256
from .journal import Document
from .leases import transaction
from .recovery import Watermark
from .seats import SeatBinding
from .service_store import ServiceVolume
from .validator import dependency_graph, explain_priorities
from .work_graph import Snapshot

# Store one key for each applicable filter. Negating the score makes the
# complete continuation tuple ascending, even for a long run of ties.
_SCHEMA = """CREATE TABLE uwg_items_index (
 namespace TEXT NOT NULL, filter_state TEXT NOT NULL,
 inherited_band TEXT NOT NULL, inverse_score REAL NOT NULL,
 item_id TEXT NOT NULL, state TEXT NOT NULL, cursor TEXT NOT NULL UNIQUE,
 PRIMARY KEY(namespace,filter_state,inherited_band,inverse_score,item_id)
) STRICT, WITHOUT ROWID"""
_PAGE = """SELECT inherited_band,inverse_score,item_id,state,cursor
 FROM uwg_items_index WHERE namespace=? AND filter_state=?
 AND (inherited_band,inverse_score,item_id) > (?,?,?)
 ORDER BY inherited_band,inverse_score,item_id LIMIT ?"""
_STATE = re.compile("[a-z][a-z0-9_]{0,63}")


@dataclass(frozen=True, eq=False)
class ReadGrant:
    """Expiring reader decision. Replace the instance on any policy change."""

    namespace: str
    mark: Watermark
    definition_pins: Mapping[str, str]
    visible: frozenset[str]
    expires_ns: int
    allow_derived_priority: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "definition_pins", MappingProxyType(dict(self.definition_pins)))
        object.__setattr__(self, "visible", frozenset(self.visible))
        if self.visible < self.definition_pins.keys() and self.allow_derived_priority is not True:
            raise PermissionError("partial listing requires derived priority approval")
        if (
            not re.fullmatch("[A-Z]{2,8}", self.namespace)
            or type(self.expires_ns) is not int
            or type(self.mark.uwgseq) is not int
            or any(
                not re.fullmatch(rf"{self.namespace}-[1-9][0-9]{{0,63}}", uid)
                for uid in self.visible
            )
        ):
            raise ValueError("invalid listing grant")


@dataclass(frozen=True)
class ListedItem:
    """Minimal read result with no execution authority."""

    item_id: str
    state: str
    inherited_band: str
    wsjf_score: float


@dataclass(frozen=True)
class Page:
    """Continue with the same reader, snapshot, namespace and state filter."""

    mark: Watermark
    items: tuple[ListedItem, ...]
    cursor: str | None


def _rows(
    db: sqlite3.Connection,
    pins: Mapping[str, str],
    visible: frozenset[str],
    items: list[dict[str, object]],
) -> Iterator[ListedItem]:
    definitions = {str(i["id"]): i for i in items}
    if (
        len(definitions) != len(items)
        or definitions.keys() != pins.keys()
        or not visible <= pins.keys()
    ):
        raise ValueError("incomplete listing definitions")
    for uid, row in definitions.items():
        digest = jcs_sha256({k: v for k, v in row.items() if k != "definition_sha256"})
        if pins[uid] != digest or row.get("definition_sha256", digest) != digest:
            raise ValueError("changed listing definition")
    graph = dependency_graph(items)
    if graph.keys() != pins.keys() or any(not deps <= pins.keys() for deps in graph.values()):
        raise ValueError("unresolved listing dependency")
    scores = explain_priorities(visible, items)
    for uid, status in _states(db, pins, visible):
        score = cast(float, scores[uid]["wsjf_score"])
        if not _STATE.fullmatch(status) or not math.isfinite(score) or score < 0:
            raise ValueError("invalid listing row")
        yield ListedItem(uid, status, str(scores[uid]["inherited_band"]), score)


def _states(
    db: sqlite3.Connection, pins: Mapping[str, str], visible: frozenset[str]
) -> Iterator[tuple[str, str]]:
    """Check hidden prerequisites too, without issuing a query per item."""
    remaining = set(pins)
    for uid, scope, status, digest in db.execute(
        "SELECT item_id,namespace,state,definition_sha256 FROM uwg_items"
    ):
        if uid not in remaining:
            continue
        if digest != pins[uid] or uid.partition("-")[0] != scope:
            raise ValueError("listing disagrees with journal")
        remaining.remove(uid)
        if uid in visible:
            yield uid, status
    if remaining:
        raise ValueError("missing listing item")


def _version(db: sqlite3.Connection) -> int:
    return int(db.execute("PRAGMA data_version").fetchone()[0])


class _Listing:
    """One scoped reader over an offline, rebuildable service index."""

    def __init__(
        self,
        journal: sqlite3.Connection,
        generation: int,
        index: sqlite3.Connection,
        grant: ReadGrant,
        current: Callable[[], ReadGrant | None],
    ) -> None:
        self._prefix = ""
        self._journal = journal
        self._index = index
        self._grant = grant
        self._current = current
        self._active = True
        self._versions = (generation, _version(index))

    def _check(self) -> None:
        # A failed or interrupted lookup permanently retires this reader.
        if not self._active:
            raise ValueError("retired listing")
        self._active = False
        if self._current() is not self._grant or monotonic_ns() >= self._grant.expires_ns:
            raise ValueError("inactive listing grant")
        if (_version(self._journal), _version(self._index)) != self._versions:
            raise ValueError("listing snapshot changed")
        self._active = True

    def list_items(
        self,
        namespace: str,
        *,
        state: str | None = None,
        cursor: str | None = None,
        limit: int = 100,
    ) -> Page:
        """Read at most 100 results, rejecting stale or cross-filter cursors."""
        self._check()
        if namespace != self._grant.namespace or (
            state is not None and not _STATE.fullmatch(state)
        ):
            raise ValueError("invalid listing scope")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid listing limit")
        scope = (namespace, self._prefix + (state or ""))
        start = ("", 0.0, "")
        if cursor is not None:
            if not isinstance(cursor, str) or not re.fullmatch("[0-9a-f]{64}", cursor):
                raise ValueError("malformed listing cursor")
            point = self._index.execute(
                "SELECT inherited_band,inverse_score,item_id FROM uwg_items_index "
                "WHERE cursor=? AND namespace=? AND filter_state=?",
                (cursor, *scope),
            ).fetchone()
            if point is None:
                raise ValueError("unknown listing cursor")
            start = point
        rows = self._index.execute(_PAGE, (*scope, *start, limit + 1)).fetchall()
        result = tuple(
            ListedItem(uid, status, band, -inverse)
            for band, inverse, uid, status, _ in rows[:limit]
        )
        self._check()
        return Page(self._grant.mark, result, rows[limit - 1][-1] if len(rows) > limit else None)


def _reset(index: sqlite3.Connection) -> None:
    schema = index.execute("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL").fetchall()
    if schema and schema != [(_SCHEMA,)]:
        raise ValueError("incompatible listing index")
    if schema:
        index.execute("DELETE FROM uwg_items_index")
    else:
        index.execute(_SCHEMA)


def _insert(
    index: sqlite3.Connection, namespace: str, prefix: str, rows: Iterator[ListedItem]
) -> None:
    index.executemany(
        "INSERT INTO uwg_items_index VALUES (?,?,?,?,?,?,lower(hex(randomblob(32))))",
        (
            (namespace, prefix + scope, row.inherited_band, -row.wsjf_score, row.item_id, row.state)
            for row in rows
            for scope in ("", row.state)
        ),
    )


def _head(db: sqlite3.Connection, mark: Watermark) -> None:
    head = db.execute(
        "SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1"
    ).fetchone()
    if type(mark.uwgseq) is not int or head != (mark.uwgseq, mark.event_sha256):
        raise ValueError("stale listing watermark")


@contextmanager
def rebuild_index(
    volume: ServiceVolume,
    raw: bytes,
    *,
    expected_sha256: str,
    items: list[dict[str, object]],
    current: Callable[[], ReadGrant | None],
) -> Iterator[_Listing]:
    """Replace only an empty or recognised offline index. Rebuild after any drift."""
    grant = current()
    if grant is None:
        raise ValueError("missing listing grant")
    with (
        volume.reader_snapshot(raw, expected_sha256=expected_sha256) as (db, generation),
        closing(
            sqlite3.connect((volume.directory / "index.sqlite").as_uri() + "?mode=rw", uri=True)
        ) as index,
    ):
        listing = _Listing(db, generation, index, grant, current)
        listing._check()
        _head(db, grant.mark)
        with transaction(index):
            _reset(index)
            _insert(
                index,
                grant.namespace,
                "",
                _rows(db, grant.definition_pins, grant.visible, deepcopy(items)),
            )
            listing._check()
        listing._check()
        yield listing


class ReaderPool:
    """One host-owned generation. Attach seats on the service event loop."""

    def __init__(
        self,
        db: sqlite3.Connection,
        index: sqlite3.Connection,
        mark: Watermark,
        pins: Mapping[str, str],
        items: list[dict[str, object]],
        *,
        generation: int | None = None,
    ) -> None:
        self._db = db
        if generation is None:
            generation = _version(db)
        self._index = index
        self._mark = mark
        self._pins = dict(pins)
        self._versions = (generation, _version(index))
        self._readers: dict[int, _Listing] = {}
        self._withdrawn = False
        _head(db, mark)
        self._ranked = {
            r.item_id: r for r in _rows(db, self._pins, frozenset(self._pins), deepcopy(items))
        }
        with transaction(index):
            self._check()
            _reset(index)

    def _check(self) -> None:
        if self._versions != (_version(self._db), _version(self._index)):
            raise ValueError("stale reader pool")

    def _stage_reader(
        self, binding: SeatBinding, current: Callable[[SeatBinding], ReadGrant | None]
    ) -> _Listing:
        grant = current(binding)
        if (
            grant is None
            or grant.mark != self._mark
            or grant.definition_pins != self._pins
            or not grant.visible <= self._ranked.keys()
        ):
            raise PermissionError("incompatible reader grant")
        reader = _Listing(self._db, self._versions[0], self._index, grant, lambda: current(binding))
        prefix = secrets.token_hex(16) + ":"
        reader._prefix = prefix
        self._check()
        reader._check()
        _insert(self._index, grant.namespace, prefix, (self._ranked[k] for k in grant.visible))
        reader._check()
        return reader

    def _retire(self, keys: tuple[int, ...]) -> None:
        # Pool shutdown may have already revoked outstanding attachment contexts.
        if not self._readers or not keys:
            return
        retired = [self._readers.pop(key) for key in keys]
        with transaction(self._index):
            if _version(self._index) != self._versions[1]:
                return
            if not self._readers:
                _reset(self._index)
                return
            self._index.executemany(
                "DELETE FROM uwg_items_index WHERE namespace=? "
                "AND filter_state>=? AND filter_state<?",
                ((r._grant.namespace, r._prefix, r._prefix + "{") for r in retired),
            )

    @contextmanager
    def attach_group(
        self,
        bindings: tuple[SeatBinding, ...],
        *,
        current: Callable[[SeatBinding], ReadGrant | None],
    ) -> Iterator[None]:
        """Attach all seats atomically and retire only this group's private ranges."""
        self._require_live()
        staged: dict[int, _Listing] = {}
        with transaction(self._index):
            for binding in bindings:
                key = id(binding)
                if key in staged or key in self._readers:
                    raise ValueError("reader already attached")
                staged[key] = self._stage_reader(binding, current)
            for reader in staged.values():
                reader._check()
            self._check()
        self._readers.update(staged)
        try:
            yield
        finally:
            if not self._withdrawn:
                self._retire(tuple(staged))

    @contextmanager
    def attach(
        self, binding: SeatBinding, *, current: Callable[[SeatBinding], ReadGrant | None]
    ) -> Iterator[None]:
        """Install a private range for one exact connection. Never share its cursors."""
        with self.attach_group((binding,), current=current):
            yield

    def _require_live(self) -> None:
        if self._withdrawn:
            raise PermissionError("withdrawn reader pool")

    def page(
        self,
        db: sqlite3.Connection,
        binding: SeatBinding,
        namespace: str,
        params: Mapping[str, object],
        recheck: Callable[[], None],
    ) -> Page:
        """Resolve an authenticated seat after service admission on the same journal."""
        self._require_live()
        reader = self._readers.get(id(binding))
        if reader is None or _main_path(db) != _main_path(self._db):
            raise PermissionError("unbound listing reader")
        state, cursor, limit = params.get("state"), params.get("cursor"), params.get("limit", 100)
        if (
            params.keys() - {"state", "cursor", "limit"}
            or (state is not None and not isinstance(state, str))
            or (cursor is not None and not isinstance(cursor, str))
            or type(limit) is not int
        ):
            raise ValueError("invalid listing parameters")
        page = reader.list_items(namespace, state=state, cursor=cursor, limit=limit)
        recheck()
        reader._check()
        return page


def _main_path(db: sqlite3.Connection) -> str:
    return str(next(path for _, name, path in db.execute("PRAGMA database_list") if name == "main"))


@contextmanager
def rebuild_pool(
    volume: ServiceVolume,
    raw: bytes,
    *,
    expected_sha256: str,
    mark: Watermark,
    definition_pins: Mapping[str, str],
    items: list[dict[str, object]],
    check_same_thread: bool = True,
) -> Iterator[ReaderPool]:
    """Verify one shared snapshot and score it once before attaching readers."""
    with (
        volume.reader_snapshot(
            raw, expected_sha256=expected_sha256, check_same_thread=check_same_thread
        ) as (db, generation),
        closing(
            sqlite3.connect(
                (volume.directory / "index.sqlite").as_uri() + "?mode=rw",
                uri=True,
                check_same_thread=check_same_thread,
            )
        ) as index,
    ):
        pool = ReaderPool(db, index, mark, definition_pins, items, generation=generation)
        try:
            yield pool
        finally:
            pool._withdrawn = True
            pool._retire(tuple(pool._readers))


class ReaderHost:
    """Own one generation on the service loop. Close on shutdown or trust loss."""

    def __init__(self, volume: ServiceVolume) -> None:
        self._volume = volume
        self._pool: ReaderPool | None = None
        self._active = ExitStack()
        self._check_same_thread = True

    def __call__(self) -> ReaderPool | None:
        """Resolve the service's current generation without performing any rebuild."""
        return self._pool

    def close(self) -> None:
        """Withdraw first, then detach every reader and discard open connections."""
        self._pool = None
        self._active.close()

    def refresh(
        self,
        raw: bytes,
        *,
        expected_sha256: str,
        mark: Watermark,
        definition_pins: Mapping[str, str],
        items: list[dict[str, object]],
        bindings: tuple[SeatBinding, ...],
        current: Callable[[SeatBinding], ReadGrant | None],
    ) -> None:
        """Replace all readers on a trusted checkpoint notification outside dispatch."""
        self.close()
        with ExitStack() as pending:
            pool = pending.enter_context(
                rebuild_pool(
                    self._volume,
                    raw,
                    expected_sha256=expected_sha256,
                    mark=mark,
                    definition_pins=definition_pins,
                    items=items,
                    check_same_thread=self._check_same_thread,
                )
            )
            pending.enter_context(pool.attach_group(bindings, current=current))
            self._active = pending.pop_all()
            self._pool = pool


@dataclass(frozen=True)
class ReaderUpdate:
    """Trusted host notification. Transfer ownership of definitions to the consumer."""

    raw: bytes
    expected_sha256: str
    mark: Watermark
    definition_pins: Mapping[str, str]
    items: list[dict[str, object]]
    bindings: tuple[SeatBinding, ...]


@dataclass(frozen=True, eq=False)
class SignedReaderUpdate:
    """Host-owned publication and independent checkpoint for a single reader generation."""

    raw: bytes
    expected_sha256: str
    mark: Watermark
    bindings: tuple[SeatBinding, ...]
    source: Snapshot
    envelope: Document
    service_key: Document

    def _verify(self) -> ReaderUpdate:
        if any(b.peer.destination.hub != self.source.hub for b in self.bindings):
            raise PermissionError("reader publication hub mismatch")
        graph = self.source.read(self.envelope, self.service_key)
        pins = {uid: str(row["definition_sha256"]) for uid, row in graph.items()}
        return ReaderUpdate(
            self.raw, self.expected_sha256, self.mark, pins, list(graph.values()), self.bindings
        )


async def _offload[T](operation: Callable[[], T]) -> T:
    """Drain the owner before cancellation can release or reuse its connections."""
    future = asyncio.get_running_loop().run_in_executor(None, operation)
    cancelled = False
    while not future.done():
        try:
            await asyncio.wait((future,))
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        # A worker refusal must not send a cancelled supervisor back to its stream.
        future.exception()
        raise asyncio.CancelledError
    return future.result()


class ReaderFeed:
    """Follow one trusted host stream on the service loop. Never consume RPC bodies."""

    def __init__(self, volume: ServiceVolume) -> None:
        self._host = ReaderHost(volume)
        self._host._check_same_thread = False
        self._published: ReaderPool | None = None
        self._running = False

    def __call__(self) -> ReaderPool | None:
        """Return only a fully revalidated generation owned by the service loop."""
        return self._published

    async def _withdraw(self) -> None:
        self._published = None
        pool = self._host()
        if pool is not None:
            pool._withdrawn = True
            await _offload(self._host.close)

    async def _prepare(
        self, update: ReaderUpdate, current: Callable[[SeatBinding], ReadGrant | None]
    ) -> None:
        captured: dict[int, ReadGrant | None] | None = {
            id(binding): current(binding) for binding in update.bindings
        }

        def resolve(binding: SeatBinding) -> ReadGrant | None:
            return current(binding) if captured is None else captured[id(binding)]

        def build() -> None:
            self._host.refresh(
                update.raw,
                expected_sha256=update.expected_sha256,
                mark=update.mark,
                definition_pins=update.definition_pins,
                items=update.items,
                bindings=update.bindings,
                current=resolve,
            )

        await _offload(build)
        captured = None
        pool = cast(ReaderPool, self._host())
        for reader in pool._readers.values():
            reader._check()
        pool._check()
        self._published = pool

    async def follow(
        self,
        updates: AsyncIterator[ReaderUpdate | None],
        *,
        current: Callable[[SeatBinding], ReadGrant | None],
    ) -> None:
        """Withdraw on a gap, failed verification, cancellation or end of stream."""
        await self._drive(updates, lambda update: self._prepare(update, current))

    async def _drive[T](
        self, updates: AsyncIterator[T | None], install: Callable[[T], Awaitable[None]]
    ) -> None:
        if self._running:
            raise RuntimeError("reader feed already running")
        self._running = True
        try:
            async for update in updates:
                await self._withdraw()
                if update is not None:
                    await install(update)
        finally:
            try:
                await self._withdraw()
            finally:
                self._running = False

    async def follow_signed(
        self,
        updates: AsyncIterator[SignedReaderUpdate | None],
        *,
        publication: Callable[[], SignedReaderUpdate | None],
        current: Callable[[SeatBinding], ReadGrant | None],
    ) -> None:
        """Require a live host decision and signed Git definitions before serving each view."""
        await self._drive(
            updates, lambda update: self._install_signed(update, publication, current)
        )

    async def _install_signed(
        self,
        update: SignedReaderUpdate,
        publication: Callable[[], SignedReaderUpdate | None],
        current: Callable[[SeatBinding], ReadGrant | None],
    ) -> None:
        if publication() is not update:
            raise PermissionError("withdrawn reader publication")

        def resolve(binding: SeatBinding) -> ReadGrant | None:
            return current(binding) if publication() is update else None

        await self._prepare(await _offload(update._verify), resolve)


class ReaderSession:
    """Own a signed feed for exactly one authenticated service connection."""

    def __init__(
        self,
        volume: ServiceVolume,
        updates: AsyncGenerator[SignedReaderUpdate | None, None],
        *,
        publication: Callable[[], SignedReaderUpdate | None],
        current: Callable[[SeatBinding], ReadGrant | None],
        rejected: Callable[[str], None],
    ) -> None:
        self._volume = volume
        self._feed = ReaderFeed(volume)
        self._updates = updates
        self._publication = publication
        self._current = current
        self._rejected = rejected
        self._used = False
        self._open = False

    def __call__(self) -> ReaderPool | None:
        """Withdraw immediately on service exit even if a worker is still draining."""
        return self._feed() if self._open else None

    @asynccontextmanager
    async def running(self, hub: str) -> AsyncIterator[None]:
        """Wait for new host decisions after refusal. Never retry a cached update."""
        if self._used:
            raise RuntimeError("reader session already used")
        self._used = True

        async def install(update: SignedReaderUpdate) -> None:
            try:
                if update.source.hub != hub:
                    raise PermissionError("wrong service hub")
                await self._feed._install_signed(update, self._publication, self._current)
            except (ValueError, OSError, LookupError, sqlite3.Error) as exc:
                await self._feed._withdraw()
                self._rejected(type(exc).__name__)

        async with aclosing(self._updates), asyncio.TaskGroup() as tasks:
            self._open = True
            worker = tasks.create_task(self._feed._drive(self._updates, install))
            try:
                yield
            finally:
                self._open = False
                worker.cancel()
