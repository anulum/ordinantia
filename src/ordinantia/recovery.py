# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline journal recovery rehearsal
"""Compare committed history with independently pinned pre-K2 checkpoints.

The caller records exclusive batches at service boundaries such as hourly
ticks or clean shutdown. These unsigned records never authorize dispatch.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .crypto import merkle_leaf_hash, merkle_node_hash
from .jcs import jcs_sha256
from .journal import audit, verified_digests


@dataclass(frozen=True)
class Checkpoint:
    """Merkle root over raw event digest bytes for an inclusive sequence range."""

    first: int
    last: int
    root: str
    signature_status: str = "unsigned_pre_k2_dry_run"


@dataclass(frozen=True)
class Rehearsal:
    """Separate externally pinned history from subsequent locally consistent rows."""

    pinned_through: int
    observed_through: int
    namespace_tips: dict[str, str]


class _Tree:
    """Keep only one completed subtree for each occupied binary digit."""

    def __init__(self) -> None:
        self.peaks: dict[int, bytes] = {}

    def add(self, digest: str) -> None:
        """Append a leaf and combine consecutive subtrees of equal height."""
        node = merkle_leaf_hash(bytes.fromhex(digest))
        height = 0
        while height in self.peaks:
            node = merkle_node_hash(self.peaks.pop(height), node)
            height += 1
        self.peaks[height] = node

    def root(self) -> str:
        """Fold the youngest subtree into its older left siblings."""
        heights = iter(sorted(self.peaks))
        node = self.peaks[next(heights)]
        for height in heights:
            node = merkle_node_hash(self.peaks[height], node)
        return node.hex()


def _require_committed(db: sqlite3.Connection) -> None:
    if db.in_transaction:
        raise ValueError("recovery requires a fresh committed snapshot")


def capture_dry_run(db: sqlite3.Connection, after: int = 0) -> Checkpoint:
    """Capture all new rows after the previous externally retained boundary."""
    _require_committed(db)
    if type(after) is not int or after < 0:
        raise ValueError("invalid checkpoint boundary")
    return _capture_interval(db, after)


def _capture_interval(db: sqlite3.Connection, after: int) -> Checkpoint:
    """Read a verified interval within the caller's snapshot."""
    tree = _Tree()
    last = 0
    for last, (_, digest) in enumerate(verified_digests(db), 1):
        if last > after:
            tree.add(digest)
    if last <= after:
        raise ValueError("no new committed events")
    return Checkpoint(after + 1, last, tree.root())


def manifest_digest(checkpoints: Iterable[Checkpoint]) -> str:
    """Pin the ordered intervals and their status separately from the database."""
    return jcs_sha256(
        {
            "schema": "ordinantia.uwg.rehearsal.v1",
            "intervals": [[c.first, c.last, c.root, c.signature_status] for c in checkpoints],
        }
    )


def _checked_intervals(checkpoints: Iterable[Checkpoint], pin: str) -> tuple[Checkpoint, ...]:
    intervals = tuple(checkpoints)
    if not intervals or manifest_digest(intervals) != pin:
        raise ValueError("missing or mismatched recovery manifest")
    previous = 0
    for c in intervals:
        if (
            c.signature_status != "unsigned_pre_k2_dry_run"
            or type(c.first) is not int
            or type(c.last) is not int
            or c.first != previous + 1
            or c.last < c.first
        ):
            raise ValueError("invalid dry-run interval")
        previous = c.last
    return intervals


def rehearse_recovery(
    db: sqlite3.Connection, checkpoints: Iterable[Checkpoint], *, expected_manifest_sha256: str
) -> Rehearsal:
    """Verify every pinned interval plus the unanchored tail in one read snapshot."""
    intervals = _checked_intervals(checkpoints, expected_manifest_sha256)
    _require_committed(db)
    return _scan(db, intervals, None)


def rehearse_tree_heads(
    db: sqlite3.Connection, checkpoints: Iterable[Checkpoint], *, expected_manifest_sha256: str
) -> tuple[Checkpoint, ...]:
    """Derive unsigned cumulative heads at verified interval boundaries.

    Each returned range starts at genesis. These overlapping heads cannot
    replace the disjoint recovery manifest. Verify the entire journal before
    returning any head, excluding the unpinned tail from the results.
    """
    intervals = _checked_intervals(checkpoints, expected_manifest_sha256)
    _require_committed(db)
    cumulative = _Tree()
    heads: list[Checkpoint] = []

    def collect(seq: int, digest: str) -> None:
        if seq <= intervals[-1].last:
            cumulative.add(digest)
            if seq == intervals[len(heads)].last:
                heads.append(Checkpoint(1, seq, cumulative.root()))

    _scan(db, intervals, collect)
    return tuple(heads)


def verify_restart(
    db: sqlite3.Connection,
    checkpoints: tuple[Checkpoint, ...],
    expected_manifest_sha256: str | None,
) -> None:
    """Check the service's locked startup snapshot before accepting a writer.

    A supplied external pin requires the complete ordered rehearsal manifest.
    Without one, only internal consistency can be established.
    """
    if not db.in_transaction:
        raise ValueError("restart requires the service startup transaction")
    if expected_manifest_sha256 is None:
        if checkpoints:
            raise ValueError("missing recovery manifest pin")
        audit(db)
    else:
        _scan(db, _checked_intervals(checkpoints, expected_manifest_sha256), None)


def _scan(
    db: sqlite3.Connection,
    intervals: tuple[Checkpoint, ...],
    observe: Callable[[int, str], None] | None,
) -> Rehearsal:
    pending = iter(intervals)
    current = next(pending)
    tips: dict[str, str] = {}
    tree = _Tree()
    seq = 0
    for seq, (namespace, digest) in enumerate(verified_digests(db), 1):
        if observe is not None:
            observe(seq, digest)
        tips[namespace] = digest
        if seq > intervals[-1].last:
            continue
        tree.add(digest)
        if seq == current.last:
            if tree.root() != current.root:
                raise ValueError("checkpoint root mismatch")
            current = next(pending, current)
            tree = _Tree()
    if seq < intervals[-1].last:
        raise ValueError("journal truncated before checkpoint")
    return Rehearsal(intervals[-1].last, seq, tips)


@dataclass(frozen=True)
class Watermark:
    """Last contiguous acknowledged sequence and its full journal digest."""

    uwgseq: int
    event_sha256: str


@dataclass(frozen=True)
class NotificationPlan:
    """Offline event references and the latest board refresh target, without payloads."""

    history: Rehearsal
    events: tuple[Watermark, ...]
    board_refresh: Watermark | None


def _position(mark: Watermark | None) -> int:
    if mark is None:
        return 0
    if type(mark.uwgseq) is not int or mark.uwgseq < 1:
        raise ValueError("invalid notification watermark")
    return mark.uwgseq


def rehearse_notifications(
    db: sqlite3.Connection,
    checkpoints: Iterable[Checkpoint],
    *,
    expected_manifest_sha256: str,
    events_ack: Watermark | None,
    board_ack: Watermark | None,
    limit: int = 100,
) -> NotificationPlan:
    """Plan a bounded retry batch against one fully checked journal snapshot.

    Provide independently retained acknowledgements for each topic, or None
    for no acknowledgement. Only advance after delivery. A board refresh is
    a snapshot request at the journal head, deferred until the final batch
    and ordered after its event acknowledgements. Never execute a transition.
    """
    # Iterating a lazy source may itself start a transaction on this connection.
    checkpoints = tuple(checkpoints)
    _require_committed(db)
    return _notification_plan(
        db, checkpoints, expected_manifest_sha256, events_ack, board_ack, limit
    )


def _notification_plan(
    db: sqlite3.Connection,
    checkpoints: Iterable[Checkpoint],
    expected_manifest_sha256: str,
    events_ack: Watermark | None,
    board_ack: Watermark | None,
    limit: int,
) -> NotificationPlan:
    """Verify history and collect references in the caller's committed snapshot."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("invalid notification limit")
    start = _position(events_ack)
    board = _position(board_ack)
    batch: list[Watermark] = []
    head: Watermark | None = None

    def collect(seq: int, digest: str) -> None:
        nonlocal head
        head = Watermark(seq, digest)
        if (seq == start and head != events_ack) or (seq == board and head != board_ack):
            raise ValueError("notification watermark digest mismatch")
        if start < seq <= start + limit:
            batch.append(head)

    history = _scan(db, _checked_intervals(checkpoints, expected_manifest_sha256), collect)
    end = history.observed_through
    if max(start, board) > end:
        raise ValueError("notification watermark beyond journal")
    refresh = head if board < end <= start + limit else None
    return NotificationPlan(history, tuple(batch), refresh)
