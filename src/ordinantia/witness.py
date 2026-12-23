# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — unsigned witness rehearsal
"""Reconstruct unsigned checkpoints offline. No signing or publication entry point."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass

from .crypto import compute_merkle_root, generate_consistency_proof
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import verified_digests
from .leases import transaction

_LEAF = "uwg.event.v1.jcs-sha256"
_MAX_INT = 2**53 - 1


@dataclass(frozen=True)
class Boundary:
    """Externally retained checkpoint or genesis, never taken from the offered frame."""

    journal_instance: str
    epoch: int
    seq: int
    root: str
    sha256: str


@dataclass(frozen=True)
class Draft:
    """Canonical local rehearsal bytes and their proposed next boundary."""

    previous: Boundary
    frame: bytes
    boundary: Boundary


def genesis(journal_instance: str, epoch: int) -> Boundary:
    """Derive a starting pin from independently configured journal identity."""
    if (
        not re.fullmatch(r"[!-~]+", journal_instance)
        or type(epoch) is not int
        or not 0 < epoch <= _MAX_INT
    ):
        raise ValueError("invalid witness identity")
    pin = jcs_sha256(
        dict(
            schema="uwg.genesis.draft1", journal_instance=journal_instance, epoch=epoch, leaf=_LEAF
        )
    )
    return Boundary(journal_instance, epoch, 0, "", pin)


def _validate_pins(previous: Boundary, policy_sha256: str) -> None:
    """Check both external pins before reading journal entries."""
    for pin in (previous.sha256, policy_sha256):
        if not re.fullmatch("[0-9a-f]{64}", pin):
            raise ValueError("invalid witness pin")


def reconstruct(db: sqlite3.Connection, previous: Boundary, end: int, policy_sha256: str) -> Draft:
    """Recompute an exact interval from one committed snapshot and external policy pin.

    Callers must retain the previous boundary outside the source journal.
    Policy authorization belongs to the independent reviewer. This function
    only binds the supplied digest and cannot approve it.
    """
    start = previous.seq
    initial = genesis(previous.journal_instance, previous.epoch)
    if (
        db.in_transaction
        or type(start) is not int
        or type(end) is not int
        or not 0 <= start < end <= _MAX_INT
    ):
        raise ValueError("invalid witness interval or uncommitted snapshot")
    _validate_pins(previous, policy_sha256)
    leaves: list[bytes] = []
    affected: set[str] = set()
    for seq, (namespace, digest) in enumerate(verified_digests(db), 1):
        if seq <= end:
            leaves.append(bytes.fromhex(digest))
            if seq > start:
                affected.add(namespace)
    if len(leaves) != end:
        raise ValueError("incomplete witness interval")
    proof: list[str] = []
    if start:
        if compute_merkle_root(leaves[:start]).hex() != previous.root:
            raise ValueError("changed witnessed prefix")
        proof = [node.hex() for node in generate_consistency_proof(leaves, start).consistency_path]
    elif previous != initial:
        raise ValueError("wrong genesis")
    root = compute_merkle_root(leaves).hex()
    payload = dict(
        schema="uwg.witness.draft1",
        signature_status="unsigned_pre_k2_dry_run",
        journal_instance=previous.journal_instance,
        epoch=previous.epoch,
        leaf=_LEAF,
        previous_sha256=previous.sha256,
        policy_sha256=policy_sha256,
        first=start + 1,
        seq=end,
        interval_root=compute_merkle_root(leaves[start:]).hex(),
        root=root,
        namespaces=sorted(affected),
    )
    frame = canonicalise_jcs(dict(payload=payload, proof=proof)).encode()
    return Draft(
        previous,
        frame,
        Boundary(previous.journal_instance, previous.epoch, end, root, jcs_sha256(payload)),
    )


def verify_draft(
    db: sqlite3.Connection, previous: Boundary, end: int, policy_sha256: str, offered: bytes
) -> Boundary:
    """Accept only the exact canonical offline frame without decoding untrusted bytes."""
    expected = reconstruct(db, previous, end, policy_sha256)
    if expected.frame != offered:
        raise ValueError("witness frame mismatch")
    return expected.boundary


RETRY_SCHEMA = """
CREATE TABLE witness_attempts (
    id INTEGER PRIMARY KEY, journal TEXT NOT NULL, epoch INTEGER NOT NULL,
    seq INTEGER NOT NULL, digest TEXT NOT NULL, frame BLOB NOT NULL,
    tick INTEGER NOT NULL, attempt INTEGER NOT NULL, verdict TEXT NOT NULL,
    sent INTEGER CHECK (sent IN (0, 1))
);
CREATE INDEX witness_by_journal ON witness_attempts(journal, id);
CREATE INDEX witness_by_tuple ON witness_attempts(journal, epoch, seq, id);
CREATE INDEX witness_progress ON witness_attempts(journal, id)
    WHERE verdict IN ('RECORDED','UNAVAILABLE');
"""


class PendingAttempt(RuntimeError):
    """The journal requires reconciliation before another attempt or complete export."""


def _check_pending(log: sqlite3.Connection, journal: str) -> None:
    if log.execute("SELECT 1 FROM witness_pending WHERE journal=?", (journal,)).fetchone():
        raise PendingAttempt("pending witness reservation")


def _pending_schema(log: sqlite3.Connection) -> bool:
    count: int = log.execute(
        "SELECT count(*) FROM sqlite_master WHERE "
        "(type='table' AND name='witness_pending') OR "
        "(type='trigger' AND name='witness_pending_guard' AND tbl_name='witness_attempts')"
    ).fetchone()[0]
    if count == 1:
        raise PendingAttempt("incomplete reservation schema")
    return count == 2


def _prepare(log: sqlite3.Connection, journal: str) -> None:
    if not _has_dispatch_column(log):
        # Preserve old counters and leave unknown historical dispatches NULL.
        log.execute("ALTER TABLE witness_attempts ADD COLUMN sent INTEGER CHECK (sent IN (0, 1))")
    if _pending_schema(log):
        _check_pending(log, journal)
        return
    log.execute(
        "CREATE TABLE IF NOT EXISTS witness_pending (journal TEXT PRIMARY KEY NOT NULL,"
        "epoch INTEGER NOT NULL,seq INTEGER NOT NULL,digest TEXT NOT NULL,frame BLOB NOT NULL,"
        "tick INTEGER NOT NULL,attempt INTEGER NOT NULL) WITHOUT ROWID"
    )
    # A previous writer knows only witness_attempts. Refuse its write during the gap.
    log.execute(
        "CREATE TRIGGER IF NOT EXISTS witness_pending_guard BEFORE INSERT ON witness_attempts "
        "WHEN EXISTS(SELECT 1 FROM witness_pending WHERE journal=NEW.journal) "
        "BEGIN SELECT RAISE(ABORT, 'pending witness reservation'); END"
    )


def _has_dispatch_column(log: sqlite3.Connection) -> bool:
    return any(row[1] == "sent" for row in log.execute("PRAGMA table_info(witness_attempts)"))


def attempt_trace(log: sqlite3.Connection, journal_instance: str) -> tuple[dict[str, object], ...]:
    """Return a complete committed offline trace without exporting the witness frames.

    The sent flag records a simulated dispatch. A legacy row cannot attest
    to dispatch. Refuse the whole trace if that evidence is absent.
    """
    if log.in_transaction:
        raise ValueError("uncommitted attempt log")
    log.execute("BEGIN")
    try:
        return _snapshot(log, journal_instance)
    finally:
        log.execute("ROLLBACK")


def _snapshot(log: sqlite3.Connection, journal_instance: str) -> tuple[dict[str, object], ...]:
    if _pending_schema(log):
        _check_pending(log, journal_instance)
    if not _has_dispatch_column(log):
        raise ValueError("missing dispatch evidence")
    records = []
    for epoch, seq, digest, tick, count, verdict, sent in log.execute(
        "SELECT epoch,seq,digest,tick,attempt,verdict,sent FROM witness_attempts "
        "WHERE journal=? ORDER BY id",
        (journal_instance,),
    ):
        if sent not in (0, 1):
            raise ValueError("missing dispatch evidence")
        records.append(
            {
                "key": [journal_instance, epoch, seq],
                "digest": digest,
                "time": tick,
                "attempt": count,
                "result": verdict,
                "sent": bool(sent),
            }
        )
    return tuple(records)


def rehearse_attempt(log: sqlite3.Connection, draft: Draft, *, tick: int, available: bool) -> str:
    """Record one simulated outcome for a locally reconstructed draft in a separate log.

    Use a dedicated rehearsal database initialised once with RETRY_SCHEMA.
    Supply elapsed whole seconds on the same timeline after reopening.
    This performs no I/O to a witness. A held journal cannot be reset here.
    """
    if (
        log.in_transaction
        or type(tick) is not int
        or not 0 <= tick <= _MAX_INT
        or type(available) is not bool
    ):
        raise ValueError("invalid rehearsal input")
    head = draft.boundary
    journal = head.journal_instance
    with transaction(log):
        if log.execute("SELECT 1 FROM sqlite_master WHERE name='witness_outbox'").fetchone():
            raise PendingAttempt("bound witness log requires its original dispatcher")
        _prepare(log, journal)
        last = log.execute(
            "SELECT tick,verdict FROM witness_attempts WHERE journal=? ORDER BY id DESC LIMIT 1",
            (journal,),
        ).fetchone()
        prior = log.execute(
            "SELECT epoch,seq,digest,verdict FROM witness_attempts WHERE journal=? "
            "AND verdict IN ('RECORDED','UNAVAILABLE') ORDER BY id DESC LIMIT 1",
            (journal,),
        ).fetchone()
        # Only the first three attempts can dispatch. Later replays never reset the budget.
        same = log.execute(
            "SELECT digest,frame,tick,attempt,verdict FROM witness_attempts "
            "WHERE journal=? AND epoch=? AND seq=? ORDER BY id LIMIT 3",
            (journal, head.epoch, head.seq),
        ).fetchall()
        count = same[-1][3] if same else 0
        verdict = None
        if last and (last[1] in ("SPLIT_VIEW", "EXHAUSTED", "HELD") or tick < last[0]):
            verdict = "HELD"
        elif same and (same[0][0] != head.sha256 or same[0][1] != draft.frame):
            verdict = "SPLIT_VIEW"
        elif same and same[-1][4] in ("RECORDED", "REPLAY"):
            verdict = "REPLAY"
        elif not same and not _extends(prior, draft):
            verdict = "HELD"
        elif same and tick - same[0][2] >= 60:
            verdict = "EXHAUSTED"
        else:
            count += 1
        row = (journal, head.epoch, head.seq, head.sha256, draft.frame, tick, count)
        if verdict is not None:
            _append(log, row, verdict, False)
            return verdict
        _write_one(log, "INSERT INTO witness_pending VALUES(?,?,?,?,?,?,?)", row)

    # Only a committed reservation can reach this simulated dispatch.
    verdict = "RECORDED" if available else ("EXHAUSTED" if count >= 3 else "UNAVAILABLE")
    with transaction(log):
        _write_one(
            log,
            "DELETE FROM witness_pending WHERE journal=? AND epoch=? AND seq=? "
            "AND digest=? AND frame=? AND tick=? AND attempt=?",
            row,
        )
        _append(log, row, verdict, True)
    return verdict


def _append(log: sqlite3.Connection, row: tuple[object, ...], verdict: str, sent: bool) -> None:
    _write_one(
        log,
        "INSERT INTO witness_attempts(journal,epoch,seq,digest,frame,tick,attempt,verdict,sent) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (*row, verdict, int(sent)),
    )


def _write_one(log: sqlite3.Connection, statement: str, row: tuple[object, ...]) -> None:
    if log.execute(statement, row).rowcount != 1:
        raise PendingAttempt("witness transition did not affect exactly one row")


def _extends(prior: tuple[int, int, str, str] | None, draft: Draft) -> bool:
    """Do not adopt a gap or skip a pending delivery."""
    head = draft.boundary
    if prior is None:
        return draft.previous == genesis(head.journal_instance, head.epoch)
    return prior == (head.epoch, draft.previous.seq, draft.previous.sha256, "RECORDED")


def check_pending_delivery(
    db: sqlite3.Connection,
    log: sqlite3.Connection,
    previous: Boundary,
    end: int,
    policy_sha256: str,
    *,
    tick: int,
    attempt: int,
    observed_head: bytes,
    received: dict[str, bytes],
) -> None:
    """Compare offline snapshots with an independently retained reservation.

    Success establishes content equality only. Never infer dispatch, advance
    a boundary or remove a hold from this comparison. Supply committed,
    quiescent observations and external pins from the same rehearsal.
    """
    if (
        log.in_transaction
        or type(tick) is not int
        or not 0 <= tick <= _MAX_INT
        or type(attempt) is not int
        or not 1 <= attempt <= 3
    ):
        raise ValueError("invalid reservation observation")
    draft = reconstruct(db, previous, end, policy_sha256)
    log.execute("BEGIN")
    try:
        _match_pending(log, draft, tick, attempt)
    finally:
        log.execute("ROLLBACK")
    # Decode only the locally reconstructed frame, never the supplied evidence.
    affected = json.loads(draft.frame)["payload"]["namespaces"]
    if (
        type(observed_head) is not bytes
        or observed_head != draft.frame
        or received.keys() != set(affected)
        or any(type(value) is not bytes or value != draft.frame for value in received.values())
    ):
        raise ValueError("delivery evidence mismatch")


def _match_pending(log: sqlite3.Connection, draft: Draft, tick: int, attempt: int) -> None:
    head = draft.boundary
    key = (head.journal_instance, head.epoch, head.seq)
    if not _pending_schema(log):
        raise ValueError("missing reservation schema")
    pending = log.execute(
        "SELECT epoch,seq,digest,frame,tick,attempt FROM witness_pending WHERE journal=?",
        (head.journal_instance,),
    ).fetchone()
    if pending is None or tuple(pending) != (
        head.epoch,
        head.seq,
        head.sha256,
        draft.frame,
        tick,
        attempt,
    ):
        raise ValueError("reservation mismatch")
    recorded = log.execute(
        "SELECT epoch,seq,digest FROM witness_attempts WHERE journal=? "
        "AND verdict='RECORDED' ORDER BY id DESC LIMIT 1",
        (head.journal_instance,),
    ).fetchone()
    prior = draft.previous
    if (tuple(recorded) if recorded else None) != (
        (prior.epoch, prior.seq, prior.sha256) if prior.seq else None
    ):
        raise ValueError("reservation prior mismatch")
    retries = log.execute(
        "SELECT tick,attempt,verdict,sent,digest,frame FROM witness_attempts "
        "WHERE journal=? AND epoch=? AND seq=? ORDER BY id LIMIT 3",
        key,
    ).fetchall()
    if len(retries) != attempt - 1:
        raise ValueError("reservation counter mismatch")
    earliest = tick - 59
    for index, row in enumerate(retries, 1):
        if (
            type(row[0]) is not int
            or not max(0, earliest) <= row[0] <= tick
            or tuple(row[1:]) != (index, "UNAVAILABLE", 1, head.sha256, draft.frame)
        ):
            raise ValueError("inconsistent retry budget")
        earliest = row[0]
