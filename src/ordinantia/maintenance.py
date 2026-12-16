# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host-only lease expiry and scratch cleanup
"""Durable expiry queue for a trusted host on the journal writer loop.

A cleanup worker resolves an isolated scratch allocation by item and grant
epoch. Never follow a path from a work request. Acknowledge only after the
worker has verified zero remaining bytes. Crashes may repeat cleanup.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import cast

from . import leases
from .jcs import jcs_sha256
from .journal import Outcome, Request

HOST = "ordinantia:lease-maintenance"


@dataclass(frozen=True)
class Cleanup:
    """Identity of the expired allocation, independent of any later lease."""

    namespace: str
    item: str
    epoch: int
    holder: str


@dataclass(frozen=True)
class HostRequest(Request):
    """Internal request constructed by the service, never decoded from a frame."""

    allocation: Cleanup
    observed: datetime


def request(job: Cleanup, method: str, now: datetime) -> HostRequest:
    """Use distinct deterministic retry keys per namespace, grant and operation."""
    if type(job.epoch) is not int or job.epoch < 1:
        raise ValueError("invalid grant epoch")
    params = {"grant_epoch": job.epoch, "holder": job.holder}
    key = jcs_sha256([method, job.namespace, job.item, params])
    return HostRequest(HOST, key, job.namespace, job.item, method, params, job, now)


def due(db: sqlite3.Connection, namespace: str, now: datetime, limit: int) -> list[Cleanup]:
    """Select a bounded batch. Each observation is checked again under the lock."""
    if now.utcoffset() is None or type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("expected aware clock and batch size 1..1000")
    rows = db.execute(
        "SELECT namespace,item_id,fencing_epoch,seat_id FROM uwg_leases "
        "JOIN uwg_items USING(item_id) WHERE namespace=? AND lease_kind='exec' "
        "AND expires_at_utc<=? ORDER BY expires_at_utc,item_id LIMIT ?",
        (namespace, now.astimezone(UTC).isoformat(timespec="microseconds"), limit),
    )
    return [Cleanup(*row) for row in rows]


def pending(db: sqlite3.Connection, namespace: str) -> list[Cleanup]:
    """Recover outstanding scratch work after a host restart."""
    rows = db.execute(
        "SELECT namespace,item_id,grant_epoch,holder FROM uwg_cleanup "
        "JOIN uwg_items USING(item_id) WHERE namespace=? ORDER BY item_id",
        (namespace,),
    )
    return [Cleanup(*row) for row in rows]


def expire(db: sqlite3.Connection, req: Request) -> Outcome:
    """Atomically fence the overdue grant, charge a fault and enqueue cleanup."""
    host = cast(HostRequest, req)
    job = host.allocation
    if not leases.expire(db, job.item, "exec", job.epoch, host.observed):
        raise PermissionError("grant no longer overdue")
    row = db.execute(
        "UPDATE uwg_items SET state='ready',unclean_attempt_count=unclean_attempt_count+1 "
        "WHERE namespace=? AND item_id=? AND current_epoch=? "
        "AND state IN ('claimed','in_progress') "
        "RETURNING current_epoch,unclean_attempt_count",
        (job.namespace, job.item, job.epoch + 1),
    ).fetchone()
    if row is None:
        raise PermissionError("inconsistent execution state")
    db.execute(
        "INSERT INTO uwg_cleanup(item_id,grant_epoch,holder) VALUES (?,?,?)",
        (job.item, job.epoch, job.holder),
    )
    return Outcome(
        row[0],
        {**req.params, "state": "ready", "unclean_attempt_count": row[1]},
        {"item": job.item, "epoch": row[0]},
    )


def confirm(db: sqlite3.Connection, req: Request) -> Outcome:
    """Clear the exact expired allocation after trusted local reclamation."""
    job = cast(HostRequest, req).allocation
    removed = db.execute(
        "DELETE FROM uwg_cleanup WHERE item_id=? AND grant_epoch=? AND holder=? "
        "AND EXISTS (SELECT 1 FROM uwg_items WHERE item_id=? AND namespace=? AND current_epoch=?)",
        (job.item, job.epoch, job.holder, job.item, job.namespace, job.epoch + 1),
    )
    if removed.rowcount != 1:
        raise PermissionError("stale cleanup acknowledgement")
    return Outcome(job.epoch + 1, {**req.params, "scratch_bytes": 0}, {"item": job.item})
