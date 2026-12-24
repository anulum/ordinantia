# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host execution policy for signed dependency graphs
"""Check direct prerequisites in the same transaction as an execution claim."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from copy import deepcopy

from .journal import Document
from .seats import SeatBinding
from .service import BuildPermit, BuildPolicy
from .validator import snapshot_dependencies
from .work_graph import Snapshot


def require_completed_inputs(
    policy: BuildPolicy,
    snapshot: Snapshot,
    envelope: Document,
    service_key: Document,
    *,
    current: Callable[[], Snapshot | None],
) -> BuildPolicy:
    """Restrict a host policy to one publication without pipelining.

    Install under the host publication lock with an independently approved
    service key. Keep the lock through each claim transaction. Withdraw by
    clearing current before replacing a head or changing trust. Never reuse
    a withdrawn snapshot. This policy can only withhold a build permit.
    """
    trusted = deepcopy(snapshot)
    graph = trusted.read(envelope, service_key)
    pins = {key: str(row["definition_sha256"]) for key, row in graph.items()}
    inputs = snapshot_dependencies(list(graph.values()))

    def resolve(db: sqlite3.Connection, seat: SeatBinding, item: str) -> BuildPermit | None:
        """Check the permit and every dependency at the current journal revision."""
        if (
            not db.in_transaction
            or current() is not snapshot
            or seat.peer.destination.hub != trusted.hub
        ):
            raise PermissionError("inactive build graph")
        permit = policy(db, seat, item)
        if permit is None:
            return None
        if item not in pins or pins[item] != permit.definition_sha256:
            raise PermissionError("stale build definition")
        for dependency in inputs[item]:
            if (
                db.execute(
                    "SELECT 1 FROM uwg_items WHERE item_id=? AND namespace=? "
                    "AND definition_sha256=? AND state='done' "
                    "AND NOT EXISTS (SELECT 1 FROM uwg_leases WHERE item_id=uwg_items.item_id) "
                    "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=uwg_items.item_id)",
                    (dependency, dependency.partition("-")[0], pins[dependency]),
                ).fetchone()
                is None
            ):
                raise PermissionError("unfinished or stale prerequisite")
        trusted.check_heads()
        if current() is not snapshot:
            raise PermissionError("withdrawn build graph")
        return permit

    return resolve
