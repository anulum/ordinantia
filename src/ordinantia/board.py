# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — bounded projection of execution candidates
"""Build a post-commit board from trusted, policy-filtered scheduler decisions.

The scheduler supplies only eligible ranks for one immutable journal snapshot.
Missing ranks withhold work. Publication confers no lease or execution authority.
"""

from __future__ import annotations

import math
import re
import sqlite3
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from heapq import nsmallest

from .recovery import Watermark


@dataclass(frozen=True)
class Rank:
    """Materialised scheduler result tied to the exact admitted definition."""

    mark: Watermark
    definition_sha256: str
    inherited_band: str
    wsjf_score: float


def board_summary(
    db: sqlite3.Connection,
    namespace: str,
    mark: Watermark,
    eligible: Mapping[str, Rank],
) -> dict[str, object]:
    """Read one database snapshot, retaining only the best 25 candidates.

    Require a dedicated connection with no open write transaction. The mapping
    comes from the trusted scheduler at mark, never from the requesting client.
    """
    if db.in_transaction or not re.fullmatch("[A-Z]{2,8}", namespace):
        raise ValueError("expected a committed journal and exact namespace")
    if (
        type(mark.uwgseq) is not int
        or mark.uwgseq < 1
        or not re.fullmatch("[0-9a-f]{64}", mark.event_sha256)
    ):
        raise ValueError("invalid board watermark")
    counts = {"total": 0, "ready": 0, "claimable": 0}

    def candidates() -> Iterator[tuple[str, float, str]]:
        rows = db.execute(
            """WITH head AS (
                SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1
            )
            SELECT i.item_id,i.state,i.definition_sha256,
                   EXISTS (SELECT 1 FROM uwg_leases l WHERE l.item_id=i.item_id
                           AND l.lease_kind='exec')
            FROM head LEFT JOIN uwg_items i ON i.namespace=?
            WHERE head.uwgseq=? AND head.event_sha256=?""",
            (namespace, mark.uwgseq, mark.event_sha256),
        )
        seen = False
        for uid, state, digest, leased in rows:
            seen = True
            if uid is None:
                continue
            counts["total"] += 1
            if state != "ready":
                continue
            counts["ready"] += 1
            rank = eligible.get(uid)
            if leased or rank is None:
                continue
            if (
                not re.fullmatch(rf"{namespace}-[1-9][0-9]{{0,63}}", uid)
                or not re.fullmatch("[0-9a-f]{64}", digest)
                or rank.mark != mark
                or rank.definition_sha256 != digest
                or not re.fullmatch("P[0-4]", rank.inherited_band)
                or type(rank.wsjf_score) not in (int, float)
                or not math.isfinite(rank.wsjf_score)
                or rank.wsjf_score < 0
            ):
                raise ValueError("invalid board candidate")
            counts["claimable"] += 1
            yield rank.inherited_band, -rank.wsjf_score, uid
        if not seen:
            raise ValueError("board watermark is not journal head")

    records = [
        {"id": uid, "inherited_band": band, "wsjf_score": -score}
        for band, score, uid in nsmallest(25, candidates())
    ]
    return {
        "type": "work.board_summary",
        "namespace": namespace,
        "uwgseq": mark.uwgseq,
        "event_sha256": mark.event_sha256,
        "counts": counts,
        "records": records,
    }
