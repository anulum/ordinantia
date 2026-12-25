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
from collections.abc import Callable, Iterator, Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from heapq import nsmallest
from time import monotonic_ns
from types import MappingProxyType
from typing import cast

from .jcs import jcs_sha256
from .recovery import Watermark
from .validator import dependency_graph, explain_priorities


@dataclass(frozen=True)
class Rank:
    """Materialised scheduler result tied to the exact admitted definition."""

    mark: Watermark
    definition_sha256: str
    inherited_band: str
    wsjf_score: float


def rank_candidates(
    items: list[dict[str, object]],
    mark: Watermark,
    *,
    definition_pins: Mapping[str, str],
    admitted: frozenset[str],
) -> dict[str, Rank]:
    """Score a complete pinned graph using a trusted service admission set.

    Supply validated definitions and independent pins from the same snapshot.
    Non-admitted consumers still influence their prerequisites. No caller may
    derive admission from work item fields alone.
    """
    by_id = {str(row["id"]): row for row in items}
    if by_id.keys() != definition_pins.keys() or len(by_id) != len(items):
        raise ValueError("incomplete or duplicate scheduler snapshot")
    for uid, row in by_id.items():
        digest = jcs_sha256(
            {key: value for key, value in row.items() if key != "definition_sha256"}
        )
        if digest != definition_pins[uid] or row.get("definition_sha256", digest) != digest:
            raise ValueError("changed scheduler definition")
    graph = dependency_graph(items)
    # A keys view probes the mapping directly, independent of target position.
    known = by_id.keys()
    if graph.keys() != known or any(not deps <= known for deps in graph.values()):
        raise ValueError("unresolved scheduler dependency")
    scores = explain_priorities(admitted, items)
    ranks = {}
    for uid, score in scores.items():
        row = by_id[uid]
        if row.get("claimable") is not True or row.get("kind") == "container":
            raise ValueError("ineligible scheduler candidate")
        ranks[uid] = Rank(
            mark,
            definition_pins[uid],
            str(score["inherited_band"]),
            cast(float, score["wsjf_score"]),
        )
    return ranks


def _check_rank(namespace: str, uid: str, digest: str, rank: Rank, mark: Watermark) -> None:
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


def _within_limit(uid: str, unclean: int, caps: Mapping[str, int] | None) -> bool:
    cap = 0 if caps is None else caps.get(uid, 0)
    if type(cap) is not int or cap < 0:
        raise ValueError("invalid attempt cap")
    return unclean <= cap


def board_summary(
    db: sqlite3.Connection,
    namespace: str,
    mark: Watermark,
    eligible: Mapping[str, Rank],
    *,
    attempt_caps: Mapping[str, int] | None = None,
) -> dict[str, object]:
    """Read one database snapshot, retaining only the best 25 candidates.

    Require a dedicated connection with no open write transaction. The mapping
    comes from the trusted scheduler at mark, never from the requesting client.
    Supply the corresponding BuildPermit limits for retries. A missing limit
    admits only items without unclean attempts.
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
            SELECT i.item_id,i.state,i.definition_sha256,i.unclean_attempt_count,
                   EXISTS (SELECT 1 FROM uwg_leases l WHERE l.item_id=i.item_id
                           AND l.lease_kind='exec')
                   OR EXISTS (SELECT 1 FROM uwg_cleanup c WHERE c.item_id=i.item_id)
            FROM head LEFT JOIN uwg_items i ON i.namespace=?
            WHERE head.uwgseq=? AND head.event_sha256=?""",
            (namespace, mark.uwgseq, mark.event_sha256),
        )
        seen = False
        for uid, state, digest, unclean, blocked in rows:
            seen = True
            if uid is None:
                continue
            counts["total"] += 1
            if state != "ready":
                continue
            counts["ready"] += 1
            rank = eligible.get(uid)
            if blocked or rank is None:
                continue
            _check_rank(namespace, uid, digest, rank, mark)
            if not _within_limit(uid, unclean, attempt_caps):
                continue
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


@dataclass(frozen=True, eq=False)
class BoardAdmission:
    """Process-local policy snapshot issued only by a trusted service.

    Retain the same instance until withdrawal. Replacing it always invalidates
    in-flight work, even if the next decision grants the same IDs.
    """

    namespace: str
    mark: Watermark
    definition_pins: Mapping[str, str]
    admitted: frozenset[str]
    expires_ns: int
    attempt_caps: Mapping[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "definition_pins", MappingProxyType(dict(self.definition_pins)))
        object.__setattr__(self, "attempt_caps", MappingProxyType(dict(self.attempt_caps)))
        object.__setattr__(self, "admitted", frozenset(self.admitted))
        if (
            type(self.expires_ns) is not int
            or not re.fullmatch("[A-Z]{2,8}", self.namespace)
            or any(not uid.startswith(self.namespace + "-") for uid in self.admitted)
        ):
            raise ValueError("invalid board admission")


def project_admitted_board(
    db: sqlite3.Connection,
    namespace: str,
    items: list[dict[str, object]],
    *,
    current: Callable[[], BoardAdmission | None],
) -> dict[str, object]:
    """Resolve admission at both ends of a projection on a dedicated connection.

    Take the watermark and selected IDs exclusively from the service. The result
    is a point-in-time view. Send and claim paths must check their own authority.
    """
    decision = current()
    if decision is None or decision.namespace != namespace:
        raise ValueError("missing board admission")

    def check_snapshot() -> None:
        if db.in_transaction:
            raise ValueError("inactive board admission")
        head = db.execute(
            "SELECT uwgseq,event_sha256 FROM uwg_events ORDER BY uwgseq DESC LIMIT 1"
        ).fetchone()
        if monotonic_ns() >= decision.expires_ns:
            raise ValueError("inactive board admission")
        if head is None or tuple(head) != (decision.mark.uwgseq, decision.mark.event_sha256):
            raise ValueError("stale board admission")

    check_snapshot()
    ranks = rank_candidates(
        deepcopy(items),
        decision.mark,
        definition_pins=decision.definition_pins,
        admitted=decision.admitted,
    )
    result = board_summary(db, namespace, decision.mark, ranks, attempt_caps=decision.attempt_caps)
    if current() is not decision:
        raise ValueError("board admission withdrawn")
    check_snapshot()
    return result
