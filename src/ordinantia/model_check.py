# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — 1:1 exhaustive Python finite-state mirror of UWGExecution.tla
"""Exhaustively verify all 8 UWG safety invariants and NoActiveLeaseTakeover via 1:1 BFS mirror."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from typing import Final, Literal

VERIFICATION_ENGINE: Final = "python_exhaustive_bfs_mirror"
TLC_STATUS: Final = "pending_pinned_tla2tools_jar"

DisabledGuard = Literal[
    "none",
    "G1_offline_claim",
    "G2_lease_takeover",
    "G3_stale_fencing_submit",
    "G4_done_without_receipt",
    "G5_crash_without_wal_replay",
    "G5_wal_apply_disabled",
    "G6_cross_partition_cycle",
    "G7_same_vendor_review",
    "G8_non_lander_land",
]

INVARIANT_NAMES: Final[tuple[str, ...]] = (
    "AtMostOneExecLease",
    "NoDoneWithoutCompleteReceipt",
    "NoLostOrDuplicateTransitionAcrossCrash",
    "PendingWalOnlineApplyEnabled",
    "OfflineNeverGrantsLease",
    "AcyclicBlockingGraphAndTerminatingPriorityInheritance",
    "FencingTokenMonotonicity",
    "AllSegmentCrossVendorSeparation",
    "LeaseCapabilitySeparation",
)

ITEMS: Final[tuple[str, ...]] = ("NS1-1", "NS2-1")
_SEATS: Final[tuple[tuple[str, str, bool], ...]] = (
    ("seat-a", "vendor-a", True),
    ("seat-b", "vendor-b", False),
)
_LANDER_SEATS: Final[frozenset[str]] = frozenset(s for s, _v, can_land in _SEATS if can_land)
_MAX_TOTAL_EPOCHS: Final[int] = 3
_MAX_WAL_ENTRIES: Final[int] = 2


@dataclass(frozen=True)
class ItemModelState:
    """Per-item state mirroring every item-indexed variable of ``UWGExecution.tla``."""

    state: str
    exec_lease: frozenset[str]
    review_lease: frozenset[str]
    epoch: int
    holder_tokens: tuple[tuple[str, int], ...]
    last_submitted_epoch: int
    exec_vendors: frozenset[str]
    reviewer_vendor: str | None
    receipt_complete: bool
    lander_used: str | None

    def token_for(self, seat_id: str) -> int:
        """Return the last fencing token granted to ``seat_id`` on this item (0 if never held)."""
        return dict(self.holder_tokens).get(seat_id, 0)

    def with_token(self, seat_id: str, token: int) -> tuple[tuple[str, int], ...]:
        """Return updated deterministic ``holder_tokens`` recording ``token`` for ``seat_id``."""
        return tuple((s, token if s == seat_id else tok) for s, tok in self.holder_tokens)


@dataclass(frozen=True)
class ModelState:
    """Exact 2-item finite-state snapshot mirroring ``vars`` in ``UWGExecution.tla`` 1:1."""

    items: tuple[tuple[str, ItemModelState], ...]
    hub_online: bool
    offline_lease_granted: bool
    durable_log: tuple[int, ...]
    applied_log: tuple[int, ...]
    wal_pending: bool
    edges: frozenset[tuple[str, str]]

    def total_epochs(self) -> int:
        """Return ``SumEpochs(Items)`` matching ``TotalEpochs`` in ``UWGExecution.tla``."""
        return sum(st.epoch for _id, st in self.items)

    def with_item(self, item_id: str, updated: ItemModelState) -> ModelState:
        """Return a new ``ModelState`` with ``item_id`` replaced by ``updated``."""
        return replace(
            self,
            items=tuple((k, updated if k == item_id else v) for k, v in self.items),
        )


@dataclass(frozen=True)
class ModelCheckResult:
    """Summary of one exhaustive BFS run over the 1:1 Python mirror of ``UWGExecution.tla``."""

    disabled_guard: DisabledGuard
    verification_engine: str
    tlc_status: str
    states_explored: int
    transitions_explored: int
    invariants_checked: tuple[str, ...]
    violated_invariant: str | None
    counterexample: tuple[str, ...]


def _has_cycle(edges: frozenset[tuple[str, str]]) -> bool:
    """Return True iff the directed blocking graph contains any cycle (full reachability)."""
    adj: dict[str, list[str]] = {}
    nodes: set[str] = set()
    for src, dst in edges:
        adj.setdefault(src, []).append(dst)
        nodes.add(src)
        nodes.add(dst)
    for start in sorted(nodes):
        stack = list(adj.get(start, ()))
        visited: set[str] = set()
        while stack:
            cur = stack.pop()
            if cur == start:
                return True
            if cur not in visited:
                visited.add(cur)
                stack.extend(adj.get(cur, ()))
    return False


def _item_violation(it: ItemModelState) -> str | None:
    """Check each item in the same order as the execution model."""
    if len(it.exec_lease) > 1:
        return "AtMostOneExecLease"
    if it.state == "done" and not it.receipt_complete:
        return "NoDoneWithoutCompleteReceipt"
    if (
        it.state in {"submitted", "review_claimed", "landed", "done"}
        and it.last_submitted_epoch != it.epoch
    ):
        return "FencingTokenMonotonicity"
    if it.reviewer_vendor is not None and it.reviewer_vendor in it.exec_vendors:
        return "AllSegmentCrossVendorSeparation"
    if it.lander_used is not None and it.lander_used not in _LANDER_SEATS:
        return "LeaseCapabilitySeparation"
    return None


def check_invariants(state: ModelState, *, prev: ModelState | None = None) -> str | None:
    """Check state and lease transitions. The search checks WAL action availability."""
    if prev is not None:
        for (_k, old_it), (_k2, new_it) in zip(prev.items, state.items, strict=True):
            if old_it.exec_lease and new_it.exec_lease and old_it.exec_lease != new_it.exec_lease:
                return "AtMostOneExecLease"
    if (
        len(state.applied_log) > len(state.durable_log)
        or len(state.applied_log) != len(set(state.applied_log))
        or state.applied_log != state.durable_log[: len(state.applied_log)]
        or (state.hub_online and not state.wal_pending and state.applied_log != state.durable_log)
    ):
        return "NoLostOrDuplicateTransitionAcrossCrash"
    if state.offline_lease_granted:
        return "OfflineNeverGrantsLease"
    if _has_cycle(state.edges):
        return "AcyclicBlockingGraphAndTerminatingPriorityInheritance"
    for _item_id, it in state.items:
        violation = _item_violation(it)
        if violation is not None:
            return violation
    return None


_Transitions = list[tuple[str, ModelState]]


def _hub_steps(state: ModelState, disabled_guard: DisabledGuard, out: _Transitions) -> None:
    # 1. HubCrash (drops volatile applied_log) / HubRecover (Guard G5: replays durable_log)
    if state.hub_online:
        out.append(("HubCrash", replace(state, hub_online=False, applied_log=())))
    else:
        replayed = (
            state.durable_log
            if disabled_guard != "G5_crash_without_wal_replay"
            else state.applied_log
        )
        out.append(
            (
                "HubRecover",
                replace(state, hub_online=True, wal_pending=False, applied_log=replayed),
            )
        )

    # 2. WalFsyncStep / WalApplyStep (content-modelled durable_log vs volatile applied_log)
    if state.hub_online and not state.wal_pending and len(state.durable_log) < _MAX_WAL_ENTRIES:
        next_entry = len(state.durable_log) + 1
        out.append(
            (
                f"WalFsyncStep({next_entry})",
                replace(
                    state,
                    durable_log=(*state.durable_log, next_entry),
                    wal_pending=True,
                ),
            )
        )
    if state.hub_online and state.wal_pending and disabled_guard != "G5_wal_apply_disabled":
        out.append(
            (
                "WalApplyStep",
                replace(
                    state,
                    applied_log=(*state.applied_log, state.durable_log[-1]),
                    wal_pending=False,
                ),
            )
        )


def _claim_steps(
    state: ModelState, disabled_guard: DisabledGuard, total_epochs: int, out: _Transitions
) -> None:
    # 3. ClaimExec(i, s) — Guards G1 (online) and G2 (lease exclusivity / no takeover)
    guard_g1 = state.hub_online or (disabled_guard == "G1_offline_claim")  # GUARD:G1
    if guard_g1 and total_epochs < _MAX_TOTAL_EPOCHS:
        for item_id, it in state.items:
            guard_g2 = (it.state == "ready" and not it.exec_lease) or (
                disabled_guard == "G2_lease_takeover" and it.state in {"ready", "claimed"}
            )  # GUARD:G2
            if guard_g2:
                for seat_id, vendor, _can_land in _SEATS:
                    if seat_id in it.exec_lease:
                        continue
                    new_ep = it.epoch + 1
                    nxt_item = replace(
                        it,
                        state="claimed",
                        exec_lease=it.exec_lease | {seat_id},
                        epoch=new_ep,
                        holder_tokens=it.with_token(seat_id, new_ep),
                        exec_vendors=it.exec_vendors | {vendor},
                    )
                    nxt_state = replace(
                        state.with_item(item_id, nxt_item),
                        offline_lease_granted=state.offline_lease_granted or (not state.hub_online),
                    )
                    out.append((f"ClaimExec({item_id},{seat_id},e={new_ep})", nxt_state))


def _work_steps(
    state: ModelState,
    item_id: str,
    it: ItemModelState,
    disabled_guard: DisabledGuard,
    total_epochs: int,
    out: _Transitions,
) -> None:
    # 4. PreemptOrYield(i): revokes lease & advances epoch; preempted seat retains stale token
    if it.state == "claimed" and it.exec_lease and total_epochs < _MAX_TOTAL_EPOCHS:
        nxt_item = replace(
            it,
            state="ready",
            exec_lease=frozenset(),
            epoch=it.epoch + 1,
        )
        out.append((f"PreemptOrYield({item_id})", state.with_item(item_id, nxt_item)))

    # 5. SubmitWork(i, s) — Guard G3: holder must own lease AND present current epoch
    if it.state in {"ready", "claimed"}:
        for seat_id, _vendor, _can_land in _SEATS:
            tok = it.token_for(seat_id)
            if tok <= 0:
                continue
            current_holder = it.state == "claimed" and seat_id in it.exec_lease and tok == it.epoch
            guard_g3 = current_holder or (disabled_guard == "G3_stale_fencing_submit")  # GUARD:G3
            if guard_g3:
                nxt_item = replace(
                    it,
                    state="submitted",
                    exec_lease=frozenset(),
                    last_submitted_epoch=tok,
                )
                out.append(
                    (
                        f"SubmitWork({item_id},{seat_id},tok={tok})",
                        state.with_item(item_id, nxt_item),
                    )
                )


def _review_steps(
    state: ModelState,
    item_id: str,
    it: ItemModelState,
    disabled_guard: DisabledGuard,
    out: _Transitions,
) -> None:
    # 6. ClaimReview(i, s) — Guard G7: all-segment cross-vendor separation
    if it.state == "submitted" and not it.review_lease:
        for seat_id, vendor, _can_land in _SEATS:
            guard_g7 = (vendor not in it.exec_vendors) or (
                disabled_guard == "G7_same_vendor_review"
            )  # GUARD:G7
            if guard_g7:
                nxt_item = replace(
                    it,
                    state="review_claimed",
                    review_lease=frozenset({seat_id}),
                    reviewer_vendor=vendor,
                )
                out.append(
                    (f"ClaimReview({item_id},{seat_id})", state.with_item(item_id, nxt_item))
                )

    # 7. VerifyAndLand(i, s, has_transcripts) — Guard G8: lander capability (all Seats)
    if it.state == "review_claimed":
        for seat_id, _vendor, _can_land in _SEATS:
            guard_g8 = (seat_id in _LANDER_SEATS) or (
                disabled_guard == "G8_non_lander_land"
            )  # GUARD:G8
            if guard_g8:
                for has_transcripts in (True, False):
                    nxt_item = replace(
                        it,
                        state="landed",
                        review_lease=frozenset(),
                        lander_used=seat_id,
                        receipt_complete=has_transcripts,
                    )
                    out.append(
                        (
                            f"VerifyAndLand({item_id},{seat_id},ok={has_transcripts})",
                            state.with_item(item_id, nxt_item),
                        )
                    )

    # 8. MarkDone(i) — Guard G4: complete receipt required
    if it.state == "landed":
        guard_g4 = it.receipt_complete or (disabled_guard == "G4_done_without_receipt")  # GUARD:G4
        if guard_g4:
            nxt_item = replace(it, state="done")
            out.append((f"MarkDone({item_id})", state.with_item(item_id, nxt_item)))


def _edge_steps(state: ModelState, disabled_guard: DisabledGuard, out: _Transitions) -> None:
    # 9. PublishCrossEdge(src, dst) — Guard G6: ordered 2-partition cycle check
    for src in ITEMS:
        for dst in ITEMS:
            if src == dst or (src, dst) in state.edges:
                continue
            candidate = state.edges | {(src, dst)}
            guard_g6 = (not _has_cycle(candidate)) or (
                disabled_guard == "G6_cross_partition_cycle"
            )  # GUARD:G6
            if guard_g6:
                out.append((f"PublishCrossEdge({src}->{dst})", replace(state, edges=candidate)))


def _next_transitions(
    state: ModelState,
    disabled_guard: DisabledGuard,
) -> list[tuple[str, ModelState]]:
    """Preserve successor order so breadth-first search reports the same first counterexample."""
    out: _Transitions = []
    _hub_steps(state, disabled_guard, out)
    total_epochs = state.total_epochs()
    _claim_steps(state, disabled_guard, total_epochs, out)
    if state.hub_online:
        for item_id, it in state.items:
            _work_steps(state, item_id, it, disabled_guard, total_epochs, out)
            _review_steps(state, item_id, it, disabled_guard, out)
        _edge_steps(state, disabled_guard, out)
    return out


def _initial_state() -> ModelState:
    empty_tokens = tuple((seat_id, 0) for seat_id, _v, _l in _SEATS)
    init_item = ItemModelState(
        state="ready",
        exec_lease=frozenset(),
        review_lease=frozenset(),
        epoch=0,
        holder_tokens=empty_tokens,
        last_submitted_epoch=0,
        exec_vendors=frozenset(),
        reviewer_vendor=None,
        receipt_complete=False,
        lander_used=None,
    )
    return ModelState(
        items=tuple((item_id, init_item) for item_id in ITEMS),
        hub_online=True,
        offline_lease_granted=False,
        durable_log=(),
        applied_log=(),
        wal_pending=False,
        edges=frozenset(),
    )


def run_model_check(disabled_guard: DisabledGuard = "none") -> ModelCheckResult:
    """Run exhaustive BFS over the exact 2-item ``UWGExecution.tla`` Python mirror."""
    initial = _initial_state()
    queue: deque[tuple[ModelState, tuple[str, ...]]] = deque([(initial, ())])
    visited: set[ModelState] = {initial}
    states_explored = 0
    transitions_explored = 0

    while queue:
        current, trace = queue.popleft()
        states_explored += 1
        transitions = _next_transitions(current, disabled_guard)
        for label, nxt in transitions:
            transitions_explored += 1
            violated = check_invariants(nxt, prev=current)
            if violated is not None:
                return ModelCheckResult(
                    disabled_guard=disabled_guard,
                    verification_engine=VERIFICATION_ENGINE,
                    tlc_status=TLC_STATUS,
                    states_explored=states_explored,
                    transitions_explored=transitions_explored,
                    invariants_checked=INVARIANT_NAMES,
                    violated_invariant=violated,
                    counterexample=(*trace, label),
                )
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, (*trace, label)))

        # Check the enabled action after diagnosing any corrupt successor.
        if (
            current.hub_online
            and current.wal_pending
            and (
                "WalApplyStep",
                replace(current, wal_pending=False, applied_log=current.durable_log),
            )
            not in transitions
        ):
            return ModelCheckResult(
                disabled_guard=disabled_guard,
                verification_engine=VERIFICATION_ENGINE,
                tlc_status=TLC_STATUS,
                states_explored=states_explored,
                transitions_explored=transitions_explored,
                invariants_checked=INVARIANT_NAMES,
                violated_invariant="PendingWalOnlineApplyEnabled",
                counterexample=trace,
            )

    return ModelCheckResult(
        disabled_guard=disabled_guard,
        verification_engine=VERIFICATION_ENGINE,
        tlc_status=TLC_STATUS,
        states_explored=states_explored,
        transitions_explored=transitions_explored,
        invariants_checked=INVARIANT_NAMES,
        violated_invariant=None,
        counterexample=(),
    )
