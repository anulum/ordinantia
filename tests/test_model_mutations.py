# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — runtime model mutation checks
"""Check guard removal counterexamples against the unmodified execution model."""

import importlib.util
import sys
from dataclasses import replace
from pathlib import Path

from ordinantia.model_check import (
    _MAX_WAL_ENTRIES,
    INVARIANT_NAMES,
    TLC_STATUS,
    VERIFICATION_ENGINE,
    DisabledGuard,
    ModelState,
    _initial_state,
    _next_transitions,
    check_invariants,
    run_model_check,
)


def test_python_mirror_and_source_level_guard_removal_mutants() -> None:
    """Check nine invariants and distinguish a disabled WAL apply from a corrupt result."""
    clean = run_model_check("none")
    assert clean.violated_invariant is None
    assert clean.counterexample == ()
    assert clean.verification_engine == VERIFICATION_ENGINE
    assert clean.tlc_status == TLC_STATUS
    assert clean.states_explored >= 1000
    assert clean.transitions_explored >= 2000
    assert len(clean.invariants_checked) == 9

    # Direct state-only Cardinality(execLease[i]) > 1 check (prev=None)
    st0 = _initial_state()
    double_item = replace(st0.items[0][1], exec_lease=frozenset({"seat-a", "seat-b"}))
    assert check_invariants(st0.with_item("NS1-1", double_item)) == "AtMostOneExecLease"

    guard_to_invariant: tuple[tuple[DisabledGuard, str], ...] = (
        ("G1_offline_claim", "OfflineNeverGrantsLease"),
        ("G2_lease_takeover", "AtMostOneExecLease"),
        ("G3_stale_fencing_submit", "FencingTokenMonotonicity"),
        ("G4_done_without_receipt", "NoDoneWithoutCompleteReceipt"),
        ("G5_crash_without_wal_replay", "NoLostOrDuplicateTransitionAcrossCrash"),
        ("G5_wal_apply_disabled", "PendingWalOnlineApplyEnabled"),
        ("G6_cross_partition_cycle", "AcyclicBlockingGraphAndTerminatingPriorityInheritance"),
        ("G7_same_vendor_review", "AllSegmentCrossVendorSeparation"),
        ("G8_non_lander_land", "LeaseCapabilitySeparation"),
    )
    assert {inv for _g, inv in guard_to_invariant} == set(INVARIANT_NAMES)
    for guard, expected_inv in guard_to_invariant:
        res = run_model_check(guard)
        assert res.violated_invariant == expected_inv, (guard, res)
        assert len(res.counterexample) >= 1

    # Literal source-level guard-removal mutants (run with disabled_guard="none"!)
    repo_root = Path(__file__).resolve().parents[1]
    src_text = (repo_root / "src" / "ordinantia" / "model_check.py").read_text(encoding="utf-8")
    source_mutants: tuple[tuple[str, str, str, str], ...] = (
        (
            "G1_source",
            'guard_g1 = state.hub_online or (disabled_guard == "G1_offline_claim")',
            "guard_g1 = True",
            "OfflineNeverGrantsLease",
        ),
        (
            "G2_overwrite_takeover_source",
            "exec_lease=it.exec_lease | {seat_id},",
            "exec_lease=frozenset({seat_id}),",
            "AtMostOneExecLease",
        ),
        (
            "G3_source",
            'or (disabled_guard == "G3_stale_fencing_submit")',
            "or True",
            "FencingTokenMonotonicity",
        ),
        (
            "G4_source",
            'disabled_guard == "G4_done_without_receipt"',
            "True",
            "NoDoneWithoutCompleteReceipt",
        ),
        (
            "G5a_wal_apply_never_runs",
            (
                "    if state.hub_online and state.wal_pending "
                'and disabled_guard != "G5_wal_apply_disabled":'
            ),
            "    if False:",
            "PendingWalOnlineApplyEnabled",
        ),
        (
            "G5a_unrelated_action_reaches_same_state",
            '                "WalApplyStep",\n                replace(\n',
            '                "UnrelatedAction",\n                replace(\n',
            "PendingWalOnlineApplyEnabled",
        ),
        (
            "G5b_recover_discards_without_replay",
            "applied_log=replayed)",
            "applied_log=state.applied_log)",
            "NoLostOrDuplicateTransitionAcrossCrash",
        ),
        (
            "G5c_drop_pending_wal_online",
            'out.append(("HubCrash", replace(state, hub_online=False, applied_log=())))',
            'out.append(("HubCrash", replace(state, hub_online=False, applied_log=())))\n'
            "        if state.wal_pending:\n"
            '            out.append(("DropPendingWal", replace(state, wal_pending=False)))',
            "NoLostOrDuplicateTransitionAcrossCrash",
        ),
        (
            "G5d_duplicate_wal_apply",
            "applied_log=(*state.applied_log, state.durable_log[-1]),",
            "applied_log=(*state.applied_log, state.durable_log[-1], state.durable_log[-1]),",
            "NoLostOrDuplicateTransitionAcrossCrash",
        ),
        (
            "G6_source",
            'disabled_guard == "G6_cross_partition_cycle"',
            "True",
            "AcyclicBlockingGraphAndTerminatingPriorityInheritance",
        ),
        (
            "G7_source",
            'disabled_guard == "G7_same_vendor_review"',
            "True",
            "AllSegmentCrossVendorSeparation",
        ),
        (
            "G8_source",
            'disabled_guard == "G8_non_lander_land"',
            "True",
            "LeaseCapabilitySeparation",
        ),
    )
    for idx, (label, old, new, expected_inv) in enumerate(source_mutants):
        mutated = src_text
        if label == "G2_overwrite_takeover_source":
            mutated = mutated.replace(
                'disabled_guard == "G2_lease_takeover"',
                "True",
                1,
            )
        assert mutated.count(old) == 1, label
        mutated = mutated.replace(old, new, 1)
        mod_name = f"_ordinantia_guard_mutant_{idx}"
        spec = importlib.util.spec_from_loader(mod_name, loader=None)
        assert spec is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        try:
            exec(compile(mutated, f"<{label}>", "exec"), mod.__dict__)
            mres = mod.run_model_check("none")
            assert mres.violated_invariant == expected_inv, (label, mres)
            assert mres.counterexample, label
        finally:
            sys.modules.pop(mod_name, None)


def test_replay_projection_matches_model_steps() -> None:
    """Compare all reachable log projections with the four rules in Replay.lean."""
    initial = _initial_state()
    pending = [initial]
    visited: set[ModelState] = set()
    while pending:
        state = pending.pop()
        if state in visited:
            continue
        visited.add(state)
        durable, applied = state.durable_log, state.applied_log
        assert durable == tuple(range(1, len(durable) + 1))
        assert applied == durable[: len(applied)]
        if not state.hub_online:
            assert applied == ()
        elif state.wal_pending:
            assert len(durable) == len(applied) + 1
        else:
            assert applied == durable
        steps = dict(_next_transitions(state, "none"))
        if not state.hub_online:
            assert steps["HubRecover"] == replace(
                state, hub_online=True, wal_pending=False, applied_log=durable
            )
            pending.append(steps["HubRecover"])
            continue
        assert steps["HubCrash"] == replace(state, hub_online=False, applied_log=())
        pending.append(steps["HubCrash"])
        if state.wal_pending:
            assert steps["WalApplyStep"] == replace(state, wal_pending=False, applied_log=durable)
            pending.append(steps["WalApplyStep"])
        elif len(durable) < _MAX_WAL_ENTRIES:
            entry = len(durable) + 1
            flushed = steps[f"WalFsyncStep({entry})"]
            assert flushed == replace(state, durable_log=(*durable, entry), wal_pending=True)
            pending.append(flushed)
    assert max(len(state.durable_log) for state in visited) == _MAX_WAL_ENTRIES
