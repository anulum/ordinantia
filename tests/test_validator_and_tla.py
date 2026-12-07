# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — conformance suite for VAL-01..VAL-33, WSJF engine and 1:1 UWGExecution mirror
"""Verify VAL-01..VAL-33 (including 33 isolated single-rule boundaries) and 8/8 guard removals."""

from __future__ import annotations

import copy
import importlib.util
import io
import json
import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest

from ordinantia.cli import main
from ordinantia.condition_dsl import ConditionExpression
from ordinantia.jcs import jcs_sha256
from ordinantia.model_check import (
    INVARIANT_NAMES,
    TLC_STATUS,
    VERIFICATION_ENGINE,
    DisabledGuard,
    _has_cycle,
    _initial_state,
    check_invariants,
    run_model_check,
)
from ordinantia.registries import SYNTHETIC_REGISTRY_DIR
from ordinantia.validator import explain_priority, validate_work_bundle

_TREF_A = {"provider": "vendor-a", "session_id": "sess-0001", "model_id": "model-a"}
_TREF_B = {"provider": "vendor-b", "session_id": "sess-0002", "model_id": "model-b"}
_SHA_A = "a" * 64
_SHA_B = "b" * 64


def _clean_bundle() -> dict[str, object]:
    """Build a minimal fully conforming offline UWG work bundle."""
    cond_ok = ConditionExpression.build("eq", reference="checks.passed", value=True).to_dict()
    ev1 = {"id": "ev-1", "uwgseq": 1, "type": "li.anulum.uwg.item.created"}
    ev2 = {
        "id": "ev-2",
        "uwgseq": 2,
        "prevsha256": jcs_sha256(ev1),
        "type": "li.anulum.uwg.item.done",
    }
    return {
        "candidate_namespaces": ["ALPHA"],
        "permits": [{"permit_id": "PERMIT-1", "mode": "single_use"}],
        "frozen_artefacts": {"contracts/v1.json": _SHA_A},
        "items": [
            {
                "id": "ALPHA-1",
                "legacy_ids": ["OLD-1"],
                "kind": "task",
                "state": "done",
                "claimable": True,
                "owner_group": "ALPHA",
                "class": "feature",
                "severity": "S2",
                "estimate_hours": 2.0,
                "intake": "sarif:1",
                "origin_kind": "intake",
                "title": "Implement parser",
                "outcome": "Verified parser",
                "created_at_utc": "2026-12-07T01:00:00Z",
                "references": [
                    "repo:alpha-core",
                    "commit:1111111111111111111111111111111111111111",
                ],
                "edges": [{"kind": "constrains_only", "target": "ALPHA-2"}],
                "acceptance": [{"gate_id": "g1", "condition": cond_ok}],
                "gate_context": {"checks": {"passed": True}},
                "segments": [
                    {"seat": "seat-x", "vendor": "vendor-x", "ended_by": "preempted"},
                    {
                        "seat": "seat-a",
                        "vendor": "vendor-a",
                        "ended_by": "submitted",
                        "clean_rewrite": True,
                    },
                ],
                "lane_policy": "security_non_openai",
                "required_disposition": "verified_exact",
                "publish_action_kind": "site_deploy",
                "permit_id": "PERMIT-1",
                "reviews": [
                    {
                        "seat": "seat-b",
                        "vendor": "vendor-b",
                        "disposition": "verified_qualified",
                        "qualification": "bounded to local fixture",
                        "blind_commit_sha256": _SHA_A,
                        "blind_committed_at_utc": "2026-12-07T01:10:00Z",
                        "revealed_at_utc": "2026-12-07T01:11:00Z",
                        "verified_at_utc": "2026-12-07T01:12:00Z",
                    },
                    {
                        "seat": "seat-c",
                        "vendor": "vendor-c",
                        "disposition": "verified_exact",
                    },
                ],
                "definition_sha256": _SHA_A,
                "verified_definition_sha256": _SHA_A,
                "was_landed": True,
                "work_landings": [
                    {
                        "landed": True,
                        "landed_tree": "1" * 40,
                        "approved_tree": "1" * 40,
                        "base_is_ancestor": False,
                        "stand_in_base_tree": "2" * 40,
                        "canonical_base_tree": "2" * 40,
                    }
                ],
                "recorded_file_sha256": _SHA_A,
                "computed_file_sha256": _SHA_A,
                "published_externally": True,
                "receipt": {
                    "segments": [{"host": "node-1", "transcripts": [_TREF_A]}],
                    "reviews": [{"transcripts": [_TREF_B]}],
                    "publications": [{"kind": "github_release", "locator": "v0.1.0"}],
                    "trailers_match_receipt": True,
                },
                "lease_capability": "land",
                "actor_is_designated_lander": True,
                "modified_frozen_paths": {"contracts/v1.json": _SHA_A},
            },
            {
                "id": "ALPHA-2",
                "kind": "container",
                "state": "done",
                "claimable": False,
                "owner_group": "ALPHA",
                "children": ["ALPHA-1"],
                "obligations": [],
                "origin_kind": "changeset",
                "edges": [{"kind": "blocked_by", "target": "ALPHA-1"}],
                "severity": "S0",
                "estimate_hours": 1.0,
                "receipt": {
                    "segments": [{"host": "node-1", "transcripts": [_TREF_A]}],
                    "reviews": [{"transcripts": [_TREF_B]}],
                    "trailers_match_receipt": True,
                },
            },
            {
                "id": "ALPHA-3",
                "kind": "review",
                "state": "ready",
                "claimable": True,
                "owner_group": "ALPHA",
                "class": "quality_debt",
                "estimate_hours": 1.0,
                "intake": "sarif:2",
                "acceptance": [{"gate_id": "g-rev"}],
            },
            {
                "id": "ALPHA-5",
                "kind": "deliverable",
                "state": "done",
                "claimable": False,
                "owner_group": "ALPHA",
                "class": "release",
                "severity": "S1",
                "estimate_hours": 1.0,
                "intake": "rel:5",
                "conformance_evidence": "att:1",
                "partner_profile": "partner-v1",
                "receiver_acceptance": "accepted",
                "data_classification": "public",
                "export_control_cleared": True,
                "has_defect_change": True,
                "change_notice_sent": True,
                "receipt": {
                    "segments": [{"host": "node-1", "transcripts": [_TREF_A]}],
                    "reviews": [{"transcripts": [_TREF_B]}],
                    "trailers_match_receipt": True,
                },
            },
        ],
        "events": [ev1, ev2],
        "main_commits": [{"sha": "3" * 40, "cutover_active": True, "work_item_trailer": "ALPHA-1"}],
        "priority_pins": [
            {
                "item_id": "ALPHA-1",
                "reason": "release window",
                "expires_at_utc": "2026-12-08T00:00:00Z",
            }
        ],
        "changesets": [
            {
                "changeset_id": "cs-1",
                "namespaces": ["ALPHA", "BETA"],
                "approvals": ["ALPHA"],
                "approver_role": "ALPHA/manager",
                "pending_namespaces": ["BETA"],
                "plan_admission_attestation_sha256": _SHA_A,
            }
        ],
        "sarif_intake": [
            {
                "ruleId": "AUD-1",
                "evidence_kind": "measured_command",
                "evidence_ref": "pytest -q",
                "message": "Clean diagnostic without secrets",
            }
        ],
        "public_surfaces": [
            {
                "surface": "COMPLIANCE.md",
                "content": "AGPL-3.0-or-later and ISO-27001 generated from verified evidence.",
                "claims": [{"status": "implements", "has_test_evidence": True}],
            },
            {
                "surface": "internal_draft.md",
                "is_public": False,
                "content": "ALPHA-1 private draft excluded from public surface checks.",
            },
        ],
    }


def _mutate_single_rule(rule: str) -> dict[str, object]:
    """Return a minimal copy of ``_clean_bundle()`` violating ONLY ``rule``."""
    b = copy.deepcopy(_clean_bundle())
    items = cast(list[dict[str, object]], b["items"])
    it0 = items[0]
    it_deliv = items[3]

    def _mut_val16() -> None:
        it0["cross_vendor"] = False
        cast(list[dict[str, object]], it0["reviews"])[1]["seat"] = "seat-a"

    mutations: dict[str, Callable[[], None]] = {
        "VAL-01": lambda: it0.__setitem__("edges", [{"kind": "blocked_by", "target": "ALPHA-2"}]),
        "VAL-02": lambda: b.__setitem__("candidate_namespaces", ["RIGOR"]),
        "VAL-03": lambda: items[2].__setitem__("acceptance", []),
        "VAL-04": lambda: cast(list[dict[str, object]], it0["reviews"])[1].__setitem__(
            "vendor", "vendor-a"
        ),
        "VAL-05": lambda: cast(list[dict[str, object]], it0["reviews"])[1].__setitem__(
            "vendor", "openai"
        ),
        "VAL-06": lambda: cast(list[dict[str, object]], it0["reviews"])[0].__setitem__(
            "revealed_at_utc", "2026-12-07T01:05:00Z"
        ),
        "VAL-07": lambda: it0.__setitem__("verified_definition_sha256", _SHA_B),
        "VAL-08": lambda: it0.__setitem__("was_landed", False),
        "VAL-09": lambda: it0.__setitem__("permit_id", "MISSING-PERMIT"),
        "VAL-10": lambda: cast(list[dict[str, object]], it0["reviews"])[0].__setitem__(
            "qualification", None
        ),
        "VAL-11": lambda: it0.__setitem__("scratch_reaped_bytes_remaining", 1024),
        "VAL-12": lambda: it0.__setitem__("title", "Synergy parser"),
        "VAL-13": lambda: it0.__setitem__("estimate_hours", None),
        "VAL-14": lambda: it0.__setitem__("computed_file_sha256", _SHA_B),
        "VAL-15": lambda: cast(dict[str, object], it0["receipt"]).__setitem__("publications", []),
        "VAL-16": _mut_val16,
        "VAL-17": lambda: it0.__setitem__("created_at_utc", "2026-02-30T00:00:00Z"),
        "VAL-18": lambda: items[1].__setitem__("children", ["ALPHA-MISSING"]),
        "VAL-19": lambda: cast(list[dict[str, object]], b["main_commits"])[0].__setitem__(
            "work_item_trailer", ""
        ),
        "VAL-20": lambda: it0.__setitem__("origin_kind", "markdown_todo"),
        "VAL-21": lambda: cast(list[dict[str, object]], b["priority_pins"])[0].__setitem__(
            "reason", ""
        ),
        "VAL-22": lambda: cast(list[dict[str, object]], b["changesets"])[0].__setitem__(
            "base_definition_mismatch", True
        ),
        "VAL-23": lambda: cast(list[dict[str, object]], b["sarif_intake"])[0].__setitem__(
            "evidence_kind", "guess"
        ),
        "VAL-24": lambda: it_deliv.__setitem__("conformance_evidence", ""),
        "VAL-25": lambda: it_deliv.__setitem__("partner_profile", ""),
        "VAL-26": lambda: it_deliv.__setitem__("receiver_acceptance", "pending"),
        "VAL-27": lambda: it_deliv.__setitem__("export_control_cleared", False),
        "VAL-28": lambda: it_deliv.__setitem__("change_notice_sent", False),
        "VAL-29": lambda: cast(list[dict[str, object]], b["sarif_intake"])[0].__setitem__(
            "message", "Leaked Bearer supersecret_token_1234567890"
        ),
        "VAL-30": lambda: cast(list[dict[str, object]], b["public_surfaces"])[0].__setitem__(
            "content", "Tracks internal ALPHA-1 publicly."
        ),
        "VAL-31": lambda: it0.__setitem__("outcome", "Contains patient_id=99"),
        "VAL-32": lambda: it0.__setitem__("actor_is_designated_lander", False),
        "VAL-33": lambda: it0.__setitem__("modified_frozen_paths", {"contracts/v1.json": _SHA_B}),
    }
    mutations[rule]()
    return b


def test_each_val01_through_val33_single_violation_fires_alone() -> None:
    """Every rule VAL-01..VAL-33 has a minimal single-violation bundle firing ONLY that rule."""
    for idx in range(1, 34):
        rule = f"VAL-{idx:02d}"
        findings = validate_work_bundle(
            _mutate_single_rule(rule), registry_dir=SYNTHETIC_REGISTRY_DIR
        )
        assert [f.rule for f in findings] == [rule], (rule, findings)


def test_clean_bundle_passes_all_33_rules_and_priority_why_cli(tmp_path: Path) -> None:
    """A fully conforming bundle passes VAL-01..VAL-33 and runs via CLI offline."""
    bundle = _clean_bundle()
    assert validate_work_bundle(bundle, registry_dir=SYNTHETIC_REGISTRY_DIR) == ()
    assert validate_work_bundle(bundle, registry_dir=None) == ()
    assert not _has_cycle(frozenset({("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")}))

    diamond_items: list[dict[str, object]] = [
        {"id": "D1", "severity": "S2", "estimate_hours": 1.0, "edges": []},
        {
            "id": "D2",
            "severity": "S2",
            "estimate_hours": 1.0,
            "edges": [{"kind": "blocked_by", "target": "D1"}],
        },
        {
            "id": "D3",
            "severity": "S2",
            "estimate_hours": 1.0,
            "edges": [{"kind": "blocked_by", "target": "D1"}],
        },
        {
            "id": "D4",
            "severity": "S0",
            "estimate_hours": 1.0,
            "edges": [
                {"kind": "blocked_by", "target": "D2"},
                {"kind": "blocked_by", "target": "D3"},
                {"kind": "blocked_by", "target": "EXTERNAL-9"},
            ],
        },
    ]
    assert explain_priority("D1", diamond_items)["inherited_band"] == "P0"

    items = cast(list[dict[str, object]], bundle["items"])
    why = explain_priority("ALPHA-1", items)
    assert why["inherited_band"] == "P0"
    assert float(cast(float, why["fan_out_bonus"])) > 0.0
    assert explain_priority("ALPHA-2", items)["inherited_band"] == "P0"
    with pytest.raises(ValueError, match="unknown work item"):
        explain_priority("MISSING-9", items)

    bpath = tmp_path / "bundle.json"
    bpath.write_text(json.dumps(bundle), encoding="utf-8")

    out_v = io.StringIO()
    assert (
        main(
            [
                "validate",
                "--offline",
                "--root",
                str(tmp_path),
                "--bundle",
                str(bpath),
                "--registry-dir",
                str(SYNTHETIC_REGISTRY_DIR),
                "--json",
            ],
            stdout=out_v,
        )
        == 0
    )
    assert json.loads(out_v.getvalue())["status"] == "pass"

    out_w = io.StringIO()
    assert main(["why", "ALPHA-1", "--bundle", str(bpath), "--json"], stdout=out_w) == 0
    assert json.loads(out_w.getvalue())["explanation"]["inherited_band"] == "P0"


def test_hostile_bundle_exercises_secondary_error_branches_and_cli(tmp_path: Path) -> None:
    """Hostile bundle covers secondary error branches across VAL-01..VAL-33 and CLI refusal."""
    cond_false = ConditionExpression.build("eq", reference="checks.passed", value=False).to_dict()
    cond_fail_closed = ConditionExpression.build("gt", reference="checks.count", value=0).to_dict()
    ev1 = {"id": "ev-1", "uwgseq": 2}
    ev2 = {"id": "ev-2", "uwgseq": 1, "prevsha256": _SHA_B}

    hostile_bundle: dict[str, object] = {
        "candidate_namespaces": ["RIGOR"],
        "permits": [{"permit_id": "STAND-1", "mode": "standing_scoped"}],
        "frozen_artefacts": {"contracts/v1.json": _SHA_A},
        "items": [
            {
                "id": "ALPHA-1",
                "legacy_ids": ["ALPHA-1"],
                "kind": "task",
                "state": "done",
                "claimable": True,
                "owner_group": "UNKNOWN",
                "class": None,
                "severity": None,
                "estimate_hours": None,
                "intake": None,
                "origin_kind": "markdown_todo",
                "title": "Synergy rewrite",
                "outcome": "patient_id=12345",
                "created_at_utc": "2026-02-30T00:00:00Z",
                "due_utc": 12345,
                "references": ["badref"],
                "edges": [{"kind": "blocked_by", "target": "ALPHA-2"}],
                "lane_policy": "security_non_openai",
                "required_disposition": "verified_exact",
                "acceptance": [
                    {"gate_id": "g1", "condition": cond_false},
                    {"gate_id": "g2", "condition": cond_fail_closed},
                ],
                "gate_context": {"checks": {"passed": True, "count": None}},
                "segments": [
                    {"seat": "seat-a", "vendor": "openai", "ended_by": "lease_expired"},
                    {"seat": "seat-a", "vendor": "openai", "ended_by": "lease_expired"},
                    {"seat": "seat-a", "vendor": "openai", "ended_by": "lease_expired"},
                    {"seat": "seat-a", "vendor": "openai", "ended_by": "lease_expired"},
                ],
                "reviews": [
                    {
                        "seat": "seat-a",
                        "vendor": "openai",
                        "disposition": "verified_qualified",
                        "qualification": None,
                        "blind_commit_sha256": _SHA_A,
                        "blind_committed_at_utc": "2026-12-07T02:00:00Z",
                        "revealed_at_utc": "2026-12-07T01:00:00Z",
                        "verified_at_utc": "2026-12-07T03:00:00Z",
                    }
                ],
                "definition_sha256": _SHA_A,
                "verified_definition_sha256": _SHA_B,
                "was_landed": False,
                "work_landings": [
                    {"landed": True, "landed_tree": "1" * 40, "approved_tree": "2" * 40},
                    {"landed": False, "landed_tree": "1" * 40, "approved_tree": "1" * 40},
                ],
                "publish_action_kind": "site_deploy",
                "permit_id": "STAND-1",
                "scratch_reaped_bytes_remaining": 4096,
                "recorded_file_sha256": _SHA_A,
                "computed_file_sha256": _SHA_B,
                "published_externally": True,
                "receipt": {
                    "segments": [{"host": "", "transcripts": ["bare-string"]}],
                    "reviews": [{"transcripts": []}],
                    "publications": [],
                    "trailers_match_receipt": False,
                },
                "lease_capability": "land",
                "actor_is_designated_lander": False,
                "modified_frozen_paths": {"contracts/v1.json": _SHA_B},
            },
            {
                "id": "ALPHA-2",
                "kind": "container",
                "state": "done",
                "claimable": True,
                "owner_group": "ALPHA",
                "edges": [{"kind": "blocked_by", "target": "ALPHA-1"}],
                "children": ["ALPHA-MISSING"],
                "obligations": [],
            },
            {
                "id": "ALPHA-1",
                "kind": "request",
                "state": "ready",
                "claimable": True,
                "owner_group": "ALPHA",
                "class": "feature",
                "severity": "S2",
                "estimate_hours": 1.0,
                "intake": "req:1",
                "acceptance": [],
            },
            {
                "id": "ALPHA-4",
                "kind": "deliverable",
                "state": "done",
                "claimable": False,
                "owner_group": "ALPHA",
                "class": "release",
                "severity": "S1",
                "estimate_hours": 1.0,
                "intake": "rel:1",
                "publish_action_kind": "registry_publish",
                "has_defect_change": True,
                "change_notice_sent": False,
                "receipt": None,
            },
        ],
        "events": [ev1, ev2],
        "main_commits": [{"sha": "4" * 40, "cutover_active": True}],
        "priority_pins": [{"item_id": "ALPHA-1", "reason": "", "expires_at_utc": "bad-ts"}],
        "changesets": [
            {
                "changeset_id": "cs-bad",
                "namespaces": ["ALPHA", "BETA"],
                "approvals": ["ALPHA"],
                "pending_namespaces": [],
                "base_definition_mismatch": True,
                "plan_admission_attestation_sha256": "",
            }
        ],
        "sarif_intake": [
            {
                "ruleId": "AUD-BAD",
                "evidence_kind": "guess",
                "evidence_ref": "",
                "message": "Leaked Bearer supersecret_token_1234567890",
            }
        ],
        "public_surfaces": [
            {
                "surface": "PRACTICES.md",
                "content": "Tracks internal ALPHA-1 using anthropic models.",
                "claims": [{"status": "certified", "has_test_evidence": False}],
            }
        ],
    }
    findings = validate_work_bundle(hostile_bundle, registry_dir=SYNTHETIC_REGISTRY_DIR)
    fired = {f.rule for f in findings}
    assert {f"VAL-{i:02d}" for i in range(1, 34)} <= fired

    hpath = tmp_path / "hostile.json"
    hpath.write_text(json.dumps(hostile_bundle), encoding="utf-8")
    out_h = io.StringIO()
    assert (
        main(
            [
                "validate",
                "--offline",
                "--root",
                str(tmp_path),
                "--bundle",
                str(hpath),
                "--registry-dir",
                str(SYNTHETIC_REGISTRY_DIR),
                "--json",
            ],
            stdout=out_h,
        )
        == 2
    )
    hdoc = json.loads(out_h.getvalue())
    assert hdoc["status"] == "refused"
    assert len(hdoc["issues"]) >= 33


def test_python_mirror_and_source_level_guard_removal_mutants() -> None:
    """Healthy 2-item mirror passes 8 invariants; all 8 pure guard removals are caught."""
    clean = run_model_check("none")
    assert clean.violated_invariant is None
    assert clean.counterexample == ()
    assert clean.verification_engine == VERIFICATION_ENGINE
    assert clean.tlc_status == TLC_STATUS
    assert clean.states_explored >= 1000
    assert clean.transitions_explored >= 2000
    assert len(clean.invariants_checked) == 8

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
        ("G5_wal_apply_disabled", "NoLostOrDuplicateTransitionAcrossCrash"),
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
            "NoLostOrDuplicateTransitionAcrossCrash",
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
        assert old in mutated, label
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
        finally:
            sys.modules.pop(mod_name, None)

    # CLI model-check pass and guard-disabled exit code 2 + honest labeling
    buf_ok = io.StringIO()
    assert main(["model-check", "--json"], stdout=buf_ok) == 0
    doc_ok = json.loads(buf_ok.getvalue())
    assert doc_ok["status"] == "pass"
    assert doc_ok["verification_engine"] == VERIFICATION_ENGINE
    assert doc_ok["tlc_status"] == TLC_STATUS

    buf_bad = io.StringIO()
    assert (
        main(
            ["model-check", "--disable-guard", "G7_same_vendor_review", "--json"],
            stdout=buf_bad,
        )
        == 2
    )
    assert json.loads(buf_bad.getvalue())["violated_invariant"] == "AllSegmentCrossVendorSeparation"

    # 1:1 structural parity between Python mirror and formal TLA+ spec & TLC config
    tla_text = (repo_root / "specs" / "tla" / "UWGExecution.tla").read_text(encoding="utf-8")
    tlc_text = (repo_root / "specs" / "tla" / "UWGExecution.tlc").read_text(encoding="utf-8")
    for inv in INVARIANT_NAMES:
        assert f"{inv} ==" in tla_text
        assert f"INVARIANT {inv}" in tlc_text
    assert "PROPERTY NoActiveLeaseTakeover" in tlc_text
    assert "INVARIANT PendingWalOnlineApplyEnabled" in tlc_text
    assert "PendingWalOnlineApplyEnabled ==" in tla_text
    assert "RECURSIVE ReachFrom" in tla_text
    assert r"\E i \in Items, s \in Seats, ok \in BOOLEAN : VerifyAndLand(i, s, ok)" in tla_text
