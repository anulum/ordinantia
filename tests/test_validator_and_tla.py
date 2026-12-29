# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — conformance suite for VAL-01..VAL-33, WSJF engine and 1:1 UWGExecution mirror
"""Verify 33 isolated rule boundaries and model command outcomes."""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

from ordinantia.cli import main
from ordinantia.condition_dsl import ConditionExpression
from ordinantia.history import HistoryPin, history_available
from ordinantia.jcs import jcs_sha256
from ordinantia.model_check import (
    INVARIANT_NAMES,
    TLC_STATUS,
    VERIFICATION_ENGINE,
    _has_cycle,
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


def test_deliverable_handoff() -> None:
    """Only a finished delivery requires acceptance and only a defect requires notice."""
    bundle = _clean_bundle()
    item = cast(list[dict[str, object]], bundle["items"])[3]
    evidence = ("VAL-24", "deliverable missing conformance_evidence")
    profile = ("VAL-25", "deliverable missing partner_profile")
    acceptance = ("VAL-26", "deliverable missing receiver acceptance")
    clearance = ("VAL-27", "deliverable missing classification/export gate")
    notice = ("VAL-28", "deliverable defect lacks change notice")

    def check(*reasons: tuple[str, str]) -> None:
        actual = [(f.rule, f.subject, f.detail) for f in validate_work_bundle(bundle)]
        expected = [(rule, "ALPHA-5", detail) for rule, detail in reasons]
        assert actual == expected, (
            "VAL-24 through VAL-28 must reflect the delivery state and evidence"
        )

    check()
    item["receiver_acceptance"] = "acknowledged"
    check()
    item.pop("change_notice_sent")
    check(notice)
    item["has_defect_change"] = False
    check()
    item["receiver_acceptance"] = "pending"
    check(acceptance)
    item["state"] = "ready"
    item.pop("receipt")
    check()
    item.pop("data_classification")
    check(clearance)
    item.pop("conformance_evidence")
    item.pop("partner_profile")
    item["export_control_cleared"] = False
    item["has_defect_change"] = True
    check(evidence, profile, clearance, notice)


def test_clean_bundle_passes_all_33_rules_and_priority_why_cli(tmp_path: Path) -> None:
    """A fully conforming bundle passes VAL-01..VAL-33 and runs via CLI offline."""
    bundle = _clean_bundle()
    assert validate_work_bundle(bundle, registry_dir=SYNTHETIC_REGISTRY_DIR) == ()
    assert validate_work_bundle(bundle, registry_dir=None) == ()
    assert not _has_cycle(frozenset({("A", "B"), ("A", "C"), ("B", "D"), ("C", "D")}))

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


def test_priority_diamond_score(tmp_path: Path) -> None:
    """Preserve the strongest band even when another branch has the larger cost."""
    diamond_items: list[dict[str, object]] = [
        {"id": "D1", "severity": "S2", "requires": {"estimate_hours": 4.5}, "edges": []},
        {
            "id": "D2",
            "severity": "S1",
            "strategic_weight": 2.0,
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
    # D2 costs 120 before inheritance, more than the P0 leaf's 100.
    # Both branches add 0.15 * ln(101). D1 inherits the larger cost plus
    # 0.15 * ln(1 + both branch costs). Divide before rounding the score.
    expected = {
        "item_id": "D1",
        "own_cod": 30.0,
        "effective_cod": 121.5029,
        "fan_out_bonus": 0.8107,
        "inherited_band": "P0",
        "wsjf_score": 27.0007,
    }
    path = tmp_path / "diamond.json"
    for rows in (diamond_items, diamond_items[::-1]):
        assert explain_priority("D1", rows) == expected
        path.write_text(json.dumps({"items": rows}), encoding="utf-8")
        out = io.StringIO()
        assert main(["why", "D1", "--bundle", str(path), "--json"], stdout=out) == 0
        assert json.loads(out.getvalue())["explanation"] == expected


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


def test_model_command_and_specification() -> None:
    """Check CLI outcomes and parity with the TLA+ specification."""
    repo_root = Path(__file__).resolve().parents[1]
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
    assert (
        tuple(
            line.removeprefix("INVARIANT ")
            for line in tlc_text.splitlines()
            if line.startswith("INVARIANT ")
        )
        == INVARIANT_NAMES
    )
    for inv in INVARIANT_NAMES:
        assert f"{inv} ==" in tla_text
        assert f"INVARIANT {inv}" in tlc_text
    assert "PROPERTY NoActiveLeaseTakeover" in tlc_text
    assert "INVARIANT PendingWalOnlineApplyEnabled" in tlc_text
    assert "PendingWalOnlineApplyEnabled ==" in tla_text
    assert "RECURSIVE ReachFrom" in tla_text
    assert r"\E i \in Items, s \in Seats, ok \in BOOLEAN : VerifyAndLand(i, s, ok)" in tla_text


@pytest.mark.parametrize("ids", [["A-1", "A-1"], ["bad id"], [None]])
def test_bad_item_identity_precedes_obligations(ids: list[str | None]) -> None:
    """Invalid identity cannot establish a distinct obligation failure."""
    findings = validate_work_bundle({"items": [{"id": key} for key in ids]})
    assert "VAL-02" in {f.rule for f in findings}
    assert "VAL-18" not in {f.rule for f in findings}


def test_incomplete_landing_evidence() -> None:
    """Never treat missing tree values or textual booleans as evidence."""
    for rows in (
        [],
        [None],
        [{"landed": True, "base_is_ancestor": True}],
        [
            {
                "landed": True,
                "base_is_ancestor": "false",
                "landed_tree": "1" * 40,
                "approved_tree": "1" * 40,
            }
        ],
    ):
        bundle = _clean_bundle()
        item = cast(list[dict[str, object]], bundle["items"])[0]
        item["work_landings"] = rows
        assert [f.rule for f in validate_work_bundle(bundle)] == ["VAL-08"]


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_history_sensitive_landing(tmp_path: Path, algorithm: str) -> None:
    """Require complete ancestry even when the source tree and approval match."""
    env = {
        "HOME": str(tmp_path),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }

    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=tmp_path, env=env, text=True).strip()

    git("init", "-q", f"--object-format={algorithm}")
    (tmp_path / "source").write_text("unchanged", encoding="utf-8")
    git("add", "source")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    left = git("commit-tree", tree, "-p", base, "-m", "left")
    right = git("commit-tree", tree, "-p", base, "-m", "right")
    measured = git("commit-tree", tree, "-p", left, "-p", right, "-m", "merged")
    git("update-ref", "HEAD", measured)
    bundle = _clean_bundle()
    item = cast(list[dict[str, object]], bundle["items"])[0]
    row = cast(list[dict[str, object]], item["work_landings"])[0]
    row.update(
        repository="demo",
        landed_tree=tree,
        approved_tree=tree,
        history_required=True,
        measured_commit=measured,
        base_is_ancestor=True,
    )
    pin = HistoryPin(tmp_path, measured, base)
    pins = {"ALPHA-1": {"demo": pin}}
    assert validate_work_bundle(bundle, history=pins) == ()
    assert [f.rule for f in validate_work_bundle(bundle)] == ["VAL-08"]
    assert not history_available(pin, "2" * 40)
    assert not history_available(HistoryPin(tmp_path, measured, "HEAD"), tree)
    assert not history_available(HistoryPin(tmp_path, measured, "3" * 40), tree)
    assert not history_available(HistoryPin(tmp_path / "missing", measured, base), tree)
    git("update-ref", "HEAD", left)
    assert git("rev-parse", "HEAD^{tree}") == tree
    assert [f.rule for f in validate_work_bundle(bundle, history=pins)] == ["VAL-08"]
    git("update-ref", "HEAD", measured)
    shallow = tmp_path / ".git" / "shallow"
    shallow.write_text(right + "\n", encoding="ascii")
    assert [f.rule for f in validate_work_bundle(bundle, history=pins)] == ["VAL-08"]
    shallow.unlink()
    obj = tmp_path / ".git" / "objects" / right[:2] / right[2:]
    content = obj.read_bytes()
    obj.unlink()
    assert [f.rule for f in validate_work_bundle(bundle, history=pins)] == ["VAL-08"]
    obj.write_bytes((tmp_path / ".git" / "objects" / left[:2] / left[2:]).read_bytes())
    assert not history_available(pin, tree)
    obj.write_bytes(content)
    assert validate_work_bundle(bundle, history=pins) == ()
    del row["measured_commit"]
    del row["history_required"]
    row["repository"] = "changed"
    assert [f.rule for f in validate_work_bundle(bundle, history=pins)] == ["VAL-08"]
    (tmp_path / ".git" / "HEAD").write_text(tree + "\n", encoding="ascii")
    assert not history_available(HistoryPin(tmp_path, tree, base), tree)


def test_work_classes_match_registry() -> None:
    """Check the extracted registry at integration and its packaged example in CI."""
    from ordinantia.schema_validation import load_schema

    properties = cast(dict[str, dict[str, list[str]]], load_schema("work_item.v1")["properties"])
    labels = properties["class"]["enum"]
    assert len(labels) == len(set(labels)) == 10
    roots = [SYNTHETIC_REGISTRY_DIR]
    if directory := os.environ.get("ORDINANTIA_TEST_REGISTRY_DIR"):
        roots.append(Path(directory))
    for root in roots:
        rows = json.loads((root / "classes.json").read_bytes())["classes"]
        assert sorted(row["code"] for row in rows) == sorted(labels)


def test_migration_grade_cli(tmp_path: Path) -> None:
    """Do not infer aliases or turn source priority into a severity."""
    import shutil

    registry = tmp_path / "registries"
    shutil.copytree(SYNTHETIC_REGISTRY_DIR, registry)
    path = tmp_path / "bundle.json"
    bundle = _clean_bundle()
    items = cast(list[dict[str, object]], bundle["items"])
    args = ["validate", "--offline", "--migration-grades", "--json"]
    assert main(args, stdout=io.StringIO()) == 2
    args.extend(["--bundle", str(path), "--registry-dir", str(registry)])

    def check(status: int) -> list[dict[str, str]]:
        raw = json.dumps(bundle)
        path.write_text(raw, encoding="utf-8")
        out = io.StringIO()
        assert main(args, stdout=out) == status
        assert path.read_text(encoding="utf-8") == raw
        return cast(list[dict[str, str]], json.loads(out.getvalue())["issues"])

    # Exercise both sides of a mismatched snapshot without modifying the original.
    original = (registry / "classes.json").read_bytes()
    partial = json.loads(original)
    partial["classes"] = [r for r in partial["classes"] if r["code"] != "release"]
    (registry / "classes.json").write_text(json.dumps(partial), encoding="utf-8")
    items[0]["class"] = "ratchet"
    issues = check(2)
    (registry / "classes.json").write_bytes(original)
    assert {i["detail"] for i in issues if i["rule"] == "D08-CLASS"} == {
        "class absent from work_item.v1",
        "class absent from classes.json",
    }
    assert sum(i["rule"] == "D08-GRADE" for i in issues) == 3
    for item in items:
        item["class"] = "feature"
        if "severity" in item:
            item["severity"] = "P2"
    assert check(0) == []
    for label in ("regulatory", "security_advisory", "ratchet", "deployment", "governance"):
        items[0]["class"] = label
        assert [i["rule"] for i in check(2)] == ["D08-CLASS"]
    items[0]["class"] = "feature"
    items[0]["priority"] = "P1"
    items[0]["severity"] = None
    assert {"VAL-13", "D08-GRADE"} <= {i["rule"] for i in check(2)}
    for rows in ([], [None], [{"code": "feature"}] * 2):
        (registry / "classes.json").write_text(json.dumps({"classes": rows}), encoding="utf-8")
        assert any(i["rule"] == "VAL-00" for i in check(2))


def test_completed_gate_sequence() -> None:
    """Keep separate findings when explicit gates coexist with a legacy entry."""
    bundle = _clean_bundle()
    row = cast(list[dict[str, object]], bundle["items"])[0]
    build = ConditionExpression.build
    legacy = {"gate_id": "legacy"}
    reason = {
        "gate_id": "no_exception",
        "kind": "condition",
        "condition": build("eq", reference="checks.reason", value=None).to_dict(),
    }
    passed = {
        "gate_id": "tests",
        "condition": build("eq", reference="checks.passed", value=True).to_dict(),
    }
    unknown = "fail-closed condition: unresolved condition observation"
    negative = "acceptance condition false"

    def check(*details: str) -> None:
        expected = [("VAL-03", "ALPHA-1", detail) for detail in details]
        actual = [(f.rule, f.subject, f.detail) for f in validate_work_bundle(bundle)]
        assert actual == expected, "VAL-03 must preserve each failed gate in declaration order"

    row["gate_context"] = {"checks": {"passed": False}}
    row["acceptance"] = [legacy]
    check()
    row["acceptance"] = [legacy, reason, passed]
    check(unknown, negative)
    row["acceptance"] = [passed, legacy, reason]
    check(negative, unknown)
    row["gate_context"] = {"checks": {"passed": False, "reason": None}}
    check(negative)
    row["gate_context"] = {"checks": {"passed": True, "reason": None}}
    check()


def test_completed_gate_observations() -> None:
    """Missing data stays unknown under negation and cannot stand in for another item."""
    build = ConditionExpression.build
    known = build("eq", reference="checks.passed", value=True)
    missing = build("exists", reference="checks.missing")
    negated = build("not", children=(missing,))
    invalid = build("gt", reference="checks.count", value=0)
    supplied = {"checks": {"passed": True}}
    bound = build("eq", reference="binding.item", value="ALPHA-1")
    wrong = build("eq", reference="binding.item", value="ALPHA-2")

    def check(condition: ConditionExpression, observed: object, passes: bool) -> None:
        bundle = _clean_bundle()
        row = cast(list[dict[str, object]], bundle["items"])[0]
        row["gate_context"] = observed
        row["acceptance"] = [{"gate_id": "g1", "condition": condition.to_dict()}]
        assert [finding.rule for finding in validate_work_bundle(bundle)] == (
            [] if passes else ["VAL-03"]
        )

    check(negated, {}, False)
    check(build("not", children=(known,)), {"checks": {"passed": False}}, True)
    check(build("any", children=(known, missing)), supplied, True)
    check(build("all", children=(known, missing)), supplied, False)
    check(build("all", children=(known, missing)), {"checks": {"passed": False}}, False)
    check(build("any", children=(known, missing)), {"checks": {"passed": False}}, False)
    check(
        build("all", children=(known, missing)), {"checks": {"passed": True, "missing": None}}, True
    )
    check(
        build("any", children=(known, invalid)), {"checks": {"passed": True, "count": "bad"}}, False
    )
    check(build("any", children=(known, invalid)), {"checks": {"passed": False, "count": 0}}, False)
    check(
        build("contains", reference="checks.tags", value="ok"), {"checks": {"tags": ["ok"]}}, True
    )
    check(known, {"checks": False}, False)
    check(known, None, False)
    check(negated, {"checks": {"missing": {"state": "unknown"}}}, False)
    check(bound, {"binding": {"item": "ALPHA-1"}}, True)
    check(bound, {}, False)
    check(wrong, {"binding": {"item": "ALPHA-2"}}, False)


@pytest.mark.parametrize("kind", ["container", "programme"])
@pytest.mark.parametrize("reverse", [False, True])
def test_parent_closure(kind: str, reverse: bool) -> None:
    """Native child links and legacy lists must both block premature closure."""
    bundle = _clean_bundle()
    rows = cast(list[dict[str, object]], bundle["items"])
    parent, child = rows[1:3]
    parent.update({"kind": kind, "class": "feature", "intake": "plan:2"})
    parent.pop("children")
    child["parent"] = parent["id"]
    if reverse:
        rows.reverse()

    def blocked() -> list[tuple[str, str]]:
        return [(f.rule, f.subject) for f in validate_work_bundle(bundle)]

    expected = [("VAL-18", "ALPHA-2")]
    assert blocked() == expected, "native parent alone must block closure"
    assert "children" not in parent
    parent["children"] = ["ALPHA-1"]
    assert blocked() == expected
    parent["children"] = ["ALPHA-1", "ALPHA-3"]
    assert blocked() == expected
    child.update(state="done", receipt=copy.deepcopy(parent["receipt"]))
    assert blocked() == []
    child["state"] = "ready"
    del child["receipt"]
    parent["state"] = "ready"
    assert blocked() == []


@pytest.mark.parametrize("kind", ["container", "programme"])
def test_closed_parent_requires_every_child(kind: str) -> None:
    """Closing a parent accounts for listed, native and shared children exactly once."""
    bundle = _clean_bundle()
    rows = cast(list[dict[str, object]], bundle["items"])
    parent, shared = rows[1:3]
    parent.update({"kind": kind, "class": "feature", "intake": "plan:2"})
    parent["children"] = ["ALPHA-3", "ALPHA-4", "ALPHA-7", "ALPHA-1"]
    listed = dict(shared, id="ALPHA-4")
    shared["parent"] = parent["id"]
    native = dict(shared, id="ALPHA-6")
    rows.extend([listed, native])

    def check(*unfinished: str) -> None:
        actual = [(f.rule, f.subject, f.detail) for f in validate_work_bundle(bundle)]
        expected = [
            ("VAL-18", "ALPHA-2", f"container closed before {child} done") for child in unfinished
        ]
        assert actual == expected, (
            "VAL-18 must identify each unfinished or missing child exactly once"
        )

    check("ALPHA-3", "ALPHA-4", "ALPHA-7", "ALPHA-6")
    for child in (shared, listed, native):
        child.update(state="done", receipt=copy.deepcopy(parent["receipt"]))
    check("ALPHA-7")
    rows.append(dict(listed, id="ALPHA-7"))
    check()


def test_priority_reaches_nested_and_fulfilling_items() -> None:
    """Propagate urgency through each completion prerequisite only once."""
    rows: list[dict[str, object]] = [
        {"id": "TEAM-1", "severity": "P0", "kind": "programme"},
        {
            "id": "TEAM-2",
            "severity": "P3",
            "parent": "TEAM-1",
            "kind": "container",
            "obligations": ["TEAM-2/ob-01"],
        },
        {"id": "TEAM-3", "severity": "P4", "fulfils": ["TEAM-2/ob-01"]},
        {"id": "TEAM-4", "severity": "P2", "edges": [{"kind": "blocks", "target": "TEAM-3"}]},
        {"id": "TEAM-5", "severity": "P3"},
    ]
    expected = explain_priority("TEAM-4", rows)
    assert expected["inherited_band"] == "P0"
    assert explain_priority("TEAM-5", rows)["inherited_band"] == "P3"
    rows[0]["edges"] = [{"kind": "depends_on", "target": "TEAM-2"}]
    rows[2]["parent"] = "TEAM-2"
    assert explain_priority("TEAM-4", rows[::-1]) == expected
    rows[0]["parent"] = "TEAM-3"
    with pytest.raises(ValueError):
        explain_priority("TEAM-4", rows)


def test_priority_refuses_missing_parent() -> None:
    """A missing consumer must not silently reduce the priority of visible work."""
    rows: list[dict[str, object]] = [
        {"id": "TEAM-1", "severity": "P3", "parent": "TEAM-2"},
        {"id": "TEAM-3", "severity": "P4", "edges": [{"kind": "blocks", "target": "TEAM-1"}]},
    ]
    with pytest.raises(ValueError, match="unresolved priority parent"):
        explain_priority("TEAM-3", rows)
    rows.append({"id": "TEAM-2", "severity": "P0", "kind": "programme"})
    assert explain_priority("TEAM-3", rows)["inherited_band"] == "P0"


def test_offline_attempt_limit(tmp_path: Path) -> None:
    """Keep an absent limit distinct from zero and reject implicit type conversions."""
    bundle = _clean_bundle()
    item = cast(list[dict[str, object]], bundle["items"])[0]
    segments = cast(list[dict[str, object]], item["segments"])
    for reason in ("quota_yield", "host_reaped"):
        segments.insert(0, dict(segments[0], ended_by=reason))
    assert validate_work_bundle(bundle) == ()
    item["max_unclean_attempts"] = 0
    assert validate_work_bundle(bundle) == ()
    segments.insert(0, dict(segments[0], ended_by="lease_expired"))
    path = tmp_path / "attempt.json"

    def check(*expected: str) -> None:
        path.write_text(json.dumps(bundle), encoding="utf-8")
        out = io.StringIO()
        args = ["validate", "--offline", "--root", str(tmp_path), "--bundle", str(path), "--json"]
        assert main(args, stdout=out) == (2 if expected else 0)
        assert json.loads(out.getvalue())["issues"] == [
            {"rule": "VAL-11", "subject": "ALPHA-1", "detail": detail} for detail in expected
        ]

    exceeded = "unclean lease_expired attempt cap exceeded"
    check(exceeded)
    del item["max_unclean_attempts"]
    check("missing max_unclean_attempts")
    item["scratch_reaped_bytes_remaining"] = 1
    check("missing max_unclean_attempts", "scratch directory not reaped to 0 B")
    item["scratch_reaped_bytes_remaining"] = 0
    invalid: object
    for invalid in (None, True, False, -1, 1.0, "1", [], {}):
        item["max_unclean_attempts"] = invalid
        check("invalid max_unclean_attempts")
    item["max_unclean_attempts"] = 1
    check()
    segments.insert(0, dict(segments[0]))
    check(exceeded)
    item["max_unclean_attempts"] = 2
    check()
    for residue in (False, 0.5, "0", None):
        item["scratch_reaped_bytes_remaining"] = residue
        check("scratch directory not reaped to 0 B")


def test_checkpoint_and_attempt_count() -> None:
    """A clean checkpoint costs no attempt and a stale receipt cannot hide an expiry."""
    bundle = _clean_bundle()
    item = cast(list[dict[str, object]], bundle["items"])[0]
    receipt = cast(dict[str, object], item["receipt"])
    record = cast(list[dict[str, object]], receipt["segments"])[0]
    segments = cast(list[dict[str, object]], item["segments"])
    segments[0]["ended_by"] = "checkpoint"
    segments.insert(0, dict(segments[0], ended_by="lease_expired"))
    history = [dict(record, ended_by=s["ended_by"]) for s in segments]
    receipt["segments"] = history
    item["max_unclean_attempts"] = 1

    def check(*details: str) -> None:
        actual = [(f.rule, f.subject, f.detail) for f in validate_work_bundle(bundle)]
        expected = [("VAL-11", "ALPHA-1", detail) for detail in details]
        assert actual == expected, (
            "VAL-11 must retain the expiry count and require zero integer bytes"
        )

    item["scratch_reaped_bytes_remaining"] = 0
    check()
    for remaining in (False, 0.0, -1):
        item["scratch_reaped_bytes_remaining"] = remaining
        check("scratch directory not reaped to 0 B")
    item["scratch_reaped_bytes_remaining"] = 0
    segments.insert(0, dict(segments[0]))
    exceeded = "unclean lease_expired attempt cap exceeded"
    check("inconsistent execution expiry history", exceeded)
    history.insert(0, dict(history[0]))
    check(exceeded)


def test_receipt_expiry_accounting() -> None:
    """Use execution outcomes in a completed receipt even without a second history."""
    bundle = _clean_bundle()
    item = cast(list[dict[str, object]], bundle["items"])[0]
    receipt = cast(dict[str, object], item["receipt"])
    segment = cast(list[dict[str, object]], receipt["segments"])[0]
    expired = dict(segment, ended_by="lease_expired")
    receipt["segments"] = [expired, dict(segment, ended_by="submitted")]
    del item["segments"]

    def issues() -> list[str]:
        return [f.detail for f in validate_work_bundle(bundle)]

    assert issues() == ["missing max_unclean_attempts"]
    item["max_unclean_attempts"] = 0
    assert issues() == ["unclean lease_expired attempt cap exceeded"]
    item["max_unclean_attempts"] = 1
    assert issues() == []
    item["segments"] = [{"ended_by": "lease_expired"}]
    assert issues() == []
    inconsistent = "inconsistent execution expiry history"
    receipt["segments"] = [expired, segment]
    assert issues() == [inconsistent]
    receipt["segments"] = [dict(segment, ended_by="submitted")]
    assert issues() == [inconsistent]
    receipt["segments"] = [expired, expired]
    assert issues() == [inconsistent, "unclean lease_expired attempt cap exceeded"]


@pytest.mark.parametrize("field", ["segments", "reviews"])
def test_malformed_history_is_a_finding(field: str) -> None:
    """Reject malformed histories on both the item and its completion receipt."""
    bundle = _clean_bundle()
    item = cast(list[dict[str, object]], bundle["items"])[0]
    receipt = cast(dict[str, object], item["receipt"])
    bad: object
    for target, rule in ((item, "VAL-04"), (receipt, "VAL-15")):
        original = target.get(field, [])
        for bad in (None, "wrong", [None], [1], ["wrong"], {}):
            target[field] = bad
            assert rule in {f.rule for f in validate_work_bundle(bundle)}
        target[field] = original
    for bad in (None, 1, "wrong", [], [None]):
        receipt[field] = [{"host": "example", "transcripts": bad}]
        assert "VAL-15" in {f.rule for f in validate_work_bundle(bundle)}


def test_a_receipt_names_the_host_of_every_execution() -> None:
    """Refuse an execution without its host; a review needs none."""
    bundle = _clean_bundle()
    item = cast(list[dict[str, object]], bundle["items"])[0]
    receipt = cast(dict[str, object], item["receipt"])
    segment = cast(list[dict[str, object]], receipt["segments"])[0]
    assert validate_work_bundle(bundle) == ()
    unnamed = {key: value for key, value in segment.items() if key != "host"}
    for bad in (unnamed, dict(segment, host=""), dict(segment, host=None)):
        receipt["segments"] = [segment, bad]
        assert "VAL-15" in {f.rule for f in validate_work_bundle(bundle)}
    receipt["segments"] = [segment]
    receipt["reviews"] = [dict(unnamed, seat="reviewer")]
    assert "VAL-15" not in {f.rule for f in validate_work_bundle(bundle)}
