# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — finite priority inputs and inherited cost through the public interfaces
"""Keep offline bundle decisions and priority scores consistent at the numeric boundary."""

from __future__ import annotations

import io
import json
import math
from pathlib import Path

import pytest

from ordinantia.board import rank_candidates
from ordinantia.cli import main
from ordinantia.jcs import jcs_sha256
from ordinantia.recovery import Watermark
from ordinantia.validator import explain_priorities, explain_priority, validate_work_bundle


def _item() -> dict[str, object]:
    """Read a separate copy of the valid native work definition."""
    row: dict[str, object] = json.loads(
        (Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes()
    )
    return row


@pytest.mark.parametrize("weight", [-1, True, False, "0", "1.5", "nan", "inf", [], {}, None, 1e308])
def test_refuse_weight_by_item(tmp_path: Path, weight: object) -> None:
    """A rejected cost must not become a successful JSON explanation."""
    item = _item()
    item["strategic_weight"] = weight
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"items": [item]}, allow_nan=False), encoding="utf-8")
    args = ["--bundle", str(path), "--json"]
    checked, shown = io.StringIO(), io.StringIO()
    status = main(["validate", "--offline", "--root", str(tmp_path), *args], stdout=checked)
    result = main(["why", str(item["id"]), *args], stdout=shown)
    assert (status, result) == (2, 4)
    (issue,) = json.loads(checked.getvalue())["issues"]
    assert (issue["rule"], issue["subject"]) == ("VAL-13", item["id"])
    assert "strategic_weight" in issue["detail"]
    assert json.loads(shown.getvalue()) == {
        "command": "why",
        "mode": "offline",
        "status": "invalid_input",
    }


@pytest.mark.parametrize(
    "weight", [math.inf, -math.inf, math.nan, pytest.param(10**400, id="oversized"), -0.1, True]
)
def test_unselected_weight(weight: float) -> None:
    """A bad row cannot hide behind a selection that omits it."""
    bad, other = _item(), _item()
    bad["strategic_weight"] = weight
    other.update(
        id="AGENTIC-1", legacy_ids=[], obligations=[], edges=[], shards=["AGENTIC-1/ordinantia"]
    )
    pair = [other, bad]
    (issue,) = validate_work_bundle({"items": pair})
    assert (issue.rule, issue.subject) == ("VAL-13", bad["id"])
    with pytest.raises(ValueError, match="strategic_weight"):
        explain_priorities(frozenset({"AGENTIC-1"}), pair)


@pytest.mark.parametrize(
    "factor", [True, -0.5, math.nan, math.inf, -math.inf, pytest.param(10**400, id="oversized")]
)
def test_invalid_fan_factor(factor: float) -> None:
    """Check the optional coefficient even when no parent inherits a cost."""
    item = _item()
    with pytest.raises(ValueError, match="lambda_fan"):
        explain_priority(str(item["id"]), [item], lambda_fan=factor)


def _fan_out(weight: float) -> list[dict[str, object]]:
    """Give two consumers a shared prerequisite and different priorities."""
    return [
        {"id": "root", "severity": "S2", "estimate_hours": 0.25, "strategic_weight": 0},
        {
            "id": "a",
            "severity": "P0",
            "strategic_weight": weight,
            "edges": [{"kind": "blocked_by", "target": "root"}],
        },
        {
            "id": "b",
            "severity": "S1",
            "strategic_weight": weight,
            "edges": [{"kind": "blocked_by", "target": "root"}],
        },
    ]


def test_inheritance_with_zero_factor_and_weights() -> None:
    """A zero cost still inherits its consumers' strongest band and maximum cost."""
    rows = _fan_out(0.5)
    expected = {
        "item_id": "root",
        "own_cod": 0.0,
        "effective_cod": 50.0,
        "fan_out_bonus": 0.0,
        "inherited_band": "P0",
        "wsjf_score": 200.0,
    }
    for items in (rows, rows[::-1]):
        assert explain_priority("root", items, lambda_fan=0) == expected
    assert explain_priority("root", _fan_out(0)) == {
        **expected,
        "effective_cod": 0.0,
        "wsjf_score": 0.0,
    }


def test_representable_cost_with_large_fan_out() -> None:
    """The sum exceeds float range while the log, inherited cost and score all fit."""
    items = _fan_out(1.25e306)
    items[0]["estimate_hours"] = 2
    expected = {
        "item_id": "root",
        "own_cod": 0.0,
        "effective_cod": 1.25e308,
        "fan_out_bonus": round(0.15 * (math.log(2) + 308 * math.log(10)), 4),
        "inherited_band": "P0",
        "wsjf_score": 6.25e307,
    }
    assert explain_priority("root", items) == expected
    assert explain_priority("root", items[::-1]) == expected


def test_unrepresentable_inherited_cost() -> None:
    """Two finite terms can exceed the range when combined."""
    items = _fan_out(1.25e306)
    items[0]["estimate_hours"] = 2
    with pytest.raises(ValueError, match="effective_cod"):
        explain_priority("root", items, lambda_fan=1e305)


def test_unrepresentable_score(tmp_path: Path) -> None:
    """The score can overflow even though every cost remains finite."""
    items = _fan_out(1e306)
    with pytest.raises(ValueError, match="wsjf_score"):
        explain_priority("root", items)
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"items": items}, allow_nan=False), encoding="utf-8")
    shown = io.StringIO()
    assert main(["why", "root", "--bundle", str(path), "--json"], stdout=shown) == 4
    assert json.loads(shown.getvalue()) == {
        "command": "why",
        "mode": "offline",
        "status": "invalid_input",
    }


def test_cost_and_effort_issues_remain_independent() -> None:
    """Report both mistakes, then clear only the one the author fixed."""
    task = _item()
    task.update(estimate_hours="bad", strategic_weight=False)
    problems = validate_work_bundle({"items": [task]})
    assert [(item.rule, item.subject) for item in problems] == [("VAL-13", task["id"])] * 2
    assert "estimate_hours" in problems[0].detail
    assert "strategic_weight" in problems[1].detail
    task["estimate_hours"] = 0.1
    assert validate_work_bundle({"items": [task]}) == problems[1:]
    task["strategic_weight"] = 0
    assert validate_work_bundle({"items": [task]}) == ()
    assert explain_priority(str(task["id"]), [task])["wsjf_score"] == 0


def test_unweighted_scheduler_entry_with_weighted_consumer(tmp_path: Path) -> None:
    """One unselected consumer influences the rank and the public brief for its prerequisite."""
    parent, child = _item(), _item()
    parent.update(
        id="AGENTIC-1",
        severity="P2",
        legacy_ids=[],
        obligations=[],
        edges=[],
        shards=["AGENTIC-1/ordinantia"],
    )
    child.update(severity="P0", claimable=False, strategic_weight=1.5)
    del parent["definition_sha256"], child["definition_sha256"]
    tasks = [parent, child]
    assert validate_work_bundle({"items": tasks}) == ()
    admitted = frozenset({"AGENTIC-1"})
    pins = {str(row["id"]): jcs_sha256(row) for row in tasks}
    mark = Watermark(0, "0" * 64)
    ranks = rank_candidates(tasks, mark, definition_pins=pins, admitted=admitted)
    assert ranks.keys() == {"AGENTIC-1"}
    rank = ranks["AGENTIC-1"]
    assert rank.inherited_band == "P0"
    assert rank.wsjf_score == round((150 + 0.15 * math.log(151)) / 2, 4)
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"items": tasks}), encoding="utf-8")
    args = ["brief", "AGENTIC-1", "--bundle", str(path), "--json"]
    output = io.StringIO()
    assert main(args, stdout=output) == 0
    assert json.loads(output.getvalue())["snapshot"]["priority"]["wsjf_score"] == rank.wsjf_score
    child["strategic_weight"] = "nan"
    pins["AGENTIC-42"] = jcs_sha256(child)
    with pytest.raises(ValueError, match="strategic_weight"):
        rank_candidates(tasks, mark, definition_pins=pins, admitted=admitted)
    path.write_text(json.dumps({"items": tasks}), encoding="utf-8")
    output = io.StringIO()
    assert main(args, stdout=output) == 4
    assert json.loads(output.getvalue()) == {
        "command": "brief",
        "mode": "offline",
        "status": "invalid_input",
    }
