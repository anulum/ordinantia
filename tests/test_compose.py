# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — authoring with local references
"""Verify composition via the offline CLI, including unresolved inputs."""

import io
import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from ordinantia.cli import main
from ordinantia.condition_dsl import ConditionExpression
from ordinantia.plans import plan_revision


def _item(name: str) -> dict[str, Any]:
    return {
        "id": name,
        "kind": "chore",
        "class": "chore",
        "target_kind": "governance_record",
        "owner_group": "AGENTIC",
        "lane": "ARCH-WORK",
        "lane_policy": "standard",
        "permanence": "reversible",
        "repositories": ["ordinantia"],
        "title": "Overiť @first",
        "outcome": "Two counts agree.",
        "severity": "P2",
        "edges": [],
        "requires": {"resource_class": "light", "isolation": "shared", "estimate_hours": 1},
        "intake": {"source": "request", "evidence_level": "B", "record_ref": "example#counts"},
        "acceptance": [
            {
                "gate_id": "count",
                "kind": "condition",
                "required_verification": "verified_exact",
                "condition": {
                    "op": "all",
                    "children": [
                        {"op": "eq", "ref": "binding.item", "value": name},
                        {"op": "eq", "ref": "observations.count", "value": 1.0},
                    ],
                },
            }
        ],
    }


def _call(*args: str, code: int = 0) -> dict[str, Any]:
    out = io.StringIO()
    assert main(list(args), stdout=out) == code
    return dict(json.loads(out.getvalue()))


def test_new_graph(tmp_path: Path) -> None:
    """Forward links resolve once. Literal text remains literal on every revision."""
    parent, first, second = map(_item, ("@parent", "@first", "@second"))
    parent["kind"] = "container"
    first["parent"] = second["parent"] = "@parent"
    second["edges"] = [{"kind": "depends_on", "target": "@first"}]
    path = tmp_path / "draft"
    path.write_text(json.dumps([second, first, parent]))
    target = tmp_path / "v1"
    args = ("plan-write", "--file", str(path), "--output", str(target))
    _call(*args, code=4)
    receipt = _call(*args, "--compose")
    assert receipt["permitted_effects"] == []
    plan = _call("plan-read", "--file", str(target), "--expect-sha256", receipt["sha256"])["plan"]
    assert len({row["id"] for row in plan}) == 3
    for row in plan:
        assert uuid.UUID(row["id"].removeprefix("draft-")).version == 7
        assert row["title"] == "Overiť @first" and row["claimable"] is False
        condition = ConditionExpression.from_dict(row["acceptance"][0]["condition"])
        assert condition.evaluate({"binding": {"item": row["id"]}, "observations": {"count": 1.0}})
    assert plan[0]["edges"][0]["target"] == plan[1]["id"]
    assert plan[0]["parent"] == plan[1]["parent"] == plan[2]["id"]
    copy = tmp_path / "v2"
    _call("plan-write", "--compose", "--file", str(target), "--output", str(copy))
    assert copy.read_bytes() == target.read_bytes()
    with pytest.raises(ValueError):
        plan_revision(target, expected=receipt["sha256"], output=None, compose=True)


def test_compose_refusals(tmp_path: Path) -> None:
    """No partial writes or silent repair of malformed or stale fields."""
    item = _item("@a")
    condition = item["acceptance"][0]["condition"]
    path = tmp_path / "draft"
    target = tmp_path / "never"
    for value in (
        [item, item],
        {**item, "id": "@?"},
        {**item, "parent": "@missing"},
        {**item, "claimable": True},
        {**item, "definition_sha256": "a" * 64},
        {**item, "requires": {}},
        _item("AGENTIC-1") | {"schema_version": "future"},
    ):
        path.write_text(json.dumps(value))
        _call("plan-write", "--compose", "--file", str(path), "--output", str(target), code=4)
        assert not target.exists()
    malformed: dict[str, Any]
    for malformed in (
        {"children": {}},
        {"expression_digest": "f" * 64},
        {"children": [{"op": "exists", "ref": "x"}] * 65},
        {"children": [{"op": "eq", "ref": "x"}]},
    ):
        item["acceptance"][0]["condition"] = {**condition, **malformed}
        path.write_text(json.dumps(item))
        _call("plan-write", "--compose", "--file", str(path), "--output", str(target), code=4)
        assert not target.exists()


def test_opaque_spec(tmp_path: Path) -> None:
    """A local-looking string in a non-condition gate is inert evidence."""
    source, target = tmp_path / "draft", tmp_path / "saved"
    item = _item("@item")
    gate = {"gate_id": "trace", "kind": "simulation", "spec": {"criterion": "@unresolved"}}
    item["acceptance"].append(gate)
    source.write_text(json.dumps(item))
    result = _call("plan-write", "--compose", "--file", str(source), "--output", str(target))
    row = _call("plan-read", "--file", str(target), "--expect-sha256", result["sha256"])["plan"]
    assert row["acceptance"][1] == gate


@pytest.mark.parametrize("kind", ["command", "simulation"])
def test_compose_condition_with_spec(tmp_path: Path, kind: str) -> None:
    """Resolve the condition on a gate with a specification and leave its text intact."""
    item = _item("@new")
    gate = item["acceptance"][0]
    spec = {"criterion": "Check @new against @reference"}
    gate.update(kind=kind, spec=spec)
    source, target = tmp_path / "draft", tmp_path / "saved"
    args = ("plan-write", "--compose", "--file", str(source), "--output", str(target))
    source.write_text(json.dumps([item]))
    receipt = _call(*args)
    (row,) = _call("plan-read", "--file", str(target), "--expect-sha256", receipt["sha256"])["plan"]
    (saved,) = row["acceptance"]
    assert saved["kind"] == kind and saved["spec"] == spec
    expression = ConditionExpression.from_dict(saved["condition"])
    assert expression.evaluate({"binding": {"item": row["id"]}, "observations": {"count": 1.0}})
    assert not expression.evaluate({"binding": {"item": "@new"}, "observations": {"count": 1.0}})
    assert receipt["permitted_effects"] == [] and row["claimable"] is False


@pytest.mark.parametrize("change", [{"value": "@missing"}, {"expression_digest": "a" * 64}])
def test_reject_unresolved_command_condition(tmp_path: Path, change: dict[str, str]) -> None:
    """Keep unknown names and stale digests from reaching the saved plan."""
    item = _item("@new")
    gate = item["acceptance"][0]
    gate.update(kind="command", spec={"criterion": "Check the export"})
    source, target = tmp_path / "draft", tmp_path / "never"
    gate["condition"]["children"][0].update(change)
    source.write_text(json.dumps([item]))
    _call("plan-write", "--compose", "--file", str(source), "--output", str(target), code=4)
    assert not target.exists()
