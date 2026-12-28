# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — estimate validation and priority through the public interfaces
"""Keep bundle validation and ranking on the same estimate contract."""

from __future__ import annotations

import io
import json
import math
from pathlib import Path

import pytest

from ordinantia.cli import main
from ordinantia.validator import explain_priorities, validate_work_bundle


def _item(where: str, hours: object) -> dict[str, object]:
    """Place the estimate in the definition or in the flat offline record."""
    item: dict[str, object] = json.loads(
        (Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes()
    )
    nested = item["requires"]
    assert isinstance(nested, dict)
    if where == "requires":
        nested["estimate_hours"] = hours
    else:
        del nested["estimate_hours"]
        item["estimate_hours"] = hours
    return item


@pytest.mark.parametrize("where", ["item", "requires"])
@pytest.mark.parametrize("hours", [-3, 0, 0.099, "nan", "inf", "2", True, False, None, [], {}])
def test_invalid_estimate_in_bundle(tmp_path: Path, where: str, hours: object) -> None:
    """Refuse non-numbers and short estimates by item ID and withhold the score."""
    item = _item(where, hours)
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"items": [item]}))
    args = ["--bundle", str(path), "--json"]
    output = io.StringIO()
    validated = main(["validate", "--offline", "--root", str(tmp_path), *args], stdout=output)
    why = io.StringIO()
    explained = main(["why", str(item["id"]), *args], stdout=why)
    assert (validated, explained) == (2, 4)
    (issue,) = json.loads(output.getvalue())["issues"]
    assert (issue["rule"], issue["subject"]) == ("VAL-13", item["id"])
    assert "estimate_hours" in issue["detail"]
    assert json.loads(why.getvalue()) == {
        "command": "why",
        "mode": "offline",
        "status": "invalid_input",
    }


@pytest.mark.parametrize("where", ["item", "requires"])
@pytest.mark.parametrize(
    "hours", [math.nan, math.inf, -math.inf, pytest.param(10**400, id="overflow"), 0.05]
)
def test_invalid_estimate_outside_selection(where: str, hours: float) -> None:
    """Check both fields even if a valid estimate or the selection hides the error."""
    bad = _item(where, hours)
    if where == "item":
        bad["requires"] = {"estimate_hours": 1}
    else:
        bad["estimate_hours"] = 1
    other = _item("item", 3)
    other.update(
        id="AGENTIC-1", legacy_ids=[], obligations=[], edges=[], shards=["AGENTIC-1/ordinantia"]
    )
    pair = [other, bad]
    (issue,) = validate_work_bundle({"items": pair})
    assert (issue.rule, issue.subject) == ("VAL-13", bad["id"])
    with pytest.raises(ValueError, match="estimate_hours"):
        explain_priorities(frozenset({"AGENTIC-1"}), pair)


@pytest.mark.parametrize("where", ["item", "requires"])
@pytest.mark.parametrize(
    ("hours", "score"), [(0.1, 240), (0.2, 240), (0.25, 240), (0.5, 120), (2, 30)]
)
def test_valid_estimate_floor(where: str, hours: float, score: int) -> None:
    """Keep the scoring floor separate from the smallest permitted estimate."""
    item = _item(where, hours)
    assert validate_work_bundle({"items": [item]}) == ()
    key = str(item["id"])
    assert explain_priorities(frozenset({key}), [item])[key]["wsjf_score"] == score


def test_missing_estimate_and_flat_precedence() -> None:
    """The flat field wins and only absence allows a one-hour fallback."""
    row = _item("requires", 3)
    key = str(row["id"])
    row["estimate_hours"] = 2
    assert validate_work_bundle({"items": [row]}) == ()
    assert explain_priorities(frozenset({key}), [row])[key]["wsjf_score"] == 30
    del row["estimate_hours"], row["requires"]
    (issue,) = validate_work_bundle({"items": [row]})
    assert issue.rule == "VAL-13" and issue.detail == "missing required field estimate_hours"
    assert explain_priorities(frozenset({key}), [row])[key]["wsjf_score"] == 60
    row.update(kind="container", claimable=False)
    assert not any(f.rule == "VAL-13" for f in validate_work_bundle({"items": [row]}))
    row["estimate_hours"] = -1
    assert any(f.rule == "VAL-13" for f in validate_work_bundle({"items": [row]}))


def test_invalid_estimate_holder() -> None:
    """A malformed requirements record must not hide behind a valid flat estimate."""
    row = _item("item", 2)
    row["requires"] = []
    (issue,) = validate_work_bundle({"items": [row]})
    assert (issue.rule, issue.subject) == ("VAL-13", row["id"])
    with pytest.raises(ValueError, match="estimate_hours"):
        explain_priorities(frozenset({str(row["id"])}), [row])
