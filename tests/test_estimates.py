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
from collections import ChainMap, UserDict, UserList, deque
from pathlib import Path
from types import MappingProxyType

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


class _Hours(int):
    """A caller-defined counter outside the native JSON types."""


class _Duration(float):
    """A caller-defined measurement outside the native JSON types."""


@pytest.mark.parametrize("where", ["item", "requires"])
@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(10**6000, id="large"),
        pytest.param(-(10**6000), id="negative"),
        pytest.param(_Hours(2), id="integer-subclass"),
        pytest.param(_Duration(0.5), id="float-subclass"),
    ],
)
def test_unusable_estimate_keeps_other_findings(where: str, bad: object) -> None:
    """A bad estimate must not mask record checks or produce a partial score."""
    row = _item(where, bad)
    (estimate,) = validate_work_bundle({"items": [row]})
    assert estimate.rule == "VAL-13" and "estimate_hours" in estimate.detail
    with pytest.raises(ValueError, match="estimate_hours"):
        explain_priorities(frozenset({str(row["id"])}), [row])
    row.update(
        notes=[{"tag": "patient_id"}, {"biometric_raw": None}],
        lease_capability="land",
        modified_frozen_paths={"spec": "changed"},
    )
    findings = validate_work_bundle({"items": [row], "frozen_artefacts": {"spec": "fixed"}})
    assert [finding.rule for finding in findings] == ["VAL-13", "VAL-31", "VAL-32", "VAL-33"]
    assert all(finding.subject == row["id"] for finding in findings)
    assert findings[0] == estimate
    assert findings[1].detail == "personal/biometric/PHI data detected"


@pytest.mark.parametrize(
    "text", ["patient_id", "Biometric_Raw", "HEALTH_DIAGNOSIS", "eeg_raw_sample", "000-00-0000"]
)
def test_check_text_after_line_breaks(tmp_path: Path, text: str) -> None:
    """Check literal text and nested keys without returning their contents."""
    row = _item("requires", 0.5)
    path = tmp_path / "bundle.json"
    for note in ({"message": f"line one\n{text}"}, {text: "entry"}):
        row["notes"] = [note]
        path.write_text(json.dumps({"items": [row]}), encoding="utf-8")
        output = io.StringIO()
        args = ["validate", "--offline", "--root", str(tmp_path), "--bundle", str(path), "--json"]
        assert main(args, stdout=output) == 2
        (issue,) = json.loads(output.getvalue())["issues"]
        assert (issue["rule"], issue["subject"]) == ("VAL-31", row["id"])
        assert text.casefold() not in output.getvalue().casefold()


def test_deep_and_shared_notes() -> None:
    """Check shared structures once and keep looking beyond a cycle."""
    row = _item("requires", 1)
    note: list[object] = ["not_patient_id", "health_diagnosis_code", 10**6000]
    note.append(note)
    layer: object = [note, note]
    for _ in range(1500):
        layer = {"detail": [layer]}
    row["notes"] = layer
    assert validate_work_bundle({"items": [row]}) == ()
    note.insert(0, "eeg_raw_sample")
    (issue,) = validate_work_bundle({"items": [row]})
    assert issue.rule == "VAL-31"


@pytest.mark.parametrize(
    "note",
    [
        MappingProxyType({"patient_id": 0}),
        UserDict({"type": "biometric_raw"}),
        deque(["health_diagnosis"]),
        UserList(["eeg_raw_sample"]),
        ChainMap[str, str | None]({"test": "safe"}, {"patient_id": None}),
        (b"patient_id",),
        {b"biometric_raw"},
        frozenset({"health_diagnosis"}),
        bytearray(b"\xffeeg_raw_sample"),
    ],
)
def test_native_notes_keep_the_privacy_check(note: object) -> None:
    """The Python interface also accepts in-memory annotations."""
    row = _item("requires", 1)
    row["notes"] = note
    (issue,) = validate_work_bundle({"items": [row]})
    assert issue.rule == "VAL-31"


def test_shared_wrappers_do_not_hide_a_later_entry() -> None:
    """Walk keys and values in cyclic standard wrappers once each."""
    notes: UserList[object] = UserList()
    wrapped: UserDict[str, object] = UserDict({"loop": notes})
    notes.extend([wrapped, MappingProxyType(wrapped)])
    row = _item("item", 1)
    row["notes"] = deque([notes, notes])
    assert validate_work_bundle({"items": [row]}) == ()
    wrapped["after"] = {"tag": "eeg_raw_sample"}
    (issue,) = validate_work_bundle({"items": [row]})
    assert issue.rule == "VAL-31"
