# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — completed work observation matrix
"""Verify the public completion check against explicit three-valued truth tables."""

from itertools import product
from typing import cast

import pytest

from ordinantia.condition_dsl import ConditionExpression
from ordinantia.validator import validate_work_bundle
from tests.test_validator_and_tla import _clean_bundle

_Case = tuple[str, ConditionExpression, dict[str, object], str]


def _cases() -> list[_Case]:
    """Rows follow a=true, false, unknown. Columns use the same order for b."""
    build = ConditionExpression.build
    a = build("eq", reference="checks.a", value=True)
    b = build("eq", reference="checks.b", value=True)
    both = build("all", children=(a, b))
    either = build("any", children=(a, b))
    inverted = build("not", children=(b,))
    tables = (
        ("all", both, "TFUFFFUFU"),
        ("not-all", build("not", children=(both,)), "FTUTTTUTU"),
        ("all-not", build("all", children=(a, inverted)), "FTUFFFFUU"),
        ("any", either, "TTTTFUTUU"),
        ("not-any", build("not", children=(either,)), "FFFFTUFUU"),
        ("any-not", build("any", children=(a, inverted)), "TTTFTUUTU"),
    )
    cases: list[_Case] = []
    values = {"T": True, "F": False}
    for name, expression, outcomes in tables:
        for (left, right), expected in zip(product("TFU", repeat=2), outcomes, strict=True):
            checks: dict[str, object] = {
                key: values[state] for key, state in (("a", left), ("b", right)) if state in values
            }
            cases.append((f"{name}-{left}{right}", expression, checks, expected))

    exists = build("exists", reference="checks.a")
    numeric = build("gt", reference="checks.b", value=1)
    cases.extend(
        [
            ("not-missing", build("not", children=(a,)), {}, "U"),
            ("not-exists-missing", build("not", children=(exists,)), {}, "U"),
            ("known-null", build("eq", reference="checks.a", value=None), {"a": None}, "T"),
            ("hidden-invalid", build("any", children=(a, numeric)), {"a": True, "b": "bad"}, "I"),
        ]
    )
    return cases


@pytest.mark.parametrize(
    ("expression", "checks", "expected"),
    [pytest.param(expr, values, expected, id=name) for name, expr, values, expected in _cases()],
)
def test_completed_observation(
    expression: ConditionExpression, checks: dict[str, object], expected: str
) -> None:
    """Only true clears VAL-03. False, unknown and invalid observations must hold."""
    bundle = _clean_bundle()
    row = cast(list[dict[str, object]], bundle["items"])[0]
    row["acceptance"] = [
        {"gate_id": "criterion", "kind": "condition", "condition": expression.to_dict()}
    ]
    row["gate_context"] = {"checks": checks} if checks else {}
    assert [finding.rule for finding in validate_work_bundle(bundle)] == (
        [] if expected == "T" else ["VAL-03"]
    )


@pytest.mark.parametrize("observed", [10**309, ["match", -(10**309)]], ids=["number", "array"])
def test_observation_outside_numeric_domain(observed: object) -> None:
    """An unrepresentable observation must not interrupt validation of later tasks."""
    bundle = _clean_bundle()
    rows = cast(list[dict[str, object]], bundle["items"])
    first = rows[0]
    first["gate_context"] = {"checks": {"passed": observed}}
    first["acceptance"] = [
        {
            "gate_id": "seen",
            "condition": ConditionExpression.build("exists", reference="checks.passed").to_dict(),
        }
    ]
    rows.append(dict(first, id="ALPHA-2", legacy_ids=["OLD-2"], gate_context={}))
    findings = validate_work_bundle(bundle)
    held = [f for f in findings if f.rule == "VAL-03"]
    assert [f.subject for f in held] == ["ALPHA-1", "ALPHA-2"]
    assert held[0].detail == "fail-closed condition: condition observation must be finite"
