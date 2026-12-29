# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — public operating quantities and estimates
"""Exercise both reported and cached validation using the published measurements."""

from __future__ import annotations

import json
import math
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from typing import Any

import pytest

from ordinantia.schema_documents import read_document
from ordinantia.schema_validation import WorkItemSchema, load_schema, validate_instance

_EXAMPLES = Path(__file__).parent / "fixtures/positive"
_HEARTBEAT = "node_heartbeat.v1"
_WORK = "work_item.v1"
_HUGE = 10**6000
_INVALID_NUMBERS = [
    math.nan,
    math.inf,
    -math.inf,
    True,
    "0.2",
    pytest.param(10**400, id="overflow"),
    pytest.param(_HUGE, id="unprintable"),
    pytest.param(-_HUGE, id="negative-unprintable"),
    Decimal("Infinity"),
    Decimal("NaN"),
    Decimal("0.2"),
    Fraction(1, 2),
    0.2 + 0.1j,
]


def _sample(name: str) -> dict[str, Any]:
    sample: dict[str, Any] = json.loads((_EXAMPLES / f"{name}.json").read_bytes())
    return sample


@pytest.mark.parametrize(
    ("key", "unit", "upper"),
    [
        ("ram_free_ratio", "fraction", 1),
        ("free_ratio", "fraction", 1),
        ("psi_memory_some_avg10", "percent", 100),
    ],
)
def test_heartbeat_scale(key: str, unit: str, upper: int) -> None:
    """Require the unit on the correct field and accept both endpoints."""
    sample = _sample(_HEARTBEAT)
    schema: Any = load_schema(_HEARTBEAT)
    fields = schema["properties"]
    if key == "free_ratio":
        fields = fields["scratch_pools"]["items"]["properties"]
    field = fields[key]
    assert unit in field["description"].lower()
    assert (field["minimum"], field["maximum"]) == (0, upper)
    target = sample if key in sample else sample["scratch_pools"][0]
    for value in (0, upper / 2, upper):
        target[key] = value
        assert not validate_instance(_HEARTBEAT, sample)
    target[key] = upper + 0.01
    assert validate_instance(_HEARTBEAT, sample)


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(_HUGE, id="integer"),
        pytest.param([_HUGE], id="array"),
        pytest.param("x" * 5000, id="text"),
        pytest.param(Fraction(_HUGE, 3), id="rational"),
    ],
)
def test_wrong_type_message_is_bounded(bad: object) -> None:
    """Report the bad node identifier without rendering an oversized input."""
    sample = _sample(_HEARTBEAT)
    sample["node_id"] = bad
    errors = validate_instance(_HEARTBEAT, sample)
    assert errors and errors[0].startswith("node_id:")
    assert len(errors[0]) < 100


@pytest.mark.parametrize("key", ["ram_free_ratio", "free_ratio", "psi_memory_some_avg10"])
@pytest.mark.parametrize("bad", [*_INVALID_NUMBERS, -0.1, 100.01])
def test_bad_heartbeat_reading(key: str, bad: object) -> None:
    """Name the exact failed measurement, including the scratch pool index."""
    sample = _sample(_HEARTBEAT)
    target = sample if key in sample else sample["scratch_pools"][0]
    target[key] = bad
    path = key if key in sample else f"scratch_pools/0/{key}"
    errors = validate_instance(_HEARTBEAT, sample)
    assert errors and all(error.startswith(f"{path}:") for error in errors)


class _Counter(int):
    """Stand in for a caller's integer subtype at the Python boundary."""


def test_storage_quantity() -> None:
    """Preserve integer and minimum checks even above the floating-point range."""
    schema: Any = load_schema(_HEARTBEAT)
    fields = schema["properties"]["scratch_pools"]["items"]["properties"]
    assert "bytes" in fields["uwg_store_bytes"]["description"].lower()
    sample = _sample(_HEARTBEAT)
    pool = sample["scratch_pools"][0]
    for valid in (0, 1, 1.0, 1048576, _HUGE):
        pool["uwg_store_bytes"] = valid
        assert not validate_instance(_HEARTBEAT, sample)
    for bad in (True, 0.5, -1, _Counter(-1), -_HUGE, math.nan, math.inf, Decimal("NaN"), 1j):
        pool["uwg_store_bytes"] = bad
        errors = validate_instance(_HEARTBEAT, sample)
        assert errors[0].startswith("scratch_pools/0/uwg_store_bytes:")


@pytest.mark.parametrize("bad", _INVALID_NUMBERS)
def test_estimate_consistency(bad: object) -> None:
    """A captured schema and fresh validation must agree on an estimate."""
    sample = _sample(_WORK)
    contract = WorkItemSchema()
    sample["requires"]["estimate_hours"] = bad
    assert not contract.accepts(sample)
    errors = validate_instance(_WORK, sample)
    assert errors and all(error.startswith("requires/estimate_hours:") for error in errors)
    for valid in (0.1, 0.25, 2, 2.5):
        sample["requires"]["estimate_hours"] = valid
        assert contract.accepts(sample)
        assert not validate_instance(_WORK, sample)


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity", "1e400"])
def test_schema_bound_must_be_finite(tmp_path: Path, token: str) -> None:
    """Keep malformed bounds out of the catalogue even for a known schema ID."""
    path = tmp_path / "heartbeat.json"
    raw = json.dumps(load_schema(_HEARTBEAT))
    assert raw.count('"maximum": 100.0') == 1
    path.write_text(raw.replace('"maximum": 100.0', f'"maximum": {token}'), encoding="utf-8")
    with pytest.raises(ValueError, match="finite"):
        read_document(path, _HEARTBEAT)
