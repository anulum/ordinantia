# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — check the values in a delivery presented for offline review
"""Verify raw handoff evidence through the public bundle validator and command."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import cast

import pytest

from ordinantia.cli import main
from ordinantia.registries import SYNTHETIC_REGISTRY_DIR
from ordinantia.schema_validation import load_schema, validate_instance
from ordinantia.validator import validate_work_bundle
from tests.test_validator_and_tla import _clean_bundle


def _bundle(**changes: object) -> dict[str, object]:
    bundle = _clean_bundle()
    delivery = cast(list[dict[str, object]], bundle["items"])[3]
    delivery.update(changes)
    return bundle


def _check(bundle: dict[str, object], *rules: str) -> None:
    findings = validate_work_bundle(bundle)
    assert [(f.rule, f.subject) for f in findings] == [(rule, "ALPHA-5") for rule in rules]


@pytest.mark.parametrize("value", ["false", "true", 1, 0, 1.0, None, [], {"sent": True}])
def test_confirmation_requires_boolean(value: object) -> None:
    """Reject a substituted value even when Python would treat it as true."""
    _check(_bundle(export_control_cleared=value), "VAL-27")
    _check(_bundle(change_notice_sent=value), "VAL-28")
    _check(_bundle(has_defect_change=value), "VAL-28")


def test_delivery_contract() -> None:
    """Keep reference evidence and every explicit classification in the work contract."""
    properties = cast(dict[str, dict[str, list[object]]], load_schema("work_item.v1")["properties"])
    for classification in properties["data_classification"]["enum"]:
        if classification is not None:
            _check(_bundle(data_classification=classification))
    invalid_values: tuple[object, ...] = ("  ", "other", None, True, 1, ["public"], {})
    for invalid in invalid_values:
        _check(_bundle(data_classification=invalid), "VAL-27")
    _check(_bundle(has_defect_change=False, change_notice_sent=False))
    _check(_bundle(receiver_acceptance="acknowledged"))
    _check(_bundle(receiver_acceptance=["accepted"]), "VAL-26")


def test_partner_and_evidence() -> None:
    """A nonempty reference or a complete receipt record can identify the evidence."""
    for value in (" \t\n", True, 12, [], {}, ["att:1"], {"tool": "pytest"}):
        _check(_bundle(partner_profile=value, conformance_evidence=value), "VAL-24", "VAL-25")
    path = Path(__file__).parent / "fixtures/positive/completion_receipt.v1.json"
    receipt = json.loads(path.read_text(encoding="utf-8"))
    assert not validate_instance("completion_receipt.v1", receipt)
    evidence = receipt["statement"]["predicate"]["conformance_evidence"]
    _check(_bundle(conformance_evidence=evidence))
    entry = evidence[0]
    for change in (
        {"tool": " "},
        {"version": None},
        {"report_sha256": "a" * 64 + "\n"},
        {"executable_sha256": 1},
        {"extra": "unrecognised"},
    ):
        _check(_bundle(conformance_evidence=[entry, dict(entry, **change)]), "VAL-24")


def test_refuse_text_confirmations(tmp_path: Path) -> None:
    """Report both delivery errors without changing the input or performing an action."""
    path = tmp_path / "work.json"
    raw = json.dumps(_bundle(export_control_cleared="false", change_notice_sent="false")).encode()
    path.write_bytes(raw)
    out = io.StringIO()
    result = main(
        [
            "validate",
            "--offline",
            "--root",
            str(tmp_path),
            "--registry-dir",
            str(SYNTHETIC_REGISTRY_DIR),
            "--bundle",
            str(path),
            "--json",
        ],
        stdout=out,
    )
    assert result == 2
    response = json.loads(out.getvalue())
    assert response["status"] == "refused"
    assert response["issues"] == [
        {
            "rule": "VAL-27",
            "subject": "ALPHA-5",
            "detail": "deliverable missing classification/export gate",
        },
        {
            "rule": "VAL-28",
            "subject": "ALPHA-5",
            "detail": "deliverable defect lacks change notice",
        },
    ]
    assert path.read_bytes() == raw
