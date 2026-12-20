# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — schema document contract tests
"""Exercise the shared reader on real packaged bytes and inconsistent copies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ordinantia.schema_documents import SchemaIdentityError, read_document

NAME = "event.v1"
SOURCE = Path(__file__).resolve().parents[1] / "src/ordinantia/schemas/event.v1.schema.json"


def test_checked_bytes_match_input(tmp_path: Path) -> None:
    """Hash input must include whitespace and agree with the returned interpretation."""
    path = tmp_path / SOURCE.name
    raw = SOURCE.read_bytes() + b"  "
    path.write_bytes(raw)
    assert read_document(path, NAME) == (raw, json.loads(raw))


@pytest.mark.parametrize("change", ["dialect", "name", "boolean", "duplicate"])
def test_wrong_identity_or_ambiguous_document(tmp_path: Path, change: str) -> None:
    """Reject conflicting identifiers even if the last occurrence is correct."""
    path = tmp_path / SOURCE.name
    doc = json.loads(SOURCE.read_bytes())
    if change == "duplicate":
        path.write_text('{"$id":"other",' + json.dumps(doc)[1:], encoding="utf-8")
        with pytest.raises(ValueError, match="duplicate schema member"):
            read_document(path, NAME)
        return
    if change == "dialect":
        doc["$schema"] = "https://json-schema.org/draft/2019-09/schema"
    if change == "name":
        doc["$id"] = "https://example.invalid/other"
    path.write_text(json.dumps(True if change == "boolean" else doc), encoding="utf-8")
    with pytest.raises(SchemaIdentityError, match="identity_mismatch"):
        read_document(path, NAME)
