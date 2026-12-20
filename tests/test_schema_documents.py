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


@pytest.mark.parametrize(
    "raw",
    [b'{"type":"private-fixture-marker"}', b"[" * 4096 + b"]" * 4096],
)
def test_invalid_repository_schema_refuses_without_echoing_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], raw: bytes
) -> None:
    """Keep schema diagnostics bounded and machine-readable on malformed installations."""
    from ordinantia import registries
    from ordinantia.cli import main

    path = tmp_path / "registry_repository.v1.schema.json"
    path.write_bytes(raw)
    monkeypatch.setattr(registries, "_REPO_ROW_SCHEMA_PATH", path)
    assert main(["validate-registries", "--synthetic", "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "private-fixture-marker" not in captured.out
    result = json.loads(captured.out)
    assert result["status"] == "refused"
    assert result["issues"] == ["registry_repository.v1.schema.json: invalid"]
