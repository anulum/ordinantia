# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — packaged schema identity checks
"""Bind a schema to the expected contract before any consumer uses it."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError


class SchemaIdentityError(ValueError):
    """A packaged document declares a different contract or dialect."""


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous schema members before the JSON decoder discards one."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate schema member")
    return result


def read_document(path: Path, name: str) -> tuple[bytes, dict[str, object]]:
    """Return the original bytes and the checked document from the same read."""
    raw = path.read_bytes()
    return raw, parse_document(raw, name)


def parse_document(raw: bytes, name: str) -> dict[str, object]:
    """Validate the exact bytes supplied by a file reader or a cache key."""
    try:
        schema = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_members)
        Draft202012Validator.check_schema(schema)
    except (SchemaError, RecursionError):
        raise ValueError(f"{name}.schema.json: invalid") from None
    if (
        not isinstance(schema, dict)
        or schema.get("$id") != f"https://anulum.li/schemas/ordinantia/{name}.schema.json"
        or schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema"
    ):
        raise SchemaIdentityError(f"{name}.schema.json: identity_mismatch")
    return schema
