# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — JSON Schema Draft 2020-12 loader and validator
"""Load and validate all sixteen UWG v0.4 JSON Schema Draft 2020-12 contracts."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

SCHEMA_NAMES = (
    "work_item.v1",
    "event.v1",
    "completion_receipt.v1",
    "checkpoint.v1",
    "request.v1",
    "plan_changeset.v1",
    "sarif_uwg.v1",
    "proposals.v1",
    "node_heartbeat.v1",
    "conformance_predicate.v1",
    "permit.v1",
    "gotm_key_bundle.v1",
    "root_trust.v1",
    "delegation_certificate.v1",
    "revocations.v1",
    "hybrid_dsse.v1",
    "registry_repository.v1",
)
_SCHEMA_DIR = Path(__file__).resolve().parent / "schemas"
_UTC_RFC3339_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$")

_UTC_FORMAT_CHECKER = FormatChecker()


def _check_rfc3339_utc(value: object) -> bool:
    """Enforce calendar-valid RFC 3339 UTC timestamps ending in ``Z``."""
    if not isinstance(value, str):
        return True
    if _UTC_RFC3339_RE.fullmatch(value) is None:
        raise ValueError("must be an RFC 3339 UTC timestamp ending in Z")
    datetime.fromisoformat(value[:-1] + "+00:00")
    return True


_UTC_FORMAT_CHECKER.checks("date-time", raises=ValueError)(_check_rfc3339_utc)


def schema_catalog() -> tuple[dict[str, str], dict[str, str]]:
    """Return hashes of packaged schemas and per-file failures without reading task data."""
    schemas: dict[str, str] = {}
    issues: dict[str, str] = {}
    for name in SCHEMA_NAMES:
        filename = f"{name}.schema.json"
        try:
            raw = (_SCHEMA_DIR / filename).read_bytes()
            schema = json.loads(raw.decode("utf-8"))
            Draft202012Validator.check_schema(schema)
        except FileNotFoundError:
            issues[filename] = "missing"
            continue
        except (OSError, ValueError, SchemaError, RecursionError):
            issues[filename] = "invalid"
            continue
        if (
            not isinstance(schema, dict)
            or schema.get("$id") != f"https://anulum.li/schemas/ordinantia/{filename}"
            or schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema"
        ):
            issues[filename] = "identity_mismatch"
            continue
        schemas[filename] = hashlib.sha256(raw).hexdigest()
    return schemas, issues


def load_schema(name: str) -> dict[str, object]:
    """Load one named UWG JSON Schema 2020-12 document and verify meta-schema validity."""
    if name not in SCHEMA_NAMES:
        raise ValueError(f"unknown schema name: {name}")
    path = _SCHEMA_DIR / f"{name}.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return dict(schema)


def validate_instance(name: str, instance: object) -> tuple[str, ...]:
    """Return every Draft 2020-12 validation error for ``instance`` against schema ``name``."""
    validator = Draft202012Validator(load_schema(name), format_checker=_UTC_FORMAT_CHECKER)
    if instance is not None and not isinstance(instance, str | int | float | list | dict):
        return ("$: expected a JSON value",)
    errors = sorted(
        validator.iter_errors(instance), key=lambda err: (list(err.absolute_path), err.message)
    )
    return tuple(
        f"{'/'.join(str(p) for p in err.absolute_path) or '$'}: {err.message}" for err in errors
    )


@cache
def _event_validator() -> Draft202012Validator:
    return Draft202012Validator(load_schema("event.v1"), format_checker=_UTC_FORMAT_CHECKER)


def valid_event(event: object) -> bool:
    """Check journal envelopes without reloading the schema for each row."""
    return bool(_event_validator().is_valid(event))
