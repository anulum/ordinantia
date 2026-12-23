# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — JSON Schema Draft 2020-12 loader and validator
"""Load and validate the packaged UWG v0.4 JSON Schema Draft 2020-12 contracts."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from jsonschema import FormatChecker
from jsonschema.exceptions import SchemaError

from .schema_documents import (
    CONTRACT_VALIDATOR,
    ContractValidator,
    SchemaIdentityError,
    parse_document,
    read_document,
)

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
            raw, _ = read_document(_SCHEMA_DIR / filename, name)
        except SchemaIdentityError:
            issues[filename] = "identity_mismatch"
            continue
        except FileNotFoundError:
            issues[filename] = "missing"
            continue
        except (OSError, ValueError, SchemaError, RecursionError):
            issues[filename] = "invalid"
            continue
        schemas[filename] = hashlib.sha256(raw).hexdigest()
    return schemas, issues


def _schema_bytes(name: str) -> bytes:
    """Read the current contract even when a previous version is cached."""
    if name not in SCHEMA_NAMES:
        raise ValueError(f"unknown schema name: {name}")
    return (_SCHEMA_DIR / f"{name}.schema.json").read_bytes()


def load_schema(name: str) -> dict[str, object]:
    """Return an independently mutable copy of a checked contract."""
    return parse_document(_schema_bytes(name), name)


@lru_cache(maxsize=len(SCHEMA_NAMES))
def _validator(name: str, raw: bytes) -> ContractValidator:
    """Keep checked contracts private and bind the bytes to the requested identity."""
    return CONTRACT_VALIDATOR(parse_document(raw, name), format_checker=_UTC_FORMAT_CHECKER)


def _accepts(name: str, raw: bytes, record: object) -> bool:
    """Check one record against exact contract bytes. Both contracts describe a JSON object."""
    validator = _validator(name, raw)
    return isinstance(record, dict) and bool(validator.is_valid(record))


@dataclass(frozen=True)
class WorkItemSchema:
    """Capture one work contract for item validation and migration grades."""

    _raw: bytes = field(
        init=False, repr=False, default_factory=lambda: _schema_bytes("work_item.v1")
    )

    @property
    def sha256(self) -> str:
        """Identify the bytes used through the entire review."""
        return hashlib.sha256(self._raw).hexdigest()

    def accepts(self, item: dict[str, object]) -> bool:
        """Use the validator bound to this exact document."""
        return _accepts("work_item.v1", self._raw, item)

    def document(self) -> dict[str, object]:
        """Give the grade checker a private copy of the same contract."""
        return parse_document(self._raw, "work_item.v1")


def validate_instance(name: str, instance: object) -> tuple[str, ...]:
    """Return every Draft 2020-12 validation error for ``instance`` against schema ``name``."""
    validator = _validator(name, _schema_bytes(name))
    if instance is not None and not isinstance(instance, str | int | float | list | dict):
        return ("$: expected a JSON value",)
    errors = sorted(
        validator.iter_errors(instance), key=lambda err: (list(err.absolute_path), err.message)
    )
    return tuple(
        f"{'/'.join(str(p) for p in err.absolute_path) or '$'}: {err.message}" for err in errors
    )


def valid_event(event: object) -> bool:
    """Check journal envelopes against the current packaged event contract."""
    name = "event.v1"
    return _accepts(name, _schema_bytes(name), event)
