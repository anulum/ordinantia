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
import math
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Final, Protocol, TypeGuard, cast

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from jsonschema.validators import extend


class ContractValidator(Protocol):
    """Check of records against one packaged contract."""

    def is_valid(self, instance: object) -> bool:
        """Tell whether the record meets the contract."""
        ...

    def iter_errors(self, instance: object) -> Iterator[ValidationError]:
        """Name every place where the record leaves the contract."""
        ...


def _matches(
    _validator: object, pattern: str, value: object, _schema: object
) -> Iterator[ValidationError]:
    """Read a closing dollar sign as the end of the text, as JSON Schema defines it.

    Python also lets it match before a last line break. An identity and the same identity with a
    line break after it would then both pass.
    """
    closed = pattern.removesuffix("$") + r"\Z" if pattern.endswith("$") else pattern
    if isinstance(value, str) and re.search(closed, value) is None:
        yield ValidationError(f"{_display(value)} does not match {pattern!r}")


def _numeric(value: object) -> TypeGuard[int | float]:
    """Accept Python's two native JSON number types, excluding booleans."""
    return type(value) is int or type(value) is float


def _of_type(value: object, kind: str) -> bool:
    """Apply the planner's finite range only to measurements."""
    if kind not in ("integer", "number"):
        return bool(Draft202012Validator.TYPE_CHECKER.is_type(value, kind))
    if not _numeric(value):
        return False
    if kind == "integer":
        return isinstance(value, int) or value.is_integer()
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _display(value: object) -> str:
    """Keep errors independent of Python's configurable integer conversion limit."""
    if type(value) not in (str, bool, float, int, type(None)):
        return "<non-scalar or non-JSON value>"
    if isinstance(value, str) and len(value) > 128:
        return "<long string>"
    if isinstance(value, int) and value.bit_length() > 256:
        return "<large integer>"
    return repr(value)


def _check_type(
    _validator: object, kind: str | list[str], value: object, _schema: object
) -> Iterator[ValidationError]:
    """Check the declared type before constructing a bounded error message."""
    choices = [kind] if isinstance(kind, str) else kind
    if any(_of_type(value, choice) for choice in choices):
        return
    labels = ", ".join(map(repr, choices))
    yield ValidationError(f"{_display(value)} is not of type {labels}")


def _minimum(
    _validator: object, bound: int | float, value: object, _schema: object
) -> Iterator[ValidationError]:
    """Compare integer counters exactly, even above the floating-point range."""
    if _numeric(value) and value < bound:
        yield ValidationError(f"{_display(value)} is less than the minimum of {_display(bound)}")


def _maximum(
    _validator: object, bound: int | float, value: object, _schema: object
) -> Iterator[ValidationError]:
    """Ignore other types here. The type check reports them without ordering them."""
    if _numeric(value) and value > bound:
        yield ValidationError(f"{_display(value)} is greater than the maximum of {_display(bound)}")


def _finite_bound(token: str) -> float:
    """Reject non-finite literals and exponents that overflow during schema decoding."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("schema numbers must be finite")
    return value


CONTRACT_VALIDATOR: Final = cast(Callable[..., Callable[..., ContractValidator]], extend)(
    Draft202012Validator,
    {"pattern": _matches, "type": _check_type, "minimum": _minimum, "maximum": _maximum},
)
"""Class that checks records against the packaged contracts."""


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
        schema = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_members,
            parse_float=_finite_bound,
            parse_constant=_finite_bound,
        )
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
