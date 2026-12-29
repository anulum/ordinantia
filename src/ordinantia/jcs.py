# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — RFC 8785 JSON Canonicalization Scheme (ECMAScript / I-JSON)
"""Canonicalise JSON values per RFC 8785 (JCS) with ECMAScript IEEE-754 number formatting."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Final

IJSON_MAX_INTEGER: Final[int] = (1 << 53) - 1
IJSON_MIN_INTEGER: Final[int] = -IJSON_MAX_INTEGER

_SHORT_ESCAPES: Final[dict[str, str]] = {
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _require_unicode_scalar_text(value: str) -> None:
    """Reject unpaired UTF-16 surrogates forbidden in I-JSON / RFC 8785."""
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise ValueError("RFC 8785 JSON strings must not contain unpaired surrogates")


def _jcs_string(value: str) -> str:
    """Format a JSON string with minimal RFC 8785 §3.2.2.2 escaping."""
    _require_unicode_scalar_text(value)
    out: list[str] = ['"']
    for ch in value:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[ch])
        elif ord(ch) <= 0x1F:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def es_number(value: float) -> str:
    """Format a finite IEEE-754 double per ECMAScript ``Number::toString`` (RFC 8785 §3.2.2.3)."""
    if not math.isfinite(value):
        raise ValueError("non-finite floating-point values are forbidden in RFC 8785 JCS")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0 else ""
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    raw_digits = whole + fraction
    stripped = raw_digits.lstrip("0")
    point = len(whole) + (int(exponent) if exponent else 0) - (len(raw_digits) - len(stripped))
    digits = stripped.rstrip("0")
    count = len(digits)
    if count <= point <= 21:
        rendered = digits + "0" * (point - count)
    elif 0 < point <= 21:
        rendered = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        rendered = "0." + "0" * (-point) + digits
    else:
        power = point - 1
        mark = "+" if power >= 0 else "-"
        head = digits if count == 1 else f"{digits[0]}.{digits[1:]}"
        rendered = f"{head}e{mark}{abs(power)}"
    return sign + rendered


def _utf16_key(key: str) -> bytes:
    """Return UTF-16BE sort key for object property ordering (RFC 8785 §3.2.3)."""
    _require_unicode_scalar_text(key)
    return key.encode("utf-16-be")


def _jcs_integer(value: int) -> str:
    if not IJSON_MIN_INTEGER <= value <= IJSON_MAX_INTEGER:
        raise ValueError(
            f"integer {value} is outside the RFC 7493 I-JSON exact range (±(2**53 - 1))"
        )
    return str(value)


def canonicalise_jcs(value: object) -> str:
    """Serialise ``value`` as canonical RFC 8785 JSON text."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return _jcs_integer(value)
    if isinstance(value, float):
        return es_number(value)
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalise_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        keys: list[str] = []
        for key in value:
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            keys.append(key)
        parts = [
            f"{_jcs_string(key)}:{canonicalise_jcs(value[key])}"
            for key in sorted(keys, key=_utf16_key)
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"unsupported JSON value type: {type(value).__name__}")


def unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous JSON before interpreting references or digests."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def jcs_sha256(value: object) -> str:
    """Return lowercase 64-hex SHA-256 of the RFC 8785 UTF-8 representation."""
    return hashlib.sha256(canonicalise_jcs(value).encode("utf-8")).hexdigest()


def rigor_json(value: object) -> str:
    """Preserve the JSON scalar types used in embedded condition digests."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def rigor_canonical_digest(value: object) -> str:
    """Return lowercase 64-hex SHA-256 matching RIGOR's ``canonical_digest`` wire format."""
    return hashlib.sha256(rigor_json(value).encode("utf-8")).hexdigest()
