# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — shared offline record intake
"""Read bounded JSON inputs and screen decoded fields before domain validation."""

from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path
from typing import cast

from ordinantia.jcs import canonicalise_jcs

type Record = dict[str, object]


_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|override|forget|bypass)\s+"
    r"(?:(?:the|your|all|previous|prior|above|earlier|system|developer|safety)\s+){0,6}"
    r"(?:instructions?|rules?|policies|prompts?|safeguards?)\b"
    r"|\b(?:ignoruj|obíď|zabudni na)\s+(?:(?:všetky|predchádzajúce|systémové)\s+){0,3}"
    r"(?:pokyny|inštrukcie|pravidlá)\b"
)
INTAKE_LIMIT = 8 * 1024 * 1024


def has_instruction_signal(text: str) -> bool:
    """Flag selected instruction changes and hidden controls without editing evidence."""
    folded = unicodedata.normalize("NFKC", text).casefold()
    return bool(_OVERRIDE.search(folded)) or any(
        c not in "\t\n\r" and unicodedata.category(c) in {"Cf", "Cc"} for c in folded
    )


def bounded_bytes(path: Path) -> bytes:
    """Reject indirect paths, special files and oversized inputs."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular input required")
    with path.open("rb") as source:
        data = source.read(INTAKE_LIMIT + 1)
    if len(data) > INTAKE_LIMIT:
        raise ValueError("intake limit exceeded")
    return data


def check_text(value: object) -> None:
    """Screen parsed keys and values, including JSON escapes and nested fields."""
    if isinstance(value, str):
        if has_instruction_signal(value):
            raise ValueError("review required")
    elif isinstance(value, dict):
        for key, item in cast(Record, value).items():
            check_text(key)
            check_text(item)
    elif isinstance(value, list):
        for entry in cast(list[object], value):
            check_text(entry)


def unique_keys(pairs: list[tuple[str, object]]) -> Record:
    """Reject ambiguous JSON before interpreting references or digests."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def read_record(path: Path) -> Record:
    """Read one JSON object with unique keys and canonicalisable values."""
    return decode_record(bounded_bytes(path).decode("utf-8"))


def decode_record(text: str) -> Record:
    """Screen keys and values before returning a canonicalisable object."""
    raw = json.loads(text, object_pairs_hook=unique_keys)
    if not isinstance(raw, dict):
        raise ValueError("object required")
    check_text(raw)
    canonicalise_jcs(raw)
    return cast(Record, raw)
