# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — native draft authoring
"""Expand explicit local names and mechanical fields before ordinary validation."""

from __future__ import annotations

import re
import secrets
import time
import uuid
from typing import cast

from ordinantia.condition_dsl import (
    CONDITION_SCHEMA_VERSION,
    MAX_CONDITION_DEPTH,
    MAX_CONDITION_NODES,
    ConditionExpression,
)
from ordinantia.jcs import rigor_canonical_digest
from ordinantia.records import Record


def _new_id() -> str:
    """Use UUIDv7 millisecond time and 74 random bits on all supported Pythons."""
    raw = bytearray((time.time_ns() // 1_000_000).to_bytes(6, "big") + secrets.token_bytes(10))
    raw[6] = 0x70 | (raw[6] & 0x0F)
    raw[8] = 0x80 | (raw[8] & 0x3F)
    return "draft-" + str(uuid.UUID(bytes=bytes(raw)))


def _resolve(value: object, names: dict[str, str]) -> object:
    if isinstance(value, str) and value.startswith("@"):
        if value not in names:
            raise ValueError("unknown local name")
        return names[value]
    return value


def _condition(node: Record, names: dict[str, str], depth: int, remaining: int) -> int:
    """Fill only omitted structural fields. Preserve supplied digests for verification."""
    if depth > MAX_CONDITION_DEPTH or remaining < 1:
        raise ValueError("condition budget exceeded")
    node.setdefault("schema_version", CONDITION_SCHEMA_VERSION)
    node.setdefault("ref", "")
    if node.get("op") in ("all", "any", "not", "exists"):
        node.setdefault("value", None)
    if node["ref"] == "binding.item" and "value" in node:
        node["value"] = _resolve(node["value"], names)
    children = node.setdefault("children", [])
    if not isinstance(children, list):
        raise ValueError("invalid children")
    remaining -= 1
    for child in cast(list[Record], children):
        remaining = _condition(child, names, depth + 1, remaining)
    if "expression_digest" not in node:
        node["expression_digest"] = rigor_canonical_digest(node)
    return remaining


def compose_drafts(items: list[Record]) -> None:
    """Resolve forward references in one private batch without rewriting free text."""
    names: dict[str, str] = {}
    for item in items:
        key = item.get("id")
        if isinstance(key, str) and key.startswith("@"):
            if key in names or not re.fullmatch(r"@[A-Za-z][A-Za-z0-9_-]{0,63}", key):
                raise ValueError("duplicate or malformed local name")
            names[key] = _new_id()
    for item in items:
        item.setdefault("schema_version", "work_item.v1")
        item.setdefault("claimable", False)
        item["id"] = _resolve(item.get("id"), names)
        if "parent" in item:
            item["parent"] = _resolve(item["parent"], names)
        for edge in cast(list[Record], item.get("edges", [])):
            edge["target"] = _resolve(edge["target"], names)
        for gate in cast(list[Record], item.get("acceptance", [])):
            if gate.get("kind") == "condition" and "condition" in gate:
                node = cast(Record, gate["condition"])
                _condition(node, names, 1, MAX_CONDITION_NODES)
                ConditionExpression.from_dict(node)
