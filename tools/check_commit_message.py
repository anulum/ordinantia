# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — Conventional Commits and UWG v0.4 trailer gate
"""Validate Conventional Commit subjects and locked UWG v0.4 trailer order."""

from __future__ import annotations

import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

AUTHORSHIP = "Authored by Anulum Fortis & Arcane Sapience (protoscience@anulum.li)"
CONVENTIONAL_RE = re.compile(
    r"^(?:build|chore|ci|docs|feat|fix|perf|refactor|revert|security|style|test)"
    r"(?:\([a-z0-9._/-]+\))?!?: .+"
)
SEAT_RE = re.compile(r"^Seat: ([A-Za-z0-9-]+)$")
WORK_ITEM_PREFIX_RE = re.compile(r"^\s*work-item\s*:", re.IGNORECASE)
WORK_ITEM_RE = re.compile(r"^Work-Item: ([A-Z]{2,8})-([1-9][0-9]*)(?:/[A-Za-z0-9._-]+)?$")
STAMP_PREFIX_RE = re.compile(r"^\s*hooks-verified\s*:", re.IGNORECASE)
STAMP_RE = re.compile(r"^Hooks-Verified: pre-commit sha256:[0-9a-f]{16}$")
FORBIDDEN_VENDORS_RE = re.compile(
    r"\b(?:anthropic|claude|codex|openai|chatgpt|gemini|grok|xai)\b",
    re.IGNORECASE,
)


def commit_message_errors(message: str) -> tuple[str, ...]:
    """Return every commit-message policy violation."""
    lines = message.splitlines()
    subject = lines[0] if lines else ""
    errors: list[str] = []
    if not CONVENTIONAL_RE.fullmatch(subject):
        errors.append("subject must use a Conventional Commits prefix")
    if len(subject) > 72:
        errors.append("subject exceeds 72 characters")
    if FORBIDDEN_VENDORS_RE.search(message):
        errors.append("commit message must not name third-party vendors or models")
    seat_idx = [i for i, ln in enumerate(lines) if SEAT_RE.fullmatch(ln.rstrip())]
    auth_idx = [i for i, ln in enumerate(lines) if ln.rstrip() == AUTHORSHIP]
    if len(seat_idx) != 1 or len(auth_idx) != 1:
        errors.append("exactly one Seat trailer and one canonical authorship line are required")
        return tuple(errors)
    work_idx = [i for i, ln in enumerate(lines) if WORK_ITEM_PREFIX_RE.match(ln)]
    stamp_idx = [i for i, ln in enumerate(lines) if STAMP_PREFIX_RE.match(ln)]
    for i in work_idx:
        if WORK_ITEM_RE.fullmatch(lines[i].rstrip()) is None:
            errors.append("malformed Work-Item trailer")
    if len(stamp_idx) > 1 or any(STAMP_RE.fullmatch(lines[i].rstrip()) is None for i in stamp_idx):
        errors.append("malformed or repeated Hooks-Verified trailer")
    non_empty = [i for i, ln in enumerate(lines) if ln.strip()]
    tail = [*work_idx, *stamp_idx, seat_idx[0], auth_idx[0]]
    contiguous = tail == list(range(tail[0], tail[0] + len(tail)))
    if non_empty[-len(tail) :] != tail or not contiguous:
        errors.append("trailers must end the message contiguously in locked UWG v0.4 order")
    return tuple(errors)


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Validate the commit-message file given as the sole positional argument."""
    args = list(sys.argv[1:] if argv is None else argv)
    out = sys.stdout if stdout is None else stdout
    if len(args) != 1:
        out.write("usage: check_commit_message.py <message-file>\n")
        return 4
    try:
        text = Path(args[0]).read_text(encoding="utf-8")
    except OSError:
        out.write("commit_message: unavailable\n")
        return 3
    errors = commit_message_errors(text)
    if errors:
        for err in errors:
            out.write(f"commit_message: {err}\n")
        return 2
    out.write("commit_message: pass\n")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
