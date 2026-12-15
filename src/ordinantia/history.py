# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline Git ancestry evidence
"""Check trusted history pins without resolving paths or revisions from imported data."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from zlib import error as ZlibError

from dulwich.errors import ChecksumMismatch, NotGitRepository, ObjectFormatException
from dulwich.objects import Commit, ObjectID, Tree
from dulwich.repo import Repo


def valid_oid(value: object) -> bool:
    """Require a full non-null SHA-1 or SHA-256 Git object name."""
    return (
        isinstance(value, str)
        and bool(re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", value))
        and bool(value.strip("0"))
    )


@dataclass(frozen=True)
class HistoryPin:
    """Caller-owned repository and exact measured head and baseline commits."""

    repository: Path
    measured: str
    base: str


def _complete(repo: Repo, head: ObjectID, base: ObjectID, tree: ObjectID) -> bool:
    shallow = repo.get_shallow()
    seen: set[ObjectID] = set()
    pending = [head]
    while pending:
        oid = pending.pop()
        if oid in seen:
            continue
        if oid in shallow:
            return False
        commit = repo.object_store[oid]
        if not isinstance(commit, Commit):
            return False
        if commit.sha(repo.object_format).hexdigest().encode("ascii") != oid or (
            oid == head and commit.tree != tree
        ):
            return False
        seen.add(oid)
        pending.extend(commit.parents)
    root = repo.object_store[tree]
    return (
        base in seen
        and isinstance(root, Tree)
        and root.sha(repo.object_format).hexdigest().encode("ascii") == tree
    )


def history_available(pin: HistoryPin, tree: str) -> bool:
    """Require the measured checkout, matching tree and complete local commit ancestry."""
    if not all(valid_oid(v) for v in (pin.measured, pin.base, tree)):
        return False
    try:
        with Repo(pin.repository) as repo:
            head = repo.head()
            if head.decode("ascii") != pin.measured:
                return False
            return _complete(repo, head, ObjectID(pin.base.encode()), ObjectID(tree.encode()))
    except (
        ChecksumMismatch,
        NotGitRepository,
        ObjectFormatException,
        OSError,
        KeyError,
        ValueError,
        ZlibError,
    ):
        return False
