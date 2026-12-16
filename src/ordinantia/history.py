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
import stat
from dataclasses import dataclass
from pathlib import Path
from zlib import error as ZlibError

from dulwich.errors import ChecksumMismatch, NotGitRepository, ObjectFormatException
from dulwich.objects import Blob, Commit, ObjectID, Tree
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


def _complete(
    repo: Repo, head: ObjectID, base: ObjectID, tree: ObjectID
) -> tuple[str, bytes] | None:
    base_tree: ObjectID | None = None
    message = b""
    shallow = repo.get_shallow()
    seen: set[ObjectID] = set()
    pending = [head]
    while pending:
        oid = pending.pop()
        if oid in seen:
            continue
        if oid in shallow:
            return None
        commit = repo.object_store[oid]
        if not isinstance(commit, Commit):
            return None
        if commit.sha(repo.object_format).hexdigest().encode("ascii") != oid or (
            oid == head and commit.tree != tree
        ):
            return None
        if oid == base:
            base_tree = commit.tree
        if oid == head:
            message = commit.message
        seen.add(oid)
        pending.extend(commit.parents)
    if base_tree is None or not _tree_available(repo, tree) or not _tree_available(repo, base_tree):
        return None
    return base_tree.decode("ascii"), message


def _tree_available(repo: Repo, tree: ObjectID) -> bool:
    """Hash every reachable tree and blob without following links or fetching submodules."""
    pending = [(tree, True)]
    seen: set[tuple[ObjectID, bool]] = set()
    while pending:
        oid, directory = pending.pop()
        if (oid, directory) in seen:
            continue
        seen.add((oid, directory))
        # DiskObjectStore verifies the requested OID against the raw bytes
        # before returning a parsed object. Do not hash large blobs twice.
        obj = repo.object_store[oid]
        if directory:
            if not isinstance(obj, Tree):
                return False
            for entry in obj.items():
                if entry.mode != 0o160000:
                    pending.append((entry.sha, stat.S_ISDIR(entry.mode)))
        elif not isinstance(obj, Blob):
            return False
    return True


def inspect_history(pin: HistoryPin, tree: str) -> tuple[str, bytes] | None:
    """Require the measured checkout, matching tree and complete local commit ancestry."""
    if not all(valid_oid(v) for v in (pin.measured, pin.base, tree)):
        return None
    try:
        with Repo(pin.repository) as repo:
            head = repo.head()
            if head.decode("ascii") != pin.measured:
                return None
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
        return None


def history_available(pin: HistoryPin, tree: str) -> bool:
    """Require complete ancestry and locally readable, hash-verified head and base trees."""
    return inspect_history(pin, tree) is not None
