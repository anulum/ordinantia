# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — independent reviews and sealed evidence
"""Check typed headers and complete inventories without interpreting message bodies."""

from __future__ import annotations

import os
import re
import stat
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from .contracts import (
    LIMIT,
    Fact,
    Wait,
    digest,
    document,
    exact,
    natural,
    require,
    rows,
    seat,
    string,
    utc,
)

_MAX_MEMBERS = 4096
_MAX_BYTES = 64 * 1024 * 1024
_MANIFEST = "manifest-sha256.txt"
_METADATA = "metadata.json"


def sealed_bytes(path: Path, limit: int) -> bytes:
    """Read a bounded immutable regular file without opening an indirect name."""
    require(path.resolve(strict=True) == path, "indirect record")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOCTTY)
    with open(fd, "rb") as stream:
        before = os.fstat(fd)
        require(
            stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1
            and not before.st_mode & 0o222
            and before.st_size <= limit,
            "record type or limit",
        )
        raw = stream.read(limit + 1)
        after = path.lstat()
        # A first read can itself change access time. Check identity and the
        # nanosecond change counters for data and metadata instead.
        require(
            len(raw) == before.st_size == after.st_size
            and os.path.samestat(before, after)
            and before.st_mtime_ns == after.st_mtime_ns
            and before.st_ctime_ns == after.st_ctime_ns,
            "changed record",
        )
        return raw


def read_review(wait: Wait, proof: object, path: Path, observed: datetime) -> Fact:
    """Require a detached seal and an exact independently bound review header."""
    data = exact(proof, "sha256 independent")
    pin = digest(data["sha256"])
    # Different seat names alone cannot establish the host's independence policy.
    require(data["independent"] is True, "independent review required")
    name = string(path.name, r"REVIEW_[A-Za-z0-9_.-]{1,230}\.md")
    raw = sealed_bytes(path, LIMIT)
    require(
        sha256(raw).hexdigest() == pin
        and sealed_bytes(path.with_suffix(".md.sha256"), 512) == f"{pin}  {name}\n".encode(),
        "review seal",
    )
    header, marker, _ = raw.partition(b"\n---\n")
    # Accept the current coordination header in a deliberately small grammar.
    # Body text, aliases, overrides and repeated or extra fields have no role.
    match = re.fullmatch(
        r"---\nrecord_type: review\nseat: ([\w./-]+)\ngroup: ([\w.-]+)\nproject: ([\w.-]+)"
        r"\nwritten: '([^'\n]+)'\nsubject_ref: ([0-9a-f]{40}(?:[0-9a-f]{24})?)"
        r"\nverdict: (CLEAR|REVISE|HOLD|REJECT)\ntranscript:\n  provider: [\w.-]+"
        r"\n  session_id: [\w.-]+(?:\nmodel_id: [\w.-]+)?",
        header.decode("utf-8"),
        re.ASCII,
    )
    if not marker or match is None:
        raise ValueError("review header")
    reviewer, origin, repo, written, subject, verdict = match.groups()
    stamp = utc(written)
    require(
        seat(reviewer) == wait.authority
        and origin == wait.target["group"]
        and repo == wait.target["project"]
        and subject == wait.subject
        and stamp <= observed
        and name.startswith(f"REVIEW_{stamp:%Y-%m-%dT%H%M%SZ}_{reviewer.split('/')[1]}_")
        and name.endswith(f"_{verdict}.md"),
        "review binding",
    )
    if verdict != "CLEAR":
        return Fact("known", False, ("review_refused",), (pin,))
    return Fact("known", True, (), (pin,))


def _members(root: Path) -> set[str]:
    """Enumerate the actual packet, bounding depth and entry count before descent."""
    require(root.resolve(strict=True) == root, "packet root")
    pending = [root]
    files: set[str] = set()
    seen = 0
    while pending:
        directory = pending.pop()
        prior = seen
        with os.scandir(directory) as entries:
            for entry in entries:
                seen += 1
                relative = Path(entry.path).relative_to(root)
                require(
                    seen <= _MAX_MEMBERS and len(relative.parts) <= 12 and not entry.is_symlink(),
                    "packet entry",
                )
                if entry.is_dir(follow_symlinks=False):
                    pending.append(Path(entry.path))
                else:
                    require(entry.is_file(follow_symlinks=False), "packet file")
                    files.add(relative.as_posix())
        require(seen > prior, "empty directory")
    return files


def _inventory(raw: bytes) -> dict[str, str]:
    """Parse exact names and reject duplicates or ambiguous member spellings."""
    entries: dict[str, str] = {}
    for line in raw.decode("utf-8").split("\n")[:-1]:
        checksum, _, name = line.partition("  ")
        require(
            name not in entries
            and name != _MANIFEST
            and len(name) <= 512
            and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", n) for n in name.split("/")),
            "packet name",
        )
        entries[name] = digest(checksum)
    require(raw.endswith(b"\n") and _METADATA in entries, "packet manifest")
    return entries


def read_packet(wait: Wait, proof: object, root: Path, observed: datetime) -> Fact:
    """Check the entire sealed packet against the requested producer and receipt."""
    target = wait.target
    pin = digest(exact(proof, "manifest")["manifest"])
    raw = sealed_bytes(root / _MANIFEST, LIMIT)
    require(pin == wait.subject == sha256(raw).hexdigest(), "packet pin")
    entries = _inventory(raw)
    require(_members(root) == entries.keys() | {_MANIFEST}, "packet inventory")
    metadata = document(
        sealed_bytes(root / _METADATA, LIMIT),
        "record_type seat group project created transcript purpose files landed_check cites",
        entries.pop(_METADATA),
    )
    require(
        metadata["record_type"] == "evidence_unit"
        and metadata["seat"] == target["producer"]
        and metadata["group"] == target["group"]
        and metadata["project"] == target["project"]
        and utc(metadata["created"]) <= observed,
        "packet issuer",
    )
    sizes: dict[str, int] = {}
    for value in rows(metadata["files"], _MAX_MEMBERS):
        member = exact(value, "path sha256 bytes")
        path = member["path"]
        require(
            isinstance(path, str)
            and path not in sizes
            and entries.get(path) == digest(member["sha256"]),
            "packet metadata",
        )
        sizes[str(path)] = natural(member["bytes"])
    require(
        bool(sizes) and sizes.keys() == entries.keys() and sum(sizes.values()) <= _MAX_BYTES,
        "packet size",
    )
    for name, size in sizes.items():
        data = sealed_bytes(root / name, size)
        require(len(data) == size and sha256(data).hexdigest() == entries[name], "packet member")
    return Fact("known", True, (), (pin,))
