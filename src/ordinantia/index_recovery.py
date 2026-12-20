# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline task index recovery
"""Rebuild one operator-approved view while the service is stopped."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from dulwich.errors import NotGitRepository

from . import listing
from .jcs import canonicalise_jcs
from .journal import Document
from .leases import transaction
from .recovery import Watermark
from .service_store import ServiceVolume
from .work_graph import Namespace, Snapshot

_FIELDS = {
    "schema",
    "directory",
    "checkpoint_sha256",
    "uwgseq",
    "event_sha256",
    "hub",
    "namespaces",
    "graph_sha256",
    "envelope",
    "service_key",
    "namespace",
    "visible",
    "allow_derived_priority",
}


def _manifest(path: Path, expected: str) -> Document:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("unapproved recovery manifest")
    value = json.loads(data.decode())
    if (
        not isinstance(value, dict)
        or value.keys() != _FIELDS
        or not all(
            isinstance(value[k], str) and value[k]
            for k in (
                "hub",
                "namespace",
                "checkpoint_sha256",
                "graph_sha256",
                "event_sha256",
                "directory",
            )
        )
        or value["schema"] != "ordinantia.index-recovery.offline.v1"
        or canonicalise_jcs(value).encode() != data
    ):
        raise ValueError("invalid recovery manifest")
    return value


def _source(value: Document) -> Snapshot:
    entries = value["namespaces"]
    if not isinstance(entries, dict) or not entries:
        raise ValueError("missing namespace roster")
    heads = {}
    for name, entry in entries.items():
        path = Path(entry["repository"])
        if entry.keys() != {"repository", "commit"} or path.resolve(strict=True) != path:
            raise ValueError("invalid namespace location")
        heads[name] = Namespace(path, entry["commit"])
    return Snapshot(str(value["hub"]), heads, str(value["graph_sha256"]))


def _scope(value: Document, graph: dict[str, Document]) -> tuple[str, frozenset[str]]:
    namespace = str(value["namespace"])
    names = value["visible"]
    if not isinstance(names, list) or not names or not re.fullmatch("[A-Z]{2,8}", namespace):
        raise ValueError("invalid scope")
    visible = frozenset(names)
    if (
        len(visible) != len(names)
        or not visible <= graph.keys()
        or any(graph[uid]["owner_group"] != namespace for uid in visible)
        or type(value["allow_derived_priority"]) is not bool
        or (visible < graph.keys() and not value["allow_derived_priority"])
    ):
        raise ValueError("unapproved scope")
    return namespace, visible


def _write(path: Path, source: Snapshot, namespace: str, rows: list[listing.ListedItem]) -> None:
    if not path.exists():
        if any(Path(str(path) + suffix).exists() for suffix in ("-journal", "-wal", "-shm")):
            raise ValueError("orphan index sidecar")
        path.touch(mode=0o600, exist_ok=False)
    if path.stat().st_mode & 0o077:
        raise ValueError("private index required")
    with (
        closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as index,
        transaction(index),
    ):
        listing._reset(index)
        listing._insert(index, namespace, "", iter(rows))
        source.check_heads()


def _recover(value: Document, checkpoint: bytes, volume: ServiceVolume) -> int:
    source = _source(value)
    envelope, key = value["envelope"], value["service_key"]
    if not isinstance(envelope, dict) or not isinstance(key, dict):
        raise ValueError("invalid signature inputs")
    graph = source.read(envelope, key)
    namespace, visible = _scope(value, graph)
    pins = {uid: str(row["definition_sha256"]) for uid, row in graph.items()}
    seq = value["uwgseq"]
    if type(seq) is not int:
        raise ValueError("invalid sequence")
    mark = Watermark(seq, str(value["event_sha256"]))
    with (
        volume.reader_snapshot(
            checkpoint, expected_sha256=str(value["checkpoint_sha256"]), allow_missing_index=True
        ) as (db, generation),
        transaction(db),
    ):
        if listing._version(db) != generation:
            raise ValueError("journal changed during recovery")
        listing._head(db, mark)
        rows = list(listing._rows(db, pins, visible, list(graph.values())))
        _write(volume.directory / "index.sqlite", source, namespace, rows)
    return len(rows)


def run(path: Path, expected: str, checkpoint: Path, root: Path) -> tuple[int, Document]:
    """Report only recovery status and approved counts. Never echo untrusted inputs."""
    result: Document = {"command": "rebuild-index", "mode": "offline", "status": "refused"}
    try:
        value = _manifest(path, expected)
        volume = ServiceVolume(
            root, Path(str(value["directory"])), "non_root_persistent", True, True
        )
        with volume.exclusive(allow_missing_index=True):
            count = _recover(value, checkpoint.read_bytes(), volume)
    except (
        NotGitRepository,
        OSError,
        ValueError,
        TypeError,
        LookupError,
        AttributeError,
        sqlite3.Error,
        RecursionError,
        OverflowError,
    ):
        return 2, result
    result.update(status="ok", items=count, manifest_sha256=expected, uwgseq=value["uwgseq"])
    return 0, result
