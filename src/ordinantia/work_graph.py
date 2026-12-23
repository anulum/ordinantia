# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — authenticated namespace definitions
"""Read a complete host-approved definition snapshot from local bare repositories.

The host supplies the current publication pins and an independently delegated
service key. A snapshot authenticates stored definitions, never a change set
approval. Keep publication, key withdrawal and completion under the same host
lock. No paths or trust material come from an RPC request.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from graphlib import TopologicalSorter
from pathlib import Path
from typing import cast

from dulwich.config import Config, StackedConfig
from dulwich.objects import Blob, Commit, ObjectID, Tree
from dulwich.repo import Repo

from .crypto import verify_hybrid_dsse
from .history import valid_oid
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import Document
from .schema_validation import validate_instance
from .validator import snapshot_dependencies

REFUSE_PUSH = b"#!/bin/sh\nexit 1\n"
DOMAIN = "application/vnd.anulum.ordinantia.work-graph.v1+json"


@dataclass(frozen=True)
class Namespace:
    """Host-owned location and approved publication revision."""

    repository: Path
    commit: str


def _check_config(config: Config) -> None:
    """Reject forbidden settings at any level of the Git configuration."""
    if any(section[0].lower() == b"remote" for section in config.sections()):
        raise PermissionError("namespace remote configured")
    try:
        config.get(b"core", b"hooksPath")
    except KeyError:
        pass
    else:
        raise PermissionError("namespace hooks path overridden")


def _check_local(repo: Repo, root: Path) -> None:
    """Require the local refusal hook without executing repository code."""
    local = repo.get_config()
    _check_config(local)
    if local.get_boolean((b"extensions",), b"worktreeconfig", False):
        _check_config(repo.get_worktree_config())
    hook = root / "hooks" / "pre-push"
    if (
        hook.is_symlink()
        or hook.parent.is_symlink()
        or not hook.is_file()
        or not os.access(hook, os.X_OK)
        or hook.stat().st_size != len(REFUSE_PUSH)
        or hook.read_bytes() != REFUSE_PUSH
    ):
        raise PermissionError("namespace push refusal missing or changed")


def _unique(pairs: list[tuple[str, object]]) -> Document:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate definition field")
    return result


def _read(repo: Repo, namespace: str, revision: str, graph: dict[str, Document]) -> None:
    commit = repo.object_store[ObjectID(revision.encode())]
    if not isinstance(commit, Commit):
        raise ValueError("expected a namespace commit")
    todo = [(commit.tree, b"")]
    while todo:
        oid, prefix = todo.pop()
        tree = repo.object_store[oid]
        if not isinstance(tree, Tree):
            raise ValueError("expected a definition tree")
        for entry in tree.items():
            if not prefix and entry.path != b"items":
                continue
            path = prefix + entry.path
            if entry.mode == 0o040000 and prefix in (b"", b"items/"):
                todo.append((entry.sha, path + b"/"))
                continue
            blob = repo.object_store[entry.sha]
            if entry.mode != 0o100644 or not isinstance(blob, Blob):
                raise ValueError("expected a regular definition")
            row = json.loads(blob.data.decode("utf-8"), object_pairs_hook=_unique)
            if validate_instance("work_item.v1", row):
                raise ValueError("invalid work definition")
            item = row["id"]
            group, number = item.split("-", 1)
            if (
                group != namespace
                or row["owner_group"] != namespace
                or path != f"items/{int(number) // 1000:04d}/{item}.json".encode()
                or item in graph
                or jcs_sha256({k: v for k, v in row.items() if k != "definition_sha256"})
                != row["definition_sha256"]
            ):
                raise ValueError("definition identity mismatch")
            graph[item] = row


@dataclass(frozen=True)
class Snapshot:
    """Trusted host expectations for one published set of namespace heads."""

    hub: str
    namespaces: dict[str, Namespace]
    graph_sha256: str

    def statement(self) -> bytes:
        """Bind the complete namespace roster, independent of storage mount paths."""
        return canonicalise_jcs(
            {
                "hub": self.hub,
                "commits": {name: pin.commit for name, pin in self.namespaces.items()},
                "graph_sha256": self.graph_sha256,
            }
        ).encode()

    def check_heads(self) -> None:
        """Reject a withdrawn or moved publication before using a cached decision."""
        for pin in self.namespaces.values():
            with Repo(pin.repository) as repo:
                if not repo.bare or not valid_oid(pin.commit) or repo.head().decode() != pin.commit:
                    raise PermissionError("unapproved namespace head")
                _check_local(repo, pin.repository)
        # The host backends are shared by every namespace in this pass.
        # Reopen them on the final pass, including all their included files.
        _check_config(StackedConfig.default())

    def read(self, envelope: Document, service_key: Document) -> dict[str, Document]:
        """Verify the signed snapshot and reconstruct its complete dependency graph."""
        proof = verify_hybrid_dsse(envelope, service_key, expected_role="uwg_service")
        if proof.payload_type != DOMAIN or proof.payload != self.statement():
            raise PermissionError("graph signature scope mismatch")
        self.check_heads()
        graph: dict[str, Document] = {}
        for name, pin in self.namespaces.items():
            if not re.fullmatch("[A-Z]{2,8}", name):
                raise ValueError("invalid namespace")
            with Repo(pin.repository) as repo:
                _read(repo, name, pin.commit, graph)
        if not graph or jcs_sha256(graph) != self.graph_sha256:
            raise PermissionError("incomplete graph snapshot")
        # Nonblocking links still name items in this complete snapshot.
        if any(
            edge["target"] not in graph
            for row in graph.values()
            for edge in cast(list[Document], row["edges"])
        ):
            raise PermissionError("unresolved graph reference")
        deps = snapshot_dependencies(list(graph.values()))
        known = graph.keys()
        if deps.keys() != known or any(not targets <= known for targets in deps.values()):
            raise PermissionError("unresolved graph dependency")
        TopologicalSorter(deps).prepare()
        self.check_heads()
        return graph
