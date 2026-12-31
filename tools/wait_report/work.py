# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — work graph bindings and local ancestry
"""Inspect dependencies under an approved snapshot without taking a build permit."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import cast

from dulwich.objects import Commit, ObjectID
from dulwich.refs import Ref
from dulwich.repo import Repo

from ordinantia.history import HistoryPin, inspect_history, valid_oid
from ordinantia.jcs import jcs_sha256, rigor_canonical_digest
from ordinantia.journal import Document
from ordinantia.receipts import verify_receipt
from ordinantia.validator import checked_condition, snapshot_dependencies
from ordinantia.work_graph import Snapshot

from .contracts import Fact, Wait, digest, exact, natural, require, rows, string, utc


@dataclass(frozen=True)
class Publication:
    """Host-approved definitions, service key and registry for both reads."""

    snapshot: Snapshot
    envelope: Document
    service_key: Document
    repositories: frozenset[str]

    def read(self, context: Document) -> Graph:
        """Rebuild the dependency graph and reject a stale or different publication."""
        heads = {name: pin.commit for name, pin in self.snapshot.namespaces.items()}
        require(
            context["graph"] == self.snapshot.graph_sha256 and context["heads"] == heads,
            "graph pin",
        )
        graph = self.snapshot.read(self.envelope, self.service_key)
        item = string(context["item"])
        require(
            item in graph and context["definition"] == graph[item]["definition_sha256"],
            "definition",
        )
        for key, row in graph.items():
            for gate in cast(list[Document], row["acceptance"]):
                if "condition" in gate or gate["kind"] == "condition":
                    checked_condition(gate, key)
        prerequisites = snapshot_dependencies(list(graph.values()))[item]
        missing = {
            key: sorted(set(cast(list[str], row["repositories"])) - self.repositories)
            for key, row in graph.items()
        }
        implicit = snapshot_dependencies([{**r, "edges": []} for r in graph.values()])
        return Graph(
            graph, item, prerequisites, implicit[item], {k: v for k, v in missing.items() if v}
        )


@dataclass(frozen=True)
class Graph:
    """One consumer and all direct inputs, including implicit obligations."""

    definitions: dict[str, Document]
    item: str
    prerequisites: set[str]
    implicit: set[str]
    unregistered: dict[str, list[str]]

    def minimum(self, wait: Wait) -> str:
        """Check every contributing edge before accepting an early policy receipt."""
        producer = wait.subject
        require(producer in self.prerequisites, "undeclared dependency")
        target = exact(
            wait.target, "repository commit tree signer epoch definition early_candidate"
        )
        row = self.definitions[producer]
        require(
            string(target["repository"]) in cast(list[str], row["repositories"])
            and target["definition"] == row["definition_sha256"]
            and valid_oid(target["commit"])
            and valid_oid(target["tree"]),
            "predecessor binding",
        )
        natural(target["epoch"])
        if target["early_candidate"] is not None:
            digest(target["early_candidate"])
        if target["signer"] is not None:
            digest(target["signer"])
        if producer in self.implicit:
            return "done"
        minima = set()
        for key, other in ((producer, self.item), (self.item, producer)):
            for edge in cast(list[Document], self.definitions[key]["edges"]):
                kind = edge["kind"]
                if (
                    edge["target"] == other
                    and (kind == "blocks") == (key == producer)
                    and kind not in {"constrains_only", "remediates"}
                ):
                    minimum = str(edge.get("min_disposition", "done"))
                    if minimum == "verified_interface" and kind != "needs_artifact":
                        return "done"
                    minima.add(minimum)
        return minima.pop() if len(minima) == 1 else "done"


def _history(
    target: Document,
    data: Document,
    root: Path,
    verified: Mapping[tuple[str, str], str],
) -> str | None:
    """Check canonical main and the host's independent Git verification receipt."""
    commit = str(target["commit"])
    head, tree = data["main"], data["main_tree"]
    require(valid_oid(head) and valid_oid(tree), "history pin")
    history = inspect_history(HistoryPin(root, str(head), commit), str(tree))
    if history is None:
        return "ancestry"
    if history[0] != target["tree"]:
        return "tree"
    with Repo(root) as repo:
        if repo.refs.read_ref(Ref(b"HEAD")) != b"ref: refs/heads/main":
            return "branch"
        signer = target["signer"]
        if signer is not None:
            obj = repo.object_store[ObjectID(commit.encode("ascii"))]
            if (
                not isinstance(obj, Commit)
                or not obj.gpgsig
                or data["verification"] is None
                or verified.get((commit, digest(signer))) != digest(data["verification"])
            ):
                return "signature"
    return None


def _review_sources(raw: object) -> None:
    """Require the same defined transcript identities as the verification service."""
    references = rows(raw)
    require(bool(references), "missing review transcripts")
    for row in references:
        ref = exact(row, "provider model_id session_id transcript_sha256")
        digest(ref["transcript_sha256"])
        for key, minimum in (("provider", 2), ("model_id", 2), ("session_id", 4)):
            value = ref[key]
            require(isinstance(value, str) and len(value.strip()) >= minimum, "review identity")


def _matches_record(
    wait: Wait, record: Document, service: Document, state: str, observed: datetime
) -> bool:
    """Inspect the record format the service actually stores for this transition."""
    target = wait.target
    if state == "verified":
        review = exact(
            record,
            "definition_sha256 candidate_bundle_sha256 disposition qualification transcripts",
        )
        digest(review["candidate_bundle_sha256"])
        _review_sources(review["transcripts"])
        return (
            review["definition_sha256"] == target["definition"]
            and review["candidate_bundle_sha256"] == target["early_candidate"]
            and review["disposition"] == "verified_interface"
            and review["qualification"] is None
        )
    verify_receipt(record, service)
    statement = cast(Document, record["statement"])
    predicate = cast(Document, statement["predicate"])
    landing = cast(Document, predicate["landing"])
    work = cast(list[Document], predicate["work"])
    matches = [w for w in work if w["repository"] == target["repository"]]
    return (
        predicate["item_id"] == wait.subject
        and statement["subject"]
        == [{"name": wait.subject, "digest": {"sha256": target["early_candidate"]}}]
        and utc(landing["landed_at_utc"]) <= observed
        and landing["remote_sync_status"] == "local_only"
        and not predicate["publications"]
        and len(matches) == 1
        and matches[0]["commit"] == target["commit"]
        and matches[0]["tree"] == target["tree"]
    )


def _phase(
    wait: Wait, phase: str, minimum: str, data: Document, service: Document, observed: datetime
) -> tuple[str | None, str | None]:
    """Check the policy export against this exact pair, state and grant epoch."""
    if (
        data["definition"] != wait.target["definition"]
        or natural(data["epoch"]) != wait.target["epoch"]
    ):
        return "producer_changed", None
    state = string(data["disposition"])
    if state == "done":
        require(data["early"] is None, "unnecessary approval")
        return None, None
    if not (
        (state == "verified" and minimum == "verified_interface" and phase == "build")
        or (state == "landed" and minimum == "landed")
    ):
        return "unfinished", None
    if data["early"] is None:
        return "missing_receipt", None
    proof = exact(data["early"], "approved_sha256 grant_epoch record")
    receipt = digest(proof["approved_sha256"])
    record = proof["record"]
    if (
        natural(proof["grant_epoch"], 1) + 1 != wait.target["epoch"]
        or not isinstance(record, dict)
        or jcs_sha256(record) != receipt
        or not _matches_record(wait, record, service, state, observed)
    ):
        return "receipt_binding", None
    return None, receipt


def read_work(
    wait: Wait,
    phase: str,
    minimum: str,
    proof: object,
    root: Path | None,
    verified: Mapping[tuple[str, str], str],
    service: Document,
    observed: datetime,
) -> Fact:
    """Combine independently verified history and a read-only host policy export."""
    data = exact(
        proof, "main main_tree verification definition epoch disposition leased cleanup early"
    )
    require(type(data["leased"]) is bool and type(data["cleanup"]) is bool, "policy state")
    history = "no_source" if root is None else _history(wait.target, data, root, verified)
    try:
        reason, receipt = _phase(wait, phase, minimum, data, service, observed)
    except (ValueError, PermissionError):
        reason, receipt = "unverified_record", None
    obstacles = [key for key in ("leased", "cleanup") if data[key]]
    if reason == "unfinished":
        obstacles.append(reason)
    missing = [k for k in (history, reason) if k is not None and k != "unfinished"]
    reasons = tuple(obstacles + missing)
    receipts = (rigor_canonical_digest(data),) + ((receipt,) if receipt else ())
    if obstacles:
        return Fact("known", False, reasons, receipts)
    if missing:
        return Fact("unknown", None, reasons, receipts)
    return Fact("known", True, (), receipts)
