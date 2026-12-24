# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — admitted draft publication
"""Activate complete replacement drafts from a signed local definition snapshot.

The host stages immutable definitions, independently authenticates the manager's
approval of the exact changeset and resolves both delegated keys. Its guard must
serialise changes to those decisions and namespace heads through journal commit.
No RPC field can supply a path, key, approval or graph. Cross-store plans and
partial patches require a separate coordinator and are refused here.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import cast

from .context import draft_findings
from .crypto import parse_utc_timestamp
from .jcs import jcs_sha256
from .journal import Document, Outcome, Request
from .plan_admission import PlanPolicy, verify_plan_window
from .schema_validation import WorkItemSchema
from .seats import SeatBinding
from .validator import validate_work_bundle
from .work_graph import Snapshot

METHOD = "work.publish_changeset"
SCHEMA = """
CREATE TABLE IF NOT EXISTS uwg_publications (
  changeset_id TEXT PRIMARY KEY,
  changeset_sha256 TEXT NOT NULL,
  attestation_sha256 TEXT NOT NULL,
  graph_sha256 TEXT NOT NULL
) STRICT, WITHOUT ROWID;
"""


@dataclass(frozen=True)
class Publication:
    """One host-approved namespace plan and its independently pinned authorities."""

    changeset: Document
    approved_sha256: str
    manager: str
    attestation: bytes
    policy: PlanPolicy
    chain: Sequence[Document]
    snapshot: Snapshot
    graph_envelope: Document
    service_key: Document


@dataclass(frozen=True)
class Authority:
    """Resolve a fresh plan under a host guard shared with withdrawal and rotation."""

    hold: Callable[[], AbstractContextManager[None]]
    resolve: Callable[[SeatBinding, str], Publication | None]


def _scope(req: Request, plan: Publication, hub: str) -> None:
    cs = plan.changeset
    if (
        plan.snapshot.hub != hub
        or cs["namespaces"] != [req.namespace]
        or cs["pending_requests"]
        or not plan.policy.pack_digests
        or not plan.manager.strip()
    ):
        raise PermissionError("unapproved publication scope")
    approvals = cast(list[Document], cs["approvals"])
    if (
        len(approvals) != 1
        or approvals[0]["namespace"] != req.namespace
        or approvals[0]["approver_seat"] != plan.manager
        or parse_utc_timestamp(str(approvals[0]["approved_at_utc"]))
        > plan.policy.anchor.datetime_utc
    ):
        raise PermissionError("manager approval required")


def _replacements(req: Request, plan: Publication) -> dict[str, str]:
    graph = plan.snapshot.read(plan.graph_envelope, plan.service_key)
    if validate_work_bundle({"items": list(graph.values())}):
        raise PermissionError("invalid publication graph")
    changes: dict[str, str] = {}
    for patch in cast(list[Document], plan.changeset["patches"]):
        item = str(patch["path"]).removeprefix("/items/")
        row = graph.get(item)
        if (
            not row
            or item in changes
            or row["owner_group"] != req.namespace
            or not row["claimable"]
            or row["effective_profile_lock_sha256"] != plan.policy.profile_sha256
            or jcs_sha256(patch)
            != jcs_sha256({"op": "replace", "path": "/items/" + item, "value": row})
        ):
            raise PermissionError("unapproved work replacement")
        changes[item] = str(row["definition_sha256"])
    if (
        req.subject != min(changes)
        or changes.keys() != cast(Document, plan.changeset["base_definitions"]).keys()
    ):
        raise PermissionError("publication inventory mismatch")
    # Graph rows carry no execution state. Check the definitions before
    # making a replacement ready, without demanding completion evidence.
    if draft_findings([graph[key] for key in changes], WorkItemSchema(), closed=True):
        raise PermissionError("invalid publication graph")
    return changes


def publish(
    db: sqlite3.Connection,
    req: Request,
    binding: SeatBinding,
    authority: Authority,
    clock: Callable[[], datetime],
) -> Outcome:
    """Apply a single-namespace batch in the caller's transaction, ordered by item ID."""
    if not db.in_transaction or req.method != METHOD:
        raise ValueError("publication transaction required")
    digest = req.params.get("changeset_sha256")
    if (
        not isinstance(digest, str)
        or not re.fullmatch("[0-9a-f]{64}", digest)
        or req.params.keys() != {"changeset_sha256"}
    ):
        raise ValueError("expected only a changeset digest")
    plan = authority.resolve(binding, digest)
    if plan is None or plan.approved_sha256 != digest or jcs_sha256(plan.changeset) != digest:
        raise PermissionError("unknown publication")
    cs = plan.changeset
    proof, expires = verify_plan_window(cs, plan.attestation, policy=plan.policy, chain=plan.chain)
    _scope(req, plan, binding.peer.destination.hub)
    changes = _replacements(req, plan)
    bases = cast(Document, cs["base_definitions"])
    if not db.execute(
        "INSERT INTO uwg_publications VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
        (cs["changeset_id"], digest, proof, plan.snapshot.graph_sha256),
    ).rowcount:
        raise PermissionError("changeset already published")
    for item in sorted(changes):
        if not db.execute(
            "UPDATE uwg_items SET state='ready', definition_sha256=?, current_epoch=1 "
            "WHERE item_id=? AND namespace=? AND state='draft' AND current_epoch=0 "
            "AND definition_sha256=?",
            (changes[item], item, req.namespace, bases[item]),
        ).rowcount:
            raise PermissionError("stale draft")
    plan.snapshot.check_heads()
    anchor = plan.policy.anchor.datetime_utc

    def check_window() -> None:
        if not anchor <= clock() < expires:
            raise PermissionError("outside publication window")

    check_window()
    result: Document = {
        "state": "ready",
        "changeset_id": cs["changeset_id"],
        "changeset_sha256": digest,
        "attestation_sha256": proof,
        "graph_sha256": plan.snapshot.graph_sha256,
        "definition_sha256s": changes,
    }
    return Outcome(1, result, result, before_commit=check_window)
