# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host-side namespace publication decisions
"""Authenticate a manager's approval separately from the RIGOR verdict.

The operator supplies the namespace manager assignment, anchored policy and
local repository location independently of the candidate. Nothing here is
installed from an RPC. One host process owns all writers and head updates.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
from threading import Lock

from .admission import verify_window
from .crypto import compute_key_stem, verify_delegation_chain, verify_hybrid_dsse
from .jcs import canonicalise_jcs, jcs_sha256
from .journal import Document
from .plan_admission import PlanPolicy, verify_plan_window
from .publication import Authority, Publication
from .seats import SeatBinding
from .work_graph import Snapshot

DOMAIN = "application/vnd.anulum.ordinantia.namespace-approval.v1+json"


@dataclass(frozen=True)
class Assignment:
    """Independent host pins for one manager and the current service snapshot."""

    namespace: str
    manager: str
    manager_stem: str
    policy: PlanPolicy
    snapshot: Snapshot
    service_stem: str

    def statement(self, publisher: SeatBinding, digest: str) -> bytes:
        """Bind the final changeset, publisher session and exact signed namespace heads."""
        return canonicalise_jcs(
            {
                "namespace": self.namespace,
                "manager": self.manager,
                "manager_stem": self.manager_stem,
                "service_stem": self.service_stem,
                "changeset_sha256": digest,
                "snapshot_sha256": sha256(self.snapshot.statement()).hexdigest(),
                "anchor_sha256": self.policy.anchor.anchor_digest,
                "publisher": publisher.peer.destination.receiver,
                "session_sha256": jcs_sha256(
                    [publisher.peer.destination.hub, publisher.connection_tag]
                ),
                "machine_key_id": publisher.peer.pinned_key_id,
                "transcript_sha256": publisher.transcript_commitment_sha256,
            }
        ).encode()


@dataclass(frozen=True)
class Approval:
    """Signed manager decision and public delegations accompanying one staged plan."""

    envelope: Document
    manager_chain: Sequence[Document]
    service_chain: Sequence[Document]


def _authenticate(
    pins: Assignment, publisher: SeatBinding, plan: Publication, proof: Approval
) -> None:
    policy = pins.policy
    if (
        plan.policy != policy
        or plan.snapshot != pins.snapshot
        or publisher.peer.destination.hub != pins.snapshot.hub
        or set(pins.snapshot.namespaces) != {pins.namespace}
        or plan.changeset.get("namespaces") != [pins.namespace]
        or set(policy.namespace_scopes) != {pins.namespace}
        or plan.manager != pins.manager
        or "*" in pins.manager
        or pins.manager_stem == pins.service_stem
        or jcs_sha256(plan.changeset) != plan.approved_sha256
    ):
        raise PermissionError("publication outside host assignment")
    _, expires = verify_plan_window(
        plan.changeset, plan.attestation, policy=policy, chain=plan.chain
    )

    def delegated(role: str, scope: str, chain: Sequence[Document]) -> Document:
        key = verify_delegation_chain(
            policy.root,
            chain,
            leaf_role=role,
            target_scope=scope,
            anchored_time=policy.anchor,
            revocation_lists=[(policy.revocations, ())],
        )
        verify_window(
            policy.root,
            policy.revocations,
            chain,
            policy.anchor,
            expires.isoformat().replace("+00:00", "Z"),
        )
        return key

    manager = delegated("committer_seat", pins.manager, proof.manager_chain)
    service = delegated("uwg_service", policy.namespace_scopes[pins.namespace], proof.service_chain)
    signed = verify_hybrid_dsse(proof.envelope, manager, expected_role="committer_seat")
    if (
        signed.stem != pins.manager_stem
        or signed.payload_type != DOMAIN
        or signed.payload != pins.statement(publisher, plan.approved_sha256)
        or compute_key_stem(service) != pins.service_stem
        or plan.service_key != service
    ):
        raise PermissionError("unapproved publication signature")


class PublicationHost:
    """Share a single staged batch across writers until withdrawal or replacement.

    Retry busy updates before acknowledging them. Refresh on trust changes and
    use hold() for local Git head changes. A failed refresh clears the old plan.
    A restart requires explicit installation. Historical receipts remain readable
    by currently admitted callers under the journal's normal replay rules.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._entry: tuple[SeatBinding, Publication] | None = None

    @contextmanager
    def hold(self) -> Iterator[None]:
        """Exclude updates until the writer has committed or rolled back."""
        if not self._lock.acquire(blocking=False):
            raise BlockingIOError("publication authority busy")
        try:
            yield
        finally:
            self._lock.release()

    def withdraw(self) -> None:
        """Remove all permission for new publication attempts."""
        with self.hold():
            self._entry = None

    def install(
        self, pins: Assignment, publisher: SeatBinding, plan: Publication, proof: Approval
    ) -> None:
        """Accept only an independently assigned manager's signed host decision."""
        with self.hold():
            self._entry = None
            candidate = deepcopy(plan)
            _authenticate(deepcopy(pins), publisher, candidate, deepcopy(proof))
            self._entry = (publisher, candidate)

    def _resolve(self, binding: SeatBinding, digest: str) -> Publication | None:
        if self._entry is None:
            return None
        publisher, plan = self._entry
        if binding is not publisher or digest != plan.approved_sha256:
            return None
        return deepcopy(plan)

    def authority(self) -> Authority:
        """Supply the host guard and resolver to ExecutionService."""
        return Authority(self.hold, self._resolve)
