# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — authenticated task service adapter
"""Handle authenticated Core forwards on one monitored writer per namespace.

Only the host may supply the verified Core envelope, current binding resolver,
clock and policy. Never expose dispatch directly to a client socket. The host
must withdraw a binding on disconnect, replacement or loss of trust. No
listener, trust roots, permissions or installation are provided here.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sqlite3
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from typing import Self, cast

from . import (
    blind,
    completion,
    landing,
    leases,
    maintenance,
    publication,
    receipts,
    submission,
    verification,
)
from .conformance import release_object
from .jcs import jcs_sha256
from .journal import Outcome, Receipt, Request, seat_subject
from .listing import ReaderPool, ReaderSession
from .seats import SeatBinding, SeatGate
from .storage import Handler, StorageMonitor
from .writer import JournalWriter

_REGISTER = "work.register_seat"


@dataclass(frozen=True)
class _Forwarded(Request):
    gate: SeatGate = field(repr=False)


def _body(frame: Mapping[str, object], method: str, namespace: str, gate: SeatGate) -> _Forwarded:
    caller = gate.binding.peer.destination.receiver
    body = frame.get("body")
    fields = {"key", "params"} if method == _REGISTER else {"key", "params", "subject"}
    if not isinstance(body, dict) or body.keys() != fields:
        raise ValueError("invalid work body")
    key, params = body["key"], body["params"]
    subject = seat_subject(namespace, caller) if method == _REGISTER else body["subject"]
    if not isinstance(key, str) or not isinstance(subject, str) or not isinstance(params, dict):
        raise ValueError("invalid work fields")
    return _Forwarded(caller, key, namespace, subject, method, params, gate)


@dataclass(frozen=True)
class ResourceBudget:
    """One resource dimension in consistent units, sampled inside the writer transaction."""

    observed_free: int
    soft_reserve: int
    allocatable: int
    reserved: int
    requested: int

    def fits(self) -> bool:
        """Enforce both physical headroom and already committed grants."""
        if any(type(v) is not int or v < 0 for v in vars(self).values()):
            raise ValueError("invalid resource measurement")
        return (
            0
            < self.requested
            <= min(self.observed_free - self.soft_reserve, self.allocatable - self.reserved)
        )


@dataclass(frozen=True)
class BuildPermit:
    """Host approval for one seat and definition, never decoded from the wire.

    The host resolves the signed definition and build capability, validates
    placement and locks, and counts active grants in every resource dimension.
    """

    seat: str
    item: str
    definition_sha256: str
    lane: str
    max_unclean_attempts: int
    expires: datetime
    budgets: tuple[ResourceBudget, ...]
    non_openai_verified: bool = False

    def check(self, req: Request, vendor: str) -> None:
        """Reject stale policy, unknown lanes and insufficient capacity."""
        if self.seat != req.caller or self.item != req.subject:
            raise PermissionError("build permit mismatch")
        if not re.fullmatch("[a-f0-9]{64}", self.definition_sha256) or req.params != {
            "definition_sha256": self.definition_sha256
        }:
            raise ValueError("expected the approved definition digest")
        if type(self.max_unclean_attempts) is not int or self.max_unclean_attempts < 0:
            raise ValueError("invalid attempt limit")
        _check_lane(self.lane, self.non_openai_verified, vendor)
        if not self.budgets or not all(b.fits() for b in self.budgets):
            raise PermissionError("insufficient capacity")


def _vendor(name: str) -> str:
    normalised = name.strip().casefold()
    return "openai" if normalised == "codex" else normalised


def _check_lane(lane: str, verified: bool, vendor: str) -> None:
    if lane == "standard":
        return
    if lane != "security_non_openai" or verified is not True or _vendor(vendor) == "openai":
        raise PermissionError("vendor outside approved lane")


@dataclass(frozen=True)
class ReviewPermit:
    """Host authorisation for a review-capable seat and a retained submission.

    Resolve the approved lane and candidate from trusted evidence inside the
    transaction. No role, priority or vendor claims are accepted from frames.
    """

    seat: str
    item: str
    definition_sha256: str
    candidate_bundle_sha256: str
    lane: str
    expires: datetime
    budgets: tuple[ResourceBudget, ...]
    non_openai_verified: bool = False

    blind_review: bool = False
    # Current item epoch and signed review record digest, selected by the host.
    after_interface: tuple[int, str] | None = None

    def check(self, req: Request, vendor: str) -> None:
        """Require exact candidate selection and review capacity."""
        if self.seat != req.caller or self.item != req.subject:
            raise PermissionError("review permit mismatch")
        if req.params != {
            "definition_sha256": self.definition_sha256,
            "candidate_bundle_sha256": self.candidate_bundle_sha256,
        }:
            raise ValueError("expected the approved review digests")
        _check_lane(self.lane, self.non_openai_verified, vendor)
        if not self.budgets or not all(b.fits() for b in self.budgets):
            raise PermissionError("insufficient review capacity")


type ReviewPolicy = Callable[[sqlite3.Connection, SeatBinding, str], ReviewPermit | None]


@dataclass(frozen=True)
class Preemption:
    """Trusted scheduler decision for one active lease and one ready contender.

    Use inherited bands. Return no decision if the tail boundary is unknown
    or a protected phase (such as final verification) has already started.
    """

    contender: str
    contender_band: str
    active_band: str
    protected_from: datetime
    # Copy the contender's current BuildPermit limit. Without it, withhold retries.
    max_unclean_attempts: int = 0

    def check(self, db: sqlite3.Connection, req: Request, now: datetime) -> None:
        """Require a runnable P0 in the same queue before the protected tail."""
        if (
            type(self.max_unclean_attempts) is not int
            or self.max_unclean_attempts < 0
            or self.contender != req.params["contender"]
            or self.contender_band != "P0"
            or self.active_band not in ("P1", "P2", "P3", "P4")
            or self.protected_from.utcoffset() is None
            or now >= self.protected_from
            or not db.execute(
                "SELECT 1 FROM uwg_items AS active JOIN uwg_items AS urgent "
                "ON urgent.namespace=active.namespace "
                "WHERE active.namespace=? AND active.item_id=? AND active.state='in_progress' "
                "AND urgent.item_id=? AND urgent.state='ready' "
                "AND urgent.unclean_attempt_count<=? "
                "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=urgent.item_id) "
                "AND NOT EXISTS (SELECT 1 FROM uwg_leases WHERE item_id=urgent.item_id)",
                (req.namespace, req.subject, self.contender, self.max_unclean_attempts),
            ).fetchone()
        ):
            raise PermissionError("preemption denied")


type BuildPolicy = Callable[[sqlite3.Connection, SeatBinding, str], BuildPermit | None]


async def _next_service(receive: Callable[[], Awaitable[str | bytes]]) -> dict[str, object]:
    while True:
        raw = await receive()
        if not isinstance(raw, str):
            raise ValueError("Core text frame required")
        message = release_object(raw.encode())
        kind = message.get("type")
        if not isinstance(kind, str):
            raise ValueError("missing Core frame type")
        if kind.startswith("service."):
            return message


class WorkService:
    """Share one journal across authorised seats on the same hub and namespace."""

    def __init__(
        self,
        hub: str,
        namespace: str,
        monitor: StorageMonitor,
        interval_ms: int,
        *,
        current: Callable[[str], SeatBinding | None],
        authorize: Callable[[SeatBinding, Request], bool],
        clock: Callable[[], datetime],
        claim_exec: Handler,
        readers: Callable[[], ReaderPool | None] | None = None,
    ) -> None:
        self._db = monitor.connection
        self._operator: Callable[[], None] | None = None
        self._readers = readers
        self._hub = hub
        self._namespace = namespace
        self._current = current
        self._authorize = authorize
        self._clock = clock
        self._handlers = self._routes(claim_exec)
        self._writer = JournalWriter(
            {
                **{method: self._guard(handler) for method, handler in self._handlers.items()},
                "work.lease_expire": maintenance.expire,
                "work.scratch_reaped": maintenance.confirm,
                "work.host_reaped": maintenance.reap,
            },
            monitor,
            interval_ms,
            admit=self._admit,
        )

    def bind_operator(self, require_current: Callable[[], None]) -> None:
        """Bind a fresh service once to the trusted transport grant."""
        if self._operator is not None:
            raise PermissionError("service already bound to an operator")
        require_current()
        self._operator = require_current

    def _check_operator(self) -> None:
        if self._operator is not None:
            self._operator()

    @contextmanager
    def running(self) -> Iterator[Self]:
        """Start idle monitoring and stop accepting writes on context exit."""
        with self._writer.running():
            yield self

    async def serve_connection(
        self,
        *,
        authenticated_hub: str,
        receive: Callable[[], Awaitable[str | bytes]],
        send_signed: Callable[[dict[str, object]], Awaitable[None]],
        close: Callable[[], Awaitable[None]],
        ready: asyncio.Event,
    ) -> None:
        """Own a dedicated operator connection after the host authenticates Core.

        Pass the peer hub ID verified by the host and the same socket's receive,
        session-signing send and close operations. The socket must bound message
        size and raise on EOF. Use a fresh readiness event for each connection.
        Only direct Core RPC frames enter the journal. Never unwrap chat payloads.
        """

        async def frames() -> AsyncIterator[dict[str, object]]:
            async with asyncio.timeout(5):
                ack = await _next_service(receive)
            if ack.keys() != {"type", "prefix"}:
                raise PermissionError("unexpected registration envelope")
            yield ack
            ready.set()
            while True:
                frame = await _next_service(receive)
                if frame.keys() != {
                    "type",
                    "prefix",
                    "method",
                    "identity",
                    "connection_tag",
                    "body",
                    "token_id",
                }:
                    raise PermissionError("unexpected service envelope")
                yield frame

        async def send(message: dict[str, object]) -> None:
            async with asyncio.timeout(5):
                await send_signed(message)

        try:
            if not authenticated_hub or authenticated_hub != self._hub or ready.is_set():
                raise PermissionError("invalid Core connection")
            await self.serve(frames(), send)
        finally:
            ready.clear()
            await close()

    async def serve(
        self,
        incoming: AsyncIterator[Mapping[str, object]],
        send: Callable[[dict[str, object]], Awaitable[None]],
    ) -> None:
        """Run one authenticated Core session over a host-filtered service stream.

        The host verifies Core, signs outgoing frames and closes the connection
        on exit. After transport loss build a new writer and retry with the
        original request key. A reply may have been lost after commit.
        """
        with self.running():
            await send({"type": "service.register", "prefix": "work"})
            ack = await anext(incoming, None)
            if not ack or ack.get("type") != "service.registered" or ack.get("prefix") != "work":
                raise PermissionError("work service registration failed")
            readers = self._readers
            async with (
                readers.running(self._hub) if isinstance(readers, ReaderSession) else nullcontext()
            ):
                async for frame in incoming:
                    token = frame.get("token_id")
                    if (
                        frame.get("type") != "service.forward"
                        or frame.get("prefix") != "work"
                        or not isinstance(token, str)
                        or not re.fullmatch("[0-9a-f]{48}", token)
                    ):
                        raise PermissionError("invalid Core forward")
                    await send(
                        {"type": "service.reply", "token_id": token, "body": self._reply(frame)}
                    )

    def _reply(self, frame: Mapping[str, object]) -> dict[str, object]:
        try:
            if frame.get("method") == "list_items":
                return self._list_items(frame)
            receipt = self.dispatch(frame)
        except BlockingIOError:
            return {"status": "busy"}
        except PermissionError:
            return {"status": "denied"}
        except ValueError:
            return {"status": "invalid"}
        return {
            "status": "replay" if receipt.replayed else "fresh",
            "result": json.loads(receipt.response_jcs),
        }

    def _list_items(self, frame: Mapping[str, object]) -> dict[str, object]:
        """Serve reads only on the authenticated stream, never via the mutation writer."""
        gate = self._resolve(frame)
        req = _body(frame, "work.list_items", self._namespace, gate)
        if req.subject != self._namespace or not req.key.strip():
            raise ValueError("invalid listing request")
        resolve = self._readers
        if resolve is None:
            raise PermissionError("listing disabled")

        def admit() -> None:
            gate.admit(self._db, req)
            if self._authorize(gate.binding, req) is not True:
                raise PermissionError("listing denied")

        with leases.transaction(self._db):
            admit()
            pool = resolve()
            if pool is None:
                raise PermissionError("listing unavailable")

            def recheck() -> None:
                admit()
                self._check_operator()
                if resolve() is not pool:
                    raise PermissionError("listing replaced")

            page = pool.page(self._db, gate.binding, self._namespace, req.params, recheck)
            result = {
                "namespace": self._namespace,
                "uwgseq": page.mark.uwgseq,
                "event_sha256": page.mark.event_sha256,
                "items": [asdict(item) for item in page.items],
                "cursor": page.cursor,
            }
        return {"status": "fresh", "result": result}

    def _resolve(self, frame: Mapping[str, object]) -> SeatGate:
        self._check_operator()
        identity = frame.get("identity")
        if (
            not isinstance(identity, dict)
            or not isinstance(identity.get("bound_name"), str)
            or identity.get("bound_name") == maintenance.HOST
        ):
            raise PermissionError("missing Core identity")
        caller = identity["bound_name"]
        binding = self._current(caller)
        if (
            binding is None
            or binding.peer.destination.hub != self._hub
            or binding.peer.destination.receiver != caller
            or binding.connection_tag != frame.get("connection_tag")
            or identity.get("key_source") != "bundle"
            or identity.get("pinned_key_id") != binding.peer.pinned_key_id
        ):
            raise PermissionError("untrusted Core connection")
        return SeatGate(binding, lambda: self._current(caller), self._clock)

    def _admit(self, db: sqlite3.Connection, req: Request) -> None:
        if isinstance(req, maintenance.HostRequest):
            return
        gate = cast(_Forwarded, req).gate
        gate.admit(db, req)
        if self._authorize(gate.binding, req) is not True:
            raise PermissionError("work permission denied")
        if (
            req.method != _REGISTER
            and not db.execute(
                "SELECT 1 FROM uwg_items WHERE item_id=? AND namespace=?",
                (req.subject, req.namespace),
            ).fetchone()
        ):
            raise PermissionError("item outside service namespace")

    def _guard(self, handler: Handler) -> Handler:
        """Revalidate forwarded authority after all writes, including the receipt."""

        def apply(db: sqlite3.Connection, req: Request) -> Outcome:
            outcome = handler(db, req)

            def check() -> None:
                gate = cast(_Forwarded, req).gate
                if self._authorize(gate.binding, req) is not True:
                    raise PermissionError("work permission denied")
                gate.admit(db, req)
                if outcome.before_commit is not None:
                    outcome.before_commit()
                self._check_operator()

            return replace(outcome, before_commit=check)

        return apply

    @staticmethod
    def _register(db: sqlite3.Connection, req: Request) -> Outcome:
        return cast(_Forwarded, req).gate.register(db, req)

    def _routes(self, claim: Handler) -> dict[str, Handler]:
        return {_REGISTER: self._register, "work.claim_exec": claim}

    def dispatch(self, frame: Mapping[str, object]) -> Receipt:
        """Resolve an authenticated forward and recheck authority under the write lock."""
        if frame.get("type") != "service.forward" or frame.get("prefix") != "work":
            raise ValueError("invalid work route")
        verb = frame.get("method")
        if not isinstance(verb, str) or f"work.{verb}" not in self._handlers:
            raise ValueError("unsupported work method")
        gate = self._resolve(frame)
        req = _body(frame, f"work.{verb}", self._namespace, gate)
        return self._write(req)

    def _write(self, req: Request) -> Receipt:
        return self._writer.write(req, self._clock())


class ExecutionService(WorkService):
    """Use a trusted build policy and the built-in fenced execution transitions."""

    def __init__(
        self,
        hub: str,
        namespace: str,
        monitor: StorageMonitor,
        interval_ms: int,
        *,
        current: Callable[[str], SeatBinding | None],
        authorize: Callable[[SeatBinding, Request], bool],
        clock: Callable[[], datetime],
        build_policy: BuildPolicy,
        checkpoint: Callable[[SeatBinding, str, int, str], maintenance.CheckpointProof]
        | None = None,
        preemption: Callable[[sqlite3.Connection, str, int], Preemption | None] | None = None,
        evidence: submission.EvidenceCheck | None = None,
        review_policy: ReviewPolicy | None = None,
        blind_attestation: blind.AttestationCheck | None = None,
        verification_evidence: verification.Resolver | None = None,
        landing_policy: landing.Policy | None = None,
        local_landing: receipts.Resolver | None = None,
        completion_policy: completion.Policy | None = None,
        publication_policy: publication.Authority | None = None,
        readers: Callable[[], ReaderPool | None] | None = None,
    ) -> None:
        self._publication_policy = publication_policy
        self._completion_policy = completion_policy
        self._local_landing = local_landing
        self._landing_policy = landing_policy
        self._verification_evidence = verification_evidence
        self._blind_attestation = blind_attestation
        self._review_policy = review_policy
        self._evidence = evidence
        self._preemption = preemption
        self._build_policy = build_policy
        self._checkpoint = checkpoint
        super().__init__(
            hub,
            namespace,
            monitor,
            interval_ms,
            current=current,
            authorize=authorize,
            clock=clock,
            claim_exec=self._claim,
            readers=readers,
        )

    def _routes(self, claim: Handler) -> dict[str, Handler]:
        return {
            **super()._routes(claim),
            publication.METHOD: self._publish,
            "work.start": self._start,
            "work.yield": self._yield_work,
            "work.preempt": self._yield_work,
            "work.submit": self._submit,
            "work.claim_review": self._claim_review,
            "work.blind_commit": self._blind,
            "work.blind_reveal": self._blind,
            "work.verify": self._verify,
            "work.claim_land": self._claim_land,
            "work.land": self._land,
            "work.complete": self._complete,
        }

    def host_reaped(
        self, job: maintenance.Cleanup, vendor: str, proof: maintenance.CheckpointProof
    ) -> Receipt:
        """Accept a trusted host shutdown with measured cleanup and a saved checkpoint."""
        if job.namespace != self._namespace:
            raise ValueError("foreign allocation")
        now = self._clock()
        base = maintenance.request(job, "work.host_reaped", now)
        params = {**base.params, "vendor": vendor, "checkpoint_sha256": jcs_sha256(proof.record)}
        req = maintenance.ReapRequest(
            base.caller,
            base.key,
            base.namespace,
            base.subject,
            base.method,
            params,
            job,
            now,
            vendor,
            proof,
        )
        return self._writer.write(req, now)

    def expire_due(self, limit: int = 100) -> int:
        """Host-only tick. Commit each expiration independently of the next."""
        now = self._clock()
        count = 0
        for job in maintenance.due(self._db, self._namespace, now, limit):
            req = maintenance.request(job, "work.lease_expire", now)
            result = self._writer.write(req, now)
            count += int(not result.replayed)
        return count

    def cleanup_queue(self) -> list[maintenance.Cleanup]:
        """Read this namespace's durable queue without granting deletion authority."""
        return maintenance.pending(self._db, self._namespace)

    def confirm_cleanup(self, job: maintenance.Cleanup, *, remaining_bytes: int) -> Receipt:
        """Record an operator worker's zero-byte observation for this allocation only."""
        if (
            job.namespace != self._namespace
            or type(remaining_bytes) is not int
            or remaining_bytes != 0
        ):
            raise ValueError("expected namespace-local zero-byte proof")
        now = self._clock()
        return self._writer.write(maintenance.request(job, "work.scratch_reaped", now), now)

    def _claim(self, db: sqlite3.Connection, req: Request) -> Outcome:
        gate = cast(_Forwarded, req).gate
        permit = self._build_policy(db, gate.binding, req.subject)
        if permit is None:
            raise PermissionError("build capability required")
        vendor = gate.binding.vendor
        permit.check(req, vendor)
        gate.admit(db, req)
        changed = db.execute(
            "UPDATE uwg_items SET state='claimed' WHERE item_id=? AND namespace=? "
            "AND state='ready' AND definition_sha256=? AND unclean_attempt_count<=? "
            "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=uwg_items.item_id)",
            (req.subject, req.namespace, permit.definition_sha256, permit.max_unclean_attempts),
        )
        if changed.rowcount != 1:
            raise PermissionError("item not claimable")
        lease = leases.Lease(req.subject, "exec", req.caller, vendor, "build", permit.expires)
        epoch = leases.grant(db, lease, self._clock())
        db.execute(
            "INSERT INTO uwg_build_history(item_id,grant_epoch,seat_id,vendor,definition_sha256) "
            "VALUES (?,?,?,?,?)",
            (req.subject, epoch, req.caller, vendor, permit.definition_sha256),
        )
        previous = db.execute(
            "SELECT checkpoint_sha256 FROM uwg_checkpoints WHERE item_id=? "
            "AND grant_epoch=? AND definition_sha256=?",
            (req.subject, epoch - 2, permit.definition_sha256),
        ).fetchone()
        return Outcome(
            epoch,
            {"state": "claimed", "vendor": vendor, "definition_sha256": permit.definition_sha256},
            {
                "item": req.subject,
                "epoch": epoch,
                **({"resume_checkpoint_sha256": previous[0]} if previous else {}),
                "expires": permit.expires.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            },
            before_commit=lambda: leases.require_holder(
                db, req.subject, "exec", req.caller, epoch, self._clock()
            ),
        )

    def _write(self, req: Request) -> Receipt:
        if req.method == publication.METHOD:
            if self._publication_policy is None:
                raise PermissionError("publication authority required")
            with self._publication_policy.hold():
                return super()._write(req)
        policy = self._completion_policy
        if req.method == "work.complete" and isinstance(policy, completion.Authority):
            with policy.hold():
                return super()._write(req)
        return super()._write(req)

    def _publish(self, db: sqlite3.Connection, req: Request) -> Outcome:
        return publication.publish(
            db,
            req,
            cast(_Forwarded, req).gate.binding,
            cast(publication.Authority, self._publication_policy),
            self._clock,
        )

    def _complete(self, db: sqlite3.Connection, req: Request) -> Outcome:
        return completion.complete(db, req, cast(_Forwarded, req).gate, self._completion_policy)

    def _land(self, db: sqlite3.Connection, req: Request) -> Outcome:
        return receipts.land(
            db, req, cast(_Forwarded, req).gate, self._landing_policy, self._local_landing
        )

    def _claim_land(self, db: sqlite3.Connection, req: Request) -> Outcome:
        return landing.claim(db, req, cast(_Forwarded, req).gate, self._landing_policy)

    def _verify(self, db: sqlite3.Connection, req: Request) -> Outcome:
        return verification.verify(db, req, cast(_Forwarded, req).gate, self._verification_evidence)

    def _blind(self, db: sqlite3.Connection, req: Request) -> Outcome:
        return blind.transition(db, req, cast(_Forwarded, req).gate, self._blind_attestation)

    def _claim_review(self, db: sqlite3.Connection, req: Request) -> Outcome:
        gate = cast(_Forwarded, req).gate
        permit = self._review_policy(db, gate.binding, req.subject) if self._review_policy else None
        if permit is None:
            raise PermissionError("review capability required")
        vendor = gate.binding.vendor
        permit.check(req, vendor)
        gate.admit(db, req)
        history = db.execute(
            "SELECT grant_epoch,seat_id,vendor FROM uwg_build_history "
            "WHERE item_id=? ORDER BY grant_epoch",
            (req.subject,),
        )
        # Pre-provisioned ready items start at zero. Publication advances a
        # draft to one. Each completed build then consumes exactly two epochs.
        expected_epochs: tuple[int, ...] = (1, 2)
        for epoch, seat, actor in history:
            if epoch not in expected_epochs:
                raise PermissionError("incomplete execution history")
            expected_epochs = (epoch + 2,)
            if seat == req.caller or _vendor(actor) == _vendor(vendor):
                raise PermissionError("reviewer not independent")
        expected = "submitted"
        if permit.after_interface is not None:
            epoch_pin, digest = permit.after_interface
            interface = db.execute(
                "SELECT v.record_jcs FROM uwg_verifications v "
                "JOIN uwg_review_grants r USING(item_id,grant_epoch) "
                "JOIN uwg_items i USING(item_id) "
                "WHERE i.item_id=? AND i.current_epoch=? AND v.grant_epoch=i.current_epoch-1 "
                "AND v.disposition='verified_interface' AND v.review_record_sha256=? "
                "AND r.definition_sha256=i.definition_sha256 AND r.candidate_bundle_sha256=?",
                (
                    req.subject,
                    epoch_pin,
                    digest,
                    permit.candidate_bundle_sha256,
                ),
            ).fetchone()
            if interface is None or hashlib.sha256(interface[0].encode()).hexdigest() != digest:
                raise PermissionError("candidate not reviewable")
            expected = "verified"
        changed = db.execute(
            "UPDATE uwg_items SET state='review_claimed' WHERE item_id=? AND namespace=? "
            "AND state=? AND definition_sha256=? "
            "AND NOT EXISTS (SELECT 1 FROM uwg_cleanup WHERE item_id=uwg_items.item_id) "
            "AND EXISTS (SELECT 1 FROM uwg_submissions s JOIN uwg_build_history h "
            "USING(item_id,grant_epoch) WHERE s.item_id=uwg_items.item_id "
            "AND h.definition_sha256=uwg_items.definition_sha256 AND s.candidate_bundle_sha256=? "
            # An expired review returns to submitted. Keep blind review for this
            # exact submission across cleanup, including an interface decision.
            "AND (?=1 OR NOT EXISTS (SELECT 1 FROM uwg_review_grants prior "
            "WHERE prior.item_id=s.item_id AND prior.definition_sha256=h.definition_sha256 "
            "AND prior.candidate_bundle_sha256=s.candidate_bundle_sha256 AND prior.blind=1)) "
            "AND s.grant_epoch=(SELECT MAX(grant_epoch) FROM uwg_build_history "
            "WHERE item_id=uwg_items.item_id))",
            (
                req.subject,
                req.namespace,
                expected,
                permit.definition_sha256,
                permit.candidate_bundle_sha256,
                permit.blind_review,
            ),
        )
        if changed.rowcount != 1:
            raise PermissionError("candidate not reviewable")
        lease = leases.Lease(req.subject, "review", req.caller, vendor, "review", permit.expires)
        epoch = leases.grant(db, lease, self._clock())
        db.execute(
            "INSERT INTO uwg_review_grants(item_id,grant_epoch,definition_sha256,"
            "candidate_bundle_sha256,blind) VALUES (?,?,?,?,?)",
            (
                req.subject,
                epoch,
                permit.definition_sha256,
                permit.candidate_bundle_sha256,
                permit.blind_review,
            ),
        )
        return Outcome(
            epoch,
            {
                "state": "review_claimed",
                "blind": permit.blind_review,
                "vendor": vendor,
                **req.params,
            },
            {
                "item": req.subject,
                "blind": permit.blind_review,
                "epoch": epoch,
                "expires": permit.expires.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            },
            before_commit=lambda: leases.require_holder(
                db, req.subject, "review", req.caller, epoch, self._clock()
            ),
        )

    def _submit(self, db: sqlite3.Connection, req: Request) -> Outcome:
        return submission.submit(db, req, cast(_Forwarded, req).gate, self._evidence)

    def _yield_work(self, db: sqlite3.Connection, req: Request) -> Outcome:
        epoch = req.params.get("epoch")
        digest = req.params.get("checkpoint_sha256")
        fields = {"epoch", "checkpoint_sha256"}
        if req.method == "work.preempt":
            fields.add("contender")
        if (
            req.params.keys() != fields
            or type(epoch) is not int
            or not isinstance(digest, str)
            or not re.fullmatch("[a-f0-9]{64}", digest)
        ):
            raise ValueError("expected epoch and checkpoint digest")
        gate = cast(_Forwarded, req).gate
        leases.require_holder(db, req.subject, "exec", req.caller, epoch, self._clock())
        if self._checkpoint is None:
            raise PermissionError("checkpoint authority unavailable")
        proof = self._checkpoint(gate.binding, req.subject, epoch, digest)
        decision = None
        if req.method == "work.preempt" and self._preemption is not None:
            decision = self._preemption(db, req.subject, epoch)
        gate.admit(db, req)
        now = self._clock()
        if req.method == "work.preempt":
            if decision is None:
                raise PermissionError("preemption authority unavailable")
            decision.check(db, req, now)
        return maintenance.record_yield(db, req, epoch, gate.binding.vendor, proof, now)

    def _start(self, db: sqlite3.Connection, req: Request) -> Outcome:
        epoch = req.params.get("epoch")
        if req.params.keys() != {"epoch"} or type(epoch) is not int:
            raise ValueError("expected a fencing epoch")
        leases.require_holder(db, req.subject, "exec", req.caller, epoch, self._clock())
        changed = db.execute(
            "UPDATE uwg_items SET state='in_progress' WHERE item_id=? AND namespace=? "
            "AND state='claimed' AND current_epoch=? AND EXISTS ("
            "SELECT 1 FROM uwg_leases WHERE item_id=uwg_items.item_id AND lease_kind='exec' "
            "AND capability='build' AND vendor=?)",
            (req.subject, req.namespace, epoch, cast(_Forwarded, req).gate.binding.vendor),
        )
        if changed.rowcount != 1:
            raise PermissionError("item not awaiting start")
        return Outcome(epoch, {"state": "in_progress"}, {"item": req.subject, "epoch": epoch})
