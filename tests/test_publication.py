# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — draft publication integration tests
"""Exercise service publication with real draft rows, signatures and Git objects."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ordinantia import (
    completion,
    delivery,
    journal,
    landing,
    publication,
    publication_host,
    receipts,
    seats,
    service_store,
    submission,
    verification,
    work_graph,
)
from ordinantia.build_policy import require_completed_inputs
from ordinantia.condition_dsl import ConditionExpression
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.plan_admission import PlanPolicy
from ordinantia.service import BuildPermit, ExecutionService, ResourceBudget, ReviewPermit
from ordinantia.storage import Capacity, PressureQueue, StorageMonitor
from tests.test_admission import Pilot, Record, Signer, plan_statement, signed_plan
from tests.test_work_graph import definition, git


def snapshot(path: Path, rows: dict[str, Record]) -> work_graph.Snapshot:
    """Commit the full namespace to a local-only repository."""
    path.mkdir(exist_ok=True)
    git(path, "init", "--bare", "-q")
    entries = []
    for name, row in sorted(rows.items()):
        oid = git(path, "hash-object", "-w", "--stdin", data=canonicalise_jcs(row).encode())
        entries.append(f"100644 blob {oid}\t{name}.json\n")
    bucket = git(path, "mktree", data="".join(entries).encode())
    items = git(path, "mktree", data=f"040000 tree {bucket}\t0000\n".encode())
    tree = git(path, "mktree", data=f"040000 tree {items}\titems\n".encode())
    head = git(path, "commit-tree", tree, "-m", "candidate")
    git(path, "update-ref", "HEAD", head)
    hook = path / "hooks/pre-push"
    hook.write_bytes(work_graph.REFUSE_PUSH)
    hook.chmod(0o700)
    return work_graph.Snapshot("loop", {"ABC": work_graph.Namespace(path, head)}, jcs_sha256(rows))


def issue(pilot: Pilot, gate: Signer, cs: Record) -> bytes:
    """Use the independent test issuer for package-only tests."""
    return canonicalise_jcs(
        signed_plan(gate, canonicalise_jcs(plan_statement(pilot, gate, cs)).encode())
    ).encode()


def invalid_criteria() -> Iterator[list[Record]]:
    """Construct schema-valid gates that cannot pass closed plan review."""
    wrong = ConditionExpression.build("eq", reference="binding.item", value="ABC-1")
    scope = ConditionExpression.build("eq", reference="binding.scope_sha256", value="a" * 64)
    gate: Record = {"gate_id": "proof", "kind": "condition"}
    yield [{**gate, "condition": wrong.to_dict()}]
    yield [{**gate, "condition": scope.to_dict(), "spec": {"scope_sha256": "b" * 64}}]
    yield [{"gate_id": "proof", "kind": "command"}]
    yield [{"gate_id": "proof", "kind": "command", "spec": {"criterion": "checked"}}] * 2


def check_publication_proof(
    db: sqlite3.Connection, request: journal.Request, plan: publication.Publication, response: str
) -> None:
    """Compare each stored representation with the independently signed plan."""
    change_id = plan.changeset["changeset_id"]
    proof = hashlib.sha256(plan.attestation).hexdigest()
    graph = plan.snapshot.graph_sha256
    planned = plan.snapshot.read(plan.graph_envelope, plan.service_key)
    definitions = {key: item["definition_sha256"] for key, item in planned.items()}
    expected = {
        "state": "ready",
        "changeset_id": change_id,
        "changeset_sha256": plan.approved_sha256,
        "attestation_sha256": proof,
        "graph_sha256": graph,
        "definition_sha256s": definitions,
    }
    stored = db.execute(
        "SELECT changeset_id,changeset_sha256,attestation_sha256,graph_sha256 FROM uwg_publications"
    ).fetchall()
    assert stored == [(change_id, plan.approved_sha256, proof, graph)]
    assert response == canonicalise_jcs(expected)
    receipts = db.execute(
        "SELECT caller_seat,idempotency_key,response_jcs FROM uwg_idempotency"
    ).fetchall()
    assert receipts == [(request.caller, request.key, response)]
    ((payload,),) = db.execute("SELECT payload_jcs FROM uwg_events").fetchall()
    event = json.loads(payload)
    assert event["data"] == {
        "namespace": request.namespace,
        "seat": request.caller,
        "result": expected,
    }
    assert event["type"] == "li.anulum.uwg." + request.method
    assert event["epoch"] == 1 and event["subject"] == request.subject
    assert list(journal.verified_digests(db)) == [(request.namespace, jcs_sha256(event))]
    tasks = db.execute(
        "SELECT item_id,namespace,state,definition_sha256,current_epoch "
        "FROM uwg_items ORDER BY item_id"
    ).fetchall()
    assert tasks == [
        (item, request.namespace, "ready", definitions[item], 1) for item in ("ABC-1", "ABC-2")
    ]


def check_publication_bases(
    root: Path,
    binding: seats.SeatBinding,
    authority: publication.Authority,
    plan: publication.Publication,
) -> None:
    """Reopen each journal after refusing the second item of an approved pair."""
    now = plan.policy.anchor.datetime_utc
    request = journal.Request(
        binding.peer.destination.receiver,
        "publish",
        "ABC",
        "ABC-1",
        publication.METHOD,
        {"changeset_sha256": plan.approved_sha256},
    )

    def apply(db: sqlite3.Connection, req: journal.Request) -> journal.Outcome:
        return publication.publish(db, req, binding, authority, lambda: now)

    before = "b" * 64
    second = ("ABC-2", "ABC", "draft", before, 0)
    for case, row in (
        ("state", ("ABC-2", "ABC", "ready", before, 0)),
        ("epoch", ("ABC-2", "ABC", "draft", before, 1)),
        ("owner", ("ABC-2", "DEF", "draft", before, 0)),
        ("definition", ("ABC-2", "ABC", "draft", "c" * 64, 0)),
        ("absent", None),
        ("current", second),
    ):
        path = root / f"bases-{case}.db"
        original = [("ABC-1", "ABC", "draft", before, 0)]
        if row is not None:
            original.append(row)
        response: str | None = None
        with service_store.open_journal(path, provision=True) as db:
            with db:
                db.executemany(
                    "INSERT INTO uwg_items(item_id,namespace,state,"
                    "definition_sha256,current_epoch) VALUES (?,?,?,?,?)",
                    original,
                )
            with authority.hold():
                if case == "current":
                    saved = journal.commit(db, request, now, apply)
                    assert not saved.replayed
                    response = saved.response_jcs
                else:
                    with pytest.raises(PermissionError, match="stale draft"):
                        journal.commit(db, request, now, apply)
            assert not db.in_transaction
        with service_store.open_journal(path) as db:
            if response is not None:
                assert case == "current"
                check_publication_proof(db, request, plan, response)
                with authority.hold():
                    replay = journal.commit(db, request, now, apply)
                assert replay.replayed and replay.response_jcs == response
                check_publication_proof(db, request, plan, response)
            else:
                assert case != "current"
                rows = db.execute(
                    "SELECT item_id,namespace,state,definition_sha256,current_epoch "
                    "FROM uwg_items ORDER BY item_id"
                ).fetchall()
                assert rows == original, case
                assert list(journal.verified_digests(db)) == []
                assert not db.execute("SELECT 1 FROM uwg_publications").fetchall()
                assert not db.execute("SELECT 1 FROM uwg_idempotency").fetchall()


def exercise(
    path: Path,
    issuer: Callable[[Pilot, Signer, Record], bytes],
    rigor_version: str = "0.1.0+test",
    *,
    qualified: bool = False,
    withdraw: bool = False,
) -> None:
    """Accept a real issuer for cross-project replay without a runtime dependency."""
    pilot = Pilot(path)
    gate, service = Signer("rigor_gate"), Signer("uwg_service")
    policy = PlanPolicy(
        pilot.proof.root,
        pilot.proof.revocations,
        pilot.decision.anchor,
        {"ABC": pilot.name},
        "a" * 64,
        {"pack": "d" * 64},
        rigor_version,
        jcs_sha256([]),
    )
    now = policy.anchor.datetime_utc
    rows = {
        name: definition(
            name,
            edges=(
                [{"kind": "depends_on", "target": "ABC-1", "min_disposition": "done"}]
                if name == "ABC-2"
                else []
            ),
            legacy_ids=[],
            participants=[],
            shards=[],
            effective_profile_lock_sha256=policy.profile_sha256,
        )
        for name in ("ABC-1", "ABC-2")
    }
    disposition = "verified_qualified" if qualified else "verified_exact"
    if qualified:
        primary = rows["ABC-1"]
        gates_for_review = primary["acceptance"]
        assert isinstance(gates_for_review, list)
        gates_for_review[0]["required_verification"] = disposition
        primary.pop("definition_sha256")
        primary["definition_sha256"] = jcs_sha256(primary)
    source = snapshot(path / "work.git", rows)
    manager = "ABC/manager"
    cs: Record = dict(
        schema_version="plan_changeset.v1",
        changeset_id="cs-019a2f00-1111-7222-8333-444455556666",
        template_id="feature_programme",
        template_version="1.0.0",
        namespaces=["ABC"],
        effective_profile_lock_sha256=policy.profile_sha256,
        approvals=[dict(namespace="ABC", approver_seat=manager, approved_at_utc=pilot.at(-20))],
        pending_requests=[],
        base_definitions={key: "b" * 64 for key in rows},
        patches=[dict(op="replace", path="/items/" + key, value=row) for key, row in rows.items()],
        plan_admission_attestation_sha256=None,
    )

    def approve(**changes: object) -> publication.Publication:
        candidate = {**cs, **changes}
        raw = issuer(pilot, gate, candidate)
        candidate["plan_admission_attestation_sha256"] = hashlib.sha256(raw).hexdigest()
        return publication.Publication(
            candidate,
            jcs_sha256(candidate),
            manager,
            raw,
            policy,
            [pilot.certificate(gate)],
            source,
            service.sign(work_graph.DOMAIN, source.statement()),
            service.bundle,
        )

    approved = approve()
    active: publication.Publication | None = approved
    held = False

    @contextmanager
    def guard() -> Iterator[None]:
        nonlocal held
        assert not held
        held = True
        try:
            yield
        finally:
            held = False

    peer = delivery.SessionIdentity(
        delivery.Destination("loop", pilot.name), "operator-id", "operator"
    )
    binding = seats.SeatBinding(
        peer,
        "connection",
        "project",
        "vendor",
        "model",
        "host",
        "a" * 64,
        pilot.seat.ed.public_key().public_bytes_raw(),
    )

    def resolve(seat: seats.SeatBinding, digest: str) -> publication.Publication | None:
        assert seat is binding and held and db.in_transaction
        return active

    def frame(method: str, key: str, params: Record, subject: str = "ABC-1") -> Record:
        body: Record = {"key": key, "params": params}
        if method != "register_seat":
            body["subject"] = subject
        return dict(
            type="service.forward",
            prefix="work",
            method=method,
            body=body,
            connection_tag=binding.connection_tag,
            identity=dict(bound_name=pilot.name, key_source="bundle", pinned_key_id="operator-id"),
        )

    async def run() -> None:
        nonlocal active, now, source
        monitor = StorageMonitor(
            db,
            peak_bytes_per_second=1,
            autonomy_seconds=1,
            sample=lambda _: Capacity(1, 1, 100, 0),
            queue=PressureQueue(
                operations=lambda _: True, compact_cold=lambda _: True, audit_scratch=lambda _: True
            ),
        )

        reviewer_signer = Signer("reviewer")
        reviewer_key = reviewer_signer.ed
        land_key = Ed25519PrivateKey.generate()
        lander = replace(
            binding,
            peer=delivery.SessionIdentity(
                delivery.Destination("loop", "lander"), "lander", "operator"
            ),
            connection_tag="landing",
            vendor="operator",
            public_key=land_key.public_key().public_bytes_raw(),
        )
        decision: verification.ReviewEvidence | None = None
        designation: landing.Permit | None = None
        facts: receipts.LocalEvidence | None = None
        closure: completion.Permit | None = None
        reviewer = replace(
            binding,
            peer=delivery.SessionIdentity(
                delivery.Destination("loop", "reviewer"), "reviewer", "operator"
            ),
            connection_tag="review",
            vendor="independent",
            public_key=reviewer_key.public_key().public_bytes_raw(),
        )
        selected = {pilot.name: binding, "reviewer": reviewer, "lander": lander}
        pin = str(rows["ABC-1"]["definition_sha256"])
        candidate = "d" * 64
        transcript = "e" * 64

        plan_in_force = True

        def host(auth: publication.Authority | None) -> ExecutionService:
            return ExecutionService(
                "loop",
                "ABC",
                monitor,
                1000,
                current=selected.get,
                verification_evidence=lambda *_: decision,
                landing_policy=lambda *_: designation,
                local_landing=lambda *_: facts,
                completion_policy=lambda *_: closure,
                evidence=lambda seat, item, epoch, bundle, ref: (
                    (seat, item, epoch, bundle, ref) == (binding, "ABC-1", 4, candidate, transcript)
                ),
                review_policy=lambda *_: ReviewPermit(
                    "reviewer",
                    "ABC-1",
                    pin,
                    candidate,
                    "standard",
                    now + timedelta(minutes=1),
                    (ResourceBudget(32, 4, 24, 0, 8),),
                ),
                authorize=lambda *_: True,
                clock=lambda: now,
                publication_policy=auth,
                build_policy=require_completed_inputs(
                    lambda _, seat, name: BuildPermit(
                        pilot.name,
                        name,
                        str(rows[name]["definition_sha256"]),
                        "standard",
                        1,
                        now + timedelta(seconds=5),
                        (ResourceBudget(32, 4, 24, 0, 8),),
                    ),
                    approved.snapshot,
                    approved.graph_envelope,
                    approved.service_key,
                    current=lambda: source if plan_in_force else None,
                ),
            )

        assigned = Signer("committer_seat")
        pins = publication_host.Assignment(
            "ABC", manager, assigned.stem, policy, source, service.stem
        )
        statement = pins.statement(binding, approved.approved_sha256)
        proof = publication_host.Approval(
            assigned.sign(publication_host.DOMAIN, statement),
            [pilot.certificate(assigned, scope=manager)],
            [pilot.certificate(service)],
        )
        registry = publication_host.PublicationHost()
        authority = registry.authority()
        params = {"changeset_sha256": approved.approved_sha256}
        request = frame("publish_changeset", "publish", params)
        with (
            host(None).running() as disabled,
            host(authority).running() as controlled,
            host(publication.Authority(guard, resolve)).running() as live,
        ):
            with pytest.raises(PermissionError, match="authority"):
                disabled.dispatch(request)
            reg = journal.Request(
                pilot.name,
                "reg",
                "ABC",
                journal.seat_subject("ABC", pilot.name),
                "work.register_seat",
                {},
            )
            start, end = pilot.at(-30), pilot.at(300)
            stmt = binding.statement(start, end, seats.registration_scope(reg))
            sig = pilot.seat.ed.sign(canonicalise_jcs(stmt).encode()).hex()
            live.dispatch(
                frame("register_seat", "reg", dict(issued=start, expires=end, signature=sig))
            )
            with pytest.raises(ValueError, match="transaction"):
                publication.publish(
                    db, reg, binding, publication.Authority(guard, resolve), lambda: now
                )
            for bad in ({}, dict(params, manager=manager)):
                with pytest.raises(ValueError):
                    live.dispatch(frame("publish_changeset", "publish", bad))
            for active in (
                None,
                replace(approved, approved_sha256="0" * 64),
                replace(approved, attestation=approved.attestation + b" "),
                replace(approved, manager="ABC/other"),
                approve(pending_requests=["ABC"]),
                approve(patches=cs["patches"][:1]),
                approve(patches=cs["patches"] * 2),
            ):
                with pytest.raises((PermissionError, ValueError)):
                    live.dispatch(
                        frame(
                            "publish_changeset",
                            "publish",
                            {"changeset_sha256": active.approved_sha256 if active else "0" * 64},
                        )
                    )
            active = approved
            with pytest.raises(PermissionError, match="inventory"):
                live.dispatch(frame("publish_changeset", "publish", params, "ABC-2"))
            with pytest.raises(PermissionError, match="stale"):
                live.dispatch(request)
            assert db.execute("SELECT state FROM uwg_items WHERE item_id='ABC-1'").fetchone() == (
                "draft",
            )
            with db:
                db.execute("UPDATE uwg_items SET definition_sha256=?", ("b" * 64,))
            original = source
            for index, gates in enumerate(invalid_criteria()):
                altered_rows = dict(rows)
                altered_rows["ABC-2"] = definition(
                    "ABC-2",
                    legacy_ids=[],
                    participants=[],
                    shards=[],
                    effective_profile_lock_sha256=policy.profile_sha256,
                    acceptance=gates,
                )
                source = snapshot(path / f"invalid-{index}.git", altered_rows)
                active = approve(
                    patches=[
                        dict(op="replace", path="/items/" + key, value=row)
                        for key, row in altered_rows.items()
                    ]
                )
                with pytest.raises(PermissionError, match="invalid publication graph"):
                    live.dispatch(
                        frame(
                            "publish_changeset",
                            f"gate-{index}",
                            {"changeset_sha256": active.approved_sha256},
                        )
                    )
                assert db.execute(
                    "SELECT count(*) FROM uwg_items WHERE state='draft'"
                ).fetchone() == (2,)
                assert not db.execute("SELECT * FROM uwg_publications").fetchall()
                assert len(list(journal.verified_digests(db))) == 1
            source = original
            active = approved
            now += timedelta(seconds=65)
            with pytest.raises(PermissionError, match="window"):
                live.dispatch(request)
            now = policy.anchor.datetime_utc
            assert not db.execute("SELECT * FROM uwg_publications").fetchall()
            assert len(list(journal.verified_digests(db))) == 1
            now += timedelta(seconds=2)
            with pytest.raises(PermissionError, match="unknown publication"):
                controlled.dispatch(request)
            registry.install(pins, binding, approved, proof)
            with registry.hold():
                with pytest.raises(BlockingIOError):
                    registry.withdraw()
                assert authority.resolve(replace(binding), approved.approved_sha256) is None
                assert authority.resolve(binding, "0" * 64) is None
                detached = authority.resolve(binding, approved.approved_sha256)
                assert detached is not None
                detached.changeset.clear()
            registry.withdraw()
            with pytest.raises(PermissionError, match="unknown publication"):
                controlled.dispatch(request)
            for signer, scope in ((assigned, manager), (service, pilot.name)):
                revoked = pilot.revocations(
                    entries=(
                        dict(
                            revoked_stem=signer.stem,
                            revoked_scope=scope,
                            reason="withdrawn",
                            effective_at_utc=pilot.at(15),
                        ),
                    )
                )
                rotated = replace(policy, revocations=revoked)
                with pytest.raises(ValueError, match="withdrawal within host decision"):
                    registry.install(
                        replace(pins, policy=rotated),
                        binding,
                        replace(approved, policy=rotated),
                        proof,
                    )
            for invalid in (
                replace(pins, manager="ABC/other"),
                replace(pins, manager_stem="f" * 64),
                replace(pins, service_stem="e" * 64),
                replace(pins, policy=replace(policy, findings_sha256="a" * 64)),
            ):
                with pytest.raises(PermissionError):
                    registry.install(invalid, binding, approved, proof)
            with pytest.raises(ValueError):
                registry.install(
                    pins,
                    binding,
                    approved,
                    replace(proof, manager_chain=[pilot.certificate(assigned)]),
                )
            with pytest.raises(PermissionError, match="signature"):
                registry.install(pins, replace(binding, connection_tag="moved"), approved, proof)
            registry.install(pins, binding, approved, proof)
            with pytest.raises(PermissionError, match="signature"):
                registry.install(
                    pins,
                    binding,
                    approved,
                    replace(proof, envelope=assigned.sign("other", statement)),
                )
            with pytest.raises(PermissionError, match="unknown publication"):
                controlled.dispatch(request)
            registry.install(pins, binding, approved, proof)
            check_publication_bases(path, binding, authority, approved)
            isolated = authority.resolve(binding, approved.approved_sha256)
            assert isolated is not None
            isolated.changeset.clear()

            # Cross the exclusive expiry while the real journal writes the receipt.
            def expire() -> None:
                nonlocal now
                now = policy.anchor.datetime_utc + timedelta(seconds=65)

            db.create_function("expire_plan", 0, expire)
            db.execute(
                "CREATE TEMP TRIGGER delayed_receipt AFTER INSERT ON uwg_idempotency "
                "BEGIN SELECT expire_plan(); END"
            )
            try:
                with pytest.raises(PermissionError, match="window"):
                    controlled.dispatch(request)
            finally:
                db.execute("DROP TRIGGER delayed_receipt")
                db.create_function("expire_plan", 0, None)
            assert not db.in_transaction
            assert not db.execute("SELECT * FROM uwg_publications").fetchall()
            assert db.execute("SELECT count(*) FROM uwg_idempotency").fetchone() == (1,)
            assert db.execute("SELECT count(*) FROM uwg_items WHERE state='draft'").fetchone() == (
                2,
            )
            assert len(list(journal.verified_digests(db))) == 1
            now = policy.anchor.datetime_utc + timedelta(seconds=2)
            result = controlled.dispatch(request)
            registry.withdraw()
            assert controlled.dispatch(request).replayed
            assert not result.replayed and not held
            assert json.loads(result.response_jcs)["definition_sha256s"] == {
                k: v["definition_sha256"] for k, v in rows.items()
            }
            active = None
            assert live.dispatch(request).replayed
            active = approved
            with pytest.raises(PermissionError, match="already"):
                live.dispatch(frame("publish_changeset", "different", params))
            assert len(list(journal.verified_digests(db))) == 2
            assert db.execute("SELECT count(*) FROM uwg_items WHERE state='ready'").fetchone() == (
                2,
            )
            dependent = frame(
                "claim_exec",
                "consumer",
                {"definition_sha256": rows["ABC-2"]["definition_sha256"]},
                "ABC-2",
            )
            with pytest.raises(PermissionError, match="prerequisite"):
                live.dispatch(dependent)
            assert not db.execute("SELECT * FROM uwg_leases").fetchall()
            assert len(list(journal.verified_digests(db))) == 2
            live.dispatch(
                frame(
                    "claim_exec", "claim", {"definition_sha256": rows["ABC-1"]["definition_sha256"]}
                )
            )
            assert len(list(journal.verified_digests(db))) == 3
            # Expiry and cleanup preserve the published epoch offset.
            now += timedelta(seconds=5)
            assert live.expire_due() == 1
            [job] = live.cleanup_queue()
            live.confirm_cleanup(job, remaining_bytes=0)
            claimed = live.dispatch(frame("claim_exec", "retry", {"definition_sha256": pin}))
            assert json.loads(claimed.response_jcs)["epoch"] == 4
            live.dispatch(frame("start", "start", {"epoch": 4}))
            registration = db.execute(
                "SELECT registration_sha256 FROM uwg_registered_seats WHERE seat_id=?",
                (pilot.name,),
            ).fetchone()[0]
            payload: Record = dict(
                epoch=4,
                definition_sha256=pin,
                candidate_bundle_sha256=candidate,
                transcript_sha256=transcript,
            )
            req = journal.Request(pilot.name, "submit", "ABC", "ABC-1", "work.submit", payload)
            body = canonicalise_jcs(submission.statement(req, registration)).encode()
            payload["signature"] = pilot.seat.ed.sign(body).hex()
            live.dispatch(frame("submit", "submit", payload))

            def independent(method: str, key: str, values: Record) -> Record:
                return dict(
                    frame(method, key, values),
                    connection_tag="review",
                    identity=dict(
                        bound_name="reviewer", key_source="bundle", pinned_key_id="reviewer"
                    ),
                )

            account = replace(
                reg, caller="reviewer", subject=journal.seat_subject("ABC", "reviewer")
            )
            review_stmt = reviewer.statement(start, end, seats.registration_scope(account))
            signature = reviewer_key.sign(canonicalise_jcs(review_stmt).encode()).hex()
            live.dispatch(
                independent(
                    "register_seat", "reg", dict(issued=start, expires=end, signature=signature)
                )
            )
            review = independent(
                "claim_review",
                "review",
                dict(definition_sha256=pin, candidate_bundle_sha256=candidate),
            )
            with db:
                db.execute("DELETE FROM uwg_build_history WHERE item_id='ABC-1' AND grant_epoch=2")
            with pytest.raises(PermissionError, match="incomplete execution history"):
                live.dispatch(review)
            with db:
                db.execute(
                    "INSERT INTO uwg_build_history VALUES ('ABC-1',2,?,?,?)",
                    (pilot.name, binding.vendor, pin),
                )
            granted = live.dispatch(review)
            assert json.loads(granted.response_jcs)["epoch"] == 6
            assert live.dispatch(review).replayed
            assert len(list(journal.verified_digests(db))) == 10
            with pytest.raises(PermissionError, match="prerequisite"):
                live.dispatch(dependent)
            report: Record = dict(
                definition_sha256=pin,
                candidate_bundle_sha256=candidate,
                disposition=disposition,
                qualification="Limited to local checks" if qualified else None,
                transcripts=[
                    dict(
                        provider="independent",
                        model_id="model",
                        session_id="independent-review",
                        transcript_sha256="c" * 64,
                    )
                ],
            )
            digest = jcs_sha256(report)
            data: Record = dict(epoch=6, review_record_sha256=digest)
            verify_req = journal.Request(
                "reviewer", "decision", "ABC", "ABC-1", "work.verify", data
            )
            registration_sha = db.execute(
                "SELECT registration_sha256 FROM uwg_registered_seats WHERE seat_id='reviewer'"
            ).fetchone()[0]
            signed = reviewer_signer.sign(
                verification.DOMAIN, verification.statement(verify_req, registration_sha)
            )
            decision = verification.ReviewEvidence(
                report,
                signed,
                reviewer_signer.bundle,
                disposition,
                definition=rows["ABC-1"] if qualified else None,
            )
            verified = live.dispatch(independent("verify", "decision", data))
            assert json.loads(verified.response_jcs)["epoch"] == 7
            with pytest.raises(PermissionError, match="prerequisite"):
                live.dispatch(dependent)

            def land_frame(method: str, key: str, values: Record) -> Record:
                return dict(
                    frame(method, key, values),
                    connection_tag="landing",
                    identity=dict(bound_name="lander", key_source="bundle", pinned_key_id="lander"),
                )

            account = replace(reg, caller="lander", subject=journal.seat_subject("ABC", "lander"))
            land_stmt = lander.statement(start, end, seats.registration_scope(account))
            land_sig = land_key.sign(canonicalise_jcs(land_stmt).encode()).hex()
            live.dispatch(
                land_frame(
                    "register_seat", "reg", dict(issued=start, expires=end, signature=land_sig)
                )
            )
            import subprocess

            from ordinantia.history import HistoryPin

            env = {
                "HOME": str(path),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Test",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
            }
            ssh_key = path / "disposable"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key)],
                check=True,
                env=env,
            )
            allowed_signers = path / "allowed"
            allowed_signers.write_text(
                "test@example.invalid " + ssh_key.with_suffix(".pub").read_text()
            )

            def signed_git(path: Path, *args: str) -> str:
                return subprocess.check_output(
                    [
                        "git",
                        "-c",
                        "gpg.format=ssh",
                        "-c",
                        f"user.signingkey={ssh_key}",
                        "-c",
                        f"gpg.ssh.allowedSignersFile={allowed_signers}",
                        *args,
                    ],
                    cwd=path,
                    env=env,
                    text=True,
                ).strip()

            sources: dict[str, landing.Inspection] = {}

            def repository(name: str) -> landing.Target:
                repository_path = path / name
                repository_path.mkdir()
                signed_git(repository_path, "init", "-q")
                signed_git(repository_path, "commit", "-qm", "base", "--allow-empty")
                base = signed_git(repository_path, "rev-parse", "HEAD")
                (repository_path / "code").write_text(name)
                signed_git(repository_path, "add", "code")
                signed_git(repository_path, "commit", "-S", "-qm", "approved", "-m", "Seat: lander")
                sources[name] = landing.Inspection(
                    HistoryPin(
                        repository_path, signed_git(repository_path, "rev-parse", "HEAD"), base
                    )
                )
                return landing.Target(
                    name, base, signed_git(repository_path, "rev-parse", "HEAD^{tree}")
                )

            target = repository("repo")
            other_target = repository("second")

            designation = landing.Permit(
                "lander",
                "ABC-1",
                pin,
                candidate,
                digest,
                disposition,
                (target, other_target),
                now + timedelta(minutes=1),
            )
            reserved = live.dispatch(
                land_frame(
                    "claim_land",
                    "reserve",
                    dict(
                        definition_sha256=pin,
                        candidate_bundle_sha256=candidate,
                        review_record_sha256=digest,
                    ),
                )
            )
            assert json.loads(reserved.response_jcs)["epoch"] == 8

            def check_signature(name: str, history: HistoryPin) -> bool:
                signed_git(history.repository, "verify-commit", history.measured)
                return True

            ref: Record = dict(
                provider="vendor",
                model_id="model",
                session_id="test-native",
                transcript_sha256=transcript,
            )
            facts = receipts.LocalEvidence(
                "local_code",
                sources,
                check_signature,
                {i: receipts.Execution("host", (ref,), {"wall_seconds": 1}) for i in (2, 4)},
                (ref,),
                ("g-schema",),
                0,
                service.bundle,
                lambda raw: service.sign(receipts.DOMAIN, raw),
                definition=rows["ABC-1"],
            )
            approved_facts = facts
            land_request = land_frame("land", "land", dict(epoch=8))

            def unexpected_signature(_: bytes) -> Record:
                raise AssertionError("invalid gate reached signing")

            for invalid_facts in (
                replace(approved_facts, gates=("unrelated-gate",)),
                replace(approved_facts, gates=("g-schema", "g-schema")),
                replace(approved_facts, definition=rows["ABC-2"]),
            ):
                facts = replace(invalid_facts, sign=unexpected_signature)
                with pytest.raises(PermissionError, match="acceptance"):
                    live.dispatch(land_request)
                assert not db.execute("SELECT 1 FROM uwg_receipts").fetchone()
            # The table forbids a seal on an open review. Who edits the file can switch that off.
            facts = replace(approved_facts, sign=unexpected_signature)
            db.execute("PRAGMA ignore_check_constraints=ON")
            for seal in ("a" * 64, None):
                with db:
                    db.execute("UPDATE uwg_review_grants SET blind_commit_sha256=?", (seal,))
                if seal:
                    with pytest.raises(PermissionError, match="unexpected blind review"):
                        live.dispatch(land_request)
                    assert not db.execute("SELECT 1 FROM uwg_receipts").fetchone()
            db.execute("PRAGMA ignore_check_constraints=OFF")
            facts = approved_facts
            landed = live.dispatch(land_request)
            receipt_sha = json.loads(landed.response_jcs)["receipt_sha256"]
            stored = json.loads(
                db.execute("SELECT receipt_jcs FROM uwg_receipts WHERE item_id='ABC-1'").fetchone()[
                    0
                ]
            )
            receipts.verify_receipt(stored, service.bundle)
            assert receipt_sha == jcs_sha256(stored)
            assert [x["ended_by"] for x in stored["statement"]["predicate"]["segments"]] == [
                "lease_expired",
                "submitted",
            ]
            with pytest.raises(PermissionError, match="prerequisite"):
                live.dispatch(dependent)
            closure = completion.Permit(
                "lander",
                "ABC-1",
                pin,
                "local_code",
                service.bundle,
                (),
                {},
                None,
                rows,
                approved.snapshot.graph_sha256,
            )
            finish = land_frame("complete", "finish", dict(receipt_sha256=receipt_sha))
            done = live.dispatch(finish)
            assert json.loads(done.response_jcs)["state"] == "done"
            assert live.dispatch(finish).replayed
            if withdraw:
                plan_in_force = False
                before = list(journal.verified_digests(db))
                assert len(before) == 15
                with pytest.raises(PermissionError, match="inactive build graph"):
                    live.dispatch(dependent)
                assert list(journal.verified_digests(db)) == before
                assert not db.execute("SELECT 1 FROM uwg_leases WHERE item_id='ABC-2'").fetchall()
                return
            released = live.dispatch(dependent)
            assert json.loads(released.response_jcs)["epoch"] == 2
            assert live.dispatch(dependent).replayed
            assert db.execute(
                "SELECT item_id,state,current_epoch FROM uwg_items ORDER BY item_id"
            ).fetchall() == [("ABC-1", "done", 9), ("ABC-2", "claimed", 2)]
            assert len(list(journal.verified_digests(db))) == 16

            broken = {
                **rows,
                "ABC-1": definition(
                    "ABC-1", participants=[], shards=[], kind="container", claimable=True
                ),
            }
            source = snapshot(path / "work.git", broken)
            active = approve()
            with pytest.raises(PermissionError, match="invalid publication graph"):
                live.dispatch(
                    frame("publish_changeset", "bad", {"changeset_sha256": active.approved_sha256})
                )

    with service_store.open_journal(path / "journal.db", provision=True) as db:
        with db:
            for key in rows:
                db.execute(
                    "INSERT INTO uwg_items(item_id,namespace,state,definition_sha256) "
                    "VALUES (?,'ABC','draft',?)",
                    (key, ("b" if key == "ABC-1" else "c") * 64),
                )
        asyncio.run(run())


@pytest.mark.parametrize("qualified", [False, True])
def test_publication(tmp_path: Path, qualified: bool) -> None:
    """Exercise verified batch admission through claim and rollback."""
    exercise(tmp_path, issue, qualified=qualified)


def test_withdrawn_after_completion(tmp_path: Path) -> None:
    """A completed input cannot authorise a claim under a withdrawn plan."""
    exercise(tmp_path, issue, withdraw=True)


def test_structured_plan_validation() -> None:
    """Scan v1 approvals and pending requests without treating a record as a set key."""
    from ordinantia.validator import validate_work_bundle

    plan = json.loads(
        (Path(__file__).parent / "fixtures/positive/plan_changeset.v1.json").read_bytes()
    )
    assert not validate_work_bundle({"changesets": [plan]})
    changes: Record
    for changes in ({"pending_requests": []}, {"approvals": [{}]}, {"schema_version": "unknown"}):
        findings = validate_work_bundle({"changesets": [{**plan, **changes}]})
        assert findings and all(f.rule == "VAL-22" for f in findings)
