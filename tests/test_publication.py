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
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ordinantia import (
    delivery,
    journal,
    publication,
    publication_host,
    seats,
    service_store,
    submission,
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


def exercise(
    path: Path, issuer: Callable[[Pilot, Signer, Record], bytes], rigor_version: str = "0.1.0+test"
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

        reviewer_key = Ed25519PrivateKey.generate()
        reviewer = replace(
            binding,
            peer=delivery.SessionIdentity(
                delivery.Destination("loop", "reviewer"), "reviewer", "operator"
            ),
            connection_tag="review",
            vendor="independent",
            public_key=reviewer_key.public_key().public_bytes_raw(),
        )
        selected = {pilot.name: binding, "reviewer": reviewer}
        pin = str(rows["ABC-1"]["definition_sha256"])
        candidate = "d" * 64
        transcript = "e" * 64

        def host(auth: publication.Authority | None) -> ExecutionService:
            return ExecutionService(
                "loop",
                "ABC",
                monitor,
                1000,
                current=selected.get,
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
                    current=lambda: source,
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


def test_publication(tmp_path: Path) -> None:
    """Exercise verified batch admission through claim and rollback."""
    exercise(tmp_path, issue)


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
