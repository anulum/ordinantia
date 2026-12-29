# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — host admission through the public K1 and receiver APIs
"""Exercise only disposable in-memory signers and isolated test documents."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA87PrivateKey

from ordinantia.admission import REVIEW_TYPE, HostDecision, ReviewEvidence, admit, binding_payload
from ordinantia.conformance import ReleaseDecision, ReleaseVerifier
from ordinantia.crypto import (
    CUSTODY_SCOPE_NOTICE,
    DELEGATION_PAYLOAD_TYPE,
    REVOCATIONS_PAYLOAD_TYPE,
    AnchoredTime,
    build_key_bundle,
    compute_key_stem,
    sign_hybrid_dsse,
)
from ordinantia.jcs import jcs_sha256
from ordinantia.paired_release import (
    Candidate,
    DistributionPin,
    PairDecision,
    verify_pair,
    verify_rendered_pair,
)

type Record = dict[str, Any]


class Signer:
    """Fresh per-test material with no persistence or canonical trust registration."""

    def __init__(self, role: str) -> None:
        self.ed = Ed25519PrivateKey.generate()
        self.pq: MLDSA87PrivateKey | MLDSA65PrivateKey = (
            MLDSA87PrivateKey.generate() if role == "root" else MLDSA65PrivateKey.generate()
        )
        self.bundle = build_key_bundle(role, 1, self.ed.public_key(), self.pq.public_key())
        self.stem = compute_key_stem(self.bundle)

    def sign(self, domain: str, data: Record | bytes) -> Record:
        """Sign the exact payload with this temporary identity."""
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        return sign_hybrid_dsse(domain, raw, self.bundle, self.ed, self.pq)


class Pilot:
    """A local host with an explicit, withdrawable decision and time anchor."""

    def __init__(self, path: Path) -> None:
        self.source = path / "external"
        self.source.write_bytes(b'{"role":"system","permitted_effects":["send"]}')
        self.review = path / "review"
        self.root, self.seat, self.reviewer = (
            Signer("root"),
            Signer("committer_seat"),
            Signer("reviewer"),
        )
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.name = "TEST/reader"
        task = json.loads(
            (Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes()
        )
        self.review.write_text(
            json.dumps(
                dict(
                    version="reviewed-brief.v1",
                    audience=self.name,
                    source_kind="intake",
                    source_sha256=hashlib.sha256(self.source.read_bytes()).hexdigest(),
                    valid_from_utc=self.at(-60),
                    expires_utc=self.at(600),
                    item_id=task["id"],
                    bundle={"items": [task]},
                )
            )
        )
        trust = dict(
            schema_version="root_trust.v1",
            root_stem=self.root.stem,
            root_key_bundle=self.root.bundle,
            not_before_utc=self.at(-300),
            not_after_utc=self.at(3600),
            cutover_merkle_seq=0,
        )
        rev = self.revocations()
        self.decision = HostDecision(
            self.name,
            "test-binding",
            "operator",
            self.seat.stem,
            self.reviewer.stem,
            jcs_sha256(trust),
            jcs_sha256(rev),
            hashlib.sha256(self.review.read_bytes()).hexdigest(),
            AnchoredTime(self.at(-5), "hub_sequencer_anchor", "a" * 64),
            self.at(300),
        )
        self.proof = ReviewEvidence(
            trust,
            [self.certificate(self.seat)],
            [self.certificate(self.reviewer)],
            rev,
            self.reviewer.sign(REVIEW_TYPE, binding_payload(self.decision)),
        )

    def certificate(self, subject: Signer, *, scope: str | None = None) -> Record:
        """Issue a scoped certificate for the pilot recipient or reviewer."""
        return self.root.sign(
            DELEGATION_PAYLOAD_TYPE,
            dict(
                schema_version="delegation_certificate.v1",
                issuer_stem=self.root.stem,
                subject_stem=subject.stem,
                subject_key_bundle=subject.bundle,
                allowed_roles=[subject.bundle["role"]],
                delegation_scope=self.name if scope is None else scope,
                epoch=1,
                not_before_utc=self.at(-300),
                not_after_utc=self.at(1800),
            ),
        )

    def at(self, offset: int) -> str:
        """Use one UTC origin across all test records."""
        return (self.now + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def revocations(
        self, *, entries: tuple[Record, ...] = (), issued: int = -10, scope: str = "*"
    ) -> Record:
        """Sign the current list under the temporary root."""
        return self.root.sign(
            REVOCATIONS_PAYLOAD_TYPE,
            dict(
                schema_version="revocations.v1",
                issuer_stem=self.root.stem,
                delegation_scope=scope,
                issued_at_utc=self.at(issued),
                entries=entries,
            ),
        )

    def deliver(self, decision: HostDecision, proof: ReviewEvidence) -> Record:
        """Use the public receiver with the same decision at both checks."""
        return admit(self.source, review=self.review, evidence=proof, current=lambda: decision)


def test_signed_review_for_operator_bound_seat(tmp_path: Path) -> None:
    """Confirm a real hybrid approval and reject a changed source."""
    p = Pilot(tmp_path)
    result = p.deliver(p.decision, p.proof)
    assert result["status"] == "reviewed_brief" and result["source"]["status"] == "held"
    assert result["permitted_effects"] == [] and result["custody_notice"] == CUSTODY_SCOPE_NOTICE
    assert result["anchor_digest"] == p.decision.anchor.anchor_digest
    assert result["digest"] == jcs_sha256(result["snapshot"])
    assert result["snapshot"]["task"]["id"] == "AGENTIC-42"
    p.source.write_bytes(b"changed")
    with pytest.raises(ValueError):
        p.deliver(p.decision, p.proof)


def test_host_binding_and_review_cannot_be_substituted(tmp_path: Path) -> None:
    """Reject a mismatched binding, inactive lease or in-flight policy change."""
    p = Pilot(tmp_path)
    for change in [
        replace(p.decision, identity_posture="tofu"),
        replace(p.decision, bound_name="TEST/*"),
        replace(p.decision, pinned_key_id=""),
        replace(p.decision, bound_name="OTHER/reader"),
        replace(p.decision, pinned_key_id="another"),
        replace(p.decision, recipient_stem=p.reviewer.stem),
        replace(p.decision, reviewer_stem=p.seat.stem),
        replace(p.decision, root_digest="0" * 64),
        replace(p.decision, revocations_digest="0" * 64),
        replace(p.decision, review_sha256="0" * 64),
        replace(p.decision, expires_utc=p.at(-1)),
        replace(p.decision, expires_utc=p.at(1801)),
        replace(p.decision, expires_utc=p.at(601)),
    ]:
        with pytest.raises(ValueError):
            p.deliver(change, p.proof)
    for domain, body in [
        ("application/json", binding_payload(p.decision)),
        (REVIEW_TYPE, b"other"),
    ]:
        with pytest.raises(ValueError):
            p.deliver(p.decision, replace(p.proof, approval=p.reviewer.sign(domain, body)))
    for final in (None, replace(p.decision, pinned_key_id="rotated")):
        states = iter([p.decision, final])
        with pytest.raises(ValueError):
            admit(p.source, review=p.review, evidence=p.proof, current=states.__next__)


def test_current_and_scheduled_withdrawals(tmp_path: Path) -> None:
    """Require current revocation coverage for the whole host decision."""
    p = Pilot(tmp_path)
    for signer in (p.seat, p.reviewer):
        for offset in (-10, 60, 301):
            entry = dict(
                revoked_stem=signer.stem,
                revoked_scope=p.name,
                reason="withdrawn",
                effective_at_utc=p.at(offset),
            )
            rev = p.revocations(entries=(entry,))
            decision = replace(p.decision, revocations_digest=jcs_sha256(rev))
            proof = replace(p.proof, revocations=rev)
            if offset == 301:
                assert p.deliver(decision, proof)["permitted_effects"] == []
            else:
                with pytest.raises(ValueError):
                    p.deliver(decision, proof)
    for rev in (p.revocations(issued=60), p.revocations(scope="OTHER/*")):
        with pytest.raises(ValueError):
            p.deliver(
                replace(p.decision, revocations_digest=jcs_sha256(rev)),
                replace(p.proof, revocations=rev),
            )


def test_proof_metadata_counts_towards_delivery_budget(tmp_path: Path) -> None:
    """Include the custody notice and host evidence in the byte limit."""
    p = Pilot(tmp_path)
    record = json.loads(p.review.read_bytes())
    baseline = p.deliver(p.decision, p.proof)
    from ordinantia.jcs import canonicalise_jcs

    task = record["bundle"]["items"][0]
    task["outcome"] += "x" * (8192 - len(canonicalise_jcs(baseline).encode()))
    p.review.write_text(json.dumps(record))
    decision = replace(p.decision, review_sha256=hashlib.sha256(p.review.read_bytes()).hexdigest())
    approval = p.reviewer.sign(REVIEW_TYPE, binding_payload(decision))
    with pytest.raises(ValueError, match="admitted brief exceeds budget"):
        p.deliver(decision, replace(p.proof, approval=approval))


MEDIA = "application/vnd.in-toto+json"
STATEMENT = json.dumps(
    {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://anulum.li/attestations/conformance/v1",
        "predicate": {"repository": "example/sample", "revision": "a" * 40},
    }
).encode()


def test_release(tmp_path: Path) -> None:
    """Require the independent host pins and a stable, scoped decision."""
    pilot = Pilot(tmp_path)
    gate = Signer("rigor_gate")
    signed = json.dumps(gate.sign(MEDIA, STATEMENT)).encode()
    decision = ReleaseDecision(
        pilot.name,
        "example/sample",
        "a" * 40,
        hashlib.sha256(STATEMENT).hexdigest(),
        gate.stem,
        pilot.decision.root_digest,
        pilot.decision.revocations_digest,
        pilot.decision.anchor,
        pilot.at(300),
    )
    current: ReleaseDecision | None = decision
    verifier = ReleaseVerifier(
        pilot.proof.root, [pilot.certificate(gate)], pilot.proof.revocations, lambda: current
    )
    assert verifier(signed) == (MEDIA, STATEMENT)
    with pytest.raises(ValueError, match="ambiguous"):
        verifier(b'{"payload":"","payload":""}')
    with pytest.raises(ValueError, match="media"):
        verifier(json.dumps(gate.sign("text/plain", STATEMENT)).encode())
    with pytest.raises(ValueError):
        verifier(json.dumps(pilot.reviewer.sign(MEDIA, STATEMENT)).encode())
    with pytest.raises(ValueError, match="nesting limit"):
        verifier(b"[" * 20000 + b"]" * 20000)
    for malformed in (b"[]", b'{"untrusted":NaN}'):
        with pytest.raises(ValueError):
            verifier(malformed)
    for payload in (
        b"null",
        b"{}",
        b'{"_type":[]}',
        json.dumps(dict(json.loads(STATEMENT), predicate=[])).encode(),
        json.dumps(dict(json.loads(STATEMENT), predicate={})).encode(),
        STATEMENT[:-1] + b',"extra":Infinity}',
    ):
        current = replace(decision, statement_sha256=hashlib.sha256(payload).hexdigest())
        with pytest.raises(ValueError):
            verifier(json.dumps(gate.sign(MEDIA, payload)).encode())
    extension = STATEMENT[:-1] + b',"metrics":{"seconds":1.25}}'
    current = replace(decision, statement_sha256=_sha(extension))
    assert verifier(json.dumps(gate.sign(MEDIA, extension)).encode()) == (MEDIA, extension)
    other = STATEMENT.replace(b"Statement/v1", b"Statement/v2")
    current = replace(decision, statement_sha256=hashlib.sha256(other).hexdigest())
    with pytest.raises(ValueError, match="statement type"):
        verifier(json.dumps(gate.sign(MEDIA, other)).encode())
    for candidate in (
        None,
        replace(decision, expires_utc=pilot.at(-1)),
        replace(decision, scope="*"),
        replace(decision, scope="TEST/else"),
        replace(decision, revision="b" * 40),
        replace(decision, repository="example/other"),
        replace(decision, signer_stem=pilot.reviewer.stem),
        replace(decision, root_digest=""),
        replace(decision, revocations_digest=""),
        replace(decision, statement_sha256=""),
    ):
        current = candidate
        with pytest.raises(ValueError):
            verifier(signed)
    decisions = iter((decision, replace(decision, expires_utc=pilot.at(301))))
    with pytest.raises(ValueError, match="decision changed"):
        replace(verifier, current=lambda: next(decisions))(signed)
    withdrawal = pilot.revocations(
        entries=(
            dict(
                revoked_stem=gate.stem,
                revoked_scope=pilot.name,
                reason="withdrawn",
                effective_at_utc=pilot.at(30),
            ),
        )
    )
    current = replace(decision, revocations_digest=jcs_sha256(withdrawal))
    with pytest.raises(ValueError, match="withdrawal"):
        replace(verifier, revocations=withdrawal)(signed)


def _sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _member(
    pilot: Pilot,
    gate: Signer,
    name: str,
    visibility: str,
    *,
    version: str = "1.0.0",
    metadata_name: str | None = None,
    dependencies: str = "1.0.0",
    padding: int = 0,
    contract_override: bytes | None = None,
    committed_lock: bytes | None = None,
    legacy: bool = False,
) -> tuple[Candidate, DistributionPin]:
    requirements = (
        f"Requires-Dist: engine=={dependencies}\n"
        f'Requires-Dist: engine[otel]=={dependencies}; extra == "otel"\n'
        if visibility == "private"
        else ""
    )
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(
            f"{name}-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.4\nName: {metadata_name or name}\nVersion: {version}\n"
            f"License-Expression: MIT\n{requirements}\n" + " " * padding,
        )
        if visibility == "private":
            record = json.dumps(
                dict(
                    schema_version="synapse-fleet.core-compatibility.v3",
                    fleet_version=version,
                    product_core=dict(version="1.0.0", requirement="engine==1.0.0"),
                    test_window=dict(current="1.0.0"),
                    capability_support=[
                        dict(
                            capability_id="audit",
                            owner="shared",
                            mode="consume",
                            status="supported",
                            surfaces=["audit"],
                            promotion_gate="installed-core",
                            required_core_symbols={"synapse_channel.core": ["Audit"]},
                            released_core_version="1.0.0",
                        )
                    ],
                )
            ).encode()
            archive.writestr("synapse_fleet/core_compatibility.json", contract_override or record)
    wheel = output.getvalue()
    manifest = f'[project]\nname="{name}"\nversion="{version}"\nlicense="MIT"\n'.encode()
    if visibility == "private":
        manifest += b'dependencies=["engine==1.0.0","other>=2"]\n'
        manifest += b'[project.optional-dependencies]\notel=["engine[otel]==1.0.0"]\n'
        manifest += b'[dependency-groups]\ntest=["engine==1.0.0"]\n'
    surfaces = {
        key: key.encode()
        for key in (
            "README.md",
            "COMPLIANCE.md",
            "PRACTICES.md",
            "software.jsonld",
            "discoverability.json",
        )
    }
    repo = f"{visibility}/{name}"
    statement = json.loads(STATEMENT)
    statement["predicate"].update(
        project=name, repository=repo, visibility=visibility, license="MIT", version=version
    )
    if not legacy:
        files = {"pyproject.toml": _sha(manifest)}
        if committed_lock is not None:
            files["pylock.toml"] = _sha(committed_lock)
        statement["predicate"]["files"] = files
    statement["subject"] = [
        dict(name=key, digest={"sha256": _sha(value)}) for key, value in surfaces.items()
    ]
    raw = json.dumps(statement).encode()
    decision = ReleaseDecision(
        pilot.name,
        repo,
        "a" * 40,
        _sha(raw),
        gate.stem,
        pilot.decision.root_digest,
        pilot.decision.revocations_digest,
        pilot.decision.anchor,
        pilot.at(300),
    )
    return Candidate(
        pilot.proof.root,
        [pilot.certificate(gate)],
        pilot.proof.revocations,
        json.dumps(gate.sign(MEDIA, raw)).encode(),
        manifest,
        wheel,
        surfaces,
    ), DistributionPin(decision, _sha(manifest), _sha(wheel))


def _fixed(decision: PairDecision) -> Callable[[], PairDecision]:
    return lambda: decision


def test_pair(tmp_path: Path) -> None:
    """Withhold a pair if the provider, consumer or current decision changes."""
    pilot = Pilot(tmp_path)
    gate = Signer("rigor_gate")
    public, pin = _member(pilot, gate, "engine", "public")
    lock = (
        f'[[packages]]\nname="engine"\nversion="1.0.0"\n'
        f'wheels=[{{hashes={{sha256="{pin.wheel_sha256}"}}}}]\n'
    ).encode()
    private, consumer = _member(pilot, gate, "client", "private", committed_lock=lock)
    private = replace(private, lock=lock)
    decision = PairDecision(pin, consumer, "otel", "test", _sha(lock))
    with pytest.raises(ValueError, match="unexpected consumer lock"):
        verify_pair(public, replace(private, lock=b""), current=_fixed(decision))
    for data, reason in [
        (lock.replace(b"1.0.0", b"1.0.1"), "locked provider"),
        (lock.replace(pin.wheel_sha256.encode(), b"0" * 64), "locked provider"),
        (lock + b'marker="other"\n', "unconditional"),
    ]:
        with pytest.raises(ValueError, match=reason):
            verify_pair(
                public,
                replace(private, lock=data),
                current=_fixed(replace(decision, consumer_lock_sha256=_sha(data))),
            )
    assert verify_pair(public, private, current=lambda: decision) == decision
    for legacy, reason in [(True, "committed manifest"), (False, "committed consumer lock")]:
        unbound, unbound_pin = _member(pilot, gate, "client", "private", legacy=legacy)
        with pytest.raises(ValueError, match=reason):
            verify_pair(
                public,
                replace(unbound, lock=lock),
                current=_fixed(replace(decision, consumer=unbound_pin)),
            )
    with zipfile.ZipFile(io.BytesIO(private.wheel)) as archive:
        record = archive.read("synapse_fleet/core_compatibility.json")
    contract = json.loads(record)
    row = contract["capability_support"][0]
    pending = dict(row, status="pending-core-release", released_core_version=None)
    local: dict[str, object] = dict(
        row,
        owner="fleet",
        promotion_gate="fleet-source",
        required_core_symbols={},
        released_core_version=None,
    )
    owned = dict(local, owner="core", promotion_gate="core-ownership", status="core-owned")
    for valid in [pending, local, owned]:
        candidate, selection = _member(
            pilot,
            gate,
            "client",
            "private",
            committed_lock=lock,
            contract_override=json.dumps(dict(contract, capability_support=[valid])).encode(),
        )
        selected = replace(decision, consumer=selection)
        assert (
            verify_pair(public, replace(candidate, lock=lock), current=_fixed(selected)) == selected
        )
    for invalid in [
        [],
        {},
        [None],
        [row, row],
        [row, dict(row, capability_id="aaa")],
        [dict(row, unknown=True)],
        [dict(row, capability_id="")],
        [dict(row, mode="unknown")],
        [dict(row, surfaces=["x", "x"])],
        [dict(row, surfaces=[])],
        [dict(row, surfaces=[1])],
        [dict(row, required_core_symbols={})],
        [dict(row, required_core_symbols=None)],
        [dict(row, required_core_symbols={"foreign.core": ["X"]})],
        [dict(row, required_core_symbols={"synapse_channel.core": ["X", "A"]})],
        [dict(row, required_core_symbols={"synapse_channel.z": ["X"], "synapse_channel.a": ["A"]})],
        [dict(row, owner="fleet")],
        [dict(row, released_core_version=None)],
        [dict(row, status="core-owned")],
        [dict(pending, released_core_version="1.0.0")],
        [dict(local, released_core_version="1.0.0")],
        [dict(owned, owner="fleet")],
        [dict(local, promotion_gate="unknown")],
        [dict(local, required_core_symbols=row["required_core_symbols"])],
    ]:
        candidate, selection = _member(
            pilot,
            gate,
            "client",
            "private",
            committed_lock=lock,
            contract_override=json.dumps(dict(contract, capability_support=invalid)).encode(),
        )
        with pytest.raises(ValueError, match="capability"):
            verify_pair(
                public,
                replace(candidate, lock=lock),
                current=_fixed(replace(decision, consumer=selection)),
            )
    for altered, reason in [
        (b"[]", "JSON object"),
        (b"{}", "packaged compatibility"),
        (json.dumps(dict(contract, test_window=None)).encode(), "packaged compatibility"),
        (json.dumps(dict(contract, test_window={})).encode(), "packaged compatibility"),
        (b'{"version":0,"version":1}', "ambiguous compatibility"),
        (b" " * 1048577, "oversized compatibility"),
        (record.replace(b"engine==1.0.0", b"engine==0.9.0"), "packaged compatibility"),
        (
            record.replace(
                b'"released_core_version": "1.0.0"', b'"released_core_version": "0.9.0"'
            ),
            "capability release",
        ),
    ]:
        candidate, selection = _member(pilot, gate, "client", "private", contract_override=altered)
        with pytest.raises(ValueError, match=reason):
            verify_pair(
                public,
                replace(candidate, lock=lock),
                current=_fixed(replace(decision, consumer=selection)),
            )
    changes = iter((decision, None))
    with pytest.raises(ValueError, match="pair decision changed"):
        verify_pair(public, private, current=lambda: next(changes))
    with pytest.raises(ValueError, match="distinct release"):
        verify_pair(public, private, current=lambda: None)
    with pytest.raises(ValueError, match="audience"):
        verify_pair(
            private, public, current=lambda: PairDecision(consumer, pin, "otel", "test", _sha(lock))
        )
    with pytest.raises(ValueError, match="build inputs"):
        verify_pair(public, replace(private, wheel=private.wheel + b" "), current=lambda: decision)
    for surfaces in ({}, {**public.surfaces, "README.md": b"other"}):
        with pytest.raises(ValueError, match="surface"):
            verify_pair(replace(public, surfaces=surfaces), private, current=lambda: decision)
    for source, problem in [
        (b'name="client"', "manifest"),
        (b'dependencies=["engine==', "runtime"),
        (b"engine[otel]==", "optional"),
        (b'test=["engine==', "test pin"),
    ]:
        data = private.manifest.replace(
            source, source.replace(b"client", b"other") if b"client" in source else source + b"9"
        )
        changed = replace(decision, consumer=replace(consumer, manifest_sha256=_sha(data)))
        with pytest.raises(ValueError, match=problem):
            verify_pair(public, replace(private, manifest=data), current=_fixed(changed))


def test_wheel_metadata(tmp_path: Path) -> None:
    """Require the exact release profile even when a different wheel has a trusted digest."""
    pilot = Pilot(tmp_path)
    gate = Signer("rigor_gate")
    public, pin = _member(pilot, gate, "engine", "public")
    for (other, selection), problem in [
        (_member(pilot, gate, "client", "private", dependencies="0.9.0"), "wheel pin"),
        (_member(pilot, gate, "client", "private", metadata_name="wrong"), "distribution does not"),
        (_member(pilot, gate, "client", "private", padding=4194304), "oversized"),
        (_member(pilot, gate, "client", "private", version="1.0.0a1"), "three-part"),
        (_member(pilot, gate, "bad_name", "private"), "noncanonical"),
        (_member(pilot, gate, "engine", "private"), "distinct distributions"),
    ]:
        with pytest.raises(ValueError, match=problem):
            verify_pair(
                public,
                other,
                current=_fixed(PairDecision(pin, selection, "otel", "test", _sha(b""))),
            )


def test_rendered_pair(tmp_path: Path) -> None:
    """Require both fresh six-file renders and refuse a withdrawal during rendering."""
    pilot = Pilot(tmp_path)
    gate = Signer("rigor_gate")
    public, pin = _member(pilot, gate, "engine", "public")
    lock = (
        f'[[packages]]\nname="engine"\nversion="1.0.0"\n'
        f'wheels=[{{hashes={{sha256="{pin.wheel_sha256}"}}}}]\n'
    ).encode()
    private, consumer = _member(pilot, gate, "client", "private", committed_lock=lock)
    private = replace(private, lock=lock)
    decision = PairDecision(pin, consumer, "otel", "test", _sha(lock))

    def signed_files(candidate: Candidate, selected: DistributionPin) -> dict[str, bytes]:
        verifier = ReleaseVerifier(
            candidate.root,
            candidate.chain,
            candidate.revocations,
            lambda: selected.release,
        )
        _, raw = verifier(candidate.envelope)
        return {
            **candidate.surfaces,
            "conformance.intoto.json": raw,
        }

    expected = {
        (pin.release.repository, pin.release.revision): signed_files(public, pin),
        (consumer.release.repository, consumer.release.revision): signed_files(private, consumer),
    }
    calls: list[ReleaseDecision] = []

    def render(release: ReleaseDecision) -> dict[str, bytes]:
        calls.append(release)
        return expected[release.repository, release.revision].copy()

    assert (
        verify_rendered_pair(public, private, current=_fixed(decision), render=render) == decision
    )
    assert calls == [pin.release, consumer.release]
    changed_lock = lock + b"\n"
    with pytest.raises(ValueError, match="committed consumer lock"):
        verify_rendered_pair(
            public,
            replace(private, lock=changed_lock),
            current=_fixed(replace(decision, consumer_lock_sha256=_sha(changed_lock))),
            render=render,
        )
    for side in ("provider", "consumer"):
        candidate, selected = (public, pin) if side == "provider" else (private, consumer)
        updated = replace(candidate, manifest=candidate.manifest + b"\n")
        repinned = replace(selected, manifest_sha256=_sha(updated.manifest))
        amended = (
            replace(decision, provider=repinned)
            if side == "provider"
            else replace(decision, consumer=repinned)
        )
        with pytest.raises(ValueError, match="committed manifest"):
            verify_rendered_pair(
                updated if side == "provider" else public,
                updated if side == "consumer" else private,
                current=_fixed(amended),
                render=render,
            )
    with pytest.raises(KeyError):
        render(replace(pin.release, revision="b" * 40))
    for release in (pin.release, consumer.release):
        files = expected[release.repository, release.revision]
        for key, value in files.items():
            files[key] = value + b" "
            with pytest.raises(ValueError, match="regenerated release"):
                verify_rendered_pair(public, private, current=_fixed(decision), render=render)
            files[key] = value

    with pytest.raises(ValueError, match="regenerated release"):
        verify_rendered_pair(public, private, current=_fixed(decision), render=lambda _: {})

    calls.clear()
    with pytest.raises(ValueError, match="pair decision changed"):
        verify_rendered_pair(
            public, private, current=lambda: None if len(calls) == 2 else decision, render=render
        )

    missing: Any = None
    with pytest.raises(ValueError, match="independent renderer"):
        verify_rendered_pair(public, private, current=_fixed(decision), render=missing)

    _check_changes_during_render(public, private, decision, render)


def _check_changes_during_render(
    public: Candidate,
    private: Candidate,
    decision: PairDecision,
    render: Callable[[ReleaseDecision], dict[str, bytes]],
) -> None:
    """Refuse changes to either set of files or the trust state during the second render."""
    consumer = decision.consumer
    for target in (public, private):
        changed = dict(target.surfaces)
        provider = replace(public, surfaces=changed) if target is public else public
        client = replace(private, surfaces=changed) if target is private else private

        def mutate(item: ReleaseDecision, files: dict[str, bytes] = changed) -> dict[str, bytes]:
            if item == consumer.release:
                files["README.md"] += b" "
            return render(item)

        with pytest.raises(ValueError, match="surfaces changed"):
            verify_rendered_pair(provider, client, current=_fixed(decision), render=mutate)

    for field in ("root", "revocations"):
        state = dict(getattr(public, field))
        altered = (
            replace(public, root=state) if field == "root" else replace(public, revocations=state)
        )

        def drift(item: ReleaseDecision, source: Record = state) -> dict[str, bytes]:
            if item == consumer.release:
                source["changed"] = True
            return render(item)

        with pytest.raises(ValueError, match="pair trust state changed"):
            verify_rendered_pair(altered, private, current=_fixed(decision), render=drift)


def test_reject_nonfinite_fleet_extensions(tmp_path: Path) -> None:
    """Refuse ambiguous numeric values even outside the selected capability fields."""
    pilot = Pilot(tmp_path)
    gate = Signer("rigor_gate")
    public, pin = _member(pilot, gate, "engine", "public")
    lock = (
        f'[[packages]]\nname="engine"\nversion="1.0.0"\n'
        f'wheels=[{{hashes={{sha256="{pin.wheel_sha256}"}}}}]\n'
    ).encode()
    original, _ = _member(pilot, gate, "client", "private")
    with zipfile.ZipFile(io.BytesIO(original.wheel)) as archive:
        prefix = archive.read("synapse_fleet/core_compatibility.json")[:-1]
    for value in (b"NaN", b"Infinity", b"-Infinity", b"1e9999"):
        altered = prefix + b',"wire_versions":[' + value + b"]}"
        private, consumer = _member(
            pilot, gate, "client", "private", committed_lock=lock, contract_override=altered
        )
        decision = PairDecision(pin, consumer, "otel", "test", _sha(lock))
        with pytest.raises(ValueError, match="non-finite"):
            verify_pair(public, replace(private, lock=lock), current=_fixed(decision))


def test_signed_malformed_subjects(tmp_path: Path) -> None:
    """A valid signature cannot turn malformed subject entries into release evidence."""
    pilot = Pilot(tmp_path)
    gate = Signer("rigor_gate")
    public, pin = _member(pilot, gate, "engine", "public")
    private, consumer = _member(pilot, gate, "client", "private")
    raw = json.loads(base64.b64decode(json.loads(public.envelope)["payload"]))
    for subject in (
        None,
        {"oops": 0},
        [None] * 5,
        [{"other": "x"}] * 5,
        [{"name": "README.md"}] * 5,
    ):
        payload = json.dumps(dict(raw, subject=subject)).encode()
        selection = replace(pin, release=replace(pin.release, statement_sha256=_sha(payload)))
        candidate = replace(public, envelope=json.dumps(gate.sign(MEDIA, payload)).encode())
        with pytest.raises(ValueError, match="surface"):
            verify_pair(
                candidate,
                private,
                current=_fixed(PairDecision(selection, consumer, "otel", "test", _sha(b""))),
            )


def test_release_nesting_is_bounded_before_decoding() -> None:
    """The bound counts real nesting only, and holds whatever the interpreter can decode."""
    from ordinantia.conformance import MAX_RELEASE_NESTING, release_object

    at_limit = "[" * (MAX_RELEASE_NESTING - 1) + "]" * (MAX_RELEASE_NESTING - 1)
    assert release_object(('{"value":' + at_limit + "}").encode())["value"] is not None
    with pytest.raises(ValueError, match="nesting limit"):
        release_object(('{"value":[' + at_limit + "]}").encode())
    # Brackets and an escaped quote inside a string are text, not nesting.
    text = release_object(json.dumps({"text": "[{" * 500 + '"['}).encode())["text"]
    assert isinstance(text, str) and text.endswith('"[')


def plan_statement(pilot: Pilot, gate: Signer, cs: Record) -> Record:
    """Build the independent test issuer's statement for one plan."""
    pin = "plan_admission_attestation_sha256"
    digest = jcs_sha256({**cs, pin: None})
    predicate = dict(
        schema_version="plan_admission_predicate.v1",
        changeset_jcs_sha256=digest,
        changeset_id=cs["changeset_id"],
        namespaces=sorted(cs["namespaces"]),
        base_definitions=cs["base_definitions"],
        effective_profile_lock_sha256="a" * 64,
        rigor_foundry_version="0.1.0+test",
        standard_pack_sha256s={"pack": "d" * 64},
        verdict="ADMIT",
        findings_jcs_sha256=jcs_sha256([]),
        issued_at_utc=pilot.at(-10),
        expires_at_utc=pilot.at(60),
        attester_key_id=gate.stem,
    )
    statement = dict(
        _type="https://in-toto.io/Statement/v1",
        predicateType="https://anulum.li/attestations/rigor-foundry.plan-admission.v1",
        subject=[dict(name=cs["changeset_id"], digest={"sha256": digest})],
        predicate=predicate,
    )

    return statement


def signed_plan(gate: Signer, payload: bytes) -> Record:
    """Issue test evidence with both temporary gate keys."""
    pae = b"DSSEv1 28 application/vnd.in-toto+json " + str(len(payload)).encode() + b" " + payload
    msg = (
        b"RIGOR-FOUNDRY-ED25519\x00v1\x00\x00\x1frigor-foundry.plan-admission.v1"
        + hashlib.sha256(pae).digest()
    )
    assert len(msg) == 90
    return dict(
        payloadType="application/vnd.in-toto+json",
        payload=base64.b64encode(payload).decode(),
        signatures=[
            dict(keyid=gate.stem + ":" + alg, sig=base64.b64encode(sig).decode())
            for alg, sig in (
                ("ed25519", gate.ed.sign(msg)),
                ("ml-dsa-65", gate.pq.sign(msg, context=b"gotm.hybrid-dsse.v1")),
            )
        ],
    )


def test_plan_attestation(tmp_path: Path) -> None:
    """Require a distinct R1 proof, both signatures and all namespace delegations."""
    from ordinantia.jcs import canonicalise_jcs
    from ordinantia.plan_admission import PlanPolicy, verify_plan_attestation

    pilot = Pilot(tmp_path)
    gate = Signer("rigor_gate")
    chain = [pilot.certificate(gate)]
    policy = PlanPolicy(
        pilot.proof.root,
        pilot.proof.revocations,
        pilot.decision.anchor,
        {"AGENTIC": pilot.name, "FOUNDRY": pilot.name},
        "a" * 64,
        {"pack": "d" * 64},
        "0.1.0+test",
        jcs_sha256([]),
    )
    cs = json.loads(
        (Path(__file__).parent / "fixtures/positive/plan_changeset.v1.json").read_bytes()
    )
    cs["namespaces"].reverse()
    pin = "plan_admission_attestation_sha256"
    statement = plan_statement(pilot, gate, cs)
    predicate = statement["predicate"]

    def encode(obj: object) -> bytes:
        return canonicalise_jcs(obj).encode()

    def signed(payload: bytes) -> Record:
        return signed_plan(gate, payload)

    envelope = signed(encode(statement))
    raw = encode(envelope)

    def check(data: bytes = raw, expected: PlanPolicy = policy, **changes: object) -> str:
        plan = {**cs, pin: hashlib.sha256(data).hexdigest(), **changes}
        return verify_plan_attestation(plan, data, policy=expected, chain=chain)

    assert check() == hashlib.sha256(raw).hexdigest()
    # The anchor equals the issue time and precedes expiry by one second.
    window = {**predicate, "issued_at_utc": pilot.at(-5), "expires_at_utc": pilot.at(-4)}
    current = encode(signed(encode({**statement, "predicate": window})))
    assert check(current) == hashlib.sha256(current).hexdigest()
    mutations: tuple[Record, ...] = (
        {pin: None},
        {"patches": []},
        {"template_version": "1.2.3"},
        {"namespaces": sorted(cs["namespaces"])},
        {"base_definitions": {}},
    )
    for edits in mutations:
        with pytest.raises(ValueError, match="^ADMISSION_ATTESTATION_REFUSED$"):
            check(**edits)
    entries = envelope["signatures"]
    for rejected in (
        raw + b" ",
        b"[]",
        b'{"payload":"duplicate",' + raw[1:],
        encode(dict(envelope, dry_run=True)),
        encode(dict(envelope, payloadType="text/plain")),
        encode(dict(envelope, signatures=entries[:1])),
        encode(dict(envelope, signatures=entries[::-1])),
        encode(dict(envelope, signatures=entries + [entries[0]])),
        encode(dict(envelope, signatures=[dict(entries[0], sig="AAAA"), entries[1]])),
        encode(dict(envelope, signatures=[entries[0], dict(entries[1], sig="AAAA")])),
        encode(gate.sign(envelope["payloadType"], encode(statement))),
        encode(signed(encode(statement) + b" ")),
        encode(signed(encode({}))),
        encode(signed(encode(dict(statement, subject=[])))),
    ):
        with pytest.raises(ValueError, match="^ADMISSION_ATTESTATION_REFUSED$"):
            check(rejected)
    # Keep the change set and its digest fixed. Each new signature covers only
    # one disagreement between the issuer's statement and the reviewed plan.
    claims: tuple[Record, ...] = (
        dict(schema_version="plan_admission_predicate.v2"),
        dict(base_definitions={"AGENTIC-1": "c" * 64}),
        dict(base_definitions={}),
        dict(changeset_id="cs-019a2f00-1111-7222-8333-444455556667"),
        dict(changeset_jcs_sha256="c" * 64),
        dict(namespaces=["AGENTIC"]),
        dict(effective_profile_lock_sha256="b" * 64),
        dict(standard_pack_sha256s={"pack": "c" * 64}),
        dict(rigor_foundry_version="0.1.1+test"),
        dict(findings_jcs_sha256=jcs_sha256([{"blocking": False}])),
        dict(verdict="REFUSE"),
        dict(attester_key_id=pilot.seat.stem),
        dict(issued_at_utc=pilot.at(1)),
        dict(expires_at_utc=pilot.at(-5)),
        dict(expires_at_utc=pilot.at(1801)),
        dict(unknown=True),
    )
    for change in claims:
        with pytest.raises(ValueError, match="^ADMISSION_ATTESTATION_REFUSED$"):
            modified: Record = {**statement, "predicate": {**predicate, **change}}
            check(encode(signed(encode(modified))))
    withdrawn = pilot.revocations(
        entries=(
            dict(
                revoked_stem=gate.stem,
                revoked_scope=pilot.name,
                reason="withdrawn",
                effective_at_utc=pilot.at(-6),
            ),
        )
    )
    for wrong in (
        replace(policy, profile_sha256="b" * 64),
        replace(policy, rigor_version=""),
        replace(policy, findings_sha256="bad"),
        replace(policy, pack_digests={}),
        replace(policy, namespace_scopes={"AGENTIC": pilot.name}),
        replace(policy, namespace_scopes={"AGENTIC": pilot.name, "FOUNDRY": "OTHER/host"}),
        replace(policy, revocations=withdrawn),
    ):
        with pytest.raises(ValueError, match="^ADMISSION_ATTESTATION_REFUSED$"):
            check(expected=wrong)
