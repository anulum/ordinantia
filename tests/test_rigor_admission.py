# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — check a real RIGOR decision on a changed plan definition
"""Keep the evaluation, change set and offline verifier bound to one revision."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from ordinantia.context import definition_receipt
from ordinantia.crypto import DELEGATION_PAYLOAD_TYPE, compute_key_stem
from ordinantia.jcs import jcs_sha256
from ordinantia.plan_admission import PlanPolicy, verify_plan_attestation
from ordinantia.schema_validation import validate_instance
from tests.hang_guard import HANG_GUARD_SECONDS
from tests.test_admission import Pilot, Record

_ITEM = "AGENTIC-42"
_VERSION = "1.1.0"
_PIN = "plan_admission_attestation_sha256"


def _emit(request: Record) -> Record:
    src = Path(
        os.environ.get(
            "RIGOR_FOUNDRY_SRC", Path(__file__).resolve().parents[2] / "RIGOR-FOUNDRY/src"
        )
    )
    script = Path(__file__).with_name("rigor_emitter.py")
    process = subprocess.run(
        [os.environ.get("RIGOR_PYTHON", sys.executable), "-IB", str(script), str(src)],
        input=json.dumps(request, ensure_ascii=False).encode(),
        stdout=subprocess.PIPE,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    response: Record = json.loads(process.stdout)
    return response


def _certificate(pilot: Pilot, response: Record) -> Record:
    bundle = response["bundle"]
    assert compute_key_stem(bundle) == response["stem"]
    assert bundle["epoch"] == 1 and bundle["role"] == "rigor_gate"
    return pilot.root.sign(
        DELEGATION_PAYLOAD_TYPE,
        dict(
            schema_version="delegation_certificate.v1",
            issuer_stem=pilot.root.stem,
            subject_stem=response["stem"],
            subject_key_bundle=bundle,
            allowed_roles=["rigor_gate"],
            delegation_scope=pilot.name,
            epoch=1,
            not_before_utc=pilot.at(-300),
            not_after_utc=pilot.at(1800),
        ),
    )


def _request(pilot: Pilot, root: Path) -> Record:
    fixtures = Path(__file__).parent / "fixtures/positive"
    item = json.loads((fixtures / "work_item.v1.json").read_bytes())
    assert item["id"] == _ITEM
    item.pop("definition_sha256")
    item["claimable"] = False
    before = root / "before.json"
    before.write_bytes(json.dumps(item).encode())
    base = definition_receipt(before)["definition_sha256"]
    item["title"] = "Overiť úplnosť schémy každej úlohy"
    after = root / "after.json"
    after.write_bytes(json.dumps(item, ensure_ascii=False).encode())
    item["definition_sha256"] = definition_receipt(after)["definition_sha256"]
    assert item["definition_sha256"] != base
    change = json.loads((fixtures / "plan_changeset.v1.json").read_bytes())
    change.update(
        approvals=[],
        pending_requests=[],
        namespaces=["AGENTIC"],
        base_definitions={_ITEM: base},
        effective_profile_lock_sha256=item["effective_profile_lock_sha256"],
        patches=[{"op": "replace", "path": "/items/" + _ITEM, "value": item}],
        plan_admission_attestation_sha256=None,
    )
    findings = [
        dict(code="task-schema", subject=_ITEM, blocking=False, message="Schéma zodpovedá návrhu.")
    ]
    claim = dict(
        profile_lock_sha256=item["effective_profile_lock_sha256"],
        standard_pack_sha256s={"schema": jcs_sha256({"standard": "work_item.v1"})},
        findings_jcs_sha256=jcs_sha256(findings),
        issued_at_utc=pilot.at(-10),
        expires_at_utc=pilot.at(110),
    )
    return dict(change=change, findings=findings, claim=claim, prior={_ITEM: base})


def test_rigor_plan_admission(tmp_path: Path) -> None:
    """Accept the reviewed edit and refuse another evaluation or prior definition."""
    pilot = Pilot(tmp_path)
    request = _request(pilot, tmp_path)
    change, claim = request["change"], request["claim"]
    issued = _emit(request)
    assert issued["version"] == _VERSION
    proof = base64.b64decode(issued["envelope"], validate=True)
    assert hashlib.sha256(proof).hexdigest() == issued["sha256"]
    chain = [_certificate(pilot, issued)]
    policy = PlanPolicy(
        pilot.proof.root,
        pilot.proof.revocations,
        pilot.decision.anchor,
        {"AGENTIC": pilot.name},
        claim["profile_lock_sha256"],
        claim["standard_pack_sha256s"],
        _VERSION,
        jcs_sha256(request["findings"]),
    )
    bound = {**change, _PIN: issued["sha256"]}
    assert not validate_instance("plan_changeset.v1", bound)
    assert verify_plan_attestation(bound, proof, policy=policy, chain=chain) == issued["sha256"]
    assert bound["approvals"] == [] and change[_PIN] is None
    stale = {_ITEM: change["patches"][0]["value"]["definition_sha256"]}
    previous = replace(policy, rigor_version="1.0.0")
    with pytest.raises(ValueError, match="ADMISSION_ATTESTATION_REFUSED"):
        verify_plan_attestation(bound, proof, policy=previous, chain=chain)
    different = replace(policy, findings_sha256=jcs_sha256([]))
    with pytest.raises(ValueError, match="ADMISSION_ATTESTATION_REFUSED"):
        verify_plan_attestation(bound, proof, policy=different, chain=chain)
    with pytest.raises(ValueError, match="ADMISSION_ATTESTATION_REFUSED"):
        verify_plan_attestation(
            dict(bound, base_definitions=stale), proof, policy=policy, chain=chain
        )


def test_the_published_example_is_admitted(tmp_path: Path) -> None:
    """The positive example of the schema passes the evaluation without a change to its patches."""
    example: Record = json.loads(
        (Path(__file__).parent / "fixtures/positive/plan_changeset.v1.json").read_bytes()
    )
    change: Record = {**example, "approvals": [], "pending_requests": [], _PIN: None}
    request = _request(Pilot(tmp_path), tmp_path)
    claim = dict(request["claim"], profile_lock_sha256=example["effective_profile_lock_sha256"])
    request.update(change=change, claim=claim, prior=example["base_definitions"])
    assert "envelope" in _emit(request)
    (patch,) = change["patches"]
    added = dict(request, change=dict(change, patches=[dict(patch, op="add")]))
    assert _emit(added) == {"refused": "changeset.patches[0] must replace one whole item"}


def test_rigor_requires_evaluation_and_owner(tmp_path: Path) -> None:
    """Refuse each incomplete review without returning an envelope or a key bundle."""
    request = _request(Pilot(tmp_path), tmp_path)
    change, claim = request["change"], request["claim"]
    stale = {_ITEM: change["patches"][0]["value"]["definition_sha256"]}
    blocked = [dict(request["findings"][0], blocking=True)]
    cases: tuple[tuple[Record, str], ...] = (
        (dict(request, prior=stale), "another definition of: AGENTIC-42"),
        (dict(request, prior={}), "another definition of: AGENTIC-42"),
        (dict(request, findings=[]), "digest of the findings"),
        (
            dict(
                request,
                findings=blocked,
                claim=dict(claim, findings_jcs_sha256=jcs_sha256(blocked)),
            ),
            "is blocking",
        ),
        (dict(request, change=dict(change, namespaces=["FOUNDRY"])), "owner of: AGENTIC-42"),
    )
    for revised, reason in cases:
        refusal = _emit(revised)
        assert set(refusal) == {"refused"} and reason in refusal["refused"], reason


def test_rigor_emitter_requires_isolation() -> None:
    """Refuse input before loading RIGOR in an environment without isolation."""
    process = subprocess.run(
        [sys.executable, "-B", str(Path(__file__).with_name("rigor_emitter.py"))],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert process.returncode == 1 and not process.stdout
    assert b"Run the RIGOR emitter with -I and assertions enabled." in process.stderr
