# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — work and phase comparisons
"""Use actual namespace publication, item policy inputs and local Git history."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from ordinantia import receipts
from ordinantia.crypto import parse_dsse_keyid
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from tests.test_work_graph import definition, git
from tests.wait_samples import REVIEWER, Sample, Study, pin


def build(
    path: Path,
    *,
    kind: str = "depends_on",
    minimum: str = "done",
    phase: str = "build",
    extra: bool = False,
    parent: bool = False,
) -> tuple[Study, Sample, Sample]:
    """Exercise forward, reverse, implicit and competing minima."""
    reverse = kind == "blocks"
    first = {"kind": kind, "target": "ABC-2" if reverse else "ABC-1", "min_disposition": minimum}
    edges = [] if reverse else [first]
    if extra:
        edges.append({"kind": "depends_on", "target": "ABC-1"})
    study = Study(
        path,
        {
            "ABC-1": definition(
                "ABC-1", edges=[first] if reverse else [], parent="ABC-2" if parent else None
            ),
            "ABC-2": definition("ABC-2", edges=edges),
        },
        phase,
    )
    target, proof = study.repository()
    return study, target, proof


def landing_record(
    trial: Study,
    target: Sample,
    *,
    subject: str = "ABC-1",
    candidate: str = "a" * 64,
    landed: str = "2026-10-04T00:00:05Z",
    published: bool = False,
) -> Sample:
    """Seal the same statement form and signature annotations as the receipt service."""
    source = Path(__file__).parent / "fixtures/positive/completion_receipt.v1.json"
    record: Sample = json.loads(source.read_bytes())
    statement = record["statement"]
    statement["subject"] = [{"name": subject, "digest": {"sha256": candidate}}]
    statement["predicate"]["landing"]["landed_at_utc"] = landed
    predicate = statement["predicate"]
    predicate["item_id"] = "ABC-1"
    if not published:
        predicate["publications"] = []
    predicate["work"][0].update(
        repository=target["repository"], commit=target["commit"], tree=target["tree"]
    )
    payload = canonicalise_jcs(statement).encode()
    envelope: Sample = trial.service.sign(receipts.DOMAIN, payload)
    for row in envelope["signatures"]:
        row["algorithm"] = parse_dsse_keyid(row["keyid"]).alg
    record["dsse_envelope"] = envelope
    receipts.verify_receipt(record, trial.service.bundle)
    return record


def test_history(tmp_path: Path) -> None:
    """Observe one exact ancestor even with a different current tree."""
    trial, target, proof = build(tmp_path)
    trial.add("WORK", subject="ABC-1", target=target)
    trial.observe(proof)
    assert trial.expect("would_recheck")["truth"] == "true"
    proof.update(leased=True, cleanup=True)
    assert {"leased", "cleanup"} <= set(trial.expect("blocked")["reasons"])
    proof.update(leased=False, cleanup=False, epoch=5)
    assert "producer_changed" in trial.expect("unknown")["reasons"]
    proof.update(epoch=4, main=target["commit"])
    assert "ancestry" in trial.expect("unknown")["reasons"]
    root = trial.roots["src-test"]
    proof.update(main=git(root, "rev-parse", "HEAD"))
    git(root, "checkout", "--detach", "-q", "HEAD")
    assert "branch" in trial.expect("unknown")["reasons"]
    proof.update(leased=True)
    assert "branch" in trial.expect("blocked")["reasons"]


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("tree", "d" * 40, "tree"),
        ("signer", "e" * 64, "signature"),
    ],
)
def test_exact_work(tmp_path: Path, field: str, value: str, reason: str) -> None:
    """Reject substituted trees and unsigned ancestors even with a supplied record."""
    trial, target, proof = build(tmp_path)
    target[field] = value
    proof["verification"] = "c" * 64
    trial.signatures[(target["commit"], "e" * 64)] = "c" * 64
    trial.add("WORK", subject="ABC-1", target=target)
    trial.observe(proof)
    assert reason in trial.expect("unknown")["reasons"]


@pytest.mark.parametrize(
    ("kind", "minimum", "phase", "extra", "parent", "answer"),
    [
        ("needs_artifact", "verified_interface", "build", False, False, "would_recheck"),
        ("needs_artifact", "verified_interface", "land", False, False, "blocked"),
        ("needs_artifact", "verified_interface", "build", False, True, "blocked"),
        ("needs_artifact", "verified_interface", "build", True, False, "blocked"),
        ("depends_on", "verified_interface", "build", False, False, "blocked"),
        ("blocks", "landed", "build", False, False, "would_recheck"),
        ("depends_on", "landed", "land", False, False, "would_recheck"),
    ],
)
def test_phase(
    tmp_path: Path, kind: str, minimum: str, phase: str, extra: bool, parent: bool, answer: str
) -> None:
    """Bind an early input to the approved record, grant, edge and consumer phase."""
    trial, target, proof = build(
        tmp_path, kind=kind, minimum=minimum, phase=phase, extra=extra, parent=parent
    )
    target["early_candidate"] = "a" * 64 if minimum == "landed" else "b" * 64
    trial.add("WORK", subject="ABC-1", target=target)
    proof["disposition"] = "landed" if minimum == "landed" else "verified"
    trial.observe(proof)
    trial.expect("unknown" if answer == "would_recheck" else answer)
    if minimum == "landed":
        record = landing_record(trial, target)
    else:
        record = dict(
            definition_sha256=target["definition"],
            candidate_bundle_sha256="b" * 64,
            disposition=minimum,
            qualification=None,
            transcripts=[
                dict(
                    provider="sample",
                    model_id="offline",
                    session_id="trial",
                    transcript_sha256="c" * 64,
                )
            ],
        )
    proof["early"] = {"approved_sha256": jcs_sha256(record), "grant_epoch": 3, "record": record}
    trial.expect(answer)
    if answer == "would_recheck":
        proof["early"]["grant_epoch"] = 2
        assert "receipt_binding" in trial.expect("unknown")["reasons"]
        proof["early"]["grant_epoch"] = 3
        if minimum == "landed":
            record["statement"]["predicate"]["item_id"] = "ABC-2"
            proof["early"]["approved_sha256"] = jcs_sha256(record)
            assert "unverified_record" in trial.expect("unknown")["reasons"]
            record = landing_record(trial, {**target, "commit": "f" * 40})
        else:
            record["candidate_bundle_sha256"] = "e" * 64
            proof["early"]["approved_sha256"] = jcs_sha256(record)
            assert "receipt_binding" in trial.expect("unknown")["reasons"]
            record["candidate_bundle_sha256"] = "b" * 64
            record["definition_sha256"] = "b" * 64
        proof["early"].update(record=record, approved_sha256=jcs_sha256(record))
        assert "receipt_binding" in trial.expect("unknown")["reasons"]


def test_declared_scope(tmp_path: Path) -> None:
    """Keep a missing predecessor visible and never add a link from the manifest."""
    trial, target, _ = build(tmp_path)
    trial.add("GATE")
    trial.observe({"value": True})
    data = trial.compare(simulate=True).read()
    assert data["missing"] == ["ABC-1"] and data["disposition"] == "unknown"
    trial.add("WORK", name="work", subject="ABC-2", target=target)
    with pytest.raises(ValueError, match="undeclared"):
        trial.compare()


def test_registry_and_heads(tmp_path: Path) -> None:
    """A removed repository or moved namespace cannot inherit an earlier result."""
    trial, target, proof = build(tmp_path)
    wait = trial.add("WORK", subject="ABC-1", target=target)
    trial.observe(proof)
    trial.publication = replace(trial.publication, repositories=frozenset())
    assert "unregistered" in trial.expect("unknown")["reasons"]
    assert trial.compare().read()["unregistered"] == {
        "ABC-1": ["ordinantia"],
        "ABC-2": ["ordinantia"],
    }
    trial.plan["heads"]["ABC"] = "a" * 40
    with pytest.raises(ValueError, match="graph pin"):
        trial.compare()
    trial.plan["heads"]["ABC"] = trial.publication.snapshot.namespaces["ABC"].commit
    target["definition"] = "b" * 64
    with pytest.raises(ValueError, match="predecessor"):
        trial.compare()
    target["definition"] = proof["definition"]
    git(tmp_path / "items.git", "update-ref", "-d", "HEAD")
    with pytest.raises((KeyError, PermissionError)):
        trial.compare()
    assert wait["authority"] is None


def test_no_retired_predecessor(tmp_path: Path) -> None:
    """Even the requesting author cannot waive a graph dependency."""
    trial, target, proof = build(tmp_path)
    trial.add("WORK", subject="ABC-1", target=target)
    trial.observe(proof)
    trial.decide("retire", role="author", issuer=REVIEWER)
    assert trial.expect("held")["decision"] == "unconfirmed"


# Fresh test identity, no retained private material. This is a signed empty tree.
_TRIAL_COMMIT = b"""\
tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904
author Trial <trial@example.invalid> 1798675200 +0000
committer Trial <trial@example.invalid> 1798675200 +0000
gpgsig -----BEGIN SSH SIGNATURE-----
 U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgeEtZSLSUBx7tBjTq5714BvzkS+
 m9okEFW45E5a8wBXAAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
 AAAAQAPsHn46nAXOMi/Nvzyt0QKjcqUydsWMBo/lcMbgMEyyVoaogcR2gURe6zKXmEdczQ
 PdoZy4i7V2+kyQSQiEVAg=
 -----END SSH SIGNATURE-----

Trial
"""


def test_verified_signed_work(tmp_path: Path) -> None:
    """Confirm the host's Git verification of the required public identity."""
    trial, target, proof = build(tmp_path)
    repo = trial.roots["src-test"]
    signing_list = tmp_path / "allowed_signers"
    signing_list.write_text(
        "trial ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHhLWUi0lAce7QY06ue9eAb85EvpvaJBBVuOROWvMAVw\n",
        encoding="ascii",
    )
    commit = git(repo, "hash-object", "-w", "-t", "commit", "--stdin", data=_TRIAL_COMMIT)
    tree = git(repo, "mktree")
    git(repo, "update-ref", "HEAD", commit)
    assert commit == "09985f3c888741361c5ab15d05486c387cfd7303"
    signer = pin(signing_list.read_bytes())
    target.update(signer=signer, commit=commit, tree=tree)
    proof.update(main=commit, main_tree=tree)
    trial.add("WORK", subject="ABC-1", target=target)
    trial.observe(proof)
    trial.expect("unknown")
    check = git(
        repo,
        "-c",
        "gpg.format=ssh",
        "-c",
        f"gpg.ssh.allowedSignersFile={signing_list}",
        "verify-commit",
        "--raw",
        commit,
    )
    receipt = pin((signer + commit + check).encode())
    proof.update(verification=receipt)
    trial.signatures[commit, signer] = receipt
    trial.expect("would_recheck")
    trial.signatures.clear()
    trial.expect("unknown")


def test_non_condition_gate_and_unrelated_edge(tmp_path: Path) -> None:
    """Use only the active predecessor edge from the published plan."""
    trial = Study(
        tmp_path,
        {
            "ABC-1": definition(
                "ABC-1",
                acceptance=[
                    {"gate_id": "sample", "kind": "command", "spec": {"criterion": "tested"}}
                ],
            ),
            "ABC-2": definition(
                "ABC-2",
                edges=[
                    {"kind": "depends_on", "target": "ABC-1"},
                    {"kind": "constrains_only", "target": "ABC-3"},
                ],
            ),
            "ABC-3": definition("ABC-3"),
        },
    )
    target, proof = trial.repository()
    trial.add("WORK", subject="ABC-1", target=target)
    trial.observe(proof)
    trial.expect("would_recheck")
    trial.roots.clear()
    proof["leased"] = True
    assert {"no_source", "leased"} <= set(trial.expect("blocked")["reasons"])


@pytest.mark.parametrize(
    "change",
    [
        {"published": True},
        {"subject": "ABC-2"},
        {"candidate": "f" * 64},
        {"landed": "2026-10-04T00:00:11Z"},
    ],
)
def test_signed_statement_for_different_input(tmp_path: Path, change: Sample) -> None:
    """Even a valid service signature must cover the exact subject at observation."""
    trial, target, proof = build(tmp_path, minimum="landed")
    target["early_candidate"] = "a" * 64
    trial.add("WORK", subject="ABC-1", target=target)
    record = landing_record(trial, target, **change)
    proof.update(
        disposition="landed",
        early={"approved_sha256": jcs_sha256(record), "grant_epoch": 3, "record": record},
    )
    trial.observe(proof)
    assert "receipt_binding" in trial.expect("unknown")["reasons"]
