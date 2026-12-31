# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline comparison and checkpoint tests
"""Exercise complete decisions, conditional truth and private recovery together."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest

from ordinantia.condition_dsl import ConditionExpression
from tests.test_wait_leases import journal
from tests.wait_samples import AUTHOR, END, NOW, START, Sample, Study, pin, wire
from wait_report.archive import Report
from wait_report.comparison import Reader
from wait_report.contracts import LIMIT, NAMED_ROLES, Plan


def proposed(tmp_path: Path, kind: str = "GATE") -> Study:
    """Capture a positive, explicitly synthetic case."""
    trial = Study(tmp_path)
    trial.add(kind)
    trial.observe({"value": True})
    if kind in NAMED_ROLES:
        trial.decide("approve", role=NAMED_ROLES[kind])
    return trial


@pytest.mark.parametrize("kind", ["REL", "GATE", "TIME", "CAP", "OWNER", "PEER"])
def test_unimplemented_sources(tmp_path: Path, kind: str) -> None:
    """Keep simulated success, failure, expiry and unavailability out of the real path."""
    trial = proposed(tmp_path, kind)
    assert "manual_source" in trial.expect("unknown")["reasons"]
    assert trial.expect("would_recheck", simulate=True)["truth"] == "true"
    row = trial.cut["observations"][0]
    row["proof"] = {"value": False}
    assert trial.expect("blocked", simulate=True)["truth"] == "false"
    row.update(proof={"value": True}, until=NOW)
    assert "outside_observation" in trial.expect("unknown", simulate=True)["reasons"]
    row.update(until=None, observed=START)
    assert "outside_observation" in trial.expect("unknown", simulate=True)["reasons"]
    row["from"] = NOW
    trial.expect("would_recheck", simulate=True)
    trial.cut["observations"].clear()
    assert "missing_source" in trial.expect("unknown", simulate=True)["reasons"]


@pytest.mark.parametrize(
    ("state", "value", "truth", "status"),
    [
        ("known", None, "false", "blocked"),
        ("known", 1, "false", "blocked"),
        ("known", ["data", True], "false", "blocked"),
        ("absent", None, "false", "blocked"),
        ("unknown", None, "unknown", "unknown"),
    ],
)
def test_types(tmp_path: Path, state: str, value: object, truth: str, status: str) -> None:
    """Keep missing knowledge distinct from declared absence or a supplied value."""
    trial = Study(tmp_path)
    trial.add("GATE")
    trial.observe({"value": value} if state == "known" else None, state=state)
    assert trial.expect(status, simulate=True)["truth"] == truth


def negate(wait: Sample) -> None:
    """Recompute the actual expression tree digest after adding a negation."""
    build = ConditionExpression.build
    item, scope, leaf = ConditionExpression.from_dict(wait["condition"]).children
    wait["condition"] = build(
        "all", children=(item, scope, build("not", children=(leaf,)))
    ).to_dict()


def test_negation(tmp_path: Path) -> None:
    """Even true negated expressions cannot replace a positive grant."""
    trial = Study(tmp_path)
    negate(trial.add("TIME"))
    row = trial.observe(None, state="unknown")
    assert trial.expect("unknown", simulate=True)["truth"] == "unknown"
    row["state"] = "absent"
    assert trial.expect("unknown", simulate=True)["truth"] == "true"
    row.update(state="known", proof={"value": False})
    assert trial.expect("blocked", simulate=True)["truth"] == "true"
    negate(trial.add("OWNER", name="owner"))
    with pytest.raises(ValueError, match="affirmative"):
        trial.compare(simulate=True)


@pytest.mark.parametrize(
    ("alter", "decision"),
    [
        ({"issuer": AUTHOR}, "unconfirmed"),
        ({"role": "delegated"}, "unconfirmed"),
        ({"outcome": "refuse"}, "refuse"),
        ({"outcome": "revoke"}, "revoke"),
        ({"until": NOW}, "expired"),
        ({"observed": END}, "conflict"),
        ({"supersedes": "a" * 64}, "conflict"),
    ],
)
def test_pending_owner(tmp_path: Path, alter: Sample, decision: str) -> None:
    """A grant on a different mandate never authorises this choice."""
    trial = proposed(tmp_path, "OWNER")
    trial.cut["decisions"][0].update(alter)
    assert trial.expect("held", simulate=True)["decision"] == decision
    trial.cut["decisions"].clear()
    assert trial.expect("held", simulate=True)["decision"] == "pending"


@pytest.mark.parametrize(
    "change",
    [
        {"position": 1},
        {"issuer": AUTHOR},
        {"receipt": "1" * 64},
        {"supersedes": None},
    ],
)
def test_competing_decisions(tmp_path: Path, change: Sample) -> None:
    """A repeated receipt, broken order or different issuer calls for a decision."""
    trial = proposed(tmp_path, "PEER")
    trial.decide("revoke", position=2, supersedes="1" * 64, receipt="2" * 64).update(change)
    assert trial.expect("held", simulate=True)["decision"] == "conflict"


def test_retire(tmp_path: Path) -> None:
    """Keep withdrawn external requirements separate from active and unresolved ones."""
    trial = proposed(tmp_path, "CAP")
    trial.decide("retire", role="author", issuer=AUTHOR)
    assert trial.expect("retired")["decision"] == "retired"
    trial.add("TIME", name="new")
    report = trial.compare().read()
    assert report["disposition"] == "unknown" and report["unresolved"] == ["new"]
    trial.observe({"value": True}, "new")
    trial.expect("would_recheck", simulate=True)


def test_obstacles(tmp_path: Path) -> None:
    """Report all unresolved waits and keep policy independent from the condition."""
    trial = Study(tmp_path)
    trial.add("GATE", name="checks")
    trial.add("TREE", name="journal", target={"requester": AUTHOR})
    trial.add("CAP", name="space")
    trial.observe({"value": False}, "checks")
    trial.observe(journal(through=START), "journal")
    trial.observe({"value": True}, "space")
    data = trial.compare(simulate=True).read()
    assert data["checkpoint"] is None
    assert data["unresolved"] == ["checks", "journal"]
    assert data["disposition"] == "blocked"
    trial.add("PEER", name="choice")
    assert trial.compare(simulate=True).read()["disposition"] == "held"
    trial.decide("approve", "choice")
    trial.cut.update(policy="held")
    assert trial.compare(simulate=True).read()["disposition"] == "held"


def test_observation_continuity_and_index(tmp_path: Path) -> None:
    """Recheck the clock and decision while reusing only stable evaluation inputs."""
    trial = proposed(tmp_path, "PEER")
    reader = Reader()
    initial = trial.compare(reader=reader, simulate=True)
    assert reader.evaluations == 1
    trial.decide("revoke", receipt="2" * 64, supersedes="1" * 64, position=2)
    trial.cut["decisions"].reverse()
    later = trial.compare(reader=reader, indexed=True, previous=initial, simulate=True)
    assert later.read()["disposition"] == "held"
    assert later == trial.compare(simulate=True)
    assert reader.evaluations == 1
    row = trial.cut["observations"][0]
    row.update(position=2, supersedes=pin(wire(row)), proof={"value": 1})
    number = trial.compare(reader=reader, indexed=True, previous=later, simulate=True)
    assert number == trial.compare(simulate=True)
    assert reader.evaluations == 2
    row.update(position=1, supersedes=None)
    assert "revision_gap" in trial.expect("held", previous=number, simulate=True)["reasons"]
    assert trial.compare(previous=number, simulate=True).read()["checkpoint"] is None
    with pytest.raises(ValueError, match="baseline"):
        trial.compare(previous=initial)


def test_two_reads_and_clock_revision(tmp_path: Path) -> None:
    """A new decision or a different fact during collection prevents advancement."""
    trial = proposed(tmp_path, "PEER")
    first = trial.capture()
    trial.cut["decisions"].clear()
    pending = trial.capture()
    captures = iter([first, pending])
    data = trial.compare(capture=captures.__next__, simulate=True).read()
    assert data["checkpoint"] is None and data["disposition"] == "held"
    trial.cut["policy"] = "blocked"
    captures = iter([pending, trial.capture()])
    assert trial.compare(capture=captures.__next__).read()["disposition"] == "held"
    trial.cut["at"] = END
    captures = iter([pending, trial.capture()])
    with pytest.raises(ValueError, match="clock conflict"):
        trial.compare(capture=captures.__next__)


def test_type_change_during_read(tmp_path: Path) -> None:
    """Do not equate Boolean true and integer one when comparing two cuts."""
    trial = proposed(tmp_path)
    first = trial.capture()
    trial.cut["observations"][0]["proof"] = {"value": 1}
    captures = iter([first, trial.capture()])
    report = trial.compare(capture=captures.__next__, simulate=True)
    data = report.read()
    assert data["disposition"] == "unknown"
    assert data["checkpoint"] is None and b"changed_during_read" in report.payload
    with pytest.raises(ValueError, match="no valid checkpoint"):
        report.save(tmp_path)


def test_revision_and_deadline(tmp_path: Path) -> None:
    """Reject a clock rollback and recheck validity at the boundary on a quiet journal."""
    trial = proposed(tmp_path)
    before = trial.compare(simulate=True)
    trial.cut.update(at=START, clock=2)
    with pytest.raises(ValueError, match="rollback"):
        trial.compare(previous=before, simulate=True)
    trial.cut.update(at=END, clock=1)
    with pytest.raises(ValueError, match="rollback"):
        trial.compare(previous=before, simulate=True)
    trial.cut.update(clock=2)
    result = trial.expect("unknown", previous=before, simulate=True)
    assert "outside_wait" in result["reasons"] and result["next_at"] is None
    trial.cut.update(at=NOW, clock=2)
    row = trial.cut["observations"][0]
    row["observed"] = END
    result = trial.expect("unknown", simulate=True)
    assert "outside_observation" in result["reasons"]
    row["observed"] = NOW
    trial.cut["policy"] = "unknown"
    assert "policy_unknown" in trial.expect("unknown", simulate=True)["reasons"]
    trial.cut["policy"] = "blocked"
    trial.expect("blocked", simulate=True)


def test_private_commit_restart_and_collision(tmp_path: Path) -> None:
    """Recover either side of publication, including concurrent identical results."""
    trial = proposed(tmp_path)
    baseline = trial.compare(simulate=True)
    cut = str(baseline.read()["cut"])
    vault = tmp_path / "reports"
    vault.mkdir(mode=0o700)
    unfinished = vault / ".writing"
    unfinished.write_bytes(baseline.payload[:12])
    with pytest.raises(FileNotFoundError):
        Report.load(vault, cut, baseline.pin)
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert set(pool.map(baseline.save, [vault] * 12)) == {baseline.pin}
    assert {p.name for p in vault.iterdir()} == {cut, unfinished.name}
    assert os.stat(vault / cut).st_mode & 0o777 == 0o400
    readback = Report.load(vault, cut, baseline.pin)
    assert trial.compare(previous=readback, simulate=True) == baseline
    with pytest.raises(ValueError, match="receipt"):
        Report.load(vault, cut, "0" * 64)
    conflict = Report(wire({**baseline.read(), "results": []}))
    with pytest.raises(ValueError, match="conflicting result"):
        conflict.save(vault)
    assert Report.load(vault, cut, baseline.pin).payload == baseline.payload
    vault.chmod(0o755)
    with pytest.raises(ValueError, match="private"):
        baseline.save(vault)


def test_contract_pins(tmp_path: Path) -> None:
    """Never trust a digest sourced from inside the document or a repeated field."""
    trial = proposed(tmp_path)
    raw = wire(trial.plan)
    with pytest.raises(ValueError, match="pin or size"):
        Plan.read(raw, "0" * 64)
    repeated = b'{"version":"older",' + raw[1:]
    for invalid in (repeated, b"{}", b"\xff", raw + b" " * LIMIT):
        with pytest.raises(ValueError):
            Plan.read(invalid, pin(invalid))
    capture = trial.capture()
    with pytest.raises(ValueError, match="pin or size"):
        trial.compare(capture=lambda: replace(capture, pin="1" * 64))
    trial.cut["observations"][0].update(source="other")
    with pytest.raises(ValueError, match="binding"):
        trial.compare()
    trial.cut["observations"][0].update(source="src-test")
    trial.cut["observations"] *= 2
    with pytest.raises(ValueError, match="conflicting observations"):
        trial.compare()
    trial.cut["observations"].clear()
    trial.add("GATE", name="other")
    with pytest.raises(ValueError, match="ambiguous"):
        trial.compare()


@pytest.mark.parametrize(
    "invalid",
    [
        {"authority": AUTHOR, "role": "independent"},
        {"role": "delegated"},
        {"revision": True},
        {"id": "../../path"},
        {"until": START},
        {"source": None},
        {"kind": "COMMAND"},
        {"target": {"unexpected": True}},
        {"other": False},
        {"scope": "f" * 64},
        {"subject": None},
    ],
)
def test_closed_bindings(tmp_path: Path, invalid: Sample) -> None:
    """Refuse a bad sibling before evaluating an already known condition."""
    trial = proposed(tmp_path)
    trial.add("REL", name="other").update(invalid)
    with pytest.raises(ValueError):
        trial.compare(simulate=True)


def test_changed_definition_or_link(tmp_path: Path) -> None:
    """A valid record on a previous revision cannot satisfy a revised request."""
    trial = proposed(tmp_path)
    wait = cast(Sample, trial.plan["waits"][0])
    wait["revision"] += 1
    with pytest.raises(ValueError, match="different wait"):
        trial.compare()
    trial.plan["definition"] = "a" * 64
    with pytest.raises(ValueError, match="definition"):
        trial.compare()


@pytest.mark.parametrize("mode", ["simulate", "indexed"])
def test_modes_require_explicit_booleans(tmp_path: Path, mode: str) -> None:
    """A text value from an environment variable must never enable a trial."""
    trial = proposed(tmp_path)
    modes: Sample = {mode: "false"}
    with pytest.raises(ValueError, match="boolean"):
        trial.compare(**modes)


def test_unstable_capture_order(tmp_path: Path) -> None:
    """Distinct capture receipts cannot establish one positive answer."""
    trial = proposed(tmp_path)
    trial.add("REL", name="release")
    trial.observe({"value": True}, "release")
    first = trial.capture()
    trial.cut["observations"].reverse()
    both = iter([first, trial.capture()])
    report = trial.compare(capture=both.__next__, simulate=True)
    data = report.read()
    assert data["checkpoint"] is None and data["disposition"] == "unknown"
    assert data["unresolved"] == ["release", "test"]
    assert b"capture_changed" in report.payload
    trial.expect("would_recheck", simulate=True)


def test_decision_history_cannot_lose_a_revocation(tmp_path: Path) -> None:
    """An incomplete chain or an earlier observation cannot restore permission."""
    trial = proposed(tmp_path, "PEER")
    trial.decide("revoke", position=2, supersedes="1" * 64, receipt="2" * 64)
    refusal = trial.compare(simulate=True)
    assert refusal.read()["disposition"] == "held"
    lost = trial.cut["decisions"].pop()
    report = trial.compare(simulate=True, previous=refusal)
    assert report.read()["checkpoint"] is None and b"decision_gap" in report.payload
    trial.cut["decisions"].append(lost)
    trial.decide("approve", position=3, supersedes="2" * 64, receipt="3" * 64, observed=START)
    restored = trial.expect("held", previous=refusal, simulate=True)
    assert restored["decision"] == "conflict"


def test_peer_availability_cannot_select_a_peer(tmp_path: Path) -> None:
    """Keep a factual question about a peer distinct from a delegated decision."""
    trial = Study(tmp_path)
    available = trial.add("PEER", name="available", role="fact", subject="presence")
    choice = trial.add("PEER", name="choice", subject="assignment")
    trial.observe({"value": True}, "available")
    trial.observe({"value": True}, "choice")
    assert trial.expect("held")["disposition"] == "unknown"
    result = trial.expect("held", simulate=True)
    assert result["disposition"] == "would_recheck" and result["decision"] == "unneeded"
    trial.decide("approve", "choice")
    trial.expect("would_recheck", simulate=True)
    trial.cut["decisions"].clear()
    available["condition"] = choice["condition"]
    with pytest.raises(ValueError, match="unbound reference"):
        trial.compare(simulate=True)


def test_warm_reader_still_requires_every_pin(tmp_path: Path) -> None:
    """A plan index cannot bless edited bytes or skip the second observation."""
    trial = proposed(tmp_path)
    reader = Reader()
    first = trial.compare(reader=reader, indexed=True, simulate=True)
    assert first.read()["disposition"] == "would_recheck"
    raw = wire(trial.plan)
    for supplied in (raw + b" ", cast(bytes, cast(object, bytearray(raw)))):
        with pytest.raises(ValueError, match="pin or size"):
            reader.compare(
                supplied,
                plan_sha256=pin(raw),
                publication=trial.publication,
                capture=trial.capture,
                simulate=True,
                indexed=True,
            )
    saved = trial.capture()
    changed = replace(saved, raw=saved.raw + b" ")
    with pytest.raises(ValueError, match="pin or size"):
        trial.compare(
            reader=reader, indexed=True, simulate=True, capture=iter([saved, changed]).__next__
        )
    trial.cut["observations"].clear()
    trial.plan["waits"][0]["revision"] += 1
    new = trial.compare(reader=reader, indexed=True, simulate=True)
    assert new.read()["disposition"] == "unknown"
    assert new == trial.compare(simulate=True)
