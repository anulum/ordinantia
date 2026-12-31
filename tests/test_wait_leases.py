# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — file reservation history at a fixed clock
"""Check the reported state across lease transitions and journal boundaries."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from tests.wait_samples import AUTHOR, END, NOW, REVIEWER, SCOPE, START, Sample, Study, pin, wire

MID = "2026-10-04T00:00:05Z"
LATER = "2026-10-04T00:00:15Z"


def lease(epoch: int = 1, **fields: object) -> Sample:
    """Describe a projected lease without a local path."""
    row: Sample = dict(task="existing", owner=REVIEWER, epoch=epoch, expires=END, overlaps=True)
    row.update(fields)
    return row


def change(seq: int, kind: str, claim: Sample | None = None, at: str = MID) -> Sample:
    """Make the event time independent of the time of the query."""
    return dict(seq=seq, at=at, kind=kind, lease=claim)


def journal(*events: Sample, current: tuple[Sample, ...] = (), **fields: object) -> Sample:
    """Cover the half-open range after the baseline through the requested position."""
    last = max((event["seq"] for event in events), default=10)
    data: Sample = dict(
        instance="one",
        scope=SCOPE,
        floor=1,
        base=dict(seq=10, at=START, epoch=0, claims=[]),
        upper=last,
        as_of_seq=last,
        log_end_seq=last,
        through=NOW,
        complete=True,
        events=list(events),
        current=list(current),
    )
    data.update(fields)
    return data


def request(path: Path, data: Sample) -> tuple[Study, Sample]:
    """Register the precise task, requester and overlap scope before the observation."""
    trial = Study(path)
    trial.add("TREE", target={"requester": AUTHOR}, subject="desired")
    return trial, trial.observe(data)


@pytest.mark.parametrize(
    ("claims", "complete", "status"),
    [
        ((), True, "would_recheck"),
        ((), False, "unknown"),
        ((lease(owner=AUTHOR), lease(2, task="separate", overlaps=False)), True, "would_recheck"),
        ((lease(overlaps=None),), True, "unknown"),
        ((lease(task="desired", overlaps=False),), True, "blocked"),
        ((lease(overlaps=None), lease(2, task="second", expires=LATER)), False, "blocked"),
    ],
)
def test_snapshot_coverage(
    tmp_path: Path, claims: tuple[Sample, ...], complete: bool, status: str
) -> None:
    """Prove freedom only for complete coverage and preserve an established obstacle."""
    base = dict(seq=10, at=START, epoch=2, claims=list(claims))
    trial, _ = request(tmp_path, journal(base=base, current=claims, complete=complete))
    result = trial.expect(status)
    if status == "unknown":
        assert "scope_incomplete" in result["reasons"]
    if claims and not complete:
        assert result["next_at"] == LATER


def test_burst_release_and_reassignment(tmp_path: Path) -> None:
    """A release does not reserve the scope, even after a long denial series."""
    old = lease()
    competitor = lease(2, task="other", owner="OTHER/build")
    first = change(11, "claim", old)
    burst = [change(seq, "denial") for seq in range(12, 1325)]
    removed = change(1325, "release", old)
    data = journal(removed, first, *reversed(burst), deepcopy(first))
    trial, row = request(tmp_path, data)
    trial.expect("would_recheck")
    before = trial.compare()
    receipt = pin(wire(row))
    row.update(position=2, supersedes=receipt)
    data.update(upper=1326, as_of_seq=1326, log_end_seq=1330, current=[competitor])
    data["events"].append(change(1326, "claim", competitor, NOW))
    result = trial.expect("blocked", previous=before)
    assert "occupied" in result["reasons"] and result["truth"] == "false"
    assert before.read()["disposition"] == "would_recheck"


def test_replacement_and_late_expiration(tmp_path: Path) -> None:
    """Expiry of the previous owner's epoch cannot release the new holder."""
    first, renewed = lease(expires=MID), lease(2, overlaps=False)
    next_owner = lease(3, owner="NEW/holder")
    trial, _ = request(
        tmp_path,
        journal(
            change(11, "claim", first, START),
            change(12, "renew", renewed, "2026-10-04T00:00:04Z"),
            change(13, "handoff", next_owner),
            change(14, "lease_lapsed", first),
            change(15, "other"),
            current=(next_owner,),
        ),
    )
    trial.expect("blocked")


def test_expiry_and_clock_only_snapshot(tmp_path: Path) -> None:
    """The same sequence can stop blocking when its current coverage includes the tick."""
    leased = lease(expires=LATER)
    data = journal(change(11, "claim", leased), current=(leased,), through=LATER)
    trial, _ = request(tmp_path, data)
    assert trial.expect("blocked")["next_at"] == LATER
    before = trial.compare()
    trial.cut.update(clock=2, at=LATER)
    assert trial.expect("would_recheck", previous=before)["next_at"] == END


def test_explicit_expiration_and_reclaim(tmp_path: Path) -> None:
    """The released task can be claimed by the requester with a fresh epoch."""
    old, fresh = lease(expires=MID), lease(2, owner=AUTHOR)
    trial, _ = request(
        tmp_path,
        journal(
            change(11, "claim", old, START),
            change(12, "lease_lapsed", old),
            change(13, "claim", fresh),
            current=(fresh,),
        ),
    )
    trial.expect("would_recheck")


@pytest.mark.parametrize(
    "data",
    [
        journal(as_of_seq=9),
        journal(upper=12, as_of_seq=12, log_end_seq=11),
        journal(through=MID),
        journal(floor=11),
        journal(change(12, "other")),
        journal(change(11, "other"), change(11, "denial")),
        journal(change(11, "quarantined")),
        journal(change(11, "renew", lease()), current=(lease(),)),
        journal(change(11, "claim", lease()), change(12, "release", lease(overlaps=False))),
        journal(change(11, "claim", lease()), change(12, "claim", lease(2, owner=AUTHOR))),
        journal(change(11, "claim", lease()), change(12, "claim", lease())),
        journal(change(11, "claim", lease()), change(12, "lease_lapsed", lease())),
        journal(change(11, "claim", lease()), current=()),
        journal(change(11, "other"), change(12, "other", at=START)),
        journal(change(11, "claim", lease(), LATER)),
        journal(base=dict(seq=10, at=START, epoch=1, claims=[lease(), lease()])),
        journal(base=dict(seq=10, at=START, epoch=0, claims=[lease()])),
    ],
)
def test_incomplete_journal_cannot_advance(tmp_path: Path, data: Sample) -> None:
    """Reject gaps, clamping, invalid state changes and conflicting snapshots."""
    trial, _ = request(tmp_path, data)
    assert "journal_gap" in trial.expect("unknown")["reasons"]
    assert trial.compare().read()["checkpoint"] is None


@pytest.mark.parametrize(
    "replacement",
    [
        journal(change(11, "other"), instance="different"),
        journal(change(11, "other"), floor=6),
        journal(change(11, "denial")),
        journal(),
    ],
)
def test_resume_requires_the_same_prefix(tmp_path: Path, replacement: Sample) -> None:
    """Rebuild explicitly after a changed instance, history, floor or shorter journal."""
    trial, row = request(tmp_path, journal(change(11, "other")))
    last = trial.compare()
    row.update(proof=replacement, position=2, supersedes=pin(wire(row)))
    assert "journal_gap" in trial.expect("unknown", previous=last)["reasons"]
    trial.expect("would_recheck")


@pytest.mark.parametrize(
    "data",
    [
        journal(complete=1),
        journal(scope="e" * 64),
        journal(change(11, "claim", lease(overlaps=1))),
        journal(change(11, "claim", lease(epoch=True))),
        journal(change(11, "denial", lease())),
    ],
)
def test_reject_untyped_or_unbound_export(tmp_path: Path, data: Sample) -> None:
    """A malformed export cannot contribute even a partial answer."""
    trial, _ = request(tmp_path, data)
    with pytest.raises(ValueError):
        trial.compare()


def test_partial_history_does_not_cover_later_ticks(tmp_path: Path) -> None:
    """A valid state at a past sequence cannot rule out a later replacement."""
    data = journal(change(11, "other"), log_end_seq=12, through=LATER)
    trial, row = request(tmp_path, data)
    row["observed"] = MID
    trial.cut.update(at=MID)
    before = trial.compare()
    assert before.read()["disposition"] == "would_recheck"
    trial.cut.update(at=NOW, clock=2)
    uncertain = trial.compare(previous=before)
    assert uncertain.read()["checkpoint"] is None
    assert "journal_gap" in trial.expect("unknown", previous=before)["reasons"]
    row.update(position=2, supersedes=pin(wire(row)), observed=NOW)
    data["events"].append(change(12, "claim", lease(), NOW))
    data.update(current=[lease()], upper=12, as_of_seq=12)
    assert trial.expect("blocked", previous=before)["truth"] == "false"
