# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — responsibility and delivery regression tests
"""Check independent verification, handover and delivery under replay."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from ordinantia.cli import main
from ordinantia.obligations import follow_up
from ordinantia.validator import validate_work_bundle

REF = "CASE-1/ob-01"
A, B = "a" * 64, "b" * 64
type Data = dict[str, Any]


def _bundle() -> Data:
    """Create one completed work item and a still accountable programme."""
    ref = {"provider": "vendor-a", "session_id": "sess-01", "model_id": "model-a"}
    receipt = {
        "segments": [{"host": "node", "transcripts": [ref]}],
        "reviews": [{"transcripts": [dict(ref, provider="vendor-b", session_id="sess-02")]}],
        "trailers_match_receipt": True,
    }
    parent: Data = {
        "id": "CASE-1",
        "kind": "container",
        "state": "ready",
        "owner_group": "CASE",
        "origin_kind": "changeset",
        "obligations": [REF],
        "children": ["JOB-2"],
        "receipt": receipt,
    }
    child: Data = {
        "id": "JOB-2",
        "kind": "decision",
        "state": "done",
        "owner_group": "JOB",
        "origin_kind": "intake",
        "class": "feature",
        "severity": "S2",
        "intake": "case:2",
        "estimate_hours": 1,
        "receipt": receipt,
        "fulfils": [REF],
    }
    case = {
        "owner": "original",
        "initial_revision": A,
        "current_revision": A,
        "due_utc": "2026-10-25T01:00:00Z",
        "events": [],
    }
    return {
        "items": [parent, child],
        "obligation_history": {REF: case},
        "as_of_utc": "2026-10-25T00:59:59Z",
    }


def _add(data: Data, kind: str, actor: str, **fields: str) -> None:
    case = data["obligation_history"][REF]
    events = case["events"]
    events.append(
        dict(
            seq=len(events) + 1, actor=actor, kind=kind, revision=case["current_revision"], **fields
        )
    )
    if kind == "revise":
        case["current_revision"] = fields["replacement"]


def _read(data: Data) -> Data:
    rows = follow_up(data)
    assert len(rows) == 1
    return rows[0]


def _run(path: Path, data: Data, *args: str, code: int = 0) -> Data:
    path.write_text(json.dumps(data))
    stream = io.StringIO()
    assert main([*args, "--bundle", str(path)], stdout=stream) == code
    return dict(json.loads(stream.getvalue()))


def _pending() -> Data:
    data = _bundle()
    _add(data, "approve", "reviewer", evidence="1" * 64)
    _add(data, "attempt", "original", operation="delivery-1")
    return data


def test_handover_requires_an_offer_for_the_current_revision(tmp_path: Path) -> None:
    """An amendment ends the offer, even if the nominee cites the new revision."""
    data = _bundle()
    _add(data, "offer", "original", successor="next")
    _add(data, "revise", "original", replacement=B)
    row = _read(data)
    _add(data, "accept", "next")
    result = _run(tmp_path / "amended", data, "follow-up", "--require-history", code=4)
    assert result["status"] == "invalid_input"
    assert row["owner"] == "original" and row["successor"] is None
    assert row["remaining_condition"] == "review"
    data["obligation_history"][REF]["events"].pop()
    _add(data, "offer", "original", successor="next")
    assert _read(data)["remaining_condition"] == "acknowledge_handover"
    _add(data, "accept", "next")
    assert _read(data)["owner"] == "next"


def test_amended_offer_preserves_unsettled_delivery_and_actor_roles() -> None:
    """Clearing a nomination cannot clear an attempt or make its nominee an approver."""
    data = _pending()
    _add(data, "offer", "original", successor="next")
    _add(data, "revise", "original", replacement=B)
    row = _read(data)
    assert row["unknown_effects"] == ["delivery-1"] and row["successor"] is None
    assert row["remaining_condition"] == "reconcile"
    _add(data, "approve", "next", evidence="2" * 64)
    with pytest.raises(ValueError):
        follow_up(data)


def test_revised_annex_handover_and_late_confirmation(tmp_path: Path) -> None:
    """A changed annex cannot erase an earlier effect or inherit its approval."""
    data = _pending()
    _add(data, "revise", "original", replacement=B)
    _add(data, "offer", "original", successor="next")
    assert _read(data)["owner"] == "original"
    assert not _read(data)["escalate"]
    _add(data, "accept", "next")
    data["as_of_utc"] = "2026-10-25T01:00:00Z"
    path = tmp_path / "bundle"
    pending = _run(path, data, "follow-up")
    assert pending["permitted_effects"] == []
    (row,) = pending["open"]
    assert row["owner"] == "next" and row["escalate"]
    assert row["approval"] is None and row["unknown_effects"] == ["delivery-1"]
    assert row["remaining_condition"] == "reconcile"
    for item in ["CASE-1", "JOB-2"]:
        assert _run(path, data, "brief", item)["snapshot"]["follow_up"] == [row]
    _add(
        data, "observe", "observer", operation="delivery-1", outcome="delivered", evidence="2" * 64
    )
    assert _read(data)["remaining_condition"] == "correct_prior_delivery"
    assert not _read(data)["unknown_effects"]
    data["items"][0]["state"] = "done"
    assert [i.rule for i in validate_work_bundle(data)] == ["VAL-18"]
    assert _run(path, data, "follow-up")["open"] == [_read(data)]


def test_verified_close_and_later_reopening(tmp_path: Path) -> None:
    """Verify current evidence, then invalidate only the affected decision."""
    data = _bundle()
    assert _read(data)["remaining_condition"] == "review"
    _add(data, "offer", "original", successor="next")
    assert _read(data)["remaining_condition"] == "acknowledge_handover"
    _add(data, "accept", "next")
    _add(data, "approve", "reviewer", evidence="1" * 64)
    assert _read(data)["remaining_condition"] == "await_evidence"
    _add(data, "attempt", "next", operation="delivery-1")
    _add(data, "observe", "observer", operation="delivery-1", outcome="absent", evidence="2" * 64)
    _add(data, "attempt", "next", operation="delivery-2")
    _add(
        data, "observe", "observer", operation="delivery-2", outcome="delivered", evidence="3" * 64
    )
    assert _read(data)["remaining_condition"] == "verify"
    _add(data, "verify", "independent", evidence="4" * 64)
    data["items"][0]["state"] = "done"
    assert not validate_work_bundle(data)
    assert _run(tmp_path / "bundle", data, "follow-up")["open"] == []
    data["items"][1]["state"] = "ready"
    assert _read(data)["remaining_condition"] == "complete_work"
    data["items"][1]["state"] = "done"
    _add(data, "revise", "next", replacement=B)
    assert _read(data)["open"] and _read(data)["verification"] is None


def test_coverage_resolves_fulfils_instead_of_treating_subids_as_items() -> None:
    """All fulfilling items must be done, including cross-namespace children."""
    data = _bundle()
    del data["obligation_history"]
    parent, child = data["items"]
    parent["state"] = "done"
    assert not validate_work_bundle(data)
    data["items"].append(dict(child, id="JOB-3", state="ready"))
    assert [v.rule for v in validate_work_bundle(data)] == ["VAL-18"]
    child["fulfils"] = ["CASE-1/ob-99"]
    assert [v.rule for v in validate_work_bundle(data)] == ["VAL-18"]


def test_duplicate_delivery_reports_collapse_and_gaps_fail(tmp_path: Path) -> None:
    """A repeated observation is idempotent, a changed sequence is inadmissible."""
    data = _pending()
    events = data["obligation_history"][REF]["events"]
    before = _read(data)
    events.extend([events[-1]] * 100)
    assert _read(data) == before
    events.append(dict(events[-1], operation="changed"))
    assert _run(tmp_path / "bad", data, "follow-up", code=4)["status"] == "invalid_input"
    events[:] = [events[1]]
    with pytest.raises(ValueError):
        follow_up(data)


@pytest.mark.parametrize(
    ("kind", "actor", "fields"),
    [
        ("attempt", "original", {"operation": "another"}),
        ("observe", "original", {"operation": "delivery-1", "outcome": "absent", "evidence": A}),
        ("accept", "uninvited", {}),
        ("revise", "original", {"replacement": A}),
        ("verify", "independent", {"evidence": B}),
        ("other", "original", {}),
    ],
)
def test_illegal_transitions(kind: str, actor: str, fields: dict[str, str]) -> None:
    """Reject duplicate attempts, uninvited owners and unsupported closure."""
    data = _pending()
    _add(data, kind, actor, **fields)
    with pytest.raises(ValueError):
        follow_up(data)


def test_ambiguous_owner_and_circular_fulfilment_are_rejected(tmp_path: Path) -> None:
    """Neither a copied responsibility nor a circular pair counts as independent work."""
    data = _bundle()
    parent, child = data["items"]
    child["obligations"] = [REF]
    with pytest.raises(ValueError):
        follow_up(data)
    del data["obligation_history"]
    child["obligations"] = ["JOB-2/ob-01"]
    parent["fulfils"] = child["obligations"]
    with pytest.raises(ValueError):
        follow_up(data)
    path = tmp_path / "ambiguous"
    path.write_text('{"items":[],"items":[]}')
    stream = io.StringIO()
    assert main(["validate", "--bundle", str(path), "--json"], stdout=stream) == 2
    assert json.loads(stream.getvalue())["issues"][0]["rule"] == "VAL-00"


def test_no_silent_history_loss_or_role_transfer_to_approver() -> None:
    """Incomplete histories and conflicted transfers need explicit reconciliation."""
    data = _pending()
    _add(data, "offer", "original", successor="reviewer")
    with pytest.raises(ValueError):
        follow_up(data)
    data["obligation_history"].clear()
    with pytest.raises(ValueError):
        follow_up(data)


def test_returning_agent_cannot_change_roles_or_reuse_an_operation() -> None:
    """Return custody after a pause and reject reuse of a reconciled operation ID."""
    data = _pending()
    _add(data, "offer", "original", successor="next")
    _add(data, "accept", "next")
    _add(data, "observe", "observer", operation="delivery-1", outcome="absent", evidence="2" * 64)
    _add(data, "revise", "next", replacement=B)
    _add(data, "approve", "reviewer", evidence="3" * 64)
    _add(data, "offer", "next", successor="original")
    _add(data, "accept", "original")
    assert _read(data)["owner"] == "original"
    _add(data, "attempt", "original", operation="delivery-1")
    with pytest.raises(ValueError):
        follow_up(data)


def test_incremental_delivery_and_stale_history(tmp_path: Path) -> None:
    """Rebuild a queue after a handover and reject dropped or altered observations."""
    from ordinantia.jcs import jcs_sha256
    from ordinantia.obligations import apply_queue_delta

    previous = tmp_path / "previous"
    current = tmp_path / "current"
    data = _pending()
    prior = _run(previous, data, "follow-up")
    args = ("follow-up", "--since-bundle", str(previous))
    assert _run(current, data, *args)["changed"] == []
    _add(data, "offer", "original", successor="next")
    _add(data, "accept", "next")
    moved = _run(current, data, *args)
    full = _run(current, data, "follow-up")
    assert apply_queue_delta(prior, moved, expected_digest=jcs_sha256(full)) == full
    with pytest.raises(ValueError):
        apply_queue_delta(full, moved, expected_digest=jcs_sha256(full))
    with pytest.raises(ValueError):
        apply_queue_delta(prior, dict(moved, changed=[]), expected_digest=jcs_sha256(full))
    _add(data, "observe", "observer", operation="delivery-1", outcome="delivered", evidence=A)
    _add(data, "verify", "independent", evidence=B)
    resolved = _run(current, data, *args)
    assert resolved["resolved"] == [REF]
    closed = _run(current, data, "follow-up")
    assert apply_queue_delta(prior, resolved, expected_digest=jcs_sha256(closed)) == closed
    data["obligation_history"][REF]["events"][0]["evidence"] = B
    assert _run(current, data, *args, code=4)["status"] == "invalid_input"
    data["items"][0]["obligations"] = []
    assert _run(current, data, *args, code=4)["status"] == "invalid_input"


def test_missing_responsibility_cannot_become_resolution(tmp_path: Path) -> None:
    """Shrinking an export must never clear a pending operation."""
    data = _pending()
    prev = tmp_path / "old"
    _run(prev, data, "follow-up")
    args = ("follow-up", "--since-bundle", str(prev))
    data["items"][1]["fulfils"] = []
    for part in [data, dict(data, items=[], obligation_history={})]:
        assert _run(tmp_path / "new", part, *args, code=4)["status"] == "invalid_input"
    data = _pending()
    data["as_of_utc"] = "2025-01-01T00:00:00Z"
    assert _run(tmp_path / "new", data, *args, code=4)["status"] == "invalid_input"


def test_smallest_selects_complete_view_or_delta_without_losing_verification(
    tmp_path: Path,
) -> None:
    """Compare both forms on a real handover, an unchanged queue and final resolution."""
    from ordinantia.jcs import canonicalise_jcs, jcs_sha256
    from ordinantia.obligations import apply_queue_update

    old, new = tmp_path / "old", tmp_path / "new"
    data = _pending()
    prior = _run(old, data, "follow-up")
    assert _run(new, data, "follow-up", "--smallest") == prior
    args = ("follow-up", "--since-bundle", str(old))
    for phase in ("unchanged", "moved", "resolved"):
        if phase == "moved":
            _add(data, "offer", "original", successor="next")
            _add(data, "accept", "next")
        if phase == "resolved":
            _add(
                data, "observe", "observer", operation="delivery-1", outcome="delivered", evidence=A
            )
            _add(data, "verify", "independent", evidence=B)
        full = _run(new, data, "follow-up")
        delta = _run(new, data, *args)
        update = _run(new, data, *args, "--smallest")
        assert delta["status"] == "delta"
        assert update == (delta if phase == "unchanged" else full)
        assert update == min((full, delta), key=lambda v: len(canonicalise_jcs(v).encode()))
        assert apply_queue_update(prior, update, expected_digest=jcs_sha256(full)) == full
        with pytest.raises(ValueError):
            apply_queue_update(prior, update, expected_digest="0" * 64)
    data["obligation_history"][REF]["events"][0]["evidence"] = B
    assert _run(new, data, *args, "--smallest", code=4)["status"] == "invalid_input"
    data["items"][0]["obligations"] = []
    assert _run(new, data, *args, "--smallest", code=4)["status"] == "invalid_input"


def test_deadline_change_cannot_clear_escalation(tmp_path: Path) -> None:
    """Require a new reviewed baseline even if the shorter answer is a full view."""
    old, new = tmp_path / "old", tmp_path / "new"
    data = _pending()
    case = data["obligation_history"][REF]
    data["as_of_utc"] = case["due_utc"]
    assert _run(old, data, "follow-up")["open"][0]["escalate"] is True
    case["due_utc"] = "2026-10-26T01:00:00Z"
    assert _run(new, data, "follow-up")["open"][0]["escalate"] is False
    for flags in ((), ("--smallest",)):
        result = _run(new, data, "follow-up", "--since-bundle", str(old), *flags, code=4)
        assert result["status"] == "invalid_input"


def test_verify_transition_even_when_final_digest_matches(tmp_path: Path) -> None:
    """A correct final digest alone cannot rule out contradictory instructions."""
    from ordinantia.jcs import jcs_sha256
    from ordinantia.obligations import apply_queue_update

    old, new = tmp_path / "old", tmp_path / "new"
    data = _pending()
    prior = _run(old, data, "follow-up")
    delta = _run(new, data, "follow-up", "--since-bundle", str(old))
    digest = jcs_sha256(prior)
    for change in (
        dict(delta, resolved=[REF], changed=prior["open"]),
        dict(delta, changed=prior["open"]),
        dict(delta, resolved=[REF, REF]),
        dict(delta, permitted_effects=["retry"]),
        dict(delta, mode="online"),
    ):
        with pytest.raises(ValueError):
            apply_queue_update(prior, change, expected_digest=digest)
    for update in (prior, delta):
        result: Data = apply_queue_update(prior, update, expected_digest=digest)
        result["open"][0]["unknown_effects"].clear()
        assert jcs_sha256(prior) == digest
    _add(data, "offer", "original", successor="next")
    moved = _run(new, data, "follow-up", "--since-bundle", str(old))
    full = _run(new, data, "follow-up")
    changed_result: Data = apply_queue_update(prior, moved, expected_digest=jcs_sha256(full))
    changed_result["open"][0]["unknown_effects"].clear()
    assert moved["changed"] == full["open"]
    assert jcs_sha256(prior) == digest


def test_require_history_on_first_export_and_updates(tmp_path: Path) -> None:
    """Keep tracking explicit when a completed child would hide an external obligation."""
    old, new = tmp_path / "previous", tmp_path / "current"
    args = ("follow-up", "--require-history")
    data = _pending()
    expected = _run(old, data, "follow-up")
    assert _run(new, data, *args) == expected
    assert expected["open"][0]["remaining_condition"] == "reconcile"
    since = ("--since-bundle", str(old))
    for options in (since, (*since, "--smallest")):
        assert _run(new, data, *args, *options) == _run(new, data, "follow-up", *options)

    del data["obligation_history"]
    assert _run(new, data, "follow-up")["open"] == []
    for missing_options in ((), since, (*since, "--smallest")):
        result = _run(new, data, *args, *missing_options, code=4)
        assert result == {"command": "follow-up", "mode": "offline", "status": "invalid_input"}
    data["obligation_history"] = {}
    assert _run(new, data, *args, code=4)["status"] == "invalid_input"


def test_require_history_checks_empty_export_time(tmp_path: Path) -> None:
    """Require a dated baseline even before a first obligation is recorded."""
    path = tmp_path / "empty"
    args = ("follow-up", "--require-history")
    data: Data = {"items": [], "obligation_history": {}}
    assert _run(path, data, *args, code=4)["status"] == "invalid_input"
    data["as_of_utc"] = "yesterday"
    assert _run(path, data, *args, code=4)["status"] == "invalid_input"
    data["as_of_utc"] = "2026-10-25T01:00:00Z"
    assert _run(path, data, *args)["total"] == 0


@pytest.mark.parametrize(
    ("actor", "candidate"),
    [("outsider", "next"), ("original", "original")],
    ids=["foreign-offer", "self-offer"],
)
def test_invalid_offer(actor: str, candidate: str) -> None:
    """Only the current owner may nominate a different person."""
    data = _bundle()
    _add(data, "offer", actor, successor=candidate)
    with pytest.raises(ValueError):
        follow_up(data)


@pytest.mark.parametrize(
    ("kind", "actor", "fields"),
    [("offer", "original", {"successor": "other"}), ("accept", "other", {})],
    ids=["overwrite-offer", "wrong-acceptor"],
)
def test_outstanding_offer(kind: str, actor: str, fields: dict[str, str]) -> None:
    """Neither another nomination nor a third party can take over an open offer."""
    data = _bundle()
    _add(data, "offer", "original", successor="next")
    assert _read(data)["owner"] == "original"
    _add(data, kind, actor, **fields)
    with pytest.raises(ValueError):
        follow_up(data)


def test_stale_revision() -> None:
    """An old approval cannot be replayed as evidence for a new revision."""
    data = _bundle()
    _add(data, "revise", "original", replacement=B)
    _add(data, "approve", "reviewer", evidence="1" * 64)
    data["obligation_history"][REF]["events"][-1]["revision"] = A
    with pytest.raises(ValueError):
        follow_up(data)


def test_wrong_observation() -> None:
    """An absence report for a different operation cannot clear a pending attempt."""
    data = _pending()
    _add(data, "observe", "observer", operation="another", outcome="absent", evidence=B)
    with pytest.raises(ValueError):
        follow_up(data)


def test_early_verification() -> None:
    """An open offer blocks verification even with a confirmed delivery."""
    data = _pending()
    _add(data, "observe", "observer", operation="delivery-1", outcome="delivered", evidence=B)
    _add(data, "offer", "original", successor="next")
    assert _read(data)["remaining_condition"] == "acknowledge_handover"
    _add(data, "verify", "independent", evidence="3" * 64)
    with pytest.raises(ValueError):
        follow_up(data)
