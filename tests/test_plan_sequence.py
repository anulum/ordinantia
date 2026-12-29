# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — concurrent native revisions
"""Verify plan sequencing at the CLI boundary."""

import hashlib
import io
import json
import os
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Event
from typing import Any

import pytest

from ordinantia.cli import main
from ordinantia.plans import plan_revision
from ordinantia.registries import SYNTHETIC_REGISTRY_DIR, RegistrySnapshot
from ordinantia.schema_validation import WorkItemSchema
from tests.hang_guard import HANG_GUARD_SECONDS


def _call(directory: Path, name: str, *args: str) -> tuple[int, dict[str, Any]]:
    stream = io.StringIO()
    code = main([name, "--directory", str(directory), *args], stdout=stream)
    return code, json.loads(stream.getvalue())


def _pins(directory: Path = SYNTHETIC_REGISTRY_DIR) -> list[str]:
    return [
        "--closed-plan",
        str(directory),
        "--expect-registry-sha256",
        RegistrySnapshot(directory).sha256,
        "--expect-work-schema-sha256",
        WorkItemSchema().sha256,
    ]


def _draft(path: Path, title: str, repo: str = "alpha-core") -> Path:
    row = json.loads((Path(__file__).parent / "fixtures/positive/work_item.v1.json").read_bytes())
    del row["definition_sha256"]
    row.update(
        title=title,
        claimable=False,
        id="ALPHA-1",
        owner_group="ALPHA",
        repositories=[repo],
        lane="CORE",
        legacy_ids=[],
        obligations=[],
        edges=[],
    )
    row["intake"]["source"] = "request"
    raw = path.with_suffix(".raw")
    raw.write_text(json.dumps([row]))
    plan_revision(raw, expected=None, output=path)
    return path


def _advance(
    folder: Path, draft: Path, base: str, pins: list[str] | None = None
) -> tuple[int, dict[str, Any]]:
    return _call(
        folder,
        "plan-advance",
        *(pins or _pins()),
        "--base",
        base,
        "--file",
        str(draft),
        "--expect-sha256",
        hashlib.sha256(draft.read_bytes()).hexdigest(),
    )


def test_competing_revisions(tmp_path: Path) -> None:
    """One winner, retained drafts, explicit reconciliation and no stale reuse after rollback."""
    folder = tmp_path / "plan"
    assert _call(folder, "plan-head")[0] == 4
    folder.mkdir()
    (folder / "README").touch()
    assert _call(folder, "plan-head")[1]["base"] == "empty"
    first = _draft(tmp_path / "a", "Original")
    code, start = _advance(folder, first, "empty")
    assert code == 0
    assert start["closed_plan"] and start["source_sha256"] == start["sha256"]
    drafts = [_draft(tmp_path / t, t) for t in ("left", "right")]
    before = [p.read_bytes() for p in drafts]
    registry = tmp_path / "registry"
    shutil.copytree(SYNTHETIC_REGISTRY_DIR, registry)
    pins = _pins(registry)
    barrier = Barrier(2)
    racing = Event()
    racing.set()

    def meet(event: str, args: tuple[object, ...]) -> None:
        """Hold each writer where it opens the registry, after its reading of the head."""
        if racing.is_set() and event == "open" and args[0] == str(registry / "namespaces.json"):
            barrier.wait(HANG_GUARD_SECONDS)

    def compete(p: Path) -> tuple[int, dict[str, Any]]:
        return _advance(folder, p, start["base"], pins)

    # The interpreter reports every opened file to the hook. It stays installed but idle.
    sys.addaudithook(meet)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = sorted(pool.map(compete, drafts), key=lambda pair: pair[0])
    racing.clear()
    (ok, winner), (failed, loser) = results
    assert (ok, failed) == (0, 2)
    assert loser == {"mode": "offline", "status": "revision_conflict", "permitted_effects": []}
    assert [p.read_bytes() for p in drafts] == before
    assert _call(folder, "plan-head")[1]["base"] == winner["base"]
    assert hashlib.sha256((folder / winner["file"]).read_bytes()).hexdigest() == winner["sha256"]
    assert winner["revision"] == 2
    original = folder / start["file"]
    code, restored = _advance(folder, original, winner["base"])
    assert code == 0 and restored["sha256"] == start["sha256"]
    assert restored["base"] != start["base"]
    assert _advance(folder, first, start["base"])[0] == 2
    assert len(list(folder.glob("*.json"))) == 3
    assert (folder / restored["file"]).read_bytes() == original.read_bytes()


def test_history_schema_marker(tmp_path: Path) -> None:
    """Refuse incompatible writers even if the latest plan fits both schemas."""
    folder = tmp_path / "history"
    folder.mkdir()
    first = _draft(tmp_path / "original", "First")
    second = _draft(tmp_path / "next", "Next")
    marker = folder / "work-schema.json"
    expected = ('{"work_schema_sha256":"' + WorkItemSchema().sha256 + '"}\n').encode()
    marker.write_bytes(expected)
    assert _call(folder, "plan-head")[1]["base"] == "empty"
    code, start = _advance(folder, first, "empty")
    assert code == 0
    for invalid in (
        b"",
        b"{}",
        expected + b" ",
        expected.replace(b"sha256", b"other"),
        b'{"work_schema_sha256":"' + b"A" * 64 + b'"}\n',
        expected + b"\n",
        b'{"work_schema_sha256":"private-marker"}\n',
    ):
        marker.write_bytes(invalid)
        for command, result in (
            ("plan-head", _call(folder, "plan-head")),
            ("plan-advance", _advance(folder, second, start["base"])),
        ):
            assert result == (
                4,
                {
                    "command": command,
                    "mode": "offline",
                    "status": "invalid_input",
                    "permitted_effects": [],
                },
            )
        assert not (folder / "revision-00000002.json").exists()
    original = {path.name: path.read_bytes() for path in folder.iterdir() if path != marker}
    foreign = b'{"work_schema_sha256":"' + b"0" * 64 + b'"}\n'
    marker.write_bytes(foreign)
    for command, result in (
        ("plan-head", _call(folder, "plan-head")),
        ("plan-advance", _advance(folder, second, start["base"])),
    ):
        assert result == (
            4,
            {
                "command": command,
                "mode": "offline",
                "status": "invalid_input",
                "reason": "history_schema_mismatch",
                "permitted_effects": [],
            },
        )
        assert {p.name: p.read_bytes() for p in folder.iterdir()} == {
            **original,
            marker.name: foreign,
        }
    marker.unlink()
    other = tmp_path / "other"
    other.write_bytes(expected)
    marker.symlink_to(other)
    assert _advance(folder, second, start["base"])[0] == 4
    marker.unlink()
    marker.write_bytes(expected)
    assert _advance(folder, second, start["base"])[0] == 0
    assert _advance(folder, first, start["base"])[0] == 2
    assert marker.read_bytes() == expected


def test_invalid_sequence(tmp_path: Path) -> None:
    """Reject gaps, unsequenced data, links, changed candidates and corrupt heads."""
    folder = tmp_path / "plan"
    assert _call(folder, "plan-head")[0] == 4
    folder.mkdir()
    (folder / "README").touch()
    first = _draft(tmp_path / "draft", "Original")
    assert (
        _call(
            folder,
            "plan-advance",
            *_pins(),
            "--base",
            "empty",
            "--file",
            str(first),
            "--expect-sha256",
            "0" * 64,
        )[0]
        == 4
    )
    assert not list(folder.glob("*.json"))
    for name in (
        "revision-00000000.json",
        "revision-1.json",
        "revision-00000002.json",
        "other.json",
        "revision-00000001.json",
    ):
        path = folder / name
        path.write_text("{}")
        assert _call(folder, "plan-head")[0] == 4
        path.unlink()
    (folder / "revision-00000001.json").symlink_to(first)
    assert _advance(folder, first, "empty")[0] == 4
    assert len(list(folder.glob("*.json"))) == 1


def test_checked_history(tmp_path: Path) -> None:
    """Never append a raw draft, a differently pinned file or an unresolved assignment."""
    folder = tmp_path / "history"
    folder.mkdir()
    first = _draft(tmp_path / "candidate", "Original")

    def refuse(path: Path, flags: list[str]) -> None:
        code, report = _call(
            folder,
            "plan-advance",
            "--base",
            "empty",
            "--file",
            str(path),
            "--expect-sha256",
            hashlib.sha256(path.read_bytes()).hexdigest(),
            *flags,
        )
        assert code == 4 and report["status"] == "invalid_input"
        assert not list(folder.iterdir())

    refuse(first.with_suffix(".raw"), _pins())
    altered = tmp_path / "formatted"
    altered.write_bytes(first.read_bytes() + b" ")
    refuse(altered, _pins())
    for index in (3, 5):
        flags = _pins()
        flags[index] = "0" * 64
        refuse(first, flags)
    refuse(first, ["--closed-migration", *_pins()[1:]])
    refuse(_draft(tmp_path / "other", "Other", "beta-engine"), _pins())
    for name, key, value in (
        ("lanes/ALPHA.json", "exclusive_seat_constraint", "private"),
        ("repositories.json", "owner_resolution_needed", True),
        ("repositories.json", "exclusive_seat_constraint", "private"),
    ):
        registry = tmp_path / (key + name.split("/")[0])
        shutil.copytree(SYNTHETIC_REGISTRY_DIR, registry)
        target = registry / name
        data = json.loads(target.read_bytes())
        data[name.split("/")[0].split(".")[0]][0][key] = value
        target.write_text(json.dumps(data))
        refuse(first, _pins(registry))


def test_mismatched_vocabulary(tmp_path: Path) -> None:
    """A correct digest cannot make a partial or extended class list compatible."""
    folder = tmp_path / "history"
    folder.mkdir()
    draft = _draft(tmp_path / "candidate", "Same feature in both snapshots")
    pin = hashlib.sha256(draft.read_bytes()).hexdigest()
    registry = tmp_path / "registry"
    shutil.copytree(SYNTHETIC_REGISTRY_DIR, registry)
    path = registry / "classes.json"
    document = json.loads(path.read_bytes())
    classes = document["classes"]
    assert json.loads(draft.read_bytes())[0]["class"] == "feature"
    for rows in (
        [row for row in classes if row["code"] != "release"],
        [*classes, {**classes[0], "code": "other"}],
        [None],
        [{**classes[0], "code": []}, *classes[1:]],
        [classes[0], *classes[:-1]],
        classes[::-1],
    ):
        path.write_text(json.dumps({**document, "classes": rows}))
        compatible = rows == classes[::-1]
        flags = _pins(registry)
        for mode, expected in (("--closed-plan", 0), ("--closed-migration", 2)):
            stream = io.StringIO()
            args = [
                "review-drafts",
                "--file",
                str(draft),
                "--expect-source-sha256",
                pin,
                mode,
                *flags[1:],
            ]
            assert main(args, stdout=stream) == (expected if compatible else 4)
            if not compatible:
                assert json.loads(stream.getvalue())["status"] == "invalid_input"
        code, _ = _call(
            folder,
            "plan-advance",
            *flags,
            "--base",
            "empty",
            "--file",
            str(draft),
            "--expect-sha256",
            pin,
        )
        assert code == (0 if compatible else 4)
        assert len(list(folder.iterdir())) == int(compatible)
    assert hashlib.sha256(draft.read_bytes()).hexdigest() == pin


def test_unresolved_answers_hold_the_revision(tmp_path: Path) -> None:
    """Keep diagnostics positional and allow descriptive uses of TODO in titles."""
    history = tmp_path / "history"
    history.mkdir()
    good = _draft(tmp_path / "good", "Check the TODO export")
    code, receipt = _advance(history, good, "empty")
    assert code == 0
    prior = history / receipt["file"]
    before = prior.read_bytes()
    rows = json.loads(before)
    row = rows[0]
    del row["definition_sha256"]
    row.update(title="  ＴＢＤ  ", outcome="   ")
    row["intake"]["record_ref"] = "UnKnown"
    gate = row["acceptance"][0]
    gate.update(gate_id="TBC", spec={"criterion": "fixme"})
    raw = tmp_path / "raw"
    raw.write_text(json.dumps(rows))
    draft = tmp_path / "changed"
    plan_revision(raw, expected=None, output=draft)
    out = io.StringIO()
    args = [
        "review-drafts",
        "--file",
        str(draft),
        "--expect-source-sha256",
        hashlib.sha256(draft.read_bytes()).hexdigest(),
        *_pins(),
    ]
    assert main(args, stdout=out) == 2
    (finding,) = json.loads(out.getvalue())["findings"]
    assert finding["position"] == 1
    assert finding["issues"] == [
        "unresolved_criterion_1",
        "unresolved_gate_id_1",
        "unresolved_outcome",
        "unresolved_record_ref",
        "unresolved_title",
    ]
    assert "UnKnown" not in out.getvalue()
    base = _call(history, "plan-head")[1]["base"]
    assert _advance(history, draft, base)[0] == 4
    assert list(history.iterdir()) == [prior] and prior.read_bytes() == before


def test_assignment_review(tmp_path: Path) -> None:
    """Expose the same holds as append without changing ordinary graph review."""

    def review(path: Path, *flags: str) -> tuple[int, dict[str, Any]]:
        stream = io.StringIO()
        code = main(["review-drafts", "--file", str(path), *flags], stdout=stream)
        assert "private" not in stream.getvalue()
        return code, json.loads(stream.getvalue())

    first = _draft(tmp_path / "candidate", "private")
    flags = ["--check-assignments", *_pins()]
    assert review(first, "--check-assignments")[0] == 4
    assert review(first, *flags)[1]["assignments_checked"] is True
    assert "assignments_checked" not in review(first, *_pins())[1]
    broken = tmp_path / "broken"
    broken.write_text(json.dumps([{**json.loads(first.read_bytes())[0], "extra": True}]))
    skipped = review(broken, *flags)[1]
    assert skipped["closure_skipped"] == "schema" and "assignments_checked" not in skipped
    other = _draft(tmp_path / "second", "private", "beta-engine")
    assert "confirm_cross_group" in review(other, *flags)[1]["findings"][0]["issues"]
    unknown = _draft(tmp_path / "unknown", "private", "unknown")
    assert "unknown_repository" in review(unknown, *flags)[1]["findings"][0]["issues"]
    for name, key, value in (
        ("lanes/ALPHA.json", "exclusive_seat_constraint", "private"),
        ("repositories.json", "owner_resolution_needed", True),
        ("repositories.json", "exclusive_seat_constraint", "private"),
    ):
        registry = tmp_path / (key + name.split("/")[0])
        shutil.copytree(SYNTHETIC_REGISTRY_DIR, registry)
        target = registry / name
        data = json.loads(target.read_bytes())
        data[name.split("/")[0].split(".")[0]][0][key] = value
        target.write_text(json.dumps(data))
        pins = _pins(registry)
        assert review(first, *pins)[0] == 0
        expected = "confirm_repository_owner" if value is True else "confirm_restricted_assignment"
        for mode in ("--closed-plan", "--closed-migration"):
            code, report = review(first, "--check-assignments", mode, *pins[1:])
            assert code == 2 and report["permitted_effects"] == []
            (finding,) = report["findings"]
            assert finding["position"] == 1 and expected in finding["issues"]
    rows = json.loads(other.read_bytes()) + json.loads(first.read_bytes())
    rows[1].update(id="ALPHA-2", edges=[{"kind": "depends_on", "target": "ALPHA-1"}])
    for row in rows:
        del row["definition_sha256"]
    batch = tmp_path / "batch"
    batch.write_text(json.dumps(rows))
    plan = tmp_path / "review"
    plan_revision(batch, expected=None, output=plan)
    code, report = review(plan, *flags)
    assert code == 2
    assert report["findings"][1] == {
        "position": 2,
        "issues": ["blocked_dependency"],
        "incomplete_gates": [],
    }


def test_command_condition_binds_to_revision_item(tmp_path: Path) -> None:
    """A command specification must not conceal a condition for another item."""
    from ordinantia.condition_dsl import ConditionExpression as Expr

    history = tmp_path / "history"
    history.mkdir()
    good = _draft(tmp_path / "good", "Check the export")
    code, receipt = _advance(history, good, "empty")
    assert code == 0
    prior = history / receipt["file"]
    before = prior.read_bytes()
    head = _call(history, "plan-head")
    rows = json.loads(before)
    del rows[0]["definition_sha256"]
    gate = rows[0]["acceptance"][0]
    gate.update(kind="command", spec={"criterion": "Check the export"})
    for subject in ("ALPHA-2", "ALPHA-1"):
        gate["condition"] = Expr.build("eq", reference="binding.item", value=subject).to_dict()
        raw = tmp_path / "raw"
        raw.write_text(json.dumps(rows))
        draft = tmp_path / subject
        plan_revision(raw, expected=None, output=draft)
        output = io.StringIO()
        args = [
            "review-drafts",
            "--file",
            str(draft),
            "--expect-source-sha256",
            hashlib.sha256(draft.read_bytes()).hexdigest(),
            *_pins(),
        ]
        review = main(args, stdout=output)
        code, _ = _advance(history, draft, head[1]["base"])
        if subject == "ALPHA-2":
            assert (review, code) == (2, 4)
            assert json.loads(output.getvalue())["findings"] == [
                {"position": 1, "issues": ["invalid_gate_condition"], "incomplete_gates": [1]}
            ]
            assert _call(history, "plan-head") == head
            assert list(history.iterdir()) == [prior]
        else:
            assert (review, code) == (0, 0)
            assert _call(history, "plan-head")[1]["revision"] == 2
        assert prior.read_bytes() == before


def _save(history: Path, draft: Path, command: str) -> tuple[int, dict[str, Any]]:
    """Send the same reviewed bytes to either offline writer."""
    if command == "plan-advance":
        return _advance(history, draft, "empty")
    stream = io.StringIO()
    code = main(
        [
            command,
            "--file",
            str(draft),
            "--output",
            str(history / "edited.json"),
            "--expect-sha256",
            hashlib.sha256(draft.read_bytes()).hexdigest(),
        ],
        stdout=stream,
    )
    return code, json.loads(stream.getvalue())


@pytest.mark.parametrize("command", ["plan-write", "plan-advance"])
@pytest.mark.parametrize("interrupt", [False, True])
def test_save_confirmation(tmp_path: Path, command: str, interrupt: bool) -> None:
    """Confirm after syncing the final name, or reconcile a visible but unconfirmed write."""
    draft = _draft(tmp_path / "draft", "Preserve every gate")
    history = tmp_path / "output"
    history.mkdir()
    target = history / ("edited.json" if command == "plan-write" else "revision-00000001.json")
    flushes: list[bool] = []
    conflicts: list[Path] = []

    def observe(frame: object, event: str, operation: object) -> None:
        """Observe completed system calls without replacing the storage operations."""
        if event == "c_return" and operation is os.fsync:
            flushes.append(target.is_file())
        if interrupt and event == "c_return" and operation is os.link:
            # Another directory entry now occupies the temporary name. The real
            # unlink must fail, with the reviewed bytes already at the final name.
            (stage,) = (path for path in history.iterdir() if path != target)
            assert stage.samefile(target)
            stage.unlink()
            stage.mkdir()
            conflicts.append(stage)

    previous = sys.getprofile()
    try:
        sys.setprofile(observe)
        code, result = _save(history, draft, command)
    finally:
        sys.setprofile(previous)
    digest = hashlib.sha256(draft.read_bytes()).hexdigest()
    if interrupt:
        assert code == 4
        assert result == {
            "command": command,
            "mode": "offline",
            "status": "save_unconfirmed",
            "permitted_effects": [],
        }
        assert flushes == [False]
        (conflict,) = conflicts
        conflict.rmdir()
    else:
        assert flushes == [False, True]
        assert code == 0 and result["sha256"] == digest
        assert result["permitted_effects"] == []
    assert list(history.iterdir()) == [target]
    assert target.read_bytes() == draft.read_bytes()
    if command == "plan-advance":
        assert _call(history, "plan-head")[1]["base"] == f"1:{digest}"
        assert _save(history, draft, command)[1]["status"] == "revision_conflict"
    else:
        assert _save(history, draft, command)[1]["status"] == "invalid_input"
    assert target.read_bytes() == draft.read_bytes()
