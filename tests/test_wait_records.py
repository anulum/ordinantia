# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — checks for review and evidence records
"""Read actual sidecars, inspect all packet members and keep independent decisions separate."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.wait_samples import AUTHOR, END, REVIEWER, START, Sample, Study, pin, wire
from wait_report.comparison import Reader

SUBJECT = "4" * 40


def seal(path: Path, raw: bytes) -> str:
    """Place immutable evidence on the private filesystem."""
    path.write_bytes(raw)
    path.chmod(0o400)
    return pin(raw)


def review(study: Study, verdict: str = "CLEAR", *, name: str = "test", **fields: str) -> Path:
    """Publish a small review with a real detached seal."""
    path = study.path / f"REVIEW_2026-10-04T000000Z_reader_result_{verdict}.md"
    header = {
        "record_type": "review",
        "seat": REVIEWER,
        "group": "LAB",
        "project": "ABC",
        "written": f"'{START}'",
        "subject_ref": SUBJECT,
        "verdict": verdict,
        **fields,
    }
    raw = "---\n" + "".join(f"{k}: {v}\n" for k, v in header.items())
    raw += "transcript:\n  provider: local\n  session_id: offline\nmodel_id: sample\n---\n"
    raw += "Private prose. The record body must never become an observation or a decision.\n"
    receipt = seal(path, raw.encode())
    seal(path.with_suffix(".md.sha256"), f"{receipt}  {path.name}\n".encode())
    study.add("READ", name=name, subject=SUBJECT, target={"project": "ABC", "group": "LAB"})
    study.observe({"sha256": receipt, "independent": True}, name)
    study.roots["src-" + name] = path
    return path


def packet(study: Study, *, name: str = "test", **changes: object) -> Path:
    """Provide two independent packet members and a producer-bound inventory."""
    root = study.path / "packet"
    root.mkdir(mode=0o700)
    (root / "members").mkdir()
    files = []
    manifest = b""
    for key, data in (("a.txt", b"private evidence"), ("members/b.json", b'{"some":"bytes"}')):
        digest = seal(root / key, data)
        files.append(dict(path=key, bytes=len(data), sha256=digest))
        manifest += f"{digest}  {key}\n".encode()
    info: Sample = dict(
        record_type="evidence_unit",
        seat=AUTHOR,
        group="LAB",
        project="ABC",
        created=START,
        transcript={"provider": "local", "session_id": "fixture"},
        purpose="Two examples.",
        files=files,
        landed_check="Check both digests.",
        cites=["local"],
    )
    info.update(changes)
    digest = seal(root / "metadata.json", wire(info))
    manifest += f"{digest}  metadata.json\n".encode()
    receipt = seal(root / "manifest-sha256.txt", manifest)
    study.add(
        "DATA",
        name=name,
        subject=receipt,
        target={"producer": AUTHOR, "group": "LAB", "project": "ABC"},
    )
    study.observe({"manifest": receipt}, name)
    study.roots["src-" + name] = root
    return root


def test_receipt_and_verdict(tmp_path: Path) -> None:
    """A packet delivered before a review does not establish an independent verdict."""
    trial = Study(tmp_path, phase="land")
    packet(trial, name="delivery")
    path = review(trial, name="reading")
    root = trial.roots.pop("src-reading")
    data = trial.compare().read()
    assert data["disposition"] == "held" and data["unresolved"] == ["reading"]
    trial.roots["src-reading"] = root
    report = trial.compare()
    assert report.read()["disposition"] == "would_recheck"
    assert b"Private prose" not in report.payload and str(tmp_path).encode() not in report.payload
    assert b"LAND" not in report.payload
    path.with_suffix(".md.sha256").unlink()
    assert trial.compare().read()["disposition"] == "held"


@pytest.mark.parametrize(
    "fields",
    [
        {"seat": AUTHOR},
        {"project": "XYZ"},
        {"group": "OTHER"},
        {"subject_ref": "5" * 40},
        {"subject_ref": "draft"},
        {"seat": "invalid:header"},
        {"subject_ref": SUBJECT + "\nverdict: REVISE"},
        {"written": f"'{END}'"},
    ],
)
def test_misbound_review(tmp_path: Path, fields: dict[str, str]) -> None:
    """Even a correctly checksummed record must concern this subject and authority."""
    trial = Study(tmp_path)
    review(trial, **fields)
    assert "unverified_record" in trial.expect("held")["reasons"]


def test_refusal_and_revocation(tmp_path: Path) -> None:
    """Keep the decision roster and do not revive a withdrawn review on restart."""
    trial = Study(tmp_path)
    review(trial)
    receipt = trial.cut["observations"][0]["proof"]["sha256"]
    trial.decide("approve", role="independent", receipt=receipt)
    assert trial.expect("would_recheck")["decision"] == "approved"
    trial.decide("revoke", role="independent", position=2, supersedes=receipt)
    assert trial.expect("held")["decision"] == "revoke"
    previous = trial.compare()
    trial.cut["decisions"].pop()
    changed = trial.compare(previous=previous)
    assert changed.read()["checkpoint"] is None and changed.read()["disposition"] == "held"
    trial.cut["decisions"][0]["receipt"] = "a" * 64
    assert trial.expect("held")["decision"] == "pending"


def test_revise(tmp_path: Path) -> None:
    """Distinguish a negative answer from an unavailable one."""
    trial = Study(tmp_path)
    review(trial, "REVISE")
    row = trial.expect("held")
    assert row["truth"] == "false" and "review_refused" in row["reasons"]


@pytest.mark.parametrize(
    "case",
    [
        "unbound",
        "missing",
        "extra",
        "directory",
        "hardlink",
        "indirect",
        "write",
        "changed",
        "renamed",
        "producer",
        "metadata",
        "empty",
        "alternate",
        "duplicate",
        "oversized",
    ],
)
def test_packet(tmp_path: Path, case: str) -> None:
    """Read only a complete packet, including on a warm second comparison."""
    trial = Study(tmp_path)
    if case in {"producer", "metadata", "empty", "oversized"}:
        overrides: dict[str, Sample] = {
            "producer": {"seat": REVIEWER},
            "metadata": {"files": [{"path": "a.txt", "sha256": "0" * 64, "bytes": 1}]},
            "empty": {"files": []},
            "oversized": {
                "files": [
                    {"path": "a.txt", "sha256": pin(b"private evidence"), "bytes": 2**30},
                    {"path": "members/b.json", "sha256": pin(b'{"some":"bytes"}'), "bytes": 16},
                ]
            },
        }
        packet(trial, **overrides[case])
    else:
        root = packet(trial)
        reader = Reader()
        assert trial.compare(reader=reader).read()["disposition"] == "would_recheck"
        item = root / "members/b.json"
        if case == "unbound":
            trial.cut["observations"][0]["proof"]["manifest"] = "f" * 64
        elif case == "missing":
            item.unlink()
        elif case == "extra":
            seal(root / "other", b"")
        elif case == "directory":
            (root / "empty").mkdir()
        elif case == "hardlink":
            os.link(item, tmp_path / "alias")
        elif case == "indirect":
            item.rename(tmp_path / "alias")
            item.symlink_to(tmp_path / "alias")
        elif case == "write":
            item.chmod(0o600)
        elif case == "changed":
            item.unlink()
            seal(item, b'{"some":"other"}')
        elif case == "renamed":
            item.rename(root / "other")
        else:
            manifest = root / "manifest-sha256.txt"
            raw = manifest.read_bytes()
            manifest.unlink()
            if case == "duplicate":
                raw += raw.splitlines(keepends=True)[0]
            else:
                raw = raw.replace(b"members/b", b"../b")
            receipt = seal(manifest, raw)
            trial.plan["waits"][0]["subject"] = receipt
            trial.cut["observations"].clear()
            trial.observe({"manifest": receipt})
        assert trial.compare(reader=reader, indexed=True).read()["disposition"] == "unknown"
    assert "unverified_record" in trial.expect("unknown")["reasons"]


def test_first_read_of_older_packet(tmp_path: Path) -> None:
    """Reading sealed members after creation may update only their access time."""
    trial = Study(tmp_path)
    root = packet(trial)
    member = root / "a.txt"
    os.utime(member, ns=(1_000_000_000, member.stat().st_mtime_ns))
    row = trial.expect("would_recheck")
    assert row["truth"] == "true"


def test_current_independence_and_scope(tmp_path: Path) -> None:
    """A sealed file and two seats alone do not prove current eligibility."""
    trial = Study(tmp_path)
    review(trial)
    row = trial.cut["observations"][0]
    row["proof"]["independent"] = False
    trial.expect("held")
    row["proof"]["independent"] = True
    trial.decide("approve", role="independent", receipt="f" * 64)
    assert trial.expect("held")["decision"] == "pending"
    trial.cut["observations"].clear()
    trial.cut["decisions"].clear()
    trial.plan["waits"][0]["subject"] = "draft"
    with pytest.raises(ValueError, match="subject"):
        trial.compare()
