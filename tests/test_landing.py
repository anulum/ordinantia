# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — inspect real signed Git landing sets
"""Exercise independent local checkouts, disposable SSH signatures and receipt rows."""

from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ordinantia.history import HistoryPin, history_available
from ordinantia.landing import Inspection, Permit, Target, inspect_work
from ordinantia.schema_validation import validate_instance


def _footer_cases() -> list[tuple[str, list[str]]]:
    """Pair complete commit messages with the ordered fields a receipt can copy."""
    author = "Authored by Anulum Fortis & Arcane Sapience (protoscience@anulum.li)"
    seat = "Seat: 01234567"
    stamp = "Hooks-Verified: pre-commit sha256:0123456789abcdef"
    first = "Work-Item: AGENTIC-42"
    second = "Work-Item: OTHER-3/plan.2"
    prefix = "fix: keep the reviewed handoff\n\n"
    ordered = [first, second, stamp, seat]
    parity = "Parity: the command is provisional and has no editor counterpart."
    metric = "Benchmarks: a bundle of 2.7 MB is read and judged in 0.85 s here."
    custom = [parity, metric, seat]
    mixed = [first, parity, second, stamp, metric, seat]
    named = [first, "Seat: editor"]
    return [
        ("subject only", []),
        (prefix + "\n".join([*custom, author]), custom),
        (prefix + "\n".join([*mixed, author]), mixed),
        (prefix + "\n".join([*named, author]), named),
        (prefix + f"Notes on the proposal\nauthored by the reviewers.\n\n{seat}\n{author}", [seat]),
        (prefix + f"{seat}\n{metric}\n{author}", []),
        (prefix + f"{stamp}\n{parity}\n{first}\n{seat}\n{author}", []),
        (prefix + f"seat: duplicate\n{seat}\n{author}", []),
        (prefix + f"work-item: OTHER-3\n{seat}\n{author}", []),
        (prefix + f"{first}\nHooks-Verified: wrong\n{metric}\n{seat}\n{author}", []),
        (prefix + f"unmarked prose\n{seat}\n{author}", []),
        (prefix + f"{seat}\n\n{author}", []),
        (prefix + f"{first}\n\n{parity}\n{seat}\n{author}", []),
        (prefix + f"{seat}\n{author}", [seat]),
        (prefix + f"{stamp}\n{seat}\n{author}", [stamp, seat]),
        (prefix + f"{first}\n{seat}\n{author}", [first, seat]),
        (prefix + "\n".join([*ordered, author]), ordered),
        (prefix + "Audit: local\n" + seat, ["Audit: local", seat]),
        (prefix + f"The example uses a Seat: field.\n\n{seat}\n{author}", [seat]),
        (prefix + f"{stamp}\n{first}\n{seat}\n{author}", []),
        (prefix + f"{first}\n\n{seat}\n{author}", []),
        (prefix + f"{seat}\n{stamp}\n{author}", []),
        (prefix + f"{stamp}\n{stamp}\n{seat}\n{author}", []),
        (prefix + f"{seat}\n{seat}\n{author}", []),
        (prefix + f"{first}\n{author}", []),
        (prefix + f"{seat}\n{author}!", []),
        (prefix + f"{seat}\n{author}\nbody", []),
        (prefix + f"Seat: not-valid\n{author}", []),
        (prefix + f"Work-Item: OTHER-0\n{seat}\n{author}", []),
        (prefix + f"Hooks-Verified: malformed\n{seat}\n{author}", []),
        (prefix + f"{author}\n\n{seat}\n{author}", []),
    ]


@pytest.mark.parametrize("algorithm", ["sha1", "sha256"])
def test_landing_set(tmp_path: Path, algorithm: str) -> None:
    """Reject incomplete, unsigned, corrupt or changing repository sets."""
    env = {
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    key = tmp_path / "test-key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, env=env
    )
    signers = tmp_path / "allowed"
    signers.write_text("test@example.invalid " + key.with_suffix(".pub").read_text())

    def git(path: Path, *args: str, data: bytes | None = None) -> str:
        return (
            subprocess.check_output(
                [
                    "git",
                    "-c",
                    "gpg.format=ssh",
                    "-c",
                    f"user.signingkey={key}",
                    "-c",
                    f"gpg.ssh.allowedSignersFile={signers}",
                    *args,
                ],
                cwd=path,
                env=env,
                input=data,
            )
            .decode()
            .strip()
        )

    def signed(name: str, pin: HistoryPin) -> bool:
        git(pin.repository, "verify-commit", "--raw", pin.measured)
        return True

    def setup(name: str) -> tuple[Target, Inspection]:
        path = tmp_path / name
        path.mkdir()
        git(path, "init", "-q", f"--object-format={algorithm}")
        (path / "nested").mkdir()
        (path / "nested/file").write_text("base")
        git(path, "add", ".")
        git(path, "commit", "-qm", "base " + name)
        base = git(path, "rev-parse", "HEAD")
        (path / "nested/file").write_text("approved")
        (path / "copy").write_text("approved")
        git(path, "add", ".")
        trailer = "Seat: test" if name == "a" else "ordinary body"
        git(path, "commit", "-S", "-qm", "change", "-m", trailer)
        head = git(path, "rev-parse", "HEAD")
        return Target(name, base, git(path, "rev-parse", "HEAD^{tree}")), Inspection(
            HistoryPin(path, head, base)
        )

    a, one = setup("a")
    b, two = setup("b")
    permit = Permit(
        "lander", "ABC-1", "a" * 64, "b" * 64, "c" * 64, "verified_exact", (b, a), datetime.now(UTC)
    )
    sources = {"a": one, "b": two}
    rows = inspect_work(permit, sources, signed)
    assert [r["trailers"] for r in rows] == [["Seat: test"], []]
    receipt = json.loads(
        (Path(__file__).parent / "fixtures/positive/completion_receipt.v1.json").read_text()
    )
    receipt["statement"]["predicate"]["work"] = rows
    assert not validate_instance("completion_receipt.v1", receipt)
    with pytest.raises(PermissionError, match="incomplete repository"):
        inspect_work(permit, {"a": one}, signed)
    with pytest.raises(PermissionError, match="duplicate"):
        inspect_work(permit, {"a": one, "b": one}, signed)
    with pytest.raises(PermissionError, match="signature"):
        inspect_work(permit, sources, lambda name, pin: name == "a" and signed(name, pin))
    with pytest.raises(PermissionError, match="history"):
        inspect_work(replace(permit, targets=(a, replace(b, tree=b.base))), sources, signed)
    with pytest.raises(PermissionError, match="canonical base"):
        inspect_work(replace(permit, targets=(a, replace(b, base=a.base))), sources, signed)
    path = tmp_path / "a"
    git(path, "update-ref", "HEAD", a.base)
    stand = HistoryPin(path, a.base, a.base)
    alternate = replace(permit, targets=(replace(b, base=a.base),))
    assert (
        inspect_work(alternate, {"b": Inspection(two.canonical, stand)}, signed)[0][
            "canonical_base"
        ]
        == b.base
    )
    git(path, "update-ref", "HEAD", one.canonical.measured)
    with pytest.raises(PermissionError, match="stand-in"):
        inspect_work(alternate, {"b": Inspection(two.canonical, stand)}, signed)

    def moved(name: str, pin: HistoryPin) -> bool:
        if name == "b":
            git(path, "update-ref", "HEAD", a.base)
        return signed(name, pin)

    with pytest.raises(PermissionError, match="changed during"):
        inspect_work(permit, sources, moved)
    git(path, "update-ref", "HEAD", one.canonical.measured)

    for message, expected in _footer_cases():
        commit = git(path, "commit-tree", "-S", a.tree, "-p", a.base, "-m", message)
        git(path, "update-ref", "HEAD", commit)
        pin = HistoryPin(path, commit, a.base)
        single = replace(permit, targets=(a,))
        (row,) = inspect_work(single, {"a": Inspection(pin)}, signed)
        assert row["trailers"] == expected, message
    git(path, "update-ref", "HEAD", one.canonical.measured)

    def obj(oid: str) -> Path:
        return path / ".git/objects" / oid[:2] / oid[2:]

    blob = git(path, "rev-parse", "HEAD:nested/file")
    saved = obj(blob).read_bytes()
    obj(blob).unlink()
    assert not history_available(one.canonical, a.tree)
    obj(blob).write_bytes(obj(git(path, "rev-parse", "HEAD^:nested/file")).read_bytes())
    assert not history_available(one.canonical, a.tree)
    obj(blob).write_bytes(saved)
    for mode, oid in ((b"40000", blob), (b"100644", a.tree), (b"160000", a.base)):
        tree = git(
            path,
            "hash-object",
            "-t",
            "tree",
            "-w",
            "--stdin",
            data=mode + b" name" + bytes([0]) + bytes.fromhex(oid),
        )
        commit = git(path, "commit-tree", tree, "-p", a.base, "-m", "entry")
        git(path, "update-ref", "HEAD", commit)
        assert history_available(HistoryPin(path, commit, a.base), tree) == (mode == b"160000")
