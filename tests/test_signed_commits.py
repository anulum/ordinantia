# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — the listed signers verify real commits
"""Check ``.github/allowed_signers`` and the workflow step that relies on it.

The list is checked with a published commit object. The step's own script then
runs in repositories with real SSH keys and real commits, so a push is accepted
or refused as it would be on the hosted machine.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGNERS = ROOT / ".github" / "allowed_signers"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
LIST = ".github/allowed_signers"
STEP = "Every commit is signed by a key that main lists"
SIGNATURE_START = "-----BEGIN SSH SIGNATURE-----"
SIGNATURE_END = "-----END SSH SIGNATURE-----\n"
# Commit 3bc54670 as `git cat-file -p` prints it.
PUBLISHED_COMMIT = """\
tree 16b5a63641380e9ab87be24fdb0b41eb27bd6a99
parent 544d4af1156a3746a25381011f8429ff99a0508e
author Miroslav Šotek <protoscience@anulum.li> 1797231907 +0100
committer Miroslav Šotek <protoscience@anulum.li> 1797231907 +0100
gpgsig -----BEGIN SSH SIGNATURE-----
 U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg4bME7UMq/pyAfsKCFEFfHVLhET
 q0FV9jTx90LXwamvcAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
 AAAAQFwg+RygKCNwqjXtWnRiwAI1piNvXBuNk0SakMC+yahYPVR7fMLreSPO13K9Y1jRgk
 1XCcg2mfh9wCgHCxAR8Aw=
 -----END SSH SIGNATURE-----

ci: take the pending action updates from Dependabot

Pull requests #3 #4 #5 #6 proposed these pins. They are applied here
on main, which is the only branch this repository lands on.
- astral-sh/setup-uv
- github/codeql-action/analyze v4.39.6
- github/codeql-action/init v4.39.6
- step-security/harden-runner

Seat: f636
Authored by Anulum Fortis & Arcane Sapience (protoscience@anulum.li)
"""


def _verified(commit: str, when: str, directory: Path) -> bool:
    """Return whether the committed list accepts a commit object at a UTC time."""
    before, rest = commit.split(f"gpgsig {SIGNATURE_START}")
    armour, after = rest.split(SIGNATURE_END)
    signature = directory / "commit.sig"
    signature.write_text(
        (SIGNATURE_START + armour + SIGNATURE_END).replace("\n ", "\n"), encoding="ascii"
    )
    command = ["ssh-keygen", "-Y", "verify", "-f", str(SIGNERS), "-I", "ANULUM-WORKSTATION"]
    command += ["-n", "git", "-s", str(signature), f"-Overify-time={when}"]
    checked = subprocess.run(command, input=(before + after).encode("utf-8"), capture_output=True)
    return checked.returncode == 0


def test_the_list_accepts_a_published_commit_in_the_time_of_its_key(tmp_path: Path) -> None:
    """The key of the list signed a published commit, unchanged and not before its start."""
    assert _verified(PUBLISHED_COMMIT, "20261214000000Z", tmp_path)
    assert not _verified(PUBLISHED_COMMIT, "20261212235900Z", tmp_path)
    changed = PUBLISHED_COMMIT.replace("ci: take", "ci: drop")
    assert not _verified(changed, "20261214000000Z", tmp_path)


def _git(repo: Path, *args: str) -> str:
    """Run git without user or system configuration and return its output."""
    environment = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(repo.parent / "gitconfig"),
    }
    done = subprocess.run(
        ["git", *args], cwd=repo, env=environment, check=True, capture_output=True, text=True
    )
    return done.stdout.strip()


def _commit(repo: Path, subject: str, key: str | None) -> str:
    """Commit everything in the repository, signed with a test key if one is named."""
    signing = [] if key is None else ["-c", f"user.signingkey={repo.parent / key}"]
    _git(repo, "add", "--all")
    _git(repo, *signing, "commit", "-q", "--allow-empty", "-m", subject, *(["-S"] if key else []))
    return _git(repo, "rev-parse", "HEAD")


def _list(repo: Path, *names: str) -> None:
    """Write the list of signers with the public keys of the named test keys."""
    lines = [
        f'{name} namespaces="git" {(repo.parent / f"{name}.pub").read_text(encoding="ascii")}'
        for name in names
    ]
    (repo / LIST).write_text("".join(lines), encoding="ascii")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Return a repository whose one unsigned commit comes before the signed history."""
    (tmp_path / "gitconfig").write_text(
        "[user]\n\tname = Signature Test\n\temail = signature@example.invalid\n"
        "[gpg]\n\tformat = ssh\n[init]\n\tdefaultBranch = main\n",
        encoding="utf-8",
    )
    for name in ("listed", "foreign"):
        command = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name]
        subprocess.run([*command, "-f", str(tmp_path / name)], check=True)
    root = tmp_path / "repo"
    (root / ".github").mkdir(parents=True)
    _git(root, "init", "-q")
    _commit(root, "chore: start without signatures", None)
    return root


def _push(repo: Path, *, first: str, before: str) -> int:
    """Run the step's own script as the hosted job does after a push."""
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    steps = jobs["signed-commits"]["steps"]
    (script,) = [step["run"] for step in steps if step["name"] == STEP]
    environment = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(repo.parent / "gitconfig"),
        "RUNNER_TEMP": str(repo.parent),
        "FIRST_SIGNED_SHA": first,
        "PUSH_BEFORE_SHA": before,
    }
    return subprocess.run(["bash", "-e", "-c", script], cwd=repo, env=environment).returncode


def test_the_step_accepts_a_history_signed_by_listed_keys(repo: Path) -> None:
    """The first list is checked against itself, a later push against the list before it."""
    unsigned = _git(repo, "rev-parse", "HEAD")
    first = _commit(repo, "feat: sign the history", "listed")
    _list(repo, "listed")
    listed = _commit(repo, "ci: list the signer", "listed")
    assert _push(repo, first=first, before=unsigned) == 0
    _list(repo, "listed", "foreign")
    both = _commit(repo, "ci: list a second signer", "listed")
    assert _push(repo, first=first, before=listed) == 0
    _commit(repo, "feat: use the second key", "foreign")
    assert _push(repo, first=first, before=both) == 0


@pytest.mark.parametrize("case", ["unsigned", "foreign", "own-list", "cancelled", "no-list"])
def test_the_step_refuses_every_other_history(repo: Path, case: str) -> None:
    """A missing or foreign signature fails, also one that an earlier run did not reach."""
    _list(repo, "listed")
    first = before = _commit(repo, "ci: list the signer", "listed")
    if case == "own-list":
        _list(repo, "listed", "foreign")
    elif case == "no-list":
        (repo / LIST).unlink()
    key = {"unsigned": None, "cancelled": None, "no-list": "listed"}.get(case, "foreign")
    pushed = _commit(repo, "feat: change the tree", key)
    if case == "cancelled":
        before = pushed
        _commit(repo, "feat: sign again", "listed")
    assert _push(repo, first=first, before=before) != 0
