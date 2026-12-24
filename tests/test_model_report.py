# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline model report
"""Pin the observable JSON contract of the bounded execution model."""

import io
import json
import re
from pathlib import Path

from inline_snapshot import Is, snapshot

from ordinantia import __version__
from ordinantia.cli import main

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_offline_model_report() -> None:
    """Require review when model bounds, state counts or the advertised engine change."""
    stream = io.StringIO()
    assert main(["model-check", "--json"], stdout=stream) == 0
    assert json.loads(stream.getvalue()) == snapshot(
        {
            "command": "model-check",
            "counterexample": [],
            "disabled_guard": "none",
            "mode": "offline",
            "package": "ordinantia",
            "states_explored": 7590,
            "status": "pass",
            "tlc_status": "pending_pinned_tla2tools_jar",
            "transitions_explored": 19816,
            "verification_engine": "python_exhaustive_bfs_mirror",
            "version": Is(__version__),
            "violated_invariant": None,
        }
    )


def test_the_checker_comes_from_a_release_that_keeps_its_files() -> None:
    """The project of TLA+ replaces the files of its release 1.8.0 with every change."""
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    (address,) = re.findall(r"https://\S*tlaplus\S*?(?=;)", makefile)
    release = re.fullmatch(
        r"https://github\.com/tlaplus/tlaplus/releases/download/v([0-9.]+)/tla2tools\.jar", address
    )
    assert release is not None and release[1] != "1.8.0"
    guide = (REPO_ROOT / "VALIDATION.md").read_text(encoding="utf-8")
    assert f"[TLA+ tools {release[1]}]" in guide
