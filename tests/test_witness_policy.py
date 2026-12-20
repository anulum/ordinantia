# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline policy comparison
"""Exercise policy projection on independent copies of a journal."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest

from ordinantia.witness import reconstruct
from ordinantia.witness_destinations import compare
from ordinantia.witness_policy import policy_pair
from tests.test_witness import PIN, START, pair
from tests.test_witness_destinations import PLAN, A, B


def test_policy_pair() -> None:
    """Bind canonical payloads to independent pins, current membership and exact proof."""
    with (
        closing(sqlite3.connect(":memory:")) as source,
        closing(sqlite3.connect(":memory:")) as left,
        closing(sqlite3.connect(":memory:")) as right,
    ):
        prior, _ = pair(source)
        source.backup(left)
        source.backup(right)
        tip = prior.boundary
        new = "b" * 64
        offered = reconstruct(source, tip, 3, new)
        before = list(source.iterdump())
        with compare(
            source,
            tip,
            3,
            policy_sha256=new,
            manifest=PLAN,
            expected_sha256=PLAN.digest(),
            readers={(A, 3): left, (B, 4): right},
            current=lambda: True,
        ) as agreement:
            review = policy_pair(
                source, agreement, prior_start=START, trusted=tip, active_policy_sha256=PIN
            )
            assert hashlib.sha256(review.prior).hexdigest() == tip.sha256
            assert hashlib.sha256(review.offered).hexdigest() == offered.boundary.sha256
            assert json.loads(review.offered)["previous_sha256"] == tip.sha256
            assert json.loads(review.offered)["policy_sha256"] == new
            with pytest.raises(ValueError, match="predecessor"):
                policy_pair(
                    source, agreement, prior_start=START, trusted=tip, active_policy_sha256=new
                )
            wrong = replace(offered, previous=START)
            with pytest.raises(ValueError, match="predecessor"):
                policy_pair(
                    source,
                    replace(agreement, draft=wrong),
                    prior_start=START,
                    trusted=tip,
                    active_policy_sha256=PIN,
                )
            with pytest.raises(ValueError):
                policy_pair(
                    source, agreement, prior_start=START, trusted=START, active_policy_sha256=PIN
                )
            altered = replace(offered, frame=offered.frame + b" ")
            with pytest.raises(ValueError, match="offer"):
                policy_pair(
                    source,
                    replace(agreement, draft=altered),
                    prior_start=START,
                    trusted=tip,
                    active_policy_sha256=PIN,
                )
            expires = iter((True, False))
            with pytest.raises(PermissionError):
                policy_pair(
                    source,
                    replace(agreement, active=expires.__next__),
                    prior_start=START,
                    trusted=tip,
                    active_policy_sha256=PIN,
                )
        with pytest.raises(PermissionError):
            policy_pair(source, agreement, prior_start=START, trusted=tip, active_policy_sha256=PIN)
        assert list(source.iterdump()) == before
