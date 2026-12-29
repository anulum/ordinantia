# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — Hypothesis property and stateful model tests (C02 & C32)
"""Verify RFC 8785 JCS, Slovak vocalisation, and RFC 9162 Merkle invariants with Hypothesis."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    precondition,
    rule,
)

from ordinantia.crypto import (
    compute_merkle_root,
    generate_consistency_proof,
    generate_inclusion_proof,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from ordinantia.generators import _slovak_z_preposition
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from tests.hang_guard import HANG_GUARD_SECONDS

_JCS_SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**50), max_value=2**50),
    st.text(max_size=24),
)
_JCS_DICTS = st.dictionaries(st.text(max_size=12), _JCS_SCALARS, max_size=8)


@settings(derandomize=True, database=None, max_examples=30)
@given(payload=_JCS_DICTS)
def test_jcs_canonicalisation_is_idempotent_and_order_invariant(
    payload: dict[str, object],
) -> None:
    """RFC 8785 JCS produces identical bytes and digests under reversed key insertion order."""
    reversed_payload = dict(reversed(list(payload.items())))
    canon_a = canonicalise_jcs(payload)
    canon_b = canonicalise_jcs(reversed_payload)
    assert canon_a == canon_b
    assert canonicalise_jcs(json.loads(canon_a)) == canon_a
    assert jcs_sha256(payload) == jcs_sha256(reversed_payload)


@settings(derandomize=True, database=None, max_examples=30)
@given(value=st.integers(min_value=-10_000_000, max_value=10_000_000))
def test_slovak_preposition_is_sign_invariant_and_closed_domain(value: int) -> None:
    """Slovak z/zo vocalisation returns only 'z' or 'zo' and is symmetric in sign."""
    prep = _slovak_z_preposition(value)
    assert prep in {"z", "zo"}
    assert _slovak_z_preposition(-value) == prep


@settings(derandomize=True, database=None, max_examples=25)
@given(leaves=st.lists(st.binary(min_size=1, max_size=32), min_size=1, max_size=12))
def test_merkle_inclusion_proofs_verify_for_every_leaf(leaves: list[bytes]) -> None:
    """Every leaf in an RFC 9162 Merkle tree verifies against its computed root."""
    root = compute_merkle_root(leaves)
    for idx, leaf in enumerate(leaves):
        proof = generate_inclusion_proof(leaves, idx)
        verify_inclusion_proof(leaf, proof, root)


class MerkleLogStateMachine(RuleBasedStateMachine):
    """Stateful property model verifying append-only RFC 9162 Merkle inclusion and consistency."""

    def __init__(self) -> None:
        super().__init__()
        self.leaves: list[bytes] = []
        self.snapshots: list[tuple[int, bytes]] = []

    @rule(entry=st.binary(min_size=1, max_size=24))
    def append_leaf(self, entry: bytes) -> None:
        """Append one leaf and record the resulting tree size and root."""
        self.leaves.append(entry)
        self.snapshots.append((len(self.leaves), compute_merkle_root(self.leaves)))

    @precondition(lambda self: len(self.snapshots) >= 2)
    @rule(data=st.data())
    def check_consistency(self, data: st.DataObject) -> None:
        """Verify RFC 9162 consistency between any earlier snapshot and the latest root."""
        idx = data.draw(st.integers(min_value=0, max_value=len(self.snapshots) - 2))
        old_size, old_root = self.snapshots[idx]
        _, new_root = self.snapshots[-1]
        proof = generate_consistency_proof(self.leaves, old_size)
        verify_consistency_proof(old_root, new_root, proof)

    @invariant()
    def latest_leaf_inclusion_holds(self) -> None:
        """Whenever non-empty, the latest appended leaf always verifies against the latest root."""
        if not self.leaves:
            return
        root = self.snapshots[-1][1]
        idx = len(self.leaves) - 1
        proof = generate_inclusion_proof(self.leaves, idx)
        verify_inclusion_proof(self.leaves[idx], proof, root)


MerkleLogStateMachine.TestCase.settings = settings(
    derandomize=True, database=None, max_examples=15, stateful_step_count=8
)
TestMerkleLogStateMachine = MerkleLogStateMachine.TestCase


def _run_benchmark_cli(
    script: Path, package: Path, iterations: int
) -> subprocess.CompletedProcess[str]:
    """Run the original script with only the selected package copy on PYTHONPATH."""
    return subprocess.run(
        [sys.executable, "-B", "-P", str(script), "--iterations", str(iterations)],
        cwd=script.parents[1],
        env={**os.environ, "PYTHONPATH": str(package.parent)},
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )


def test_offline_core_benchmark_runner_produces_timings(tmp_path: Path) -> None:
    """Deterministic offline benchmark module runs cleanly and rejects non-positive iterations."""
    bench_path = Path(__file__).resolve().parents[1] / "benchmarks/bench_offline_core.py"
    spec = importlib.util.spec_from_file_location("bench_offline_core", bench_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    report = mod.run_benchmarks(iterations=2)
    assert report["benchmark"] == "ordinantia_offline_core"
    assert report["iterations"] == 2
    assert report["jcs_canonicalise_and_digest_us"] >= 0.0
    assert report["merkle_32_leaf_root_and_verify_us"] >= 0.0
    assert report["synthetic_registry_validate_us"] >= 0.0

    for name, row in report["measurements"].items():
        samples = row["samples_ns"]
        assert len(samples) == row["count"] == (1 if name == "synthetic_registry_validate" else 2)
        assert row["mean_us"] == pytest.approx(sum(samples) / (1000 * len(samples)))
        assert row["median_us"] == row["mean_us"]
        assert report[f"{name}_us"] == round(row["mean_us"], 3)
        if len(samples) == 2:
            assert row["standard_uncertainty_us"] == pytest.approx(
                abs(samples[0] - samples[1]) / 2000
            )
        else:
            assert row["standard_uncertainty_us"] is None

    out = io.StringIO()
    assert mod.main(["--iterations", "1"], stdout=out) == 0
    parsed = json.loads(out.getvalue())
    assert parsed["iterations"] == 1

    with pytest.raises(ValueError, match="iterations must be >= 1"):
        mod.run_benchmarks(iterations=0)

    source = bench_path.parents[1] / "src/ordinantia"
    skip_cache = shutil.ignore_patterns("__pycache__", "*.pyc")
    valid = shutil.copytree(source, tmp_path / "valid/other/ordinantia", ignore=skip_cache)
    malformed = shutil.copytree(source, tmp_path / "malformed/other/ordinantia", ignore=skip_cache)
    namespaces = malformed / "examples/synthetic_registries/namespaces.json"
    namespaces.write_text('{"namespaces": []}', encoding="utf-8")

    original_path = os.environ.get("PYTHONPATH")
    success = _run_benchmark_cli(bench_path, valid, iterations=10)
    assert success.returncode == 0, success.stderr
    assert success.stderr == ""
    cli_report = json.loads(success.stdout)
    assert cli_report["benchmark"] == "ordinantia_offline_core"
    assert cli_report["iterations"] == 10
    rows = cli_report["measurements"]
    assert rows["jcs_canonicalise_and_digest"]["count"] == 10
    assert rows["merkle_32_leaf_root_and_verify"]["count"] == 10
    assert rows["synthetic_registry_validate"]["count"] == 2
    registry = rows["synthetic_registry_validate"]
    assert registry["standard_uncertainty_us"] >= 0
    first, second = registry["samples_ns"]
    assert registry["standard_uncertainty_us"] == pytest.approx(abs(first - second) / 2000)
    assert registry["mean_us"] == pytest.approx((first + second) / 2000)
    assert registry["median_us"] == registry["mean_us"]

    refusal = _run_benchmark_cli(bench_path, malformed, iterations=1)
    assert os.environ.get("PYTHONPATH") == original_path
    assert refusal.returncode == 1
    assert refusal.stdout == ""
    assert refusal.stderr.splitlines()[-1] == (
        "RuntimeError: synthetic registry validation failed: "
        "('VAL-02: namespaces.json must define a non-empty namespaces list',)"
    )
