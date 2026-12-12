# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — deterministic offline core benchmarks
"""Measure deterministic latency of RFC 8785 JCS, schema validation and RFC 9162 Merkle proofs."""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import time
from collections.abc import Callable, Sequence
from typing import TextIO, TypedDict

from ordinantia.crypto import (
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
)
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.registries import SYNTHETIC_REGISTRY_DIR, validate_registries


class _Timing(TypedDict):
    """One local run, preserving unrounded nanoseconds for recalculation."""

    samples_ns: list[int]
    count: int
    mean_us: float
    median_us: float
    standard_uncertainty_us: float | None


def _measure(operation: Callable[[], None], count: int) -> _Timing:
    """Record wall time samples and the Type A standard uncertainty of their mean."""
    elapsed: list[int] = []
    for _ in range(count):
        start = time.perf_counter_ns()
        operation()
        elapsed.append(time.perf_counter_ns() - start)
    return {
        "samples_ns": elapsed,
        "count": count,
        "mean_us": statistics.fmean(elapsed) / 1000,
        "median_us": statistics.median(elapsed) / 1000,
        "standard_uncertainty_us": (
            statistics.stdev(elapsed) / (1000 * math.sqrt(count)) if count > 1 else None
        ),
    }


def run_benchmarks(*, iterations: int = 25) -> dict[str, object]:
    """Execute deterministic offline benchmarks and return median/mean microsecond timings."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    sample_doc: dict[str, object] = {
        "schema_version": "work_item.v1",
        "id": "ALPHA-1",
        "title": "Benchmark payload",
        "edges": [{"kind": "depends_on", "target": "ALPHA-0"}],
        "metrics": [1, 2, 3, 4, 5],
    }
    leaves = [f"leaf-{idx}".encode() for idx in range(32)]

    def canonicalise_and_digest() -> None:
        canonicalise_jcs(sample_doc)
        jcs_sha256(sample_doc)

    def verify_tree() -> None:
        root = compute_merkle_root(leaves)
        proof = generate_inclusion_proof(leaves, 17)
        verify_inclusion_proof(leaves[17], proof, root)

    def validate_registry() -> None:
        errors = validate_registries(SYNTHETIC_REGISTRY_DIR)
        if errors:
            raise RuntimeError(f"synthetic registry validation failed: {errors}")

    measurements = {
        "jcs_canonicalise_and_digest": _measure(canonicalise_and_digest, iterations),
        "merkle_32_leaf_root_and_verify": _measure(verify_tree, iterations),
        "synthetic_registry_validate": _measure(validate_registry, max(1, iterations // 5)),
    }
    return {
        "benchmark": "ordinantia_offline_core",
        "iterations": iterations,
        "measurements": measurements,
        **{f"{name}_us": round(row["mean_us"], 3) for name, row in measurements.items()},
    }


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None) -> int:
    """Run the offline benchmark CLI and emit JSON timings."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=25, help="Benchmark iteration count.")
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = run_benchmarks(iterations=args.iterations)
    out = sys.stdout if stdout is None else stdout
    out.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
