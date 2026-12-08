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
import sys
import time
from collections.abc import Sequence
from typing import TextIO

from ordinantia.crypto import (
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
)
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.registries import SYNTHETIC_REGISTRY_DIR, validate_registries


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

    jcs_start = time.perf_counter_ns()
    for _ in range(iterations):
        canonicalise_jcs(sample_doc)
        jcs_sha256(sample_doc)
    jcs_us = (time.perf_counter_ns() - jcs_start) / (1000.0 * iterations)

    merkle_start = time.perf_counter_ns()
    for _ in range(iterations):
        root = compute_merkle_root(leaves)
        proof = generate_inclusion_proof(leaves, 17)
        verify_inclusion_proof(leaves[17], proof, root)
    merkle_us = (time.perf_counter_ns() - merkle_start) / (1000.0 * iterations)

    reg_start = time.perf_counter_ns()
    for _ in range(max(1, iterations // 5)):
        errors = validate_registries(SYNTHETIC_REGISTRY_DIR)
        if errors:
            raise RuntimeError(f"synthetic registry validation failed: {errors}")
    reg_runs = max(1, iterations // 5)
    reg_us = (time.perf_counter_ns() - reg_start) / (1000.0 * reg_runs)

    return {
        "benchmark": "ordinantia_offline_core",
        "iterations": iterations,
        "jcs_canonicalise_and_digest_us": round(jcs_us, 3),
        "merkle_32_leaf_root_and_verify_us": round(merkle_us, 3),
        "synthetic_registry_validate_us": round(reg_us, 3),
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
