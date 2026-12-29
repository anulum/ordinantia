# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — issue a plan admission in the pinned RIGOR interpreter
"""Return only the public result of an in-memory evaluation."""

from __future__ import annotations

import base64
import json
import sys
from importlib import import_module
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey


def _issue(src: Path, request: dict[str, Any]) -> dict[str, Any]:
    sys.path.insert(0, str(src))
    admission = import_module("rigor_foundry.plan_admission")
    evaluation = import_module("rigor_foundry.plan_evaluation")
    version = import_module("rigor_foundry.version")
    for module in (admission, evaluation, version):
        assert module.__file__ and Path(module.__file__).resolve().parent == src / "rigor_foundry"
    claim = admission.AdmissionClaim(**request["claim"], rigor_foundry_version=version.__version__)
    gate = admission.GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), 1)
    try:
        result = admission.emit_plan_admission(
            request["change"],
            claim,
            gate,
            findings=request["findings"],
            prior_definitions=request["prior"],
        )
    except ValueError as error:
        return {"refused": str(error)}
    return {
        "bundle": result.key_bundle,
        "stem": result.attester_key_id,
        "envelope": base64.b64encode(result.envelope).decode("ascii"),
        "sha256": result.envelope_sha256,
        "version": version.__version__,
    }


if __name__ == "__main__":
    if not __debug__ or not sys.flags.isolated:
        raise RuntimeError("Run the RIGOR emitter with -I and assertions enabled.")
    print(json.dumps(_issue(Path(sys.argv[1]).resolve(strict=True), json.load(sys.stdin.buffer))))
