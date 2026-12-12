# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — independent RIGOR signature checks
"""Consume public pack and trust-store JSON in the RIGOR interpreter."""

from __future__ import annotations

import copy
import importlib
import json
import sys
from pathlib import Path
from typing import Any


def _verify(store: Any, pack: Any, domain: str | None = None) -> bool:
    sig = pack.signature
    return bool(
        store.verify(
            key_id=sig.key_id,
            algorithm=sig.algorithm,
            signature_domain=domain or sig.signature_domain,
            payload_digest=sig.payload_digest,
            signature_hex=sig.signature_hex,
        )
    )


def _consume(src: Path, batch: dict[str, Any]) -> list[str]:
    sys.path.insert(0, str(src))
    packs = importlib.import_module("rigor_foundry.standard_pack")
    trust = importlib.import_module("rigor_foundry.trust")
    for module in (packs, trust):
        if not module.__file__ or Path(module.__file__).resolve().parent != src / "rigor_foundry":
            raise ImportError(f"Unexpected RIGOR source for {module.__name__}")
    parse = packs.StandardPack.from_dict
    dry_store = trust.VerificationTrustStore.from_dict(batch["dry_store"])
    store = trust.VerificationTrustStore.from_dict(batch["canonical_store"])
    verified = []
    for key, raw in batch["canonical"].items():
        dry = parse(batch["dry"][key])
        canonical = parse(raw)
        assert _verify(dry_store, dry) and not _verify(store, dry)
        assert _verify(store, canonical) and not _verify(dry_store, canonical)
        assert not _verify(store, canonical, "rigor-foundry.reviewer-attestation.v1")
        assert not _verify(store, parse(batch["rogue"][key]))
        tampered = copy.deepcopy(raw)
        tampered["controls"][0]["title"] += " (tampered)"
        try:
            parse(tampered)
        except ValueError as exc:
            if "digest" not in str(exc):
                raise
        else:
            raise AssertionError(f"RIGOR accepted changed controls for {key}")
        verified.append(key)
    return sorted(verified)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Signature checks require assertions")
    print(json.dumps(_consume(Path(sys.argv[1]), json.load(sys.stdin.buffer))))
