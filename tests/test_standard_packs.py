# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — tests for standards.json, RIGOR StandardPack v1.1 compiler and OSCAL 1.1.2
"""Verify standards.json compilation, signer separation, live RIGOR parity and OSCAL 1.1.2."""

from __future__ import annotations

import copy
import hashlib
import importlib
import json
import os
import sys
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ordinantia.dry_run import (
    DRY_RUN_PACK_VERSION,
    DRY_RUN_SOURCE_URI_PREFIX,
    EphemeralSigningKey,
    compile_dry_run_standard_packs,
)
from ordinantia.jcs import rigor_canonical_digest
from ordinantia.standard_packs import (
    BASELINE_LICENCE,
    ED25519_ALGORITHM,
    ED25519_SIGNATURE_MESSAGE_PREFIX,
    ORDINANTIA_OSCAL_NS,
    OSCAL_VERSION,
    PACK_SCHEMA_VERSION,
    RIGOR_AUDIT_DOMAINS,
    STANDARD_PACK_SIGNATURE_DOMAIN,
    STANDARDS_REGISTRY_PATH,
    TRUST_STORE_SCHEMA_VERSION,
    PackSigner,
    compile_standard_packs,
    export_oscal_catalog,
    load_standards_registry,
    sealed_owner_decision_digests,
    validate_pack_licence,
)


class _MockCanonicalD10Signer:
    """Deterministic stand-in for a post-K2 D10 canonical pack signer (non-dry-run)."""

    def __init__(self, key_id: str) -> None:
        self._key_id = key_id
        self._priv = Ed25519PrivateKey.generate()
        self.public_key_hex = (
            self._priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        )

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign_pack_payload_digest(self, payload_digest: str) -> str:
        domain_bytes = STANDARD_PACK_SIGNATURE_DOMAIN.encode("ascii")
        msg = (
            ED25519_SIGNATURE_MESSAGE_PREFIX
            + len(domain_bytes).to_bytes(2, "big")
            + domain_bytes
            + bytes.fromhex(payload_digest)
        )
        return self._priv.sign(msg).hex()

    def canonical_trust_store(self) -> dict[str, object]:
        key_fields = {
            "algorithm": ED25519_ALGORITHM,
            "key_id": self._key_id,
            "public_key_hex": self.public_key_hex,
        }
        key_record = {**key_fields, "key_digest": rigor_canonical_digest(key_fields)}
        store_fields: dict[str, object] = {
            "schema_version": TRUST_STORE_SCHEMA_VERSION,
            "keys": [key_record],
        }
        return {**store_fields, "trust_store_digest": rigor_canonical_digest(store_fields)}


def _load_rigor_modules() -> tuple[Any, Any] | None:
    """Import sibling RIGOR-FOUNDRY StandardPack and VerificationTrustStore if available."""
    env_src = os.environ.get("RIGOR_FOUNDRY_SRC")
    candidates = [
        *([] if not env_src else [Path(env_src)]),
        Path(__file__).resolve().parents[1].parent / "RIGOR-FOUNDRY" / "src",
    ]
    for candidate in candidates:
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
    try:
        sp_mod = importlib.import_module("rigor_foundry.standard_pack")
        tr_mod = importlib.import_module("rigor_foundry.trust")
    except ImportError:  # pragma: no cover
        return None  # pragma: no cover
    return sp_mod.StandardPack, tr_mod.VerificationTrustStore


def test_signer_is_required_and_dry_run_is_isolated() -> None:
    """compile_standard_packs requires an explicit signer and blocks dry-run key release leaks."""
    reg = load_standards_registry(STANDARDS_REGISTRY_PATH)
    entries = cast(list[dict[str, object]], reg["standards"])
    assert len(entries) == 59
    assert all(
        e["version_confirmation_needed"] is True
        for e in entries
        if not e.get("upstream_source_verified", False)
    )
    by_id = {str(e["standard_id"]): e for e in entries}
    assert "iec-iso-63712" not in by_id
    assert by_id["ieee-p7131"]["class"] == "WATCH"
    assert by_id["irtf-rfc-9340"]["class"] == "WATCH"
    assert by_id["iso-37002-eu-2019-1937"]["class"] == "WHEN"
    assert by_id["iso-37002-eu-2019-1937"]["scope_domain"] == "corporate-records"
    assert by_id["endf-6"]["class"] == "WHEN"

    # R1: no default signer exists on compile_standard_packs
    with pytest.raises(TypeError):
        compile_standard_packs(reg)  # type: ignore[call-arg]

    # R1: dry-run key refused for non-dry-run release version or URI
    dry_key = EphemeralSigningKey.generate_ephemeral("ephemeral-dry-run-k1")
    assert isinstance(dry_key, PackSigner)
    with pytest.raises(ValueError, match="dry-run"):
        compile_standard_packs(reg, signer=dry_key)
    with pytest.raises(ValueError, match="dry-run"):
        compile_standard_packs(reg, signer=dry_key, pack_version=DRY_RUN_PACK_VERSION)
    with pytest.raises(ValueError, match="dry-run"):
        compile_dry_run_standard_packs(reg, pack_version="1.0.0")
    with pytest.raises(ValueError, match="dry-run"):
        compile_dry_run_standard_packs(reg, source_uri_prefix="urn:anulum:ordinantia:standards")

    # R1: explicit dry-run compilation marks every pack inside the signed payload
    dry_packs, dry_store = compile_dry_run_standard_packs(reg, signing_key=dry_key)
    assert set(dry_packs) == {
        "uwg-now-core",
        "uwg-adopt-engineering",
        "uwg-domain-regulatory",
        "uwg-watch-horizon",
    }
    for pack_id, pack in dry_packs.items():
        assert pack["version"] == DRY_RUN_PACK_VERSION
        assert pack["source_uri"] == f"{DRY_RUN_SOURCE_URI_PREFIX}:{pack_id}"
        assert pack["schema_version"] == PACK_SCHEMA_VERSION
        assert pack["signature_domain"] == STANDARD_PACK_SIGNATURE_DOMAIN
        controls = cast(list[dict[str, object]], pack["controls"])
        assert len(controls) >= 1
        for ctrl in controls:
            assert str(ctrl["control_id"]).startswith(f"{pack_id}/")
            assert ctrl["domain"] in RIGOR_AUDIT_DOMAINS
            assert "evidence" in ctrl and "remediation" in ctrl
    assert dry_store["schema_version"] == TRUST_STORE_SCHEMA_VERSION

    # R1: canonical signer path returns packs only (trust store supplied separately)
    prod_signer = _MockCanonicalD10Signer("d10-pack-signing-k2-test")
    prod_packs = compile_standard_packs(reg, signer=prod_signer)
    assert isinstance(prod_packs, dict)
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(prod_signer.public_key_hex))
    domain_bytes = STANDARD_PACK_SIGNATURE_DOMAIN.encode("ascii")
    for pack_id, pack in prod_packs.items():
        assert pack["version"] == "1.0.0"
        assert pack["source_uri"] == f"urn:anulum:ordinantia:standards:{pack_id}"
        sig = cast(dict[str, str], pack["signature"])
        assert sig["algorithm"] == ED25519_ALGORITHM
        msg = (
            ED25519_SIGNATURE_MESSAGE_PREFIX
            + len(domain_bytes).to_bytes(2, "big")
            + domain_bytes
            + bytes.fromhex(sig["payload_digest"])
        )
        pub.verify(bytes.fromhex(sig["signature_hex"]), msg)


def test_live_rigor_standard_pack_and_trust_store_parity() -> None:
    """Live RIGOR StandardPack.from_dict + VerificationTrustStore parity & negative controls."""
    loaded = _load_rigor_modules()
    if loaded is None:  # pragma: no cover
        pytest.skip("rigor_foundry not available on this host")  # pragma: no cover
    standard_pack_cls, trust_store_cls = loaded

    reg = load_standards_registry(STANDARDS_REGISTRY_PATH)
    dry_packs, dry_store_dict = compile_dry_run_standard_packs(reg)
    dry_store = trust_store_cls.from_dict(dry_store_dict)

    prod_signer = _MockCanonicalD10Signer("d10-canonical-store-k2")
    prod_packs = compile_standard_packs(reg, signer=prod_signer)
    prod_store = trust_store_cls.from_dict(prod_signer.canonical_trust_store())

    # All 4 dry-run packs and 4 canonical-signer packs load and verify against their own stores
    for pack_dict in dry_packs.values():
        sp = standard_pack_cls.from_dict(pack_dict)
        sig = sp.signature
        assert dry_store.verify(
            key_id=sig.key_id,
            algorithm=sig.algorithm,
            signature_domain=sig.signature_domain,
            payload_digest=sig.payload_digest,
            signature_hex=sig.signature_hex,
        )
        # R1 negative control: dry-run pack MUST NOT verify against a non-dry-run trust store
        assert not prod_store.verify(
            key_id=sig.key_id,
            algorithm=sig.algorithm,
            signature_domain=sig.signature_domain,
            payload_digest=sig.payload_digest,
            signature_hex=sig.signature_hex,
        )

    sample_pack = copy.deepcopy(prod_packs["uwg-now-core"])
    sp_ok = standard_pack_cls.from_dict(sample_pack)
    assert prod_store.verify(
        key_id=sp_ok.signature.key_id,
        algorithm=sp_ok.signature.algorithm,
        signature_domain=sp_ok.signature.signature_domain,
        payload_digest=sp_ok.signature.payload_digest,
        signature_hex=sp_ok.signature.signature_hex,
    )

    # Negative control 1: tampered control title refused by StandardPack.from_dict
    tampered = copy.deepcopy(sample_pack)
    cast(list[dict[str, object]], tampered["controls"])[0]["title"] = "Tampered title"
    with pytest.raises(ValueError, match="digest"):
        standard_pack_cls.from_dict(tampered)

    # Negative control 2: wrong signature domain refused by VerificationTrustStore.verify
    assert not prod_store.verify(
        key_id=sp_ok.signature.key_id,
        algorithm=sp_ok.signature.algorithm,
        signature_domain="rigor-foundry.reviewer-attestation.v1",
        payload_digest=sp_ok.signature.payload_digest,
        signature_hex=sp_ok.signature.signature_hex,
    )

    # Negative control 3: different key under the same key_id refused
    rogue_signer = _MockCanonicalD10Signer("d10-canonical-store-k2")
    rogue_packs = compile_standard_packs(reg, signer=rogue_signer)
    rogue_sp = standard_pack_cls.from_dict(rogue_packs["uwg-now-core"])
    assert not prod_store.verify(
        key_id=rogue_sp.signature.key_id,
        algorithm=rogue_sp.signature.algorithm,
        signature_domain=rogue_sp.signature.signature_domain,
        payload_digest=rogue_sp.signature.payload_digest,
        signature_hex=rogue_sp.signature.signature_hex,
    )


def test_oscal_catalog_namespace_and_resolved_licence_decisions(tmp_path: Path) -> None:
    """OSCAL props carry organisation ns (N2) and V04-NOTE-06 resolves decision files (N3)."""
    reg = load_standards_registry(STANDARDS_REGISTRY_PATH)
    oscal = export_oscal_catalog(reg)
    cat = cast(dict[str, object], oscal["catalog"])
    meta = cast(dict[str, object], cat["metadata"])
    assert meta["oscal-version"] == OSCAL_VERSION
    groups = cast(list[dict[str, object]], cat["groups"])
    total_controls = 0
    for grp in groups:
        for ctrl in cast(list[dict[str, object]], grp["controls"]):
            total_controls += 1
            for prop in cast(list[dict[str, str]], ctrl["props"]):
                assert prop["ns"] == ORDINANTIA_OSCAL_NS
    assert total_controls == len(cast(list[object], reg["standards"]))

    # Missing coord_root and flat coord_root handling in sealed_owner_decision_digests
    assert sealed_owner_decision_digests(tmp_path / "absent") == frozenset()
    flat_root = tmp_path / "flat"
    (flat_root / "sub").mkdir(parents=True)
    flat_rec = flat_root / "sub" / "OWNER_DECISION_flat.md"
    flat_rec.write_text("# Synthetic owner decision\n", encoding="utf-8")
    flat_sha = hashlib.sha256(flat_rec.read_bytes()).hexdigest()
    assert flat_sha in sealed_owner_decision_digests(flat_root)

    # Structured planning/handovers coord_root matching flagship checker F32
    coord = tmp_path / "coord"
    (coord / "handovers" / "ALPHA").mkdir(parents=True)
    rec = coord / "handovers" / "ALPHA" / "OWNER_DECISION_20261207T000000Z_hybrid.md"
    rec.write_text("# Recorded hybrid licence owner decision\n", encoding="utf-8")
    rec_sha = hashlib.sha256(rec.read_bytes()).hexdigest()
    citation = f"Decision record: sha256:{rec_sha}"

    assert validate_pack_licence(BASELINE_LICENCE) == BASELINE_LICENCE
    with pytest.raises(ValueError, match="V04-NOTE-06"):
        validate_pack_licence("Apache-2.0 AND AGPL-3.0-or-later")
    with pytest.raises(ValueError, match="V04-NOTE-06"):
        validate_pack_licence(
            "Apache-2.0",
            hybrid_owner_decision_ref="arbitrary-unformatted-ref",
            coord_root=coord,
        )
    with pytest.raises(ValueError, match="V04-NOTE-06"):
        validate_pack_licence(
            "Apache-2.0",
            hybrid_owner_decision_ref=f"Decision record: sha256:{'0' * 64}",
            coord_root=coord,
        )
    with pytest.raises(ValueError, match="V04-NOTE-06"):
        validate_pack_licence(
            "Apache-2.0",
            hybrid_owner_decision_ref=citation,
        )

    signed_lic = validate_pack_licence(
        "Apache-2.0 AND AGPL-3.0-or-later",
        hybrid_owner_decision_ref=citation,
        coord_root=coord,
    )
    assert signed_lic == f"Apache-2.0 AND AGPL-3.0-or-later ({citation})"

    # Decision record digest is bound into the signed pack payload
    signer = _MockCanonicalD10Signer("d10-hybrid-test")
    packs_h = compile_standard_packs(
        reg,
        signer=signer,
        licence="Apache-2.0 AND AGPL-3.0-or-later",
        hybrid_owner_decision_ref=citation,
        sealed_decision_digests={rec_sha},
    )
    assert all(p["licence"] == signed_lic for p in packs_h.values())


def test_standards_registry_rejects_corrupted_entries(tmp_path: Path) -> None:
    """Every validation branch in load_standards_registry fails closed."""
    base = load_standards_registry(STANDARDS_REGISTRY_PATH)
    sample = copy.deepcopy(cast(list[dict[str, object]], base["standards"])[0])

    bad_payloads: list[object] = [
        [],
        {"standards": []},
        {"standards": ["not-an-object"]},
        {"standards": [{**sample, "standard_id": ""}]},
        {"standards": [sample, sample]},
        {"standards": [{**sample, "class": "INVALID"}]},
        {"standards": [{**sample, "audit_domain": "unknown-domain"}]},
        {"standards": [{**sample, "target_level": "gold"}]},
        {"standards": [{**sample, "severity": "P9"}]},
        {"standards": [{**sample, "version_confirmation_needed": "yes"}]},
        {
            "standards": [
                {
                    **sample,
                    "upstream_source_verified": False,
                    "version_confirmation_needed": False,
                }
            ]
        },
    ]
    for idx, payload in enumerate(bad_payloads):
        p = tmp_path / f"bad_{idx}.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError):
            load_standards_registry(p)
