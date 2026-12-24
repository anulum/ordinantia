# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — hybrid post-quantum DSSE, delegation, KAT and RFC 9162 Merkle tests
"""Verify NIST ACVP FIPS 204 KATs, non-separable hybrid DSSE, delegations and RFC 9162 proofs."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ordinantia.crypto import (
    CUSTODY_SCOPE_NOTICE,
    DELEGATION_PAYLOAD_TYPE,
    HYBRID_DSSE_CONTEXT,
    HYBRID_DSSE_DOMAIN,
    HYBRID_DSSE_DRY_RUN_CONTEXT,
    HYBRID_DSSE_DRY_RUN_DOMAIN,
    MIN_OPENSSL_VERSION_NUMBER,
    RAW_PUBKEY_LENGTHS,
    RAW_SIGNATURE_LENGTHS,
    REVOCATIONS_PAYLOAD_TYPE,
    ROLE_REQUIRED_PQC_ALG,
    VALID_ROLES,
    AnchoredTime,
    CryptoBackendError,
    CryptoError,
    CryptoVerificationError,
    MerkleConsistencyProof,
    MerkleInclusionProof,
    build_key_bundle,
    compute_key_bundle_digest64,
    compute_key_stem,
    compute_merkle_root,
    decode_key_bundle_pubkeys,
    decode_strict_base64,
    dsse_pae,
    generate_consistency_proof,
    generate_inclusion_proof,
    hybrid_dsse_preimage,
    merkle_leaf_hash,
    merkle_node_hash,
    parse_dsse_keyid,
    parse_utc_timestamp,
    scope_contains,
    sign_hybrid_dsse,
    verify_bare_pae_ed25519,
    verify_consistency_proof,
    verify_delegation_chain,
    verify_distinct_author_reviewer_stems,
    verify_hybrid_dsse,
    verify_inclusion_proof,
    verify_mldsa_via_pinned_liboqs,
    verify_pqc_backend_floor,
)
from ordinantia.jcs import IJSON_MAX_INTEGER
from ordinantia.schema_validation import load_schema

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ANCHOR_HEX = "d" * 64


@dataclass(frozen=True)
class _HybridIdentity:
    ed_priv: Ed25519PrivateKey
    pqc_priv: MLDSA65PrivateKey | MLDSA87PrivateKey
    bundle: dict[str, object]
    stem: str


def _make_identity(role: str, epoch: int = 1) -> _HybridIdentity:
    ed_priv = Ed25519PrivateKey.generate()
    pqc_priv: MLDSA65PrivateKey | MLDSA87PrivateKey = (
        MLDSA87PrivateKey.generate() if role == "root" else MLDSA65PrivateKey.generate()
    )
    bundle = build_key_bundle(role, epoch, ed_priv.public_key(), pqc_priv.public_key())
    return _HybridIdentity(
        ed_priv=ed_priv,
        pqc_priv=pqc_priv,
        bundle=bundle,
        stem=compute_key_stem(bundle),
    )


def _signed_json(
    identity: _HybridIdentity,
    payload_type: str,
    obj: object,
    *,
    dry_run: bool = False,
) -> dict[str, object]:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sign_hybrid_dsse(
        payload_type,
        raw,
        identity.bundle,
        identity.ed_priv,
        identity.pqc_priv,
        dry_run=dry_run,
    )


class _StubFunc:
    def __init__(self, impl: Any) -> None:
        self._impl = impl
        self.argtypes: list[Any] = []
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._impl(*args)


class _StubLibOqs:
    def __init__(self, *, handle: int, verify_rc: int) -> None:
        self.freed: list[int] = []
        self.OQS_SIG_new = _StubFunc(lambda _alg: handle)
        self.OQS_SIG_free = _StubFunc(lambda ptr: self.freed.append(int(ptr)))
        self.OQS_SIG_verify_with_ctx_str = _StubFunc(lambda *_args: verify_rc)


def test_pqc_backend_floor_and_pinned_liboqs_verifier(tmp_path: Path) -> None:
    """Isolated OpenSSL >= 3.5 floor and memory-safe, race-free liboqs FFI fail closed."""
    assert verify_pqc_backend_floor() >= MIN_OPENSSL_VERSION_NUMBER
    with pytest.raises(CryptoBackendError, match="below required FIPS 204 floor"):
        verify_pqc_backend_floor(0x300000D0)

    fake_so = tmp_path / "liboqs.so"
    fake_so.write_bytes(b"pinned-liboqs-binary")
    pin = hashlib.sha256(b"pinned-liboqs-binary").hexdigest()
    pk65 = b"\x01" * RAW_PUBKEY_LENGTHS["ml-dsa-65"]
    sig65 = b"\x02" * RAW_SIGNATURE_LENGTHS["ml-dsa-65"]
    pk87 = b"\x03" * RAW_PUBKEY_LENGTHS["ml-dsa-87"]
    sig87 = b"\x04" * RAW_SIGNATURE_LENGTHS["ml-dsa-87"]

    loader_calls: list[str] = []

    def _never_called(path: str) -> Any:
        loader_calls.append(path)
        raise AssertionError("cdll_loader must not be invoked on invalid inputs")

    with pytest.raises(CryptoVerificationError, match="unsupported ML-DSA algorithm"):
        verify_mldsa_via_pinned_liboqs(
            fake_so, pin, "ml-dsa-44", pk65, b"m", sig65, cdll_loader=_never_called
        )
    # R2: short public_key or wrong-length signature MUST fail BEFORE any native call
    with pytest.raises(CryptoVerificationError, match="public_key length mismatch"):
        verify_mldsa_via_pinned_liboqs(
            fake_so, pin, "ml-dsa-65", b"short-pk", b"m", sig65, cdll_loader=_never_called
        )
    with pytest.raises(CryptoVerificationError, match="signature length mismatch"):
        verify_mldsa_via_pinned_liboqs(
            fake_so, pin, "ml-dsa-65", pk65, b"m", b"short-sig", cdll_loader=_never_called
        )
    with pytest.raises(CryptoBackendError, match="SHA-256 pin mismatch"):
        verify_mldsa_via_pinned_liboqs(
            fake_so, "0" * 64, "ml-dsa-65", pk65, b"m", sig65, cdll_loader=_never_called
        )
    symlink_so = tmp_path / "symlink_liboqs.so"
    symlink_so.symlink_to(fake_so)
    with pytest.raises(OSError):
        verify_mldsa_via_pinned_liboqs(
            symlink_so, pin, "ml-dsa-65", pk65, b"m", sig65, cdll_loader=_never_called
        )
    assert loader_calls == []

    null_lib = _StubLibOqs(handle=0, verify_rc=0)
    with pytest.raises(CryptoBackendError, match="did not enable"):
        verify_mldsa_via_pinned_liboqs(
            fake_so, pin, "ml-dsa-87", pk87, b"m", sig87, cdll_loader=lambda _p: null_lib
        )

    fail_lib = _StubLibOqs(handle=42, verify_rc=-1)
    with pytest.raises(CryptoVerificationError, match="verification failed"):
        verify_mldsa_via_pinned_liboqs(
            fake_so,
            pin,
            "ml-dsa-65",
            pk65,
            b"m",
            sig65,
            context=HYBRID_DSSE_CONTEXT,
            cdll_loader=lambda _p: fail_lib,
        )
    assert fail_lib.freed == [42]

    # A restrictive creation mask must never be relaxed on the caller's behalf.
    previous_mask = os.umask(0o177)
    try:
        with pytest.raises(CryptoBackendError, match="private directory"):
            verify_mldsa_via_pinned_liboqs(
                fake_so, pin, "ml-dsa-65", pk65, b"m", sig65, cdll_loader=_never_called
            )
    finally:
        os.umask(previous_mask)
    assert not loader_calls

    # R2: confirm cdll_loader receives a private 0700 copy of the exact hashed bytes
    loaded_paths: list[Path] = []
    ok_lib = _StubLibOqs(handle=99, verify_rc=0)

    def _recording_loader(path: str) -> Any:
        loaded = Path(path)
        loaded_paths.append(loaded)
        assert loaded != fake_so
        assert hashlib.sha256(loaded.read_bytes()).hexdigest() == pin
        assert (loaded.parent.stat().st_mode & 0o777) == 0o700
        return ok_lib

    verify_mldsa_via_pinned_liboqs(
        fake_so,
        pin,
        "ml-dsa-65",
        pk65,
        b"m",
        sig65,
        context=HYBRID_DSSE_CONTEXT,
        cdll_loader=_recording_loader,
    )
    assert ok_lib.freed == [99]
    assert len(loaded_paths) == 1
    assert not loaded_paths[0].exists()

    # Optional live cross-library interop against a locally pinned liboqs shared library
    env_path = os.environ.get("ORDINANTIA_TEST_LIBOQS_PATH")
    env_sha = os.environ.get("ORDINANTIA_TEST_LIBOQS_SHA256")
    if env_path and env_sha:
        priv = MLDSA65PrivateKey.generate()
        pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        msg = b"cross-library-fips204-context-check"
        sig = priv.sign(msg, context=HYBRID_DSSE_CONTEXT)
        verify_mldsa_via_pinned_liboqs(
            Path(env_path), env_sha, "ml-dsa-65", pub_raw, msg, sig, context=HYBRID_DSSE_CONTEXT
        )
        with pytest.raises(CryptoVerificationError):
            verify_mldsa_via_pinned_liboqs(
                Path(env_path), env_sha, "ml-dsa-65", pub_raw, msg, sig, context=b"wrong-context"
            )


def test_nist_acvp_fips204_keygen_and_sigver_kats() -> None:
    """Official NIST ACVP FIPS 204 ML-DSA-65 and ML-DSA-87 keyGen and sigVer KAT vectors."""
    kats = json.loads((FIXTURES / "nist_acvp_fips204_kats.json").read_text(encoding="utf-8"))

    # keyGen KATs (tcId=26 ML-DSA-65, tcId=51 ML-DSA-87)
    kg65 = kats["keyGen"]["ML-DSA-65"]
    pk65 = (
        MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(kg65["seed_hex"]))
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    assert len(pk65) == kg65["pk_len"] == 1952
    assert hashlib.sha256(pk65).hexdigest() == kg65["pk_sha256"]

    kg87 = kats["keyGen"]["ML-DSA-87"]
    pk87 = (
        MLDSA87PrivateKey.from_seed_bytes(bytes.fromhex(kg87["seed_hex"]))
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    assert len(pk87) == kg87["pk_len"] == 2592
    assert hashlib.sha256(pk87).hexdigest() == kg87["pk_sha256"]

    # sigVer KATs (pure external with context: pass tcId=32/63, fail tcId=31/61)
    for alg_name, pub_cls in (("ML-DSA-65", MLDSA65PublicKey), ("ML-DSA-87", MLDSA87PublicKey)):
        pass_vec = kats["sigVer"][alg_name]["pass"]
        pub_ok = pub_cls.from_public_bytes(bytes.fromhex(pass_vec["pk_hex"]))
        sig_ok = bytes.fromhex(pass_vec["signature_hex"])
        msg_ok = bytes.fromhex(pass_vec["message_hex"])
        ctx_ok = bytes.fromhex(pass_vec["context_hex"])
        pub_ok.verify(sig_ok, msg_ok, context=ctx_ok)
        with pytest.raises(InvalidSignature):
            pub_ok.verify(sig_ok, msg_ok, context=b"wrong-context")

        fail_vec = kats["sigVer"][alg_name]["fail"]
        pub_bad = pub_cls.from_public_bytes(bytes.fromhex(fail_vec["pk_hex"]))
        with pytest.raises(InvalidSignature):
            pub_bad.verify(
                bytes.fromhex(fail_vec["signature_hex"]),
                bytes.fromhex(fail_vec["message_hex"]),
                context=bytes.fromhex(fail_vec["context_hex"]),
            )


def test_deterministic_keyid_vector_and_strict_bundle_validation() -> None:
    """Reproduce exact canonical keyid vector and enforce strict raw key decoding separately."""
    d10_vector: dict[str, object] = {
        "schema": "gotm-key-bundle.v1",
        "role": "rigor_gate",
        "epoch": 1,
        "algs": ["ed25519", "ml-dsa-65"],
        "pubkeys": {
            "ed25519": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "ml-dsa-65": "TEST_MLDSA65_PUBKEY_PLACEHOLDER_VECTOR_ONLY",
        },
    }
    expected_digest = "1b73e560905b926d1056e683c56a153169b7eb231b3c399c3f270b6d9246ad71"
    assert compute_key_bundle_digest64(d10_vector) == expected_digest
    expected_stem = f"gotm:key:rigor_gate:e1:{expected_digest}"
    assert compute_key_stem(d10_vector) == expected_stem

    parsed_ed = parse_dsse_keyid(f"{expected_stem}:ed25519")
    assert parsed_ed.role == "rigor_gate"
    assert parsed_ed.epoch == 1
    assert parsed_ed.digest64 == expected_digest
    assert parsed_ed.alg == "ed25519"
    assert parsed_ed.stem == expected_stem

    # Placeholder ml-dsa-65 fails cryptographic key decoding (strict padded base64 + byte length)
    with pytest.raises(CryptoVerificationError, match="not valid standard base64"):
        decode_key_bundle_pubkeys(d10_vector)

    # Strict base64 & bundle error branches
    assert decode_strict_base64("AAAA", field_name="f") == b"\x00\x00\x00"
    with pytest.raises(CryptoVerificationError, match="not valid standard base64"):
        decode_strict_base64("€€€€", field_name="f")
    with pytest.raises(CryptoVerificationError, match="not canonical padded standard base64"):
        decode_strict_base64("AB==", field_name="f")
    with pytest.raises(CryptoVerificationError, match="invalid gotm-key-bundle.v1"):
        compute_key_bundle_digest64({"schema": "wrong"})
    with pytest.raises(CryptoVerificationError, match="algs must match pubkeys"):
        compute_key_bundle_digest64({**d10_vector, "algs": ["ed25519", "ml-dsa-87"]})

    # Role / algorithm mismatch, unsupported verification alg, wrong length
    ident = _make_identity("rigor_gate")
    with pytest.raises(CryptoVerificationError, match="requires hybrid pubkeys"):
        decode_key_bundle_pubkeys({**ident.bundle, "role": "root"})
    with pytest.raises(CryptoVerificationError, match="unsupported verification key algorithm"):
        decode_key_bundle_pubkeys(
            {
                **ident.bundle,
                "algs": ["ed25519", "ml-dsa-65", "slh-dsa-shake-256f"],
                "pubkeys": {
                    **cast(dict[str, str], ident.bundle["pubkeys"]),
                    "slh-dsa-shake-256f": "AAAA",
                },
            }
        )
    with pytest.raises(CryptoVerificationError, match="length mismatch"):
        decode_key_bundle_pubkeys(
            {
                **ident.bundle,
                "pubkeys": {
                    **cast(dict[str, str], ident.bundle["pubkeys"]),
                    "ed25519": "AAAA",
                },
            }
        )

    # build_key_bundle error branches
    ed_pub = Ed25519PrivateKey.generate().public_key()
    pqc65_pub = MLDSA65PrivateKey.generate().public_key()
    pqc87_pub = MLDSA87PrivateKey.generate().public_key()
    with pytest.raises(CryptoError, match="unknown role"):
        build_key_bundle("bogus", 1, ed_pub, pqc65_pub)
    with pytest.raises(CryptoError, match="epoch must be >= 1"):
        build_key_bundle("rigor_gate", 0, ed_pub, pqc65_pub)
    with pytest.raises(CryptoError, match="ML-DSA-87"):
        build_key_bundle("root", 1, ed_pub, pqc65_pub)
    with pytest.raises(CryptoError, match="ML-DSA-65"):
        build_key_bundle("rigor_gate", 1, ed_pub, pqc87_pub)


def test_hybrid_dsse_roundtrip_stripping_bare_pae_truncated_keyid_and_dry_run() -> None:
    """Verify hybrid DSSE round-trip and mandatory negative vectors (stripping, bare PAE, etc.)."""
    gate = _make_identity("rigor_gate")
    other = _make_identity("reviewer")
    root = _make_identity("root")
    payload_type = "application/vnd.in-toto+json"
    payload = b'{"predicate":"ok"}'

    # Operational Ed25519 + ML-DSA-65 round-trip
    env = sign_hybrid_dsse(payload_type, payload, gate.bundle, gate.ed_priv, gate.pqc_priv)
    res = verify_hybrid_dsse(env, gate.bundle, expected_role="rigor_gate")
    assert res.stem == gate.stem
    assert res.role == "rigor_gate"
    assert res.epoch == 1
    assert res.payload == payload
    assert res.algorithms == ("ed25519", "ml-dsa-65")
    assert res.custody_notice == CUSTODY_SCOPE_NOTICE
    assert res.dry_run is False

    # Root Ed25519 + ML-DSA-87 round-trip
    root_env = sign_hybrid_dsse(payload_type, payload, root.bundle, root.ed_priv, root.pqc_priv)
    root_res = verify_hybrid_dsse(root_env, root.bundle, expected_role="root")
    assert root_res.algorithms == ("ed25519", "ml-dsa-87")

    # Negative 1 (Stripped Ed25519-only): MUST fail BOTH hybrid verifier AND bare-PAE verifier
    ed_raw = gate.ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    stripped = {
        "payloadType": env["payloadType"],
        "payload": env["payload"],
        "signatures": [cast(list[dict[str, str]], env["signatures"])[0]],
    }
    with pytest.raises(CryptoVerificationError, match="invalid hybrid_dsse.v1"):
        verify_hybrid_dsse(stripped, gate.bundle)
    with pytest.raises(CryptoVerificationError, match="bare-PAE Ed25519"):
        verify_bare_pae_ed25519(stripped, ed_raw)

    # Confirm verify_bare_pae_ed25519 genuinely accepts a bare-PAE Ed25519 envelope & handles errors
    pae = dsse_pae(payload_type, payload)
    bare_env = {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {
                "keyid": f"{gate.stem}:ed25519",
                "sig": base64.b64encode(gate.ed_priv.sign(pae)).decode("ascii"),
            }
        ],
    }
    verify_bare_pae_ed25519(bare_env, ed_raw)
    with pytest.raises(CryptoVerificationError, match="malformed DSSE"):
        verify_bare_pae_ed25519({"payloadType": 1}, ed_raw)
    with pytest.raises(CryptoVerificationError, match="no Ed25519 signature"):
        verify_bare_pae_ed25519(
            {**bare_env, "signatures": [{"keyid": f"{gate.stem}:ml-dsa-65", "sig": "AAAA"}]},
            ed_raw,
        )

    # Negative 2 (Bare-PAE hybrid signature): MUST fail hybrid verifier
    bare_hybrid = {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {
                "keyid": f"{gate.stem}:ed25519",
                "sig": base64.b64encode(gate.ed_priv.sign(pae)).decode("ascii"),
            },
            {
                "keyid": f"{gate.stem}:ml-dsa-65",
                "sig": base64.b64encode(
                    gate.pqc_priv.sign(pae, context=HYBRID_DSSE_CONTEXT)
                ).decode("ascii"),
            },
        ],
    }
    with pytest.raises(CryptoVerificationError, match="Ed25519 hybrid signature"):
        verify_hybrid_dsse(bare_hybrid, gate.bundle)

    # ML-DSA signed without required FIPS 204 context MUST fail
    preimage = hybrid_dsse_preimage(gate.stem, payload_type, payload)
    bad_ctx_env = copy.deepcopy(env)
    cast(list[dict[str, str]], bad_ctx_env["signatures"])[1]["sig"] = base64.b64encode(
        gate.pqc_priv.sign(preimage, context=b"")
    ).decode("ascii")
    with pytest.raises(CryptoVerificationError, match="ml-dsa-65 hybrid signature"):
        verify_hybrid_dsse(bad_ctx_env, gate.bundle)

    # Negative 3 (Truncated / display keyid & unknown keyid role)
    with pytest.raises(CryptoVerificationError, match="invalid or truncated"):
        parse_dsse_keyid("gotm:key:rigor_gate:e1:1b73e560905b926d…:ed25519")
    with pytest.raises(CryptoVerificationError, match="unknown keyid role"):
        parse_dsse_keyid(f"gotm:key:unknown_role:e1:{'a' * 64}:ed25519")

    # Negative 6 (Wrong role), stem mismatch, duplicate alg, missing PQC alg, key mismatch
    with pytest.raises(CryptoVerificationError, match="key role mismatch"):
        verify_hybrid_dsse(env, gate.bundle, expected_role="reviewer")
    with pytest.raises(CryptoVerificationError, match="signature stem mismatch"):
        verify_hybrid_dsse(env, other.bundle)
    dup_env = copy.deepcopy(env)
    dup_sigs = cast(list[dict[str, str]], dup_env["signatures"])
    dup_sigs[1]["keyid"] = dup_sigs[0]["keyid"]
    with pytest.raises(CryptoVerificationError, match="duplicate signature algorithm"):
        verify_hybrid_dsse(dup_env, gate.bundle)
    # R4: exact known-answer preimage vector + stem binding across epochs with the same raw keys
    assert HYBRID_DSSE_DOMAIN.encode("ascii") == HYBRID_DSSE_CONTEXT == b"gotm.hybrid-dsse.v1"
    assert (
        HYBRID_DSSE_DRY_RUN_DOMAIN.encode("ascii")
        == HYBRID_DSSE_DRY_RUN_CONTEXT
        == b"gotm.hybrid-dsse.v1.dry-run"
    )
    assert hybrid_dsse_preimage(gate.stem, "text/plain", b"hi") == (
        HYBRID_DSSE_CONTEXT + b"\x00" + gate.stem.encode("utf-8") + b"\x00DSSEv1 10 text/plain 2 hi"
    )
    assert hybrid_dsse_preimage(gate.stem, "text/plain", b"hi", dry_run=True) == (
        HYBRID_DSSE_DRY_RUN_CONTEXT
        + b"\x00"
        + gate.stem.encode("utf-8")
        + b"\x00DSSEv1 10 text/plain 2 hi"
    )
    gate_e2_bundle = build_key_bundle(
        "rigor_gate", 2, gate.ed_priv.public_key(), gate.pqc_priv.public_key()
    )
    gate_e2_stem = compute_key_stem(gate_e2_bundle)
    relabelled_epoch = copy.deepcopy(env)
    for entry in cast(list[dict[str, str]], relabelled_epoch["signatures"]):
        entry["keyid"] = entry["keyid"].replace(gate.stem, gate_e2_stem)
    with pytest.raises(CryptoVerificationError, match="Ed25519 hybrid signature"):
        verify_hybrid_dsse(relabelled_epoch, gate_e2_bundle)

    # N1: extra unverified signature entry MUST be rejected fail-closed
    extra_sig_env = copy.deepcopy(env)
    cast(list[dict[str, str]], extra_sig_env["signatures"]).append(
        {"keyid": f"{gate.stem}:ml-dsa-87", "sig": "AAAA"}
    )
    with pytest.raises(CryptoVerificationError, match="must contain exactly ed25519 and ml-dsa-65"):
        verify_hybrid_dsse(extra_sig_env, gate.bundle)

    wrong_alg_env = copy.deepcopy(env)
    cast(list[dict[str, str]], wrong_alg_env["signatures"])[1]["keyid"] = (
        f"{gate.stem}:slh-dsa-shake-256f"
    )
    with pytest.raises(CryptoVerificationError, match="must contain exactly ed25519 and ml-dsa-65"):
        verify_hybrid_dsse(wrong_alg_env, gate.bundle)
    with pytest.raises(CryptoError, match="Ed25519 private key does not match"):
        sign_hybrid_dsse(payload_type, payload, gate.bundle, other.ed_priv, gate.pqc_priv)
    with pytest.raises(CryptoError, match="ml-dsa-65 private key does not match"):
        sign_hybrid_dsse(payload_type, payload, gate.bundle, gate.ed_priv, other.pqc_priv)

    # R1: dry-run is cryptographically bound into domain + context; stripping or adding fails
    dry_env = sign_hybrid_dsse(
        payload_type, payload, gate.bundle, gate.ed_priv, gate.pqc_priv, dry_run=True
    )
    with pytest.raises(CryptoVerificationError, match="dry-run envelopes are refused"):
        verify_hybrid_dsse(dry_env, gate.bundle)
    assert verify_hybrid_dsse(dry_env, gate.bundle, allow_dry_run=True).dry_run is True

    stripped_dry_env = copy.deepcopy(dry_env)
    stripped_dry_env.pop("dry_run")
    with pytest.raises(CryptoVerificationError, match="Ed25519 hybrid signature"):
        verify_hybrid_dsse(stripped_dry_env, gate.bundle)
    with pytest.raises(CryptoVerificationError, match="Ed25519 hybrid signature"):
        verify_hybrid_dsse(stripped_dry_env, gate.bundle, allow_dry_run=True)

    promoted_dry_env = {**env, "dry_run": True}
    with pytest.raises(CryptoVerificationError, match="Ed25519 hybrid signature"):
        verify_hybrid_dsse(promoted_dry_env, gate.bundle, allow_dry_run=True)

    # Distinct author / reviewer stem policy
    verify_distinct_author_reviewer_stems(gate.stem, other.stem)
    with pytest.raises(CryptoVerificationError, match="must be distinct"):
        verify_distinct_author_reviewer_stems(gate.stem, gate.stem)
    with pytest.raises(CryptoVerificationError, match="invalid logical key stem"):
        verify_distinct_author_reviewer_stems("gotm:key:rigor_gate:e1:short…", other.stem)


def test_anchored_time_scope_delegation_chain_and_scoped_revocations() -> None:
    """Verify anchored time, root->intermediate->leaf chain, revocations and all negative cases."""
    # Negative 4 (Unanchored / backdated signer-claimed time refused)
    with pytest.raises(CryptoVerificationError, match="signer-claimed time is refused"):
        AnchoredTime("2026-12-08T00:00:00Z", "payload_claimed", ANCHOR_HEX)
    with pytest.raises(CryptoVerificationError, match="anchor_digest"):
        AnchoredTime("2026-12-08T00:00:00Z", "rfc9162_sth_inclusion", "not-hex")
    with pytest.raises(CryptoVerificationError, match="invalid RFC 3339"):
        parse_utc_timestamp("2026-12-08 00:00:00")
    with pytest.raises(CryptoVerificationError, match="invalid calendar"):
        parse_utc_timestamp("2026-02-30T00:00:00Z")

    t_mid = AnchoredTime("2026-12-08T12:00:00Z", "rfc9162_sth_inclusion", ANCHOR_HEX)
    t_early = AnchoredTime("2026-12-07T00:00:00Z", "hub_sequencer_anchor", ANCHOR_HEX)
    t_late = AnchoredTime("2029-01-01T00:00:00Z", "rfc3161_tsa", ANCHOR_HEX)

    # Scope containment checks
    assert scope_contains("*", "SYNAPSE-CHANNEL/seat-1") is True
    assert scope_contains("SYNAPSE-CHANNEL/*", "SYNAPSE-CHANNEL/seat-1") is True
    assert scope_contains("SYNAPSE-CHANNEL/seat-1", "SYNAPSE-CHANNEL/seat-1") is True
    assert scope_contains("SYNAPSE-CHANNEL/*", "*") is False
    assert scope_contains("SYNAPSE-CHANNEL/*", "RIGOR-FOUNDRY/seat-1") is False
    assert scope_contains("SYNAPSE-CHANNEL/seat-1", "SYNAPSE-CHANNEL/seat-2") is False
    assert scope_contains("bad scope", "SYNAPSE-CHANNEL/seat-1") is False

    # Build Root -> Group Intermediate -> Leaf Reviewer + Scoped Revocation Delegate
    root = _make_identity("root", epoch=1)
    inter = _make_identity("group_intermediate", epoch=1)
    leaf = _make_identity("reviewer", epoch=1)
    rev_del = _make_identity("revocation_delegate", epoch=1)
    committer = _make_identity("committer_seat", epoch=1)

    root_trust: dict[str, object] = {
        "schema_version": "root_trust.v1",
        "root_stem": root.stem,
        "root_key_bundle": root.bundle,
        "not_before_utc": "2026-12-08T00:00:00Z",
        "not_after_utc": "2028-12-08T00:00:00Z",
        "cutover_merkle_seq": 0,
    }
    inter_cert: dict[str, object] = {
        "schema_version": "delegation_certificate.v1",
        "issuer_stem": root.stem,
        "subject_stem": inter.stem,
        "subject_key_bundle": inter.bundle,
        "allowed_roles": ["group_intermediate"],
        "delegation_scope": "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/*",
        "epoch": 1,
        "not_before_utc": "2026-12-08T00:00:00Z",
        "not_after_utc": "2027-12-08T00:00:00Z",
    }
    leaf_cert: dict[str, object] = {
        "schema_version": "delegation_certificate.v1",
        "issuer_stem": inter.stem,
        "subject_stem": leaf.stem,
        "subject_key_bundle": leaf.bundle,
        "allowed_roles": ["reviewer"],
        "delegation_scope": "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
        "epoch": 1,
        "not_before_utc": "2026-12-08T00:00:00Z",
        "not_after_utc": "2027-01-08T00:00:00Z",
    }
    witness = _make_identity("uwg_witness")
    for candidate in (witness, inter):
        roles = ["uwg_witness"] if candidate is witness else ["group_intermediate", "uwg_witness"]
        cert = {
            **inter_cert,
            "allowed_roles": roles,
            "subject_stem": candidate.stem,
            "subject_key_bundle": candidate.bundle,
        }
        envelope = _signed_json(root, DELEGATION_PAYLOAD_TYPE, cert, dry_run=True)
        with pytest.raises(CryptoVerificationError, match="public bundle rehearsal"):
            verify_delegation_chain(
                root_trust,
                (envelope,),
                leaf_role=str(candidate.bundle["role"]),
                target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
                anchored_time=t_mid,
                allow_dry_run=True,
            )

    inter_env = _signed_json(root, DELEGATION_PAYLOAD_TYPE, inter_cert)
    leaf_env = _signed_json(inter, DELEGATION_PAYLOAD_TYPE, leaf_cert)

    # R3: cryptographically delegate rev_del (scoped to ACAACS/*), syn_rev_del (SYNAPSE-CHANNEL/*),
    # and committer from root_trust so revocation authority is root-verified, never caller-asserted.
    rev_del_cert: dict[str, object] = {
        "schema_version": "delegation_certificate.v1",
        "issuer_stem": root.stem,
        "subject_stem": rev_del.stem,
        "subject_key_bundle": rev_del.bundle,
        "allowed_roles": ["revocation_delegate"],
        "delegation_scope": "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/*",
        "epoch": 1,
        "not_before_utc": "2026-12-08T00:00:00Z",
        "not_after_utc": "2027-12-08T00:00:00Z",
    }
    rev_del_env = _signed_json(root, DELEGATION_PAYLOAD_TYPE, rev_del_cert)

    syn_rev_del = _make_identity("revocation_delegate", epoch=1)
    syn_rev_cert: dict[str, object] = {
        "schema_version": "delegation_certificate.v1",
        "issuer_stem": root.stem,
        "subject_stem": syn_rev_del.stem,
        "subject_key_bundle": syn_rev_del.bundle,
        "allowed_roles": ["revocation_delegate"],
        "delegation_scope": "SYNAPSE-CHANNEL/*",
        "epoch": 1,
        "not_before_utc": "2026-12-08T00:00:00Z",
        "not_after_utc": "2027-12-08T00:00:00Z",
    }
    syn_rev_env = _signed_json(root, DELEGATION_PAYLOAD_TYPE, syn_rev_cert)

    committer_cert: dict[str, object] = {
        "schema_version": "delegation_certificate.v1",
        "issuer_stem": root.stem,
        "subject_stem": committer.stem,
        "subject_key_bundle": committer.bundle,
        "allowed_roles": ["committer_seat"],
        "delegation_scope": "*",
        "epoch": 1,
        "not_before_utc": "2026-12-08T00:00:00Z",
        "not_after_utc": "2027-12-08T00:00:00Z",
    }
    committer_env = _signed_json(root, DELEGATION_PAYLOAD_TYPE, committer_cert)

    # Happy path with a future (not-yet-effective) revocation list from root-verified delegate
    # plus a direct root-signed empty revocation list (revoker_chain=())
    future_rev_doc = {
        "schema_version": "revocations.v1",
        "issuer_stem": rev_del.stem,
        "delegation_scope": "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/*",
        "issued_at_utc": "2026-12-08T10:00:00Z",
        "entries": [
            {
                "revoked_stem": leaf.stem,
                "revoked_scope": "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
                "reason": "scheduled future rotation",
                "effective_at_utc": "2026-12-09T00:00:00Z",
            }
        ],
    }
    future_rev_env = _signed_json(rev_del, REVOCATIONS_PAYLOAD_TYPE, future_rev_doc)
    root_empty_rev = _signed_json(
        root,
        REVOCATIONS_PAYLOAD_TYPE,
        {
            "schema_version": "revocations.v1",
            "issuer_stem": root.stem,
            "delegation_scope": "*",
            "issued_at_utc": "2026-12-08T10:00:00Z",
            "entries": [],
        },
    )
    verified_leaf = verify_delegation_chain(
        root_trust,
        (inter_env, leaf_env),
        leaf_role="reviewer",
        target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
        anchored_time=t_mid,
        revocation_lists=[(future_rev_env, (rev_del_env,)), (root_empty_rev, ())],
    )
    assert verified_leaf == leaf.bundle

    # Effective in-scope revocation refuses chain; R4 exact boundary (effective == anchored)
    for eff_ts in ("2026-12-08T11:00:00Z", "2026-12-08T12:00:00Z"):
        active_rev_doc = copy.deepcopy(future_rev_doc)
        cast(list[dict[str, str]], active_rev_doc["entries"])[0]["effective_at_utc"] = eff_ts
        active_rev_env = _signed_json(rev_del, REVOCATIONS_PAYLOAD_TYPE, active_rev_doc)
        with pytest.raises(CryptoVerificationError, match="was revoked"):
            verify_delegation_chain(
                root_trust,
                (inter_env, leaf_env),
                leaf_role="reviewer",
                target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
                anchored_time=t_mid,
                revocation_lists=[(active_rev_env, (rev_del_env,))],
            )

    # R3: rogue self-declared revocation_delegate NOT delegated by root_trust MUST fail
    rogue_root = _make_identity("root", epoch=1)
    rogue_cert_env = _signed_json(
        rogue_root, DELEGATION_PAYLOAD_TYPE, {**rev_del_cert, "issuer_stem": rogue_root.stem}
    )
    with pytest.raises(CryptoVerificationError, match="signature stem mismatch"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(active_rev_env, (rogue_cert_env,))],
        )

    # Negative 5 (Out-of-scope revocation: list escapes delegate scope OR entry escapes list scope)
    syn_escaped_list_env = _signed_json(
        syn_rev_del, REVOCATIONS_PAYLOAD_TYPE, {**active_rev_doc, "issuer_stem": syn_rev_del.stem}
    )
    with pytest.raises(CryptoVerificationError, match="escapes delegate scope"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(syn_escaped_list_env, (syn_rev_env,))],
        )
    escaped_entry_rev = {
        **active_rev_doc,
        "issuer_stem": syn_rev_del.stem,
        "delegation_scope": "SYNAPSE-CHANNEL/*",
    }
    escaped_entry_env = _signed_json(syn_rev_del, REVOCATIONS_PAYLOAD_TYPE, escaped_entry_rev)
    with pytest.raises(CryptoVerificationError, match="escapes delegation scope"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(escaped_entry_env, (syn_rev_env,))],
        )

    # Negative 6 & 7 (Wrong role, expired window, inverted window, epoch mismatch, dry-run guards)
    with pytest.raises(CryptoVerificationError, match="leaf role mismatch"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="release",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
        )
    with pytest.raises(CryptoVerificationError, match="outside delegated scope"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="SYNAPSE-CHANNEL/seat-01",
            anchored_time=t_mid,
        )
    with pytest.raises(CryptoVerificationError, match="outside its validity window"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_early,
        )
    with pytest.raises(CryptoVerificationError, match="outside its validity window"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_late,
        )
    with pytest.raises(CryptoVerificationError, match="validity window is inverted"):
        verify_delegation_chain(
            {
                **root_trust,
                "not_before_utc": "2028-12-08T00:00:00Z",
                "not_after_utc": "2026-12-08T00:00:00Z",
            },
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
        )

    # Root trust & certificate structural failure branches
    with pytest.raises(CryptoVerificationError, match="invalid root_trust.v1"):
        verify_delegation_chain(
            {"schema_version": "bad"},
            (inter_env,),
            leaf_role="group_intermediate",
            target_scope="SYNAPSE-CHANNEL/*",
            anchored_time=t_mid,
        )
    with pytest.raises(CryptoVerificationError, match="dry-run root trust"):
        verify_delegation_chain(
            {**root_trust, "dry_run": True},
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
        )
    with pytest.raises(CryptoVerificationError, match="must have role 'root'"):
        verify_delegation_chain(
            {**root_trust, "root_key_bundle": leaf.bundle},
            (inter_env,),
            leaf_role="reviewer",
            target_scope="SYNAPSE-CHANNEL/*",
            anchored_time=t_mid,
        )
    with pytest.raises(CryptoVerificationError, match="root_stem does not match"):
        verify_delegation_chain(
            {**root_trust, "root_stem": f"gotm:key:root:e1:{'0' * 64}"},
            (inter_env,),
            leaf_role="reviewer",
            target_scope="SYNAPSE-CHANNEL/*",
            anchored_time=t_mid,
        )
    with pytest.raises(CryptoVerificationError, match="at least one certificate"):
        verify_delegation_chain(
            root_trust,
            (),
            leaf_role="reviewer",
            target_scope="SYNAPSE-CHANNEL/*",
            anchored_time=t_mid,
        )

    # Delegation payload / schema / dry-run / issuer / subject / epoch / scope / role errors
    bad_pt_env = _signed_json(root, "application/octet-stream", inter_cert)
    with pytest.raises(CryptoVerificationError, match="unexpected delegation payloadType"):
        verify_delegation_chain(
            root_trust,
            (bad_pt_env,),
            leaf_role="group_intermediate",
            target_scope="*",
            anchored_time=t_mid,
        )
    not_json_env = sign_hybrid_dsse(
        DELEGATION_PAYLOAD_TYPE, b"not-json", root.bundle, root.ed_priv, root.pqc_priv
    )
    with pytest.raises(CryptoVerificationError, match="not valid JSON"):
        verify_delegation_chain(
            root_trust,
            (not_json_env,),
            leaf_role="group_intermediate",
            target_scope="*",
            anchored_time=t_mid,
        )
    list_json_env = _signed_json(root, DELEGATION_PAYLOAD_TYPE, [1, 2, 3])
    with pytest.raises(CryptoVerificationError, match="must be a JSON object"):
        verify_delegation_chain(
            root_trust,
            (list_json_env,),
            leaf_role="group_intermediate",
            target_scope="*",
            anchored_time=t_mid,
        )
    bad_schema_cert_env = _signed_json(root, DELEGATION_PAYLOAD_TYPE, {"schema_version": "bad"})
    with pytest.raises(CryptoVerificationError, match="invalid delegation_certificate.v1"):
        verify_delegation_chain(
            root_trust,
            (bad_schema_cert_env,),
            leaf_role="group_intermediate",
            target_scope="*",
            anchored_time=t_mid,
        )
    dry_cert_env = _signed_json(root, DELEGATION_PAYLOAD_TYPE, {**inter_cert, "dry_run": True})
    with pytest.raises(CryptoVerificationError, match="dry-run delegation certificate"):
        verify_delegation_chain(
            root_trust,
            (dry_cert_env,),
            leaf_role="group_intermediate",
            target_scope="*",
            anchored_time=t_mid,
        )
    bad_issuer_env = _signed_json(
        root, DELEGATION_PAYLOAD_TYPE, {**inter_cert, "issuer_stem": inter.stem}
    )
    with pytest.raises(CryptoVerificationError, match="issuer_stem does not match"):
        verify_delegation_chain(
            root_trust,
            (bad_issuer_env,),
            leaf_role="group_intermediate",
            target_scope="*",
            anchored_time=t_mid,
        )
    bad_subj_stem_env = _signed_json(
        root, DELEGATION_PAYLOAD_TYPE, {**inter_cert, "subject_stem": leaf.stem}
    )
    with pytest.raises(CryptoVerificationError, match="subject_stem does not match"):
        verify_delegation_chain(
            root_trust,
            (bad_subj_stem_env,),
            leaf_role="group_intermediate",
            target_scope="*",
            anchored_time=t_mid,
        )
    bad_epoch_env = _signed_json(root, DELEGATION_PAYLOAD_TYPE, {**inter_cert, "epoch": 2})
    with pytest.raises(CryptoVerificationError, match="epoch does not match"):
        verify_delegation_chain(
            root_trust,
            (bad_epoch_env,),
            leaf_role="group_intermediate",
            target_scope="*",
            anchored_time=t_mid,
        )
    escaped_scope_leaf = _signed_json(
        inter, DELEGATION_PAYLOAD_TYPE, {**leaf_cert, "delegation_scope": "SYNAPSE-CHANNEL/seat-01"}
    )
    with pytest.raises(CryptoVerificationError, match="escapes issuer scope"):
        verify_delegation_chain(
            root_trust,
            (inter_env, escaped_scope_leaf),
            leaf_role="reviewer",
            target_scope="SYNAPSE-CHANNEL/seat-01",
            anchored_time=t_mid,
        )
    unpermitted_role_env = _signed_json(
        inter, DELEGATION_PAYLOAD_TYPE, {**leaf_cert, "allowed_roles": ["release"]}
    )
    with pytest.raises(CryptoVerificationError, match="not permitted by delegation allowed_roles"):
        verify_delegation_chain(
            root_trust,
            (inter_env, unpermitted_role_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
        )
    non_inter_parent = _signed_json(
        root,
        DELEGATION_PAYLOAD_TYPE,
        {
            **inter_cert,
            "subject_stem": committer.stem,
            "subject_key_bundle": committer.bundle,
            "allowed_roles": ["committer_seat"],
        },
    )
    child_under_committer = _signed_json(
        committer, DELEGATION_PAYLOAD_TYPE, {**leaf_cert, "issuer_stem": committer.stem}
    )
    with pytest.raises(CryptoVerificationError, match="must be 'group_intermediate'"):
        verify_delegation_chain(
            root_trust,
            (non_inter_parent, child_under_committer),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
        )

    # Revocations payload / role / schema / dry-run / issuer failure branches
    bad_rev_pt = _signed_json(rev_del, "application/json", future_rev_doc)
    with pytest.raises(CryptoVerificationError, match="unexpected revocations payloadType"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(bad_rev_pt, (rev_del_env,))],
        )
    unauth_rev = _signed_json(
        committer, REVOCATIONS_PAYLOAD_TYPE, {**future_rev_doc, "issuer_stem": committer.stem}
    )
    with pytest.raises(CryptoVerificationError, match="not authorised to issue revocations"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(unauth_rev, (committer_env,))],
        )
    bad_rev_schema = _signed_json(rev_del, REVOCATIONS_PAYLOAD_TYPE, {"schema_version": "bad"})
    with pytest.raises(CryptoVerificationError, match="invalid revocations.v1"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(bad_rev_schema, (rev_del_env,))],
        )
    dry_rev = _signed_json(rev_del, REVOCATIONS_PAYLOAD_TYPE, {**future_rev_doc, "dry_run": True})
    with pytest.raises(CryptoVerificationError, match="dry-run revocations list"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(dry_rev, (rev_del_env,))],
        )
    bad_rev_issuer = _signed_json(
        rev_del, REVOCATIONS_PAYLOAD_TYPE, {**future_rev_doc, "issuer_stem": root.stem}
    )
    with pytest.raises(CryptoVerificationError, match="revocations issuer_stem does not match"):
        verify_delegation_chain(
            root_trust,
            (inter_env, leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(bad_rev_issuer, (rev_del_env,))],
        )

    # Full dry-run chain accepted strictly when allow_dry_run=True
    dry_root_trust = {**root_trust, "dry_run": True}
    dry_inter_env = _signed_json(
        root, DELEGATION_PAYLOAD_TYPE, {**inter_cert, "dry_run": True}, dry_run=True
    )
    dry_leaf_env = _signed_json(
        inter, DELEGATION_PAYLOAD_TYPE, {**leaf_cert, "dry_run": True}, dry_run=True
    )
    dry_rev_del_env = _signed_json(
        root, DELEGATION_PAYLOAD_TYPE, {**rev_del_cert, "dry_run": True}, dry_run=True
    )
    dry_rev_env = _signed_json(
        rev_del, REVOCATIONS_PAYLOAD_TYPE, {**future_rev_doc, "dry_run": True}, dry_run=True
    )
    assert (
        verify_delegation_chain(
            dry_root_trust,
            (dry_inter_env, dry_leaf_env),
            leaf_role="reviewer",
            target_scope="AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01",
            anchored_time=t_mid,
            revocation_lists=[(dry_rev_env, (dry_rev_del_env,))],
            allow_dry_run=True,
        )
        == leaf.bundle
    )


def test_rfc9162_merkle_root_inclusion_and_consistency_proofs() -> None:
    """Verify RFC 9162 §2.1 Merkle tree head, inclusion proofs and consistency proofs."""
    assert compute_merkle_root(()) == hashlib.sha256(b"").digest()
    assert compute_merkle_root((b"leaf0",)) == merkle_leaf_hash(b"leaf0")
    assert merkle_leaf_hash(b"ab") != merkle_node_hash(b"a", b"b")

    leaves = [f"entry-{i}".encode("ascii") for i in range(16)]
    roots = {n: compute_merkle_root(leaves[:n]) for n in range(1, 17)}

    # Exhaustive inclusion proofs across tree sizes 1..16
    for n in range(1, 17):
        for idx in range(n):
            proof = generate_inclusion_proof(leaves[:n], idx)
            verify_inclusion_proof(leaves[idx], proof, roots[n])

    # Inclusion proof error branches
    with pytest.raises(CryptoError, match="out of bounds"):
        generate_inclusion_proof((), 0)
    with pytest.raises(CryptoError, match="out of bounds"):
        generate_inclusion_proof(leaves[:3], 3)
    with pytest.raises(CryptoVerificationError, match="invalid Merkle inclusion proof bounds"):
        verify_inclusion_proof(b"x", MerkleInclusionProof(0, 0, ()), roots[1])
    p3 = generate_inclusion_proof(leaves[:4], 1)
    with pytest.raises(CryptoVerificationError, match="failed root verification"):
        verify_inclusion_proof(b"tampered", p3, roots[4])
    # R4: truncated audit path where running == expected_root but sn != 0 MUST be refused
    with pytest.raises(CryptoVerificationError, match="failed root verification"):
        verify_inclusion_proof(
            leaves[0], MerkleInclusionProof(0, 2, ()), merkle_leaf_hash(leaves[0])
        )
    with pytest.raises(CryptoVerificationError, match="extra nodes"):
        verify_inclusion_proof(
            leaves[1],
            MerkleInclusionProof(1, 4, p3.audit_path + (b"\x00" * 32,)),
            roots[4],
        )

    # Exhaustive consistency proofs across every pair 1 <= m <= n <= 16
    for m in range(1, 17):
        for n in range(m, 17):
            cproof = generate_consistency_proof(leaves[:n], m)
            verify_consistency_proof(roots[m], roots[n], cproof)

    # Consistency proof error branches (bounds, equal-size mismatch, empty, extra, forked tree)
    with pytest.raises(CryptoError, match="0 < first_size <= second_size"):
        generate_consistency_proof(leaves[:4], 0)
    with pytest.raises(CryptoError, match="0 < first_size <= second_size"):
        generate_consistency_proof(leaves[:4], 5)
    with pytest.raises(CryptoVerificationError, match="invalid Merkle consistency proof bounds"):
        verify_consistency_proof(roots[2], roots[1], MerkleConsistencyProof(2, 1, ()))
    with pytest.raises(CryptoVerificationError, match="equal-size consistency proof mismatch"):
        verify_consistency_proof(roots[3], roots[4], MerkleConsistencyProof(3, 3, ()))
    with pytest.raises(CryptoVerificationError, match="equal-size consistency proof mismatch"):
        verify_consistency_proof(roots[3], roots[3], MerkleConsistencyProof(3, 3, (b"\x00" * 32,)))
    with pytest.raises(CryptoVerificationError, match="empty consistency proof"):
        verify_consistency_proof(roots[3], roots[5], MerkleConsistencyProof(3, 5, ()))
    cp_3_7 = generate_consistency_proof(leaves[:7], 3)
    with pytest.raises(CryptoVerificationError, match="extra nodes"):
        verify_consistency_proof(
            roots[3],
            roots[7],
            MerkleConsistencyProof(3, 7, cp_3_7.consistency_path + (b"\x00" * 32,)),
        )
    forked_leaves = list(leaves[:7])
    forked_leaves[1] = b"forked-entry-1"
    forked_root = compute_merkle_root(forked_leaves)
    with pytest.raises(CryptoVerificationError, match="failed verification"):
        verify_consistency_proof(roots[3], forked_root, cp_3_7)


def test_public_bundle_profile(request: pytest.FixtureRequest) -> None:
    """Keep the public role registry, wire shape and identifier epoch aligned."""
    bundle_schema: dict[str, Any] = load_schema("gotm_key_bundle.v1")
    delegation: dict[str, Any] = load_schema("delegation_certificate.v1")
    assert (
        set(bundle_schema["properties"]["role"]["enum"])
        == VALID_ROLES
        == set(ROLE_REQUIRED_PQC_ALG)
    )
    assert set(delegation["properties"]["allowed_roles"]["items"]["enum"]) == VALID_ROLES - {"root"}
    for role in sorted(VALID_ROLES):
        ident = _make_identity(role, IJSON_MAX_INTEGER)
        pq = "ml-dsa-87" if role == "root" else "ml-dsa-65"
        alternate = "ml-dsa-65" if role == "root" else "ml-dsa-87"
        assert set(decode_key_bundle_pubkeys(ident.bundle)) == {"ed25519", pq}
        assert parse_dsse_keyid(f"{ident.stem}:{pq}").epoch == IJSON_MAX_INTEGER
        with pytest.raises(CryptoVerificationError, match="order"):
            decode_key_bundle_pubkeys({**ident.bundle, "algs": [pq, "ed25519"]})
        keys = cast(dict[str, str], ident.bundle["pubkeys"])
        with pytest.raises(CryptoVerificationError, match="algorithm"):
            decode_key_bundle_pubkeys(
                {
                    **ident.bundle,
                    "algs": ["ed25519", pq, alternate],
                    "pubkeys": {
                        **keys,
                        alternate: base64.b64encode(bytes(RAW_PUBKEY_LENGTHS[alternate])).decode(),
                    },
                }
            )

    service = _make_identity("uwg_service")
    for bad in (True, 1.0, IJSON_MAX_INTEGER + 1):
        with pytest.raises(CryptoVerificationError):
            compute_key_stem({**service.bundle, "epoch": bad})
        error: type[Exception] = CryptoError
        if (
            type(bad) is float
            and request.config.getoption("typeguard_packages", default=None) == "ordinantia"
        ):
            from typeguard import TypeCheckError

            error = TypeCheckError
        with pytest.raises(error, match="epoch"):
            build_key_bundle(
                "uwg_service",
                cast(int, bad),
                service.ed_priv.public_key(),
                service.pqc_priv.public_key(),
            )
    for token in (str(IJSON_MAX_INTEGER + 1), "1" * 5000):
        stem = f"gotm:key:reviewer:e{token}:{'a' * 64}"
        with pytest.raises(CryptoVerificationError, match="epoch"):
            parse_dsse_keyid(stem + ":ed25519")
        with pytest.raises(CryptoVerificationError, match="epoch"):
            verify_distinct_author_reviewer_stems(service.stem, stem)


@pytest.mark.parametrize("role", ["approver", "observer", "custodian"])
def test_a_role_of_a_governed_change_signs_for_itself_alone(role: str) -> None:
    """Its certificate and its signature hold, and it stands in for no other role."""
    scope = "AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS/seat-01"
    root, signer, reviewer = (_make_identity(name) for name in ("root", role, "reviewer"))
    trust: dict[str, object] = {
        "schema_version": "root_trust.v1",
        "root_stem": root.stem,
        "root_key_bundle": root.bundle,
        "not_before_utc": "2026-12-08T00:00:00Z",
        "not_after_utc": "2028-12-08T00:00:00Z",
        "cutover_merkle_seq": 0,
    }
    certificate = {
        "schema_version": "delegation_certificate.v1",
        "issuer_stem": root.stem,
        "subject_stem": signer.stem,
        "subject_key_bundle": signer.bundle,
        "allowed_roles": [role],
        "delegation_scope": scope,
        "epoch": 1,
        "not_before_utc": "2026-12-08T00:00:00Z",
        "not_after_utc": "2027-01-08T00:00:00Z",
    }
    chain = (_signed_json(root, DELEGATION_PAYLOAD_TYPE, certificate),)
    moment = AnchoredTime("2026-12-08T12:00:00Z", "rfc9162_sth_inclusion", ANCHOR_HEX)

    def leaf(expected: str) -> dict[str, object]:
        return verify_delegation_chain(
            trust, chain, leaf_role=expected, target_scope=scope, anchored_time=moment
        )

    envelope = _signed_json(signer, "application/json", {"verdict": "approved"})
    assert verify_hybrid_dsse(envelope, leaf(role), expected_role=role).stem == signer.stem
    with pytest.raises(CryptoVerificationError, match="leaf role mismatch"):
        leaf("reviewer")
    with pytest.raises(CryptoVerificationError, match="key role mismatch"):
        verify_hybrid_dsse(envelope, signer.bundle, expected_role="reviewer")
    for pair in ((signer.stem, reviewer.stem), (reviewer.stem, signer.stem)):
        with pytest.raises(CryptoVerificationError, match="takes no part in a review"):
            verify_distinct_author_reviewer_stems(*pair)


def test_witness_bundle_has_no_signing_authority() -> None:
    """Recognise both witness identifiers without enabling signatures or review."""
    witness = _make_identity("uwg_witness")
    service = _make_identity("uwg_service")
    assert witness.stem.startswith("gotm:key:uwg_witness:e1:")
    for alg in ("ed25519", "ml-dsa-65"):
        assert parse_dsse_keyid(f"{witness.stem}:{alg}").role == "uwg_witness"
    for dry in (False, True):
        with pytest.raises(CryptoVerificationError, match="public bundle rehearsal"):
            _signed_json(witness, "application/json", {}, dry_run=dry)
        envelope = _signed_json(service, "application/json", {}, dry_run=dry)
        with pytest.raises(CryptoVerificationError, match="public bundle rehearsal"):
            verify_hybrid_dsse(
                envelope, witness.bundle, expected_role="uwg_witness", allow_dry_run=dry
            )
    for pair in ((service.stem, witness.stem), (witness.stem, service.stem)):
        with pytest.raises(CryptoVerificationError, match="public bundle rehearsal"):
            verify_distinct_author_reviewer_stems(*pair)
