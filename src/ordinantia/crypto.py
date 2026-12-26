# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — non-separable hybrid post-quantum DSSE, delegation and RFC 9162 Merkle verifier
"""Verify hybrid Ed25519 + ML-DSA DSSE envelopes, delegations, revocations and RFC 9162 proofs."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Final, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl import backend as openssl_backend
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ordinantia.jcs import IJSON_MAX_INTEGER, jcs_sha256
from ordinantia.schema_validation import validate_instance

HYBRID_DSSE_DOMAIN: Final[str] = "gotm.hybrid-dsse.v1"
HYBRID_DSSE_CONTEXT: Final[bytes] = b"gotm.hybrid-dsse.v1"
HYBRID_DSSE_DRY_RUN_DOMAIN: Final[str] = "gotm.hybrid-dsse.v1.dry-run"
HYBRID_DSSE_DRY_RUN_CONTEXT: Final[bytes] = b"gotm.hybrid-dsse.v1.dry-run"
DELEGATION_PAYLOAD_TYPE: Final[str] = "application/vnd.gotm.delegation-certificate.v1+json"
REVOCATIONS_PAYLOAD_TYPE: Final[str] = "application/vnd.gotm.revocations.v1+json"
MIN_OPENSSL_VERSION_NUMBER: Final[int] = 0x30500000
CUSTODY_SCOPE_NOTICE: Final[str] = (
    "seat keys prove host and account custody only; author-reviewer separation is "
    "procedural through signed review records and native transcripts."
)

# These sign their own statement about one governed change and take no part in a review.
_GOVERNED_CHANGE_ROLES: Final[frozenset[str]] = frozenset({"approver", "observer", "custodian"})
_OPERATIONAL_ROLES: Final[frozenset[str]] = _GOVERNED_CHANGE_ROLES | frozenset(
    {
        "root",
        "group_intermediate",
        "committer_seat",
        "reviewer",
        "release",
        "rigor_gate",
        "hub_sequencer",
        "uwg_service",
        "revocation_delegate",
    }
)
# Public bundle recognition alone must never authorise a new signer.
VALID_ROLES: Final[frozenset[str]] = _OPERATIONAL_ROLES | {"uwg_witness"}
ROLE_REQUIRED_PQC_ALG: Final[dict[str, str]] = {
    "root": "ml-dsa-87",
    "group_intermediate": "ml-dsa-65",
    "committer_seat": "ml-dsa-65",
    "reviewer": "ml-dsa-65",
    "release": "ml-dsa-65",
    "rigor_gate": "ml-dsa-65",
    "hub_sequencer": "ml-dsa-65",
    "uwg_service": "ml-dsa-65",
    "uwg_witness": "ml-dsa-65",
    "revocation_delegate": "ml-dsa-65",
    "approver": "ml-dsa-65",
    "observer": "ml-dsa-65",
    "custodian": "ml-dsa-65",
}
RAW_PUBKEY_LENGTHS: Final[dict[str, int]] = {
    "ed25519": 32,
    "ml-dsa-65": 1952,
    "ml-dsa-87": 2592,
}
RAW_SIGNATURE_LENGTHS: Final[dict[str, int]] = {
    "ed25519": 64,
    "ml-dsa-65": 3309,
    "ml-dsa-87": 4627,
}
_LIBOQS_ALG_NAMES: Final[dict[str, bytes]] = {
    "ml-dsa-65": b"ML-DSA-65",
    "ml-dsa-87": b"ML-DSA-87",
}
TRUSTED_TIME_ANCHOR_SOURCES: Final[frozenset[str]] = frozenset(
    {
        "rfc9162_sth_inclusion",
        "hub_sequencer_anchor",
        "rfc3161_tsa",
    }
)
_REVOKER_ROLES: Final[frozenset[str]] = frozenset(
    {"root", "group_intermediate", "revocation_delegate"}
)

_STEM_RE: Final[re.Pattern[str]] = re.compile(r"^gotm:key:([a-z_]+):e([1-9][0-9]*):([0-9a-f]{64})$")
_KEYID_RE: Final[re.Pattern[str]] = re.compile(
    r"^gotm:key:([a-z_]+):e([1-9][0-9]*):([0-9a-f]{64}):"
    r"(ed25519|ml-dsa-65|ml-dsa-87|slh-dsa-shake-256f)$"
)
_UTC_RE: Final[re.Pattern[str]] = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$"
)
_HEX64_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_SCOPE_RE: Final[re.Pattern[str]] = re.compile(r"^(\*|[A-Z][A-Z0-9_-]{1,80}/(\*|[a-zA-Z0-9_.-]+))$")


class CryptoError(ValueError):
    """Base error raised by hybrid cryptographic and transparency-log verifiers."""


class CryptoBackendError(CryptoError):
    """Raised when the isolated cryptographic backend fails its version or hash pin."""


class CryptoVerificationError(CryptoError):
    """Raised when a signature, keyid, delegation chain, revocation or Merkle proof fails."""


@dataclass(frozen=True)
class ParsedKeyId:
    """Validated per-algorithm DSSE ``keyid`` parsed into logical key fields."""

    role: str
    epoch: int
    digest64: str
    alg: str
    stem: str


@dataclass(frozen=True)
class AnchoredTime:
    """Externally anchored UTC evaluation time (never signer-claimed payload time)."""

    timestamp_utc: str
    source: str
    anchor_digest: str

    def __post_init__(self) -> None:
        if self.source not in TRUSTED_TIME_ANCHOR_SOURCES:
            raise CryptoVerificationError(
                f"untrusted time anchor source {self.source!r}; signer-claimed time is refused"
            )
        parse_utc_timestamp(self.timestamp_utc)
        if _HEX64_RE.fullmatch(self.anchor_digest) is None:
            raise CryptoVerificationError("anchor_digest must be a 64-character lowercase SHA-256")

    @property
    def datetime_utc(self) -> datetime:
        """Return the parsed timezone-aware UTC ``datetime``."""
        return parse_utc_timestamp(self.timestamp_utc)


@dataclass(frozen=True)
class HybridVerificationResult:
    """Verified ``gotm.hybrid-dsse.v1`` envelope outcome with mandatory custody notice."""

    stem: str
    role: str
    epoch: int
    payload_type: str
    payload: bytes
    algorithms: tuple[str, str]
    custody_notice: str
    dry_run: bool


@dataclass(frozen=True)
class MerkleInclusionProof:
    """RFC 9162 §2.1.3 Merkle audit path proving leaf inclusion in a tree head."""

    leaf_index: int
    tree_size: int
    audit_path: tuple[bytes, ...]


@dataclass(frozen=True)
class MerkleConsistencyProof:
    """RFC 9162 §2.1.4 consistency proof between two append-only tree heads."""

    first_size: int
    second_size: int
    consistency_path: tuple[bytes, ...]


def verify_pqc_backend_floor(version_number: int | None = None) -> int:
    """Confirm the isolated OpenSSL backend is at least 3.5.0 (FIPS 204 ML-DSA floor)."""
    actual = (
        int(openssl_backend.openssl_version_number()) if version_number is None else version_number
    )
    if actual < MIN_OPENSSL_VERSION_NUMBER:
        raise CryptoBackendError(
            f"OpenSSL version 0x{actual:08x} is below required FIPS 204 floor "
            f"0x{MIN_OPENSSL_VERSION_NUMBER:08x} (OpenSSL 3.5.0)"
        )
    return actual


def verify_mldsa_via_pinned_liboqs(
    lib_path: Path,
    expected_sha256: str,
    algorithm: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    context: bytes = b"",
    cdll_loader: Callable[[str], Any] = ctypes.CDLL,
) -> None:
    """Verify an ML-DSA signature via a SHA-256-pinned ``liboqs`` shared library."""
    alg_name = _LIBOQS_ALG_NAMES.get(algorithm)
    if alg_name is None:
        raise CryptoVerificationError(f"unsupported ML-DSA algorithm for liboqs: {algorithm!r}")
    expected_pk_len = RAW_PUBKEY_LENGTHS[algorithm]
    if len(public_key) != expected_pk_len:
        raise CryptoVerificationError(
            f"liboqs {algorithm} public_key length mismatch: "
            f"expected {expected_pk_len} bytes, got {len(public_key)}"
        )
    expected_sig_len = RAW_SIGNATURE_LENGTHS[algorithm]
    if len(signature) != expected_sig_len:
        raise CryptoVerificationError(
            f"liboqs {algorithm} signature length mismatch: "
            f"expected {expected_sig_len} bytes, got {len(signature)}"
        )
    in_fd = os.open(lib_path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(in_fd, "rb") as stream:
        lib_bytes = stream.read()
    actual_sha256 = hashlib.sha256(lib_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha256, expected_sha256.lower()):
        raise CryptoBackendError(
            f"liboqs SHA-256 pin mismatch: expected {expected_sha256.lower()}, got {actual_sha256}"
        )
    with tempfile.TemporaryDirectory(prefix="ordinantia_liboqs_") as directory:
        priv_dir = Path(directory)
        info = priv_dir.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o777 != 0o700
        ):
            raise CryptoBackendError("liboqs requires a private directory with owner-only access")
        priv_lib = priv_dir / "liboqs.so"
        out_fd = os.open(
            priv_lib,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o700,
        )
        with os.fdopen(out_fd, "wb") as out_stream:
            out_stream.write(lib_bytes)
        lib = cdll_loader(str(priv_lib))
        lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
        lib.OQS_SIG_new.restype = ctypes.c_void_p
        lib.OQS_SIG_free.argtypes = [ctypes.c_void_p]
        lib.OQS_SIG_free.restype = None
        lib.OQS_SIG_verify_with_ctx_str.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        lib.OQS_SIG_verify_with_ctx_str.restype = ctypes.c_int

        sig_handle = lib.OQS_SIG_new(alg_name)
        if not sig_handle:
            raise CryptoBackendError(f"liboqs did not enable {algorithm}")
        try:
            rc = int(
                lib.OQS_SIG_verify_with_ctx_str(
                    sig_handle,
                    message,
                    len(message),
                    signature,
                    len(signature),
                    context,
                    len(context),
                    public_key,
                )
            )
        finally:
            lib.OQS_SIG_free(sig_handle)
        if rc != 0:
            raise CryptoVerificationError(f"liboqs {algorithm} verification failed (rc={rc})")


def parse_utc_timestamp(value: str) -> datetime:
    """Parse a strict RFC 3339 UTC timestamp ending in ``Z``."""
    if _UTC_RE.fullmatch(value) is None:
        raise CryptoVerificationError(f"invalid RFC 3339 UTC timestamp: {value!r}")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise CryptoVerificationError(f"invalid calendar UTC timestamp: {value!r}") from exc


def decode_strict_base64(value: str, *, field_name: str) -> bytes:
    """Decode strict padded standard RFC 4648 base64, rejecting whitespace and URL-safe variants."""
    try:
        raw_ascii = value.encode("ascii")
        decoded = base64.b64decode(raw_ascii, validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise CryptoVerificationError(f"{field_name} is not valid standard base64") from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise CryptoVerificationError(f"{field_name} is not canonical padded standard base64")
    return decoded


def compute_key_bundle_digest64(bundle: Mapping[str, object]) -> str:
    """Compute full 64-hex RFC 8785 JCS SHA-256 of a schema-valid ``gotm-key-bundle.v1``."""
    errors = validate_instance("gotm_key_bundle.v1", bundle)
    if errors:
        raise CryptoVerificationError(f"invalid gotm-key-bundle.v1: {errors[0]}")
    epoch = bundle["epoch"]
    if type(epoch) is not int or not 1 <= epoch <= IJSON_MAX_INTEGER:
        raise CryptoVerificationError("expected a positive I-JSON integer epoch")
    algs = cast(list[str], bundle["algs"])
    pubkeys = cast(dict[str, str], bundle["pubkeys"])
    if set(algs) != set(pubkeys):
        raise CryptoVerificationError("key bundle algs must match pubkeys keys exactly")
    return jcs_sha256(dict(bundle))


def compute_key_stem(bundle: Mapping[str, object]) -> str:
    """Return full logical hybrid key stem ``gotm:key:<role>:e<epoch>:<digest64>``."""
    digest64 = compute_key_bundle_digest64(bundle)
    role = cast(str, bundle["role"])
    epoch = cast(int, bundle["epoch"])
    return f"gotm:key:{role}:e{epoch}:{digest64}"


def decode_key_bundle_pubkeys(bundle: Mapping[str, object]) -> dict[str, bytes]:
    """Decode and validate raw public-key lengths for a cryptographic key bundle."""
    compute_key_bundle_digest64(bundle)
    role = cast(str, bundle["role"])
    pubkeys = cast(dict[str, str], bundle["pubkeys"])
    required_pqc = ROLE_REQUIRED_PQC_ALG[role]
    if "ed25519" not in pubkeys or required_pqc not in pubkeys:
        raise CryptoVerificationError(
            f"role {role!r} requires hybrid pubkeys ed25519 and {required_pqc}"
        )
    if bundle["algs"] != ["ed25519", required_pqc]:
        raise CryptoVerificationError("unsupported verification key algorithm list or order")
    decoded: dict[str, bytes] = {}
    for alg, b64_key in pubkeys.items():
        expected_len = RAW_PUBKEY_LENGTHS[alg]
        raw = decode_strict_base64(b64_key, field_name=f"pubkeys.{alg}")
        if len(raw) != expected_len:
            raise CryptoVerificationError(
                f"pubkeys.{alg} length mismatch: expected {expected_len} bytes, got {len(raw)}"
            )
        decoded[alg] = raw
    return decoded


def _parse_epoch(text: str) -> int:
    """Bound the positive decimal token before converting it."""
    if len(text) > len(str(IJSON_MAX_INTEGER)) or int(text) > IJSON_MAX_INTEGER:
        raise CryptoVerificationError("key epoch exceeds the I-JSON range")
    return int(text)


def parse_dsse_keyid(keyid: str) -> ParsedKeyId:
    """Parse a full machine DSSE ``keyid``, refusing truncated display forms and unknown roles."""
    match = _KEYID_RE.fullmatch(keyid)
    if match is None:
        raise CryptoVerificationError(f"invalid or truncated DSSE keyid: {keyid!r}")
    role, epoch_text, digest64, alg = match.groups()
    if role not in VALID_ROLES:
        raise CryptoVerificationError(f"unknown keyid role: {role!r}")
    epoch = _parse_epoch(epoch_text)
    return ParsedKeyId(
        role=role,
        epoch=epoch,
        digest64=digest64,
        alg=alg,
        stem=f"gotm:key:{role}:e{epoch}:{digest64}",
    )


def build_key_bundle(
    role: str,
    epoch: int,
    ed25519_pub: Ed25519PublicKey,
    mldsa_pub: MLDSA65PublicKey | MLDSA87PublicKey,
) -> dict[str, object]:
    """Build a canonical ``gotm-key-bundle.v1`` mapping for a hybrid public keypair."""
    if role not in VALID_ROLES:
        raise CryptoError(f"unknown role: {role!r}")
    if type(epoch) is not int or not 1 <= epoch <= IJSON_MAX_INTEGER:
        raise CryptoError("epoch must be >= 1 and an exact I-JSON integer")
    required_pqc = ROLE_REQUIRED_PQC_ALG[role]
    if required_pqc == "ml-dsa-87" and not isinstance(mldsa_pub, MLDSA87PublicKey):
        raise CryptoError("root role requires an ML-DSA-87 public key")
    if required_pqc == "ml-dsa-65" and not isinstance(mldsa_pub, MLDSA65PublicKey):
        raise CryptoError(f"role {role!r} requires an ML-DSA-65 public key")
    ed_raw = ed25519_pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    pqc_raw = mldsa_pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "schema": "gotm-key-bundle.v1",
        "role": role,
        "epoch": epoch,
        "algs": ["ed25519", required_pqc],
        "pubkeys": {
            "ed25519": base64.b64encode(ed_raw).decode("ascii"),
            required_pqc: base64.b64encode(pqc_raw).decode("ascii"),
        },
    }


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute standard DSSE v1 Pre-Authentication Encoding (PAE)."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        f"DSSEv1 {len(pt_bytes)} ".encode("ascii")
        + pt_bytes
        + f" {len(payload)} ".encode("ascii")
        + payload
    )


def hybrid_dsse_preimage(
    stem: str,
    payload_type: str,
    payload: bytes,
    *,
    dry_run: bool = False,
) -> bytes:
    """Compute the non-separable ``gotm.hybrid-dsse.v1`` (or dry-run) signing pre-image."""
    prefix = HYBRID_DSSE_DRY_RUN_CONTEXT if dry_run else HYBRID_DSSE_CONTEXT
    return prefix + b"\x00" + stem.encode("utf-8") + b"\x00" + dsse_pae(payload_type, payload)


def _require_operational_roles(*roles: str) -> None:
    if not _OPERATIONAL_ROLES.issuperset(roles):
        raise CryptoVerificationError("role restricted to public bundle rehearsal")


def sign_hybrid_dsse(
    payload_type: str,
    payload: bytes,
    key_bundle: Mapping[str, object],
    ed25519_priv: Ed25519PrivateKey,
    mldsa_priv: MLDSA65PrivateKey | MLDSA87PrivateKey,
    *,
    dry_run: bool = False,
) -> dict[str, object]:
    """Sign ``payload`` with non-separable hybrid Ed25519 + ML-DSA framing."""
    verify_pqc_backend_floor()
    pubkeys = decode_key_bundle_pubkeys(key_bundle)
    stem = compute_key_stem(key_bundle)
    role = cast(str, key_bundle["role"])
    _require_operational_roles(role)
    pqc_alg = ROLE_REQUIRED_PQC_ALG[role]
    if ed25519_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) != pubkeys["ed25519"]:
        raise CryptoError("Ed25519 private key does not match key_bundle")
    if mldsa_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) != pubkeys[pqc_alg]:
        raise CryptoError(f"{pqc_alg} private key does not match key_bundle")
    ctx = HYBRID_DSSE_DRY_RUN_CONTEXT if dry_run else HYBRID_DSSE_CONTEXT
    preimage = hybrid_dsse_preimage(stem, payload_type, payload, dry_run=dry_run)
    ed_sig = ed25519_priv.sign(preimage)
    pqc_sig = mldsa_priv.sign(preimage, context=ctx)
    envelope: dict[str, object] = {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {
                "keyid": f"{stem}:ed25519",
                "sig": base64.b64encode(ed_sig).decode("ascii"),
            },
            {
                "keyid": f"{stem}:{pqc_alg}",
                "sig": base64.b64encode(pqc_sig).decode("ascii"),
            },
        ],
    }
    if dry_run:
        envelope["dry_run"] = True
    return envelope


def verify_bare_pae_ed25519(envelope: Mapping[str, object], ed25519_pub_raw: bytes) -> None:
    """Verify a plain bare-PAE Ed25519 DSSE envelope (used to prove stripping resistance)."""
    payload_type = envelope.get("payloadType")
    payload_b64 = envelope.get("payload")
    signatures = envelope.get("signatures")
    if (
        not isinstance(payload_type, str)
        or not isinstance(payload_b64, str)
        or not isinstance(signatures, list)
    ):
        raise CryptoVerificationError("malformed DSSE envelope")
    payload = decode_strict_base64(payload_b64, field_name="payload")
    pae = dsse_pae(payload_type, payload)
    ed_sig: bytes | None = None
    for entry in signatures:
        if (
            isinstance(entry, Mapping)
            and isinstance(entry.get("keyid"), str)
            and entry["keyid"].endswith(":ed25519")
            and isinstance(entry.get("sig"), str)
        ):
            ed_sig = decode_strict_base64(entry["sig"], field_name="sig")
            break
    if ed_sig is None:
        raise CryptoVerificationError("envelope contains no Ed25519 signature")
    try:
        Ed25519PublicKey.from_public_bytes(ed25519_pub_raw).verify(ed_sig, pae)
    except InvalidSignature as exc:
        raise CryptoVerificationError("bare-PAE Ed25519 signature verification failed") from exc


def _envelope_signatures(
    envelope: Mapping[str, object], expected_stem: str, pqc_alg: str
) -> dict[str, bytes]:
    sigs_by_alg: dict[str, bytes] = {}
    for entry in cast(list[dict[str, str]], envelope["signatures"]):
        parsed = parse_dsse_keyid(entry["keyid"])
        if parsed.stem != expected_stem:
            raise CryptoVerificationError(
                f"signature stem mismatch: expected {expected_stem!r}, got {parsed.stem!r}"
            )
        if parsed.alg in sigs_by_alg:
            raise CryptoVerificationError(f"duplicate signature algorithm: {parsed.alg!r}")
        sigs_by_alg[parsed.alg] = decode_strict_base64(entry["sig"], field_name="sig")

    if set(sigs_by_alg) != {"ed25519", pqc_alg}:
        raise CryptoVerificationError(
            f"hybrid envelope must contain exactly ed25519 and {pqc_alg} signatures"
        )
    return sigs_by_alg


def verify_hybrid_dsse(
    envelope: Mapping[str, object],
    key_bundle: Mapping[str, object],
    *,
    expected_role: str | None = None,
    allow_dry_run: bool = False,
) -> HybridVerificationResult:
    """Verify an AND-composed ``gotm.hybrid-dsse.v1`` envelope fail-closed."""
    verify_pqc_backend_floor()
    errors = validate_instance("hybrid_dsse.v1", envelope)
    if errors:
        raise CryptoVerificationError(f"invalid hybrid_dsse.v1 envelope: {errors[0]}")
    is_dry_run = bool(envelope.get("dry_run", False))
    if is_dry_run and not allow_dry_run:
        raise CryptoVerificationError("dry-run envelopes are refused by canonical verifiers")

    pubkeys = decode_key_bundle_pubkeys(key_bundle)
    expected_stem = compute_key_stem(key_bundle)
    role = cast(str, key_bundle["role"])
    _require_operational_roles(role)
    epoch = cast(int, key_bundle["epoch"])
    pqc_alg = ROLE_REQUIRED_PQC_ALG[role]
    if expected_role is not None and role != expected_role:
        raise CryptoVerificationError(
            f"key role mismatch: expected {expected_role!r}, got {role!r}"
        )

    sigs_by_alg = _envelope_signatures(envelope, expected_stem, pqc_alg)

    payload_type = cast(str, envelope["payloadType"])
    payload = decode_strict_base64(cast(str, envelope["payload"]), field_name="payload")
    ctx = HYBRID_DSSE_DRY_RUN_CONTEXT if is_dry_run else HYBRID_DSSE_CONTEXT
    preimage = hybrid_dsse_preimage(expected_stem, payload_type, payload, dry_run=is_dry_run)

    try:
        Ed25519PublicKey.from_public_bytes(pubkeys["ed25519"]).verify(
            sigs_by_alg["ed25519"], preimage
        )
    except InvalidSignature as exc:
        raise CryptoVerificationError("Ed25519 hybrid signature verification failed") from exc

    mldsa_pub: MLDSA65PublicKey | MLDSA87PublicKey
    if pqc_alg == "ml-dsa-87":
        mldsa_pub = MLDSA87PublicKey.from_public_bytes(pubkeys[pqc_alg])
    else:
        mldsa_pub = MLDSA65PublicKey.from_public_bytes(pubkeys[pqc_alg])
    try:
        mldsa_pub.verify(sigs_by_alg[pqc_alg], preimage, context=ctx)
    except InvalidSignature as exc:
        raise CryptoVerificationError(f"{pqc_alg} hybrid signature verification failed") from exc

    return HybridVerificationResult(
        stem=expected_stem,
        role=role,
        epoch=epoch,
        payload_type=payload_type,
        payload=payload,
        algorithms=("ed25519", pqc_alg),
        custody_notice=CUSTODY_SCOPE_NOTICE,
        dry_run=is_dry_run,
    )


def verify_distinct_author_reviewer_stems(author_stem: str, reviewer_stem: str) -> None:
    """Reject receipts whose author and reviewer share a logical key stem or use truncated stems."""
    for label, value in (("author_stem", author_stem), ("reviewer_stem", reviewer_stem)):
        match = _STEM_RE.fullmatch(value)
        if match is None or match.group(1) not in VALID_ROLES:
            raise CryptoVerificationError(f"invalid logical key stem for {label}: {value!r}")
        _require_operational_roles(match.group(1))
        if match.group(1) in _GOVERNED_CHANGE_ROLES:
            raise CryptoVerificationError(f"{label}: a key of this role takes no part in a review")
        _parse_epoch(match.group(2))
    if author_stem == reviewer_stem:
        raise CryptoVerificationError("author_stem and reviewer_stem must be distinct")


def scope_contains(parent_scope: str, child_scope: str) -> bool:
    """Return True when ``child_scope`` lies inside ``parent_scope``."""
    if _SCOPE_RE.fullmatch(parent_scope) is None or _SCOPE_RE.fullmatch(child_scope) is None:
        return False
    if parent_scope == "*":
        return True
    if child_scope == "*":
        return False
    parent_group, parent_member = parent_scope.split("/", 1)
    child_group, child_member = child_scope.split("/", 1)
    if parent_group != child_group:
        return False
    return parent_member == "*" or parent_member == child_member


def _require_within_window(
    anchored_dt: datetime,
    not_before_utc: str,
    not_after_utc: str,
    *,
    subject_label: str,
) -> None:
    """Enforce ``not_before <= anchored_dt <= not_after`` against external anchored time."""
    not_before = parse_utc_timestamp(not_before_utc)
    not_after = parse_utc_timestamp(not_after_utc)
    if not_before > not_after:
        raise CryptoVerificationError(f"{subject_label} validity window is inverted")
    if anchored_dt < not_before or anchored_dt > not_after:
        raise CryptoVerificationError(
            f"{subject_label} is outside its validity window at anchored time"
        )


def _decode_json_object(payload: bytes, *, label: str) -> dict[str, object]:
    """Decode UTF-8 JSON bytes and require a JSON object."""
    try:
        parsed = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoVerificationError(f"{label} payload is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise CryptoVerificationError(f"{label} payload must be a JSON object")
    return cast(dict[str, object], parsed)


def _delegation_certificate(
    verified: HybridVerificationResult, current_issuer_stem: str, allow_dry_run: bool
) -> dict[str, object]:
    if verified.payload_type != DELEGATION_PAYLOAD_TYPE:
        raise CryptoVerificationError(
            f"unexpected delegation payloadType: {verified.payload_type!r}"
        )
    cert = _decode_json_object(verified.payload, label="delegation_certificate")
    cert_errors = validate_instance("delegation_certificate.v1", cert)
    if cert_errors:
        raise CryptoVerificationError(f"invalid delegation_certificate.v1: {cert_errors[0]}")
    if bool(cert.get("dry_run", False)) and not allow_dry_run:
        raise CryptoVerificationError("dry-run delegation certificate is refused")
    if cert["issuer_stem"] != current_issuer_stem:
        raise CryptoVerificationError("delegation issuer_stem does not match signing key")
    return cert


def _verify_chain_from_root(
    root_bundle: dict[str, object],
    computed_root_stem: str,
    delegation_envelopes: Sequence[Mapping[str, object]],
    *,
    anchored_dt: datetime,
    allow_dry_run: bool,
) -> tuple[dict[str, object], str, list[str]]:
    """Verify a non-empty delegation chain from the validated root anchor."""
    if not delegation_envelopes:
        raise CryptoVerificationError("delegation chain must contain at least one certificate")

    current_issuer_bundle = root_bundle
    current_issuer_stem = computed_root_stem
    current_scope = "*"
    chain_stems: list[str] = [computed_root_stem]

    for idx, env in enumerate(delegation_envelopes):
        verified = verify_hybrid_dsse(env, current_issuer_bundle, allow_dry_run=allow_dry_run)
        cert = _delegation_certificate(verified, current_issuer_stem, allow_dry_run)

        subject_bundle = cast(dict[str, object], cert["subject_key_bundle"])
        decode_key_bundle_pubkeys(subject_bundle)
        subject_stem = compute_key_stem(subject_bundle)
        if cert["subject_stem"] != subject_stem:
            raise CryptoVerificationError("delegation subject_stem does not match subject bundle")
        if subject_bundle["epoch"] != cert["epoch"]:
            raise CryptoVerificationError("delegation epoch does not match subject key bundle")

        _require_within_window(
            anchored_dt,
            cast(str, cert["not_before_utc"]),
            cast(str, cert["not_after_utc"]),
            subject_label=f"delegation[{idx}]",
        )
        cert_scope = cast(str, cert["delegation_scope"])
        if not scope_contains(current_scope, cert_scope):
            raise CryptoVerificationError(
                f"delegation scope {cert_scope!r} escapes issuer scope {current_scope!r}"
            )

        allowed_roles = cast(list[str], cert["allowed_roles"])
        _require_operational_roles(*allowed_roles)
        subject_role = cast(str, subject_bundle["role"])
        if subject_role not in allowed_roles:
            raise CryptoVerificationError(
                f"subject role {subject_role!r} is not permitted by delegation allowed_roles"
            )
        is_last = idx == len(delegation_envelopes) - 1
        if not is_last and subject_role != "group_intermediate":
            raise CryptoVerificationError(
                f"non-leaf delegation subject must be 'group_intermediate', got {subject_role!r}"
            )

        chain_stems.append(subject_stem)
        current_issuer_bundle = subject_bundle
        current_issuer_stem = subject_stem
        current_scope = cert_scope

    return current_issuer_bundle, current_scope, chain_stems


def _revocation_document(
    rev_verified: HybridVerificationResult, revoker_scope: str, allow_dry_run: bool
) -> tuple[dict[str, object], str]:
    if rev_verified.payload_type != REVOCATIONS_PAYLOAD_TYPE:
        raise CryptoVerificationError(
            f"unexpected revocations payloadType: {rev_verified.payload_type!r}"
        )
    if rev_verified.role not in _REVOKER_ROLES:
        raise CryptoVerificationError(
            f"role {rev_verified.role!r} is not authorised to issue revocations"
        )
    rev_doc = _decode_json_object(rev_verified.payload, label="revocations")
    rev_errors = validate_instance("revocations.v1", rev_doc)
    if rev_errors:
        raise CryptoVerificationError(f"invalid revocations.v1: {rev_errors[0]}")
    if bool(rev_doc.get("dry_run", False)) and not allow_dry_run:
        raise CryptoVerificationError("dry-run revocations list is refused")
    if rev_doc["issuer_stem"] != rev_verified.stem:
        raise CryptoVerificationError("revocations issuer_stem does not match signing key")
    list_scope = cast(str, rev_doc["delegation_scope"])
    if not scope_contains(revoker_scope, list_scope):
        raise CryptoVerificationError(
            f"revocation list scope {list_scope!r} escapes delegate scope {revoker_scope!r}"
        )
    return rev_doc, list_scope


def _check_revoked_stems(
    rev_doc: dict[str, object], list_scope: str, chain_stems: list[str], anchored_dt: datetime
) -> None:
    for entry in cast(list[dict[str, str]], rev_doc["entries"]):
        if not scope_contains(list_scope, entry["revoked_scope"]):
            raise CryptoVerificationError(
                f"revocation entry scope {entry['revoked_scope']!r} escapes "
                f"delegation scope {list_scope!r}"
            )
        effective_dt = parse_utc_timestamp(entry["effective_at_utc"])
        if entry["revoked_stem"] in chain_stems and effective_dt <= anchored_dt:
            raise CryptoVerificationError(
                f"key {entry['revoked_stem']} was revoked at {entry['effective_at_utc']}"
            )


def verify_delegation_chain(
    root_trust: Mapping[str, object],
    delegation_envelopes: Sequence[Mapping[str, object]],
    *,
    leaf_role: str,
    target_scope: str,
    anchored_time: AnchoredTime,
    revocation_lists: Sequence[tuple[Mapping[str, object], Sequence[Mapping[str, object]]]] = (),
    allow_dry_run: bool = False,
) -> dict[str, object]:
    """Verify a hybrid root-to-leaf delegation chain and root-verified revocations."""
    root_errors = validate_instance("root_trust.v1", root_trust)
    if root_errors:
        raise CryptoVerificationError(f"invalid root_trust.v1: {root_errors[0]}")
    if bool(root_trust.get("dry_run", False)) and not allow_dry_run:
        raise CryptoVerificationError("dry-run root trust anchor is refused")

    root_bundle = cast(dict[str, object], root_trust["root_key_bundle"])
    decode_key_bundle_pubkeys(root_bundle)
    if root_bundle.get("role") != "root":
        raise CryptoVerificationError("root_key_bundle must have role 'root'")
    computed_root_stem = compute_key_stem(root_bundle)
    if root_trust["root_stem"] != computed_root_stem:
        raise CryptoVerificationError("root_stem does not match root_key_bundle")

    anchored_dt = anchored_time.datetime_utc
    _require_within_window(
        anchored_dt,
        cast(str, root_trust["not_before_utc"]),
        cast(str, root_trust["not_after_utc"]),
        subject_label="root_trust",
    )

    leaf_bundle, leaf_scope, chain_stems = _verify_chain_from_root(
        root_bundle,
        computed_root_stem,
        delegation_envelopes,
        anchored_dt=anchored_dt,
        allow_dry_run=allow_dry_run,
    )

    if leaf_bundle["role"] != leaf_role:
        raise CryptoVerificationError(
            f"leaf role mismatch: expected {leaf_role!r}, got {leaf_bundle['role']!r}"
        )
    if not scope_contains(leaf_scope, target_scope):
        raise CryptoVerificationError(
            f"target scope {target_scope!r} is outside delegated scope {leaf_scope!r}"
        )

    for rev_env, revoker_chain in revocation_lists:
        if revoker_chain:
            revoker_bundle, revoker_scope, _ = _verify_chain_from_root(
                root_bundle,
                computed_root_stem,
                revoker_chain,
                anchored_dt=anchored_dt,
                allow_dry_run=allow_dry_run,
            )
        else:
            revoker_bundle = root_bundle
            revoker_scope = "*"
        rev_verified = verify_hybrid_dsse(rev_env, revoker_bundle, allow_dry_run=allow_dry_run)
        rev_doc, list_scope = _revocation_document(rev_verified, revoker_scope, allow_dry_run)
        _check_revoked_stems(rev_doc, list_scope, chain_stems, anchored_dt)

    return dict(leaf_bundle)


def _largest_power_of_two_less_than(n: int) -> int:
    """Return the largest power of two strictly less than ``n`` (for ``n > 1``)."""
    return 1 << ((n - 1).bit_length() - 1)


def merkle_leaf_hash(data: bytes) -> bytes:
    """Compute RFC 9162 §2.1 leaf hash ``SHA-256(0x00 || data)``."""
    return hashlib.sha256(b"\x00" + data).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Compute RFC 9162 §2.1 interior node hash ``SHA-256(0x01 || left || right)``."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _mth_hashes(leaf_hashes: Sequence[bytes]) -> bytes:
    """Compute RFC 9162 §2.1 Merkle Tree Hash over pre-hashed leaves."""
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    return merkle_node_hash(_mth_hashes(leaf_hashes[:k]), _mth_hashes(leaf_hashes[k:]))


def compute_merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Compute RFC 9162 §2.1 Merkle Tree Hash (MTH) over raw leaf entries."""
    return _mth_hashes([merkle_leaf_hash(leaf) for leaf in leaves])


def _audit_path(leaf_index: int, leaf_hashes: Sequence[bytes]) -> tuple[bytes, ...]:
    """Compute RFC 9162 §2.1.3.1 ``PATH(m, D[n])`` over pre-hashed leaves."""
    n = len(leaf_hashes)
    if n == 1:
        return ()
    k = _largest_power_of_two_less_than(n)
    if leaf_index < k:
        return _audit_path(leaf_index, leaf_hashes[:k]) + (_mth_hashes(leaf_hashes[k:]),)
    return _audit_path(leaf_index - k, leaf_hashes[k:]) + (_mth_hashes(leaf_hashes[:k]),)


def generate_inclusion_proof(leaves: Sequence[bytes], leaf_index: int) -> MerkleInclusionProof:
    """Generate an RFC 9162 §2.1.3 inclusion proof for ``leaves[leaf_index]``."""
    tree_size = len(leaves)
    if tree_size == 0 or not (0 <= leaf_index < tree_size):
        raise CryptoError("leaf_index out of bounds for tree_size")
    hashes = [merkle_leaf_hash(leaf) for leaf in leaves]
    return MerkleInclusionProof(
        leaf_index=leaf_index,
        tree_size=tree_size,
        audit_path=_audit_path(leaf_index, hashes),
    )


def verify_inclusion_proof(
    leaf_data: bytes,
    proof: MerkleInclusionProof,
    expected_root: bytes,
) -> None:
    """Verify an RFC 9162 §2.1.3.2 Merkle inclusion proof fail-closed."""
    if proof.tree_size <= 0 or not (0 <= proof.leaf_index < proof.tree_size):
        raise CryptoVerificationError("invalid Merkle inclusion proof bounds")
    fn = proof.leaf_index
    sn = proof.tree_size - 1
    running = merkle_leaf_hash(leaf_data)
    for sibling in proof.audit_path:
        if sn == 0:
            raise CryptoVerificationError("extra nodes in Merkle inclusion proof")
        if (fn & 1) == 1 or fn == sn:
            running = merkle_node_hash(sibling, running)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            running = merkle_node_hash(running, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0 or not hmac.compare_digest(running, expected_root):
        raise CryptoVerificationError("Merkle inclusion proof failed root verification")


def _subproof(m: int, leaf_hashes: Sequence[bytes], complete: bool) -> tuple[bytes, ...]:
    """Compute RFC 9162 §2.1.4.1 ``SUBPROOF(m, D[n], b)``."""
    n = len(leaf_hashes)
    if m == n:
        return () if complete else (_mth_hashes(leaf_hashes),)
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        return _subproof(m, leaf_hashes[:k], complete) + (_mth_hashes(leaf_hashes[k:]),)
    return _subproof(m - k, leaf_hashes[k:], False) + (_mth_hashes(leaf_hashes[:k]),)


def generate_consistency_proof(
    leaves: Sequence[bytes],
    first_size: int,
) -> MerkleConsistencyProof:
    """Generate an RFC 9162 §2.1.4 consistency proof from ``first_size`` to ``len(leaves)``."""
    second_size = len(leaves)
    if not (0 < first_size <= second_size):
        raise CryptoError("consistency proof requires 0 < first_size <= second_size")
    hashes = [merkle_leaf_hash(leaf) for leaf in leaves]
    return MerkleConsistencyProof(
        first_size=first_size,
        second_size=second_size,
        consistency_path=_subproof(first_size, hashes, True),
    )


def _consistency_path(first_root: bytes, proof: MerkleConsistencyProof) -> list[bytes]:
    if not proof.consistency_path:
        raise CryptoVerificationError("empty consistency proof for growing tree")

    path = list(proof.consistency_path)
    is_power_of_two = (proof.first_size & (proof.first_size - 1)) == 0
    if is_power_of_two:
        path.insert(0, first_root)
    return path


def verify_consistency_proof(
    first_root: bytes,
    second_root: bytes,
    proof: MerkleConsistencyProof,
) -> None:
    """Verify an RFC 9162 §2.1.4.2 Merkle consistency proof fail-closed."""
    if not (0 < proof.first_size <= proof.second_size):
        raise CryptoVerificationError("invalid Merkle consistency proof bounds")
    if proof.first_size == proof.second_size:
        if proof.consistency_path or not hmac.compare_digest(first_root, second_root):
            raise CryptoVerificationError("equal-size consistency proof mismatch")
        return
    path = _consistency_path(first_root, proof)

    fn = proof.first_size - 1
    sn = proof.second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = path[0]
    sr = path[0]
    for node in path[1:]:
        if sn == 0:
            raise CryptoVerificationError("extra nodes in Merkle consistency proof")
        if (fn & 1) == 1 or fn == sn:
            fr = merkle_node_hash(node, fr)
            sr = merkle_node_hash(node, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_node_hash(sr, node)
        fn >>= 1
        sn >>= 1

    if (
        sn != 0
        or not hmac.compare_digest(fr, first_root)
        or not hmac.compare_digest(sr, second_root)
    ):
        raise CryptoVerificationError("Merkle consistency proof failed verification")
