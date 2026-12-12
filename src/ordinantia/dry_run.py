# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — explicit pre-K2 dry-run Ed25519 signing helper
"""Isolated pre-K2 dry-run key generator and pack compilation entry point."""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as SigningKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ordinantia.jcs import rigor_canonical_digest
from ordinantia.standard_packs import (
    BASELINE_LICENCE,
    ED25519_ALGORITHM,
    ED25519_SIGNATURE_MESSAGE_PREFIX,
    STANDARD_PACK_SIGNATURE_DOMAIN,
    TRUST_STORE_SCHEMA_VERSION,
    compile_standard_packs,
)

DRY_RUN_PACK_VERSION: Final = "1.0.0-dry-run.pre-k2"
DRY_RUN_SOURCE_URI_PREFIX: Final = "urn:anulum:ordinantia:dry-run:standards"


@dataclass(frozen=True)
class EphemeralSigningKey:
    """In-memory ephemeral Ed25519 dry-run key (explicit dry-run use only; never pre-K2 prod)."""

    key_id: str
    private_key: SigningKey
    public_key_hex: str
    is_dry_run: bool = True

    def __repr__(self) -> str:
        """Describe the dry-run identity without formatting the signing object."""
        return f"EphemeralSigningKey(key_id={self.key_id!r}, is_dry_run={self.is_dry_run!r})"

    @classmethod
    def generate_ephemeral(
        cls, key_id: str = "ephemeral-dry-run-pre-k2-test-key"
    ) -> EphemeralSigningKey:
        """Generate a fresh in-memory Ed25519 key pair for explicit dry-run verification."""
        priv = SigningKey.generate()
        pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(key_id=key_id, private_key=priv, public_key_hex=pub_bytes.hex())

    def sign_pack_payload_digest(self, payload_digest: str) -> str:
        """Sign ``payload_digest`` under RIGOR's domain-separated Ed25519 v1 protocol."""
        domain_bytes = STANDARD_PACK_SIGNATURE_DOMAIN.encode("ascii")
        message = (
            ED25519_SIGNATURE_MESSAGE_PREFIX
            + len(domain_bytes).to_bytes(2, "big")
            + domain_bytes
            + bytes.fromhex(payload_digest)
        )
        return self.private_key.sign(message).hex()

    def trust_store_dict(self) -> dict[str, object]:
        """Build a RIGOR ``VerificationTrustStore`` v1.0 dict containing this dry-run public key."""
        key_fields = {
            "algorithm": ED25519_ALGORITHM,
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
        }
        key_record = {**key_fields, "key_digest": rigor_canonical_digest(key_fields)}
        store_fields: dict[str, object] = {
            "schema_version": TRUST_STORE_SCHEMA_VERSION,
            "keys": [key_record],
        }
        return {**store_fields, "trust_store_digest": rigor_canonical_digest(store_fields)}


def compile_dry_run_standard_packs(
    standards_doc: dict[str, object],
    *,
    signing_key: EphemeralSigningKey | None = None,
    pack_version: str = DRY_RUN_PACK_VERSION,
    source_uri_prefix: str = DRY_RUN_SOURCE_URI_PREFIX,
    licence: str = BASELINE_LICENCE,
    hybrid_owner_decision_ref: str | None = None,
    coord_root: Path | None = None,
    sealed_decision_digests: AbstractSet[str] | None = None,
) -> tuple[dict[str, dict[str, object]], dict[str, object]]:
    """Compile pre-K2 dry-run packs marked inside their signed payload + ephemeral trust store."""
    if "-dry-run" not in pack_version or not source_uri_prefix.startswith(
        "urn:anulum:ordinantia:dry-run:"
    ):
        raise ValueError(
            "dry-run compilation requires '-dry-run' version and urn:anulum:ordinantia:dry-run: URI"
        )
    key = signing_key or EphemeralSigningKey.generate_ephemeral()
    packs = compile_standard_packs(
        standards_doc,
        signer=key,
        pack_version=pack_version,
        source_uri_prefix=source_uri_prefix,
        licence=licence,
        hybrid_owner_decision_ref=hybrid_owner_decision_ref,
        coord_root=coord_root,
        sealed_decision_digests=sealed_decision_digests,
    )
    return packs, key.trust_store_dict()
