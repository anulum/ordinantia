# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — plan admission evidence verification
"""Verify RIGOR plan evidence independently of namespace approvals.

The caller supplies trusted, current policy and trust records from the host.
Never source them from the changeset or an attached envelope. Verification
does not grant publication, scheduling or migration authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from .admission import verify_window
from .crypto import (
    HYBRID_DSSE_CONTEXT,
    AnchoredTime,
    compute_key_stem,
    decode_key_bundle_pubkeys,
    decode_strict_base64,
    dsse_pae,
    parse_utc_timestamp,
    verify_delegation_chain,
)
from .jcs import canonicalise_jcs, jcs_sha256
from .schema_validation import validate_instance

type Document = Mapping[str, object]
_MEDIA = "application/vnd.in-toto+json"
_DOMAIN = b"rigor-foundry.plan-admission.v1"
_REFUSED = "ADMISSION_ATTESTATION_REFUSED"


@dataclass(frozen=True)
class PlanPolicy:
    """Independent expectations from the host at an anchored instant."""

    root: Document
    revocations: Document
    anchor: AnchoredTime
    namespace_scopes: Mapping[str, str]
    profile_sha256: str
    pack_digests: Mapping[str, str]
    rigor_version: str
    findings_sha256: str


def _canonical(raw: bytes) -> dict[str, object]:
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or canonicalise_jcs(data).encode() != raw:
        raise ValueError(_REFUSED)
    return data


def _message(payload: bytes) -> bytes:
    digest = hashlib.sha256(dsse_pae(_MEDIA, payload)).digest()
    return b"RIGOR-FOUNDRY-ED25519\x00v1\x00" + len(_DOMAIN).to_bytes(2, "big") + _DOMAIN + digest


def _verify_signatures(envelope: Document, bundle: Document) -> bytes:
    if (
        validate_instance("hybrid_dsse.v1", envelope)
        or "dry_run" in envelope
        or envelope["payloadType"] != _MEDIA
    ):
        raise ValueError(_REFUSED)
    stem = compute_key_stem(bundle)
    keys = decode_key_bundle_pubkeys(bundle)
    entries = cast(list[dict[str, str]], envelope["signatures"])
    if [row["keyid"] for row in entries] != [stem + ":ed25519", stem + ":ml-dsa-65"]:
        raise ValueError(_REFUSED)
    payload = decode_strict_base64(str(envelope["payload"]), field_name="payload")
    msg = _message(payload)
    ed, pq = [decode_strict_base64(row["sig"], field_name="sig") for row in entries]
    try:
        Ed25519PublicKey.from_public_bytes(keys["ed25519"]).verify(ed, msg)
        MLDSA65PublicKey.from_public_bytes(keys["ml-dsa-65"]).verify(
            pq, msg, context=HYBRID_DSSE_CONTEXT
        )
    except InvalidSignature as exc:
        raise ValueError(_REFUSED) from exc
    return payload


def _check_policy(policy: PlanPolicy, cs: Document) -> list[str]:
    namespaces = sorted(cast(list[str], cs["namespaces"]))
    if (
        not namespaces
        or namespaces != sorted(policy.namespace_scopes)
        or policy.profile_sha256 != cs["effective_profile_lock_sha256"]
        or not policy.rigor_version.strip()
    ):
        raise ValueError(_REFUSED)
    for digest in (policy.findings_sha256, *policy.pack_digests.values()):
        if not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError(_REFUSED)
    return namespaces


def _check_statement(
    policy: PlanPolicy, cs: Document, payload: bytes, stem: str, namespaces: list[str]
) -> str:
    statement = _canonical(payload)
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        raise ValueError(_REFUSED)
    issued, expires = str(predicate.get("issued_at_utc")), str(predicate.get("expires_at_utc"))
    if not parse_utc_timestamp(issued) <= policy.anchor.datetime_utc < parse_utc_timestamp(expires):
        raise ValueError(_REFUSED)
    digest = jcs_sha256({**cs, "plan_admission_attestation_sha256": None})
    expected = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://anulum.li/attestations/rigor-foundry.plan-admission.v1",
        "subject": [{"name": cs["changeset_id"], "digest": {"sha256": digest}}],
        "predicate": {
            "schema_version": "plan_admission_predicate.v1",
            "changeset_jcs_sha256": digest,
            "changeset_id": cs["changeset_id"],
            "namespaces": namespaces,
            "base_definitions": cs["base_definitions"],
            "effective_profile_lock_sha256": policy.profile_sha256,
            "rigor_foundry_version": policy.rigor_version,
            "standard_pack_sha256s": dict(policy.pack_digests),
            "verdict": "ADMIT",
            "findings_jcs_sha256": policy.findings_sha256,
            "issued_at_utc": issued,
            "expires_at_utc": expires,
            "attester_key_id": stem,
        },
    }
    if canonicalise_jcs(expected).encode() != payload:
        raise ValueError(_REFUSED)
    return expires


def verify_plan_attestation(
    changeset: Document, envelope_bytes: bytes, *, policy: PlanPolicy, chain: Sequence[Document]
) -> str:
    """Return the verified envelope digest. Call under the host policy snapshot lock."""
    return verify_plan_window(changeset, envelope_bytes, policy=policy, chain=chain)[0]


def verify_plan_window(
    changeset: Document, envelope_bytes: bytes, *, policy: PlanPolicy, chain: Sequence[Document]
) -> tuple[str, datetime]:
    """Bind the digest to its verified exclusive expiry for a final transactional check."""
    try:
        return _verify(changeset, envelope_bytes, policy, tuple(chain))
    except (ValueError, RecursionError) as exc:
        raise ValueError(_REFUSED) from exc


def _verify(
    changeset: Document, envelope_bytes: bytes, policy: PlanPolicy, chain: Sequence[Document]
) -> tuple[str, datetime]:
    digest = hashlib.sha256(envelope_bytes).hexdigest()
    if digest != changeset.get("plan_admission_attestation_sha256") or validate_instance(
        "plan_changeset.v1", changeset
    ):
        raise ValueError(_REFUSED)
    namespaces = _check_policy(policy, changeset)
    # Each check uses the same chain. A single gate must cover every namespace.
    *_, gate = (
        verify_delegation_chain(
            policy.root,
            chain,
            leaf_role="rigor_gate",
            target_scope=scope,
            anchored_time=policy.anchor,
            revocation_lists=[(policy.revocations, ())],
        )
        for scope in sorted(set(policy.namespace_scopes.values()))
    )
    payload = _verify_signatures(_canonical(envelope_bytes), gate)
    expires = _check_statement(policy, changeset, payload, compute_key_stem(gate), namespaces)
    verify_window(policy.root, policy.revocations, chain, policy.anchor, expires)
    return digest, parse_utc_timestamp(expires)
