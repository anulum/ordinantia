# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — offline public regeneration receipts
"""Replay public renderers against held evidence before requesting a detached signature.

The caller supplies independently verified source and audited snapshots, generator
revision, inventory and decisions. This module performs no checkout, key discovery,
trust enrollment or publication. Only a separate verifier can confer authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ordinantia import __version__, generators
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.records import unique_keys
from ordinantia.standard_packs import ED25519_SIGNATURE_MESSAGE_PREFIX

Document = dict[str, object]
_DOMAIN: Final = b"rigor-foundry.ordinantia-regeneration-receipt.v1"
_MODULES: Final = (
    "condition_dsl",
    "generators",
    "jcs",
    "practices",
    "publication_gate",
    "scanner",
    "schema_documents",
    "schema_validation",
    "standard_packs",
)
_COMMIT = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?")
_DIGEST = re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True)
class Snapshot:
    """Verified regular files from the two revisions of one repository."""

    repository: str
    source_revision: str
    audited_commit: str
    generator_revision: str
    source: Mapping[str, bytes]
    audited: Mapping[str, bytes]
    inventory: bytes


@dataclass(frozen=True)
class Export:
    """One requested public output and the inputs of its enclosing renderer."""

    path: str
    entry_point: str
    profiles: Sequence[Document]
    decision_dates: Mapping[str, str] = field(default_factory=dict)
    public_inventory: bytes | None = None
    locale: str = "en"
    standards_url: str = generators.DEFAULT_ECOSYSTEM_STANDARDS_URL


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _blob(raw: bytes, revision: str) -> str:
    """Use the repository object format solely for Git object identity."""
    algorithm = "sha1" if len(revision) == 40 else "sha256"
    return hashlib.new(
        algorithm, f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False
    ).hexdigest()


def _generator(revision: str) -> Document:
    base = Path(__file__).resolve().parent
    closure = [
        {"module": f"ordinantia.{name}", "sha256": _sha((base / f"{name}.py").read_bytes())}
        for name in _MODULES
    ]
    assets = [
        {
            "path": "src/ordinantia/data/standards.json",
            "sha256": _sha((base / "data/standards.json").read_bytes()),
        }
    ]
    manifest = {"closure": closure, "assets": assets}
    return {
        "name": "ordinantia",
        "version": __version__,
        "revision": revision,
        **manifest,
        "closure_sha256": jcs_sha256(manifest),
    }


def _entry(row: object) -> tuple[str, str, str]:
    if isinstance(row, dict) and set(row) == {"path_bytes", "kind", "sha256"}:
        value = row["path_bytes"]
        if not isinstance(value, str) or not re.fullmatch(r"(?:[a-f0-9]{2})+", value):
            raise ValueError("invalid encoded path")
        row = {"path": bytes.fromhex(value).decode(), "kind": row["kind"], "sha256": row["sha256"]}
    if not isinstance(row, dict) or set(row) != {"path", "kind", "sha256"}:
        raise ValueError("invalid surface entry")
    path, kind, digest = row["path"], row["kind"], row["sha256"]
    if (
        not isinstance(path, str)
        or re.search(r"[\\:\x00-\x1f\x7f]", path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        raise ValueError("invalid surface path")
    if (
        kind
        not in ("ordinantia-export", "tracked-generated", "external-page", "staged-release-output")
        or not isinstance(digest, str)
        or not _DIGEST.fullmatch(digest)
    ):
        raise ValueError("invalid surface kind or digest")
    return path, kind, digest


def _inventory(snapshot: Snapshot) -> dict[str, str]:
    data = json.loads(snapshot.inventory.decode(), object_pairs_hook=unique_keys)
    if not isinstance(data, dict) or set(data) != {
        "schema_version",
        "repository",
        "commit_sha",
        "entries",
    }:
        raise ValueError("invalid surface inventory")
    if (
        data["schema_version"] != "rigor.standards.surface-inventory.v1"
        or data["repository"] not in (snapshot.repository, snapshot.repository.split("/")[1])
        or data["commit_sha"] != snapshot.audited_commit
        or not isinstance(data["entries"], list)
    ):
        raise ValueError("surface inventory subject mismatch")
    rows = [_entry(row) for row in data["entries"]]
    if len({row[0] for row in rows}) != len(rows):
        raise ValueError("duplicate surface")
    return {path: digest for path, kind, digest in rows if kind == "ordinantia-export"}


def _document(job: Export, snap: Snapshot) -> tuple[Document, str]:
    if len(job.profiles) != 1 or job.public_inventory is not None:
        raise ValueError("expected one repository profile")
    profile = job.profiles[0]
    name = profile["repository"]
    if name not in (snap.repository, snap.repository.split("/")[1]):
        raise ValueError("repository profile mismatch")
    inputs: Document = {
        "effective_profile_lock_sha256": jcs_sha256(profile),
        "ecosystem_aggregate_sha256": None,
    }
    if job.entry_point == "generate_compliance_md":
        old = snap.source.get(job.path)
        reuse = snap.source.get("REUSE.toml")
        inputs.update(
            existing_text=None
            if old is None
            else {"path": job.path, "blob_id": _blob(old, snap.source_revision)},
            reuse_toml_blob_id=None if reuse is None else _blob(reuse, snap.source_revision),
            decision_digests=sorted(job.decision_dates),
        )
        return inputs, generators.generate_compliance_md(
            profile,
            existing_text=None if old is None else old.decode(),
            reuse_toml_text=None if reuse is None else reuse.decode(),
            sealed_decision_dates=job.decision_dates,
            sealed_decision_digests=set(job.decision_dates),
        )
    if job.entry_point == "render_readme_standards_section":
        raw = snap.source[job.path]
        inputs["readme"] = {"path": job.path, "blob_id": _blob(raw, snap.source_revision)}
        return inputs, generators.render_readme_standards_section(raw.decode(), profile)
    if job.entry_point == "generate_public_agents_md":
        return inputs, generators.generate_public_agents_md(profile)
    if job.entry_point == "generate_practices_md":
        return inputs, generators.generate_practices_md(profile)
    raise ValueError("unsupported regeneration entry point")


def _check_standards_url(url: str) -> None:
    """Reject ambiguous authority, hidden controls and non-public URL components."""
    if re.search(r"[\\?#\s\x00-\x1f\x7f-\x9f]", url):
        raise ValueError("noncanonical standards URL")
    parsed = urlsplit(url)
    if (
        not url.startswith("https://")
        or parsed.username is not None
        or not parsed.hostname
        or parsed.netloc.endswith(":")
        or parsed.port == 0
    ):
        raise ValueError("noncanonical standards URL")


def _repository_name(name: object) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}", name):
        raise ValueError("invalid bare repository name")
    return name


def _p12(job: Export, snap: Snapshot) -> tuple[Document, str]:
    _check_standards_url(job.standards_url)
    if job.public_inventory is None or not job.profiles:
        raise ValueError("P12 requires profiles and public inventory")
    names = json.loads(job.public_inventory.decode())
    if not isinstance(names, list):
        raise ValueError("expected public repository names")
    canonical_names = sorted({_repository_name(n) for n in names})
    if job.public_inventory != canonicalise_jcs(canonical_names).encode():
        raise ValueError("noncanonical public inventory")
    profiles = sorted(job.profiles, key=lambda p: _repository_name(p["repository"]))
    readme = job.entry_point == "render_p12_profile_readme_section"
    inputs: Document = {
        "selected_output": "p12-readme-section" if readme else "p12-aggregate",
        "locale": job.locale,
        "profile_inputs": [
            {"repository": p["repository"], "effective_profile_lock_sha256": jcs_sha256(p)}
            for p in profiles
        ],
        "public_inventory_sha256": _sha(job.public_inventory),
        "total_public_repositories": len(names),
        "standards_url": job.standards_url,
        "decision_digests": sorted(job.decision_dates),
    }
    if readme:
        raw = snap.source[job.path]
        inputs.update(
            readme_path=job.path,
            readme_blob_id=_blob(raw, snap.source_revision),
            readme_text_sha256=_sha(raw),
        )
        return inputs, generators.render_p12_profile_readme_section(
            raw.decode(),
            profiles,
            public_repositories=names,
            locale=job.locale,
            ecosystem_standards_url=job.standards_url,
            sealed_decision_dates=job.decision_dates,
        )
    result = generators.generate_p12_profile_aggregate(
        profiles,
        public_repositories=names,
        locale=job.locale,
        ecosystem_standards_url=job.standards_url,
        sealed_decision_dates=job.decision_dates,
    )
    return inputs, str(result["markdown"])


def _invocation(job: Export, snap: Snapshot, expected: str) -> Document:
    if any(p.get("production_k2_release_attested") is not False for p in job.profiles):
        raise ValueError("receipt-k2-unsubstantiated")
    if any(not _DIGEST.fullmatch(d) for d in job.decision_dates):
        raise ValueError("invalid decision digest")
    render = (
        _p12
        if job.entry_point
        in ("generate_p12_profile_aggregate", "render_p12_profile_readme_section")
        else _document
    )
    inputs, text = render(job, snap)
    if (
        generators.INTERNAL_PREVIEW_MARKER in text
        or len(re.findall(r"<!--\s*uwg-generated:", text)) != 1
    ):
        raise ValueError("ambiguous public generation header")
    raw = text.encode()
    if raw != snap.audited[job.path] or _sha(raw) != expected:
        raise ValueError("regenerated output differs from audit or inventory")
    return {
        "entry_point": job.entry_point,
        "mode": "public",
        "inputs": inputs,
        "output": {"path": job.path, "kind": "ordinantia-export", "sha256": expected},
    }


def _subject(snap: Snapshot) -> Document:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}", snap.repository):
        raise ValueError("invalid repository")
    if len(snap.source_revision) != len(snap.audited_commit) or not all(
        _COMMIT.fullmatch(c)
        for c in (snap.source_revision, snap.audited_commit, snap.generator_revision)
    ):
        raise ValueError("invalid revision")
    return {
        "repository": snap.repository,
        "source_revision": snap.source_revision,
        "audited_commit": snap.audited_commit,
        "inventory_sha256": _sha(snap.inventory),
    }


def regeneration_receipt(
    snapshot: Snapshot,
    exports: Sequence[Export],
    *,
    captured_at: str,
    key_id: str,
    public_key: bytes,
    sign: Callable[[bytes], bytes],
) -> bytes:
    """Regenerate every listed export and return a canonical signed v1 envelope.

    Use only verified snapshots in a fresh pinned interpreter. The signer receives
    the domain-separated message after exact output coverage and byte checks.
    Verification of ancestry, freshness and signer eligibility belongs to RIGOR.
    """
    subject = _subject(snapshot)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,191}", key_id):
        raise ValueError("invalid signer identifier")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", captured_at):
        raise ValueError("invalid capture time")
    datetime.fromisoformat(captured_at)
    listed = _inventory(snapshot)
    ordered = sorted(exports, key=lambda j: j.path)
    if not listed or sorted(listed) != [job.path for job in ordered]:
        raise ValueError("export coverage mismatch")
    payload = {
        "schema_version": "rigor.standards.ordinantia-regeneration.v1",
        "subject": subject,
        "generator": _generator(snapshot.generator_revision),
        "captured_at": captured_at,
        "invocations": [_invocation(job, snapshot, listed[job.path]) for job in ordered],
    }
    message = (
        ED25519_SIGNATURE_MESSAGE_PREFIX
        + len(_DOMAIN).to_bytes(2, "big")
        + _DOMAIN
        + bytes.fromhex(jcs_sha256(payload))
    )
    verifier = Ed25519PublicKey.from_public_bytes(public_key)
    signature = sign(message)
    verifier.verify(signature, message)
    return canonicalise_jcs(
        {
            "payload": payload,
            "signature": {
                "key_id": key_id,
                "public_key_hex": public_key.hex(),
                "signature_hex": signature.hex(),
            },
        }
    ).encode()
