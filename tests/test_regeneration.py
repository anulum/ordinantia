# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — regeneration producer contract
"""Exercise the six real public renderers against held source and audited bytes."""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ordinantia import generators as g
from ordinantia.jcs import canonicalise_jcs, jcs_sha256
from ordinantia.regeneration import Export, Snapshot, regeneration_receipt
from tests.test_scanner_and_generators import _complete_profile

_TIME = "2026-12-20T00:00:00Z"
_README = (
    "# Examples\r\n\r\n"
    "<!-- logo-block:start -->\nlogo\n<!-- logo-block:end -->\n\n## TDM Reservation\n"
)


def _example() -> tuple[Snapshot, list[Export]]:
    profile = _complete_profile()
    public = ["omega-complete"]
    sources = {"README.md": _README.encode(), "profile/README.md": _README.encode()}
    docs = {
        "COMPLIANCE.md": g.generate_compliance_md(profile),
        "PRACTICES.md": g.generate_practices_md(profile),
        "AGENTS.md": g.generate_public_agents_md(profile),
        "README.md": g.render_readme_standards_section(_README, profile),
        "profile/README.md": g.render_p12_profile_readme_section(
            _README, [profile], public_repositories=public, locale="sk"
        ),
        "practices.sk.md": str(
            g.generate_p12_profile_aggregate([profile], public_repositories=public, locale="sk")[
                "markdown"
            ]
        ),
    }
    jobs = [
        Export(path, name, [profile])
        for path, name in [
            ("COMPLIANCE.md", "generate_compliance_md"),
            ("PRACTICES.md", "generate_practices_md"),
            ("AGENTS.md", "generate_public_agents_md"),
            ("README.md", "render_readme_standards_section"),
        ]
    ]
    jobs.extend(
        Export(path, name, [profile], public_inventory=json.dumps(public).encode(), locale="sk")
        for path, name in [
            ("profile/README.md", "render_p12_profile_readme_section"),
            ("practices.sk.md", "generate_p12_profile_aggregate"),
        ]
    )
    audit = {k: v.encode() for k, v in docs.items()}
    inventory = json.dumps(
        {
            "schema_version": "rigor.standards.surface-inventory.v1",
            "repository": "example/omega-complete",
            "commit_sha": "b" * 40,
            "entries": [
                {"path": k, "kind": "ordinantia-export", "sha256": hashlib.sha256(v).hexdigest()}
                for k, v in audit.items()
            ],
        }
    ).encode()
    return Snapshot(
        "example/omega-complete", "a" * 40, "b" * 40, "c" * 64, sources, audit, inventory
    ), jobs


def test_replay_and_signature() -> None:
    """Prove deterministic coverage and independent domain framing with a disposable key."""
    snap, jobs = _example()
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()

    def emit(subject: Snapshot, items: list[Export]) -> bytes:
        return regeneration_receipt(
            subject, items, captured_at=_TIME, key_id="example", public_key=public, sign=key.sign
        )

    raw = emit(snap, jobs)
    assert raw == emit(snap, jobs[::-1])
    inventory = json.loads(snap.inventory)
    inventory["repository"] = "omega-complete"
    short = json.dumps(inventory).encode()
    receipt = json.loads(emit(replace(snap, inventory=short), jobs))
    assert receipt["payload"]["subject"] == {
        **json.loads(raw)["payload"]["subject"],
        "repository": "example/omega-complete",
        "inventory_sha256": hashlib.sha256(short).hexdigest(),
    }
    assert receipt["signature"] != json.loads(raw)["signature"]
    envelope = json.loads(raw)
    assert set(envelope) == {"payload", "signature"}
    assert raw == canonicalise_jcs(envelope).encode()
    payload = envelope["payload"]
    domain = b"rigor-foundry.ordinantia-regeneration-receipt.v1"
    message = (
        b"RIGOR-FOUNDRY-ED25519\x00v1\x00"
        + len(domain).to_bytes(2, "big")
        + domain
        + bytes.fromhex(jcs_sha256(payload))
    )
    key.public_key().verify(bytes.fromhex(envelope["signature"]["signature_hex"]), message)
    assert envelope["signature"]["public_key_hex"] == public.hex()
    assert set(payload) == {"schema_version", "subject", "generator", "invocations", "captured_at"}
    assert payload["schema_version"] == "rigor.standards.ordinantia-regeneration.v1"
    assert payload["captured_at"] == _TIME
    assert payload["subject"] == {
        "repository": snap.repository,
        "source_revision": snap.source_revision,
        "audited_commit": snap.audited_commit,
        "inventory_sha256": hashlib.sha256(snap.inventory).hexdigest(),
    }
    assert set(envelope["signature"]) == {"key_id", "public_key_hex", "signature_hex"}
    assert envelope["signature"]["key_id"] == "example"
    for row, job in zip(payload["invocations"], sorted(jobs, key=lambda j: j.path), strict=True):
        assert set(row) == {"entry_point", "mode", "inputs", "output"}
        assert row["entry_point"] == job.entry_point and row["mode"] == "public"
        assert row["output"] == {
            "path": job.path,
            "kind": "ordinantia-export",
            "sha256": hashlib.sha256(snap.audited[job.path]).hexdigest(),
        }
    manifest = payload["generator"]
    assert manifest["closure_sha256"] == jcs_sha256({k: manifest[k] for k in ("assets", "closure")})
    rows = {i["output"]["path"]: i["inputs"] for i in payload["invocations"]}
    assert list(rows) == sorted(snap.audited)
    assert (
        rows["profile/README.md"]["readme_text_sha256"]
        == hashlib.sha256(_README.encode()).hexdigest()
    )
    assert rows["profile/README.md"]["selected_output"] == "p12-readme-section"
    assert rows["practices.sk.md"]["selected_output"] == "p12-aggregate"
    assert rows["practices.sk.md"]["locale"] == "sk"
    assert rows["practices.sk.md"]["total_public_repositories"] == 1
    lock = jcs_sha256(jobs[0].profiles[0])
    shared = {"effective_profile_lock_sha256": lock, "ecosystem_aggregate_sha256": None}
    assert rows["COMPLIANCE.md"] == {
        **shared,
        "existing_text": None,
        "reuse_toml_blob_id": None,
        "decision_digests": [],
    }
    assert rows["AGENTS.md"] == rows["PRACTICES.md"] == shared
    blob = hashlib.sha1(
        f"blob {len(_README.encode())}\0".encode() + _README.encode(), usedforsecurity=False
    ).hexdigest()
    assert rows["README.md"] == {**shared, "readme": {"path": "README.md", "blob_id": blob}}
    assert rows["practices.sk.md"] == {
        "selected_output": "p12-aggregate",
        "locale": "sk",
        "profile_inputs": [{"repository": "omega-complete", "effective_profile_lock_sha256": lock}],
        "public_inventory_sha256": hashlib.sha256(b'["omega-complete"]').hexdigest(),
        "total_public_repositories": 1,
        "standards_url": g.DEFAULT_ECOSYSTEM_STANDARDS_URL,
        "decision_digests": [],
    }
    assert rows["profile/README.md"] == {
        **rows["practices.sk.md"],
        "selected_output": "p12-readme-section",
        "readme_path": "profile/README.md",
        "readme_blob_id": blob,
        "readme_text_sha256": hashlib.sha256(snap.source["profile/README.md"]).hexdigest(),
    }
    encoded = json.loads(snap.inventory)
    entry = encoded["entries"][0]
    entry["path_bytes"] = entry.pop("path").encode().hex()
    alternate = replace(snap, inventory=json.dumps(encoded).encode())
    assert json.loads(emit(alternate, jobs))["payload"]["invocations"] == payload["invocations"]
    for width in (40, 64):
        doc = json.loads(snap.inventory)
        doc["commit_sha"] = "b" * width
        subject = replace(
            snap,
            source_revision="a" * width,
            audited_commit="b" * width,
            inventory=json.dumps(doc).encode(),
            source={**snap.source, "COMPLIANCE.md": b"old", "REUSE.toml": b""},
        )
        record = json.loads(emit(subject, jobs))["payload"]["invocations"][1]["inputs"]
        assert len(record["existing_text"]["blob_id"]) == width
        assert len(record["reuse_toml_blob_id"]) == width
    with pytest.raises(InvalidSignature):
        regeneration_receipt(
            snap,
            jobs,
            captured_at=_TIME,
            key_id="example",
            public_key=public,
            sign=Ed25519PrivateKey.generate().sign,
        )


def test_refusal_before_signing() -> None:
    """Reject partial, stale or ambiguous requests before contacting the signer."""
    snap, jobs = _example()

    def forbidden(message: bytes) -> bytes:
        raise AssertionError(message)

    def reject(
        subject: Snapshot = snap,
        items: list[Export] = jobs,
        stamp: str = _TIME,
        key_id: str = "example",
    ) -> None:
        with pytest.raises(ValueError):
            regeneration_receipt(
                subject,
                items,
                captured_at=stamp,
                key_id=key_id,
                public_key=bytes(32),
                sign=forbidden,
            )

    for marker in (g.INTERNAL_PREVIEW_MARKER, "<!-- uwg-generated: unknown -->"):
        reject(replace(snap, source={**snap.source, "README.md": (marker + _README).encode()}))
    reject(items=[*jobs[:-1], replace(jobs[-1], standards_url=" https://example.org")])
    for url in (
        "https://example.org/?x=1",
        "https://example.org/#section",
        "https://example.org/?",
        "https://example.org/#",
        "https://user@example.org/",
        "https://@example.org/",
        "https://example.org/path with space",
        "https://example.org/\x01",
        "https://example.org/\n",
        "https:///path",
        "http://example.org/",
        "https://example.org:0/",
        "https://example.org:bad/",
        "https://example.org:/",
    ):
        with pytest.raises(ValueError, match="noncanonical standards URL|Port could not be cast"):
            regeneration_receipt(
                snap,
                [*jobs[:-1], replace(jobs[-1], standards_url=url)],
                captured_at=_TIME,
                key_id="example",
                public_key=bytes(32),
                sign=forbidden,
            )
    for names in (
        b"{}",
        b'["zeta","omega-complete"]',
        b'["omega-complete", "zeta"]',
        b'["omega-complete"]\n',
        b'["owner/omega-complete"]',
    ):
        reject(items=[*jobs[:-1], replace(jobs[-1], public_inventory=names)])
    bad_path = json.loads(snap.inventory)
    entry = bad_path["entries"][0]
    del entry["path"]
    entry["path_bytes"] = "A0"
    reject(replace(snap, inventory=json.dumps(bad_path).encode()))
    reject(stamp="2026-12-20")
    reject(key_id="bad id")
    reject(replace(snap, repository="bad"))
    reject(replace(snap, source_revision="x" * 40))
    reject(replace(snap, audited_commit="c" * 40))
    reject(replace(snap, audited={**snap.audited, "README.md": b"changed"}))
    reject(replace(snap, inventory=b"{}"))
    reject(replace(snap, inventory=b'{"entries":[],"entries":[]}'))
    other: object
    for other in ("elsewhere/omega-complete", "different", "omega-complete/", None, []):
        foreign: dict[str, object] = dict(json.loads(snap.inventory), repository=other)
        reject(replace(snap, inventory=json.dumps(foreign).encode()))
    wrong = json.loads(snap.inventory)
    wrong["entries"][0]["sha256"] = "d" * 64
    reject(replace(snap, inventory=json.dumps(wrong).encode()))
    reject(items=[*jobs[:-1], replace(jobs[-1], locale="ja")])
    reject(
        items=[
            *jobs[:-1],
            replace(
                jobs[-1], profiles=[{**_complete_profile(), "production_k2_release_attested": 0}]
            ),
        ]
    )
    reject(items=jobs[:-1])
    reject(items=[*jobs, jobs[0]])
    for change in ({"path": "../other"}, {"sha256": "bad"}, {"kind": "other"}, {"extra": True}, {}):
        document = json.loads(snap.inventory)
        entries = document["entries"]
        if change:
            entries[0].update(change)
        else:
            entries.append(entries[0])
        reject(replace(snap, inventory=json.dumps(document).encode()))
    for changed in (
        replace(jobs[0], profiles=[]),
        replace(jobs[0], profiles=[_complete_profile(repository="other")]),
        replace(
            jobs[0], profiles=[{**_complete_profile(), "production_k2_release_attested": True}]
        ),
        replace(jobs[0], entry_point="build_inhouse_ai_statement"),
        replace(jobs[0], decision_dates={"invalid": "2026-12-20"}),
    ):
        reject(items=[changed, *jobs[1:]])
    for inventory in (None, b"[false]", b'["omega-complete","omega-complete"]'):
        reject(items=[*jobs[:-1], replace(jobs[-1], public_inventory=inventory)])


def _local_imports(source: str) -> set[str]:
    dependencies: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            dependencies.update(
                a.name.removeprefix("ordinantia.")
                for a in node.names
                if a.name.startswith("ordinantia.")
            )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == "ordinantia" or (node.level and not module):
                dependencies.update(a.name for a in node.names)
            elif node.level or module.startswith("ordinantia."):
                dependencies.add(module.removeprefix("ordinantia."))
    return dependencies


def test_renderer_closure() -> None:
    """Walk import statements including aliases, relative imports and nested dependencies."""
    assert _local_imports(
        "import ordinantia.a as alias, ordinantia.b\n"
        "def inner():\n from ordinantia import c as see\n from . import d\n"
        " from .e import other\n from ordinantia.f import name\n"
    ) == set("abcdef")
    snap, jobs = _example()
    key = Ed25519PrivateKey.generate()
    raw = regeneration_receipt(
        snap,
        jobs,
        captured_at=_TIME,
        key_id="test",
        public_key=key.public_key().public_bytes_raw(),
        sign=key.sign,
    )
    base = Path(g.__file__).parent
    todo = {"generators"}
    seen: dict[str, str] = {}
    while todo:
        name = todo.pop()
        data = (base / (name.replace(".", "/") + ".py")).read_bytes()
        seen[name] = hashlib.sha256(data).hexdigest()
        todo.update(_local_imports(data.decode()) - seen.keys())
    manifest = json.loads(raw)["payload"]["generator"]
    assert manifest["closure"] == [
        {"module": "ordinantia." + name, "sha256": seen[name]} for name in sorted(seen)
    ]
    assert manifest["assets"] == [
        {
            "path": "src/ordinantia/data/standards.json",
            "sha256": hashlib.sha256((base / "data/standards.json").read_bytes()).hexdigest(),
        }
    ]


def test_p12_profile_order_is_canonical() -> None:
    """Forward and reversed profiles must sign the identical selected output."""
    snap, jobs = _example()
    profiles = [_complete_profile(repository=name) for name in ("alpha", "zeta")]
    result = g.generate_p12_profile_aggregate(
        profiles, public_repositories=["alpha", "zeta"], locale="sk"
    )
    job = replace(jobs[-1], profiles=profiles, public_inventory=b'["alpha","zeta"]')
    content = str(result["markdown"]).encode()
    inventory = json.loads(snap.inventory)
    inventory["entries"] = [
        {
            "kind": "ordinantia-export",
            "path": job.path,
            "sha256": hashlib.sha256(content).hexdigest(),
        }
    ]
    subject = replace(snap, inventory=json.dumps(inventory).encode(), audited={job.path: content})
    key = Ed25519PrivateKey.generate()

    def emit(order: list[dict[str, object]]) -> bytes:
        return regeneration_receipt(
            subject,
            [replace(job, profiles=order)],
            captured_at=_TIME,
            key_id="test",
            public_key=key.public_key().public_bytes_raw(),
            sign=key.sign,
        )

    envelope = emit(profiles)
    assert envelope == emit(profiles[::-1])
    inputs = json.loads(envelope)["payload"]["invocations"][0]["inputs"]
    assert [p["repository"] for p in inputs["profile_inputs"]] == ["alpha", "zeta"]
    for malformed in (b'["zeta","alpha"]', b'["alpha", "zeta"]'):
        with pytest.raises(ValueError, match="noncanonical public inventory"):
            regeneration_receipt(
                subject,
                [replace(job, public_inventory=malformed)],
                captured_at=_TIME,
                key_id="test",
                public_key=key.public_key().public_bytes_raw(),
                sign=key.sign,
            )
