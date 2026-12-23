# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — published graph integration
"""Read real bare Git namespaces under disposable hybrid service signatures."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import replace
from graphlib import CycleError
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from ordinantia.completion import Authority, Permit
from ordinantia.crypto import build_key_bundle, sign_hybrid_dsse
from ordinantia.delivery import Destination, SessionIdentity
from ordinantia.jcs import jcs_sha256
from ordinantia.journal import Document
from ordinantia.seats import SeatBinding
from ordinantia.work_graph import DOMAIN, REFUSE_PUSH, Namespace, Snapshot


def definition(item: str, **changes: object) -> Document:
    """Return a schema-valid work item with an independently computed digest."""
    fixture = Path(__file__).parent / "fixtures/positive/work_item.v1.json"
    row: Document = json.loads(fixture.read_bytes())
    del row["definition_sha256"]
    row.update(id=item, owner_group=item.split("-")[0], edges=[], obligations=[])
    row.update(changes)
    return {**row, "definition_sha256": jcs_sha256(row)}


def git(path: Path, *args: str, data: bytes = b"") -> str:
    """Write only to the disposable namespace, ignoring global signing configuration."""
    return (
        subprocess.check_output(
            ["git", *args],
            cwd=path,
            input=data,
            env={
                "HOME": str(path),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Graph",
                "GIT_COMMITTER_NAME": "Graph",
                "GIT_AUTHOR_EMAIL": "graph@example.invalid",
                "GIT_COMMITTER_EMAIL": "graph@example.invalid",
            },
        )
        .decode()
        .strip()
    )


def publish(repo: Path, data: bytes, name: str, mode: str = "100644") -> Namespace:
    """Create a namespace head with one bucket and independent metadata."""
    repo.mkdir(exist_ok=True)
    git(repo, "init", "--bare", "-q")
    blob = git(repo, "hash-object", "-w", "--stdin", data=data)
    bucket = git(repo, "mktree", data=f"{mode} blob {blob}\t{name}.json\n".encode())
    items = git(repo, "mktree", data=f"040000 tree {bucket}\t0000\n".encode())
    tree = git(
        repo, "mktree", data=f"040000 tree {items}\titems\n100644 blob {blob}\tOWNERS\n".encode()
    )
    commit = git(repo, "commit-tree", tree, "-m", "publication")
    git(repo, "update-ref", "HEAD", commit)
    hook = repo / "hooks/pre-push"
    hook.write_bytes(REFUSE_PUSH)
    hook.chmod(0o700)
    return Namespace(repo, commit)


def test_signed_publication(tmp_path: Path) -> None:
    """Scope host decisions to approved heads and revoke them on failed refresh."""
    ed = Ed25519PrivateKey.generate()
    pq = MLDSA65PrivateKey.generate()
    key = build_key_bundle("uwg_service", 1, ed.public_key(), pq.public_key())

    def sign(source: Snapshot, domain: str = DOMAIN) -> Document:
        return sign_hybrid_dsse(domain, source.statement(), key, ed, pq)

    def build(first: Document, second: Document) -> Snapshot:
        heads = {
            ns: publish(tmp_path / ns, json.dumps(row).encode(), str(row["id"]))
            for ns, row in (("ABC", first), ("DEF", second))
        }
        return Snapshot("loop", heads, jcs_sha256({"ABC-1": first, "DEF-1": second}))

    ref = "ABC-1/ob-01"
    parent = definition("ABC-1", obligations=[ref])
    child = definition("DEF-1", parent="ABC-1", fulfils=[ref])
    source = build(parent, child)
    proof = sign(source)
    assert source.read(proof, key) == {"ABC-1": parent, "DEF-1": child}
    reversed_source = replace(source, namespaces=dict(reversed(list(source.namespaces.items()))))
    assert reversed_source.read(proof, key) == {"ABC-1": parent, "DEF-1": child}
    for wrong in (sign(source, "other"), sign(replace(source, hub="other"))):
        with pytest.raises(PermissionError, match="signature scope"):
            source.read(wrong, key)
    with pytest.raises(PermissionError, match="incomplete"):
        partial = replace(source, namespaces={"ABC": source.namespaces["ABC"]})
        partial.read(sign(partial), key)
    peer = SessionIdentity(Destination("loop", "lander"), "lander", "operator")
    binding = SeatBinding(
        peer,
        "tag",
        "project",
        "vendor",
        "model",
        "host",
        "a" * 64,
        ed.public_key().public_bytes_raw(),
    )
    permit = Permit(
        "lander",
        "ABC-1",
        str(parent["definition_sha256"]),
        "local_code",
        key,
        (),
        {},
        None,
        {},
        source.graph_sha256,
    )
    store = Authority()
    with closing(sqlite3.connect(":memory:")) as db:
        store.install_signed(source, proof, key, [(binding, permit)])
        active = store(db, binding, "ABC-1")
        assert active is not None and active.definitions["DEF-1"] == child
        with pytest.raises(PermissionError, match="outside"):
            store.install_signed(
                source, proof, key, [(binding, replace(permit, definition_sha256="0" * 64))]
            )
        assert store(db, binding, "ABC-1") is None
        store.install_signed(source, proof, key, [(binding, permit)])
        publish(tmp_path / "DEF", b"{}", "DEF-1")
        with pytest.raises(PermissionError, match="namespace head"):
            store(db, binding, "ABC-1")
    for target, error in (("ABC-1", CycleError), ("XYZ-1", PermissionError)):
        bad = build(
            parent,
            definition(
                "DEF-1",
                parent="ABC-1",
                fulfils=[ref],
                edges=[{"kind": "depends_on", "target": target}],
            ),
        )
        with pytest.raises(error):
            bad.read(sign(bad), key)
    for data, mode, reason in (
        (b'{"id":1,"id":2}', "100644", "duplicate"),
        (b"{}", "100644", "invalid work"),
        (b"outside", "120000", "regular"),
        (json.dumps(child).encode(), "100644", "identity"),
        (json.dumps({**parent, "title": "changed"}).encode(), "100644", "identity"),
    ):
        pin = publish(tmp_path / "ABC", data, "ABC-1", mode)
        invalid = Snapshot("loop", {"ABC": pin}, source.graph_sha256)
        with pytest.raises(ValueError, match=reason):
            invalid.read(sign(invalid), key)
    invalid = replace(source, namespaces={"invalid": pin})
    with pytest.raises(ValueError, match="invalid namespace"):
        invalid.read(sign(invalid), key)

    # A damaged local publication may name a real object of the wrong type.
    repo = pin.repository
    blob = git(repo, "hash-object", "-w", "--stdin", data=b"not a tree")
    broken = git(
        repo,
        "hash-object",
        "-t",
        "commit",
        "-w",
        "--stdin",
        data=(
            f"tree {blob}\nauthor Test <x@example.invalid> 1 +0000\n"
            "committer Test <x@example.invalid> 1 +0000\n\ninvalid tree\n"
        ).encode(),
    )
    for oid, reason in ((blob, "namespace commit"), (broken, "definition tree")):
        (repo / "HEAD").write_text(oid + "\n")
        malformed = Snapshot("loop", {"ABC": Namespace(repo, oid)}, source.graph_sha256)
        with pytest.raises(ValueError, match=reason):
            malformed.read(sign(malformed), key)


def test_namespace_push_refusal(tmp_path: Path) -> None:
    """Refuse configuration drift and ensure a real local push transfers no reference."""
    repo = tmp_path / "work.git"
    target = tmp_path / "other.git"
    pin = publish(repo, json.dumps(definition("ABC-1")).encode(), "ABC-1")
    source = Snapshot("loop", {"ABC": pin}, "0" * 64)
    source.check_heads()
    git(tmp_path, "init", "-q", "--bare", str(target))
    with pytest.raises(subprocess.CalledProcessError):
        git(repo, "push", str(target), "HEAD:refs/heads/main")
    assert not git(target, "for-each-ref")
    git(repo, "remote", "add", "other", str(target))
    with pytest.raises(PermissionError, match="remote"):
        source.check_heads()
    git(repo, "remote", "remove", "other")
    git(repo, "config", "core.hooksPath", str(target))
    with pytest.raises(PermissionError, match="overridden"):
        source.check_heads()
    git(repo, "config", "--unset", "core.hooksPath")
    hook = repo / "hooks/pre-push"
    hook.chmod(0o600)
    with pytest.raises(PermissionError, match="push refusal"):
        source.check_heads()
    hook.chmod(0o700)
    hook.write_bytes(REFUSE_PUSH.replace(b"exit 1", b"exit 0"))
    with pytest.raises(PermissionError, match="push refusal"):
        source.check_heads()
    hook.unlink()
    with pytest.raises(PermissionError, match="push refusal"):
        source.check_heads()
    other = tmp_path / "external"
    other.write_bytes(REFUSE_PUSH)
    other.chmod(0o700)
    hook.symlink_to(other)
    with pytest.raises(PermissionError, match="push refusal"):
        source.check_heads()


def test_configuration_pass(tmp_path: Path) -> None:
    """Run the passes in a process that starts with its own shared configuration."""
    (tmp_path / "extra").write_text("[user]\n name = test\n")
    (tmp_path / "shared").write_text("[include]\n path = extra\n")
    code = "import sys; from tests.test_work_graph import check_passes; check_passes(sys.argv[1])"
    subprocess.run(
        [sys.executable, "-B", "-c", code, str(tmp_path)],
        cwd=Path(__file__).resolve().parents[1],
        env={
            **os.environ,
            "GIT_CONFIG_GLOBAL": str(tmp_path / "shared"),
            "GIT_CONFIG_NOSYSTEM": "1",
        },
        check=True,
    )


def check_passes(folder: str) -> None:
    """Reload shared includes and worktree restrictions on every pass."""
    tmp_path = Path(folder)
    extra = tmp_path / "extra"
    heads = {
        name: publish(tmp_path / name, json.dumps(definition(name + "-1")).encode(), name + "-1")
        for name in ("ABC", "DEF")
    }
    source = Snapshot("local", heads, "0" * 64)
    source.check_heads()
    extra.write_text('[remote "blocked"]\n url = file:///missing\n')
    with pytest.raises(PermissionError, match="remote configured"):
        source.check_heads()
    extra.write_text("[core]\n hooksPath = other\n")
    with pytest.raises(PermissionError, match="overridden"):
        source.check_heads()
    extra.write_text("")
    source.check_heads()
    repo = heads["DEF"].repository
    git(repo, "config", "core.repositoryformatversion", "1")
    git(repo, "config", "extensions.worktreeConfig", "true")
    (repo / "config.worktree").write_text("[core]\n hooksPath = other\n")
    with pytest.raises(PermissionError, match="overridden"):
        source.check_heads()
    (repo / "config.worktree").write_text("")
    source.check_heads()


def test_nonblocking_references_in_signed_snapshot(tmp_path: Path) -> None:
    """Resolve every reference without imposing an order on nonblocking links."""
    ed = Ed25519PrivateKey.generate()
    pq = MLDSA65PrivateKey.generate()
    key = build_key_bundle("uwg_service", 1, ed.public_key(), pq.public_key())

    def read(constraint: str, remedy: str, parent: str | None = None) -> dict[str, Document]:
        limit = [{"kind": "constrains_only", "target": constraint}]
        rows = {
            "ABC-1": definition("ABC-1", edges=limit, parent=parent),
            "DEF-1": definition("DEF-1", edges=[{"kind": "remediates", "target": remedy}]),
        }
        heads = {
            name[:3]: publish(tmp_path / name[:3], json.dumps(row).encode(), name)
            for name, row in rows.items()
        }
        snapshot = Snapshot("loop", heads, jcs_sha256(rows))
        proof = sign_hybrid_dsse(DOMAIN, snapshot.statement(), key, ed, pq)
        return snapshot.read(proof, key)

    assert set(read("DEF-1", "ABC-1")) == {"ABC-1", "DEF-1"}
    with pytest.raises(PermissionError, match="unresolved graph reference"):
        read("draft-019a2f00-1111-7222-8333-444455556666", "ABC-1")
    with pytest.raises(PermissionError, match="unresolved graph reference"):
        read("DEF-1", "XYZ-1")
    assert set(read("DEF-1", "ABC-1", parent="DEF-1")) == {"ABC-1", "DEF-1"}
    with pytest.raises(PermissionError, match="unresolved graph dependency"):
        read("DEF-1", "ABC-1", parent="ABC-2")
