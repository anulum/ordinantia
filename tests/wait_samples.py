# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — signed comparison examples
"""Build fresh graph publications, private records and real Git histories for tests."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from typing import Any, cast

from ordinantia.jcs import rigor_json
from ordinantia.journal import Document
from ordinantia.work_graph import DOMAIN
from tests.test_admission import Signer
from tests.test_publication import snapshot
from tests.test_work_graph import definition, git
from wait_report.archive import Report
from wait_report.comparison import Capture, Reader
from wait_report.contracts import NAMED_ROLES, Plan, condition
from wait_report.work import Publication

START = "2026-10-04T00:00:00Z"
NOW = "2026-10-04T00:00:10Z"
END = "2026-10-04T00:00:20Z"
AUTHOR = "ABC/builder"
REVIEWER = "DEF/reader"
SCOPE = "d" * 64
type Sample = dict[str, Any]


def wire(data: object) -> bytes:
    """Encode requests and operands with the same JSON rules."""
    return rigor_json(data).encode()


def pin(raw: bytes) -> str:
    """Return a receipt for the exact input bytes."""
    return sha256(raw).hexdigest()


def load_rigor() -> None:
    """Load the real condition evaluator from the pinned, independent source tree."""
    path = Path(
        os.environ.get(
            "RIGOR_FOUNDRY_SRC", Path(__file__).resolve().parents[2] / "RIGOR-FOUNDRY" / "src"
        )
    ).resolve(strict=True)
    sys.path.insert(0, str(path))
    try:
        for module in ("condition_evaluation", "condition_facts", "condition_language"):
            source = import_module("rigor_foundry." + module)
            assert (
                source.__file__ and Path(source.__file__).resolve().parent == path / "rigor_foundry"
            )
    finally:
        sys.path.pop(0)


def publication(path: Path, definitions: dict[str, Document], signer: Signer) -> Publication:
    """Sign a newly published namespace with an in-memory service identity."""
    signed = snapshot(path / "items.git", definitions)
    return Publication(
        signed, signer.sign(DOMAIN, signed.statement()), signer.bundle, frozenset({"ordinantia"})
    )


class Study:
    """Exercise both readers through the public comparison interface."""

    def __init__(
        self, path: Path, definitions: dict[str, Document] | None = None, phase: str = "build"
    ) -> None:
        load_rigor()
        self.path = path
        self.graph = definitions or {"ABC-2": definition("ABC-2")}
        self.service = Signer("uwg_service")
        self.publication = publication(path, self.graph, self.service)
        snap = self.publication.snapshot
        self.plan: Sample = dict(
            version="waits.v1",
            graph=snap.graph_sha256,
            heads={"ABC": snap.namespaces["ABC"].commit},
            policy="c" * 64,
            item="ABC-2",
            definition=self.graph["ABC-2"]["definition_sha256"],
            epoch=3,
            phase=phase,
            waits=[],
        )
        self.cut: Sample = dict(
            version="capture.v1", clock=1, at=NOW, policy="ready", observations=[], decisions=[]
        )
        self.roots: dict[str, Path] = {}
        self.signatures: dict[tuple[str, str], str] = {}

    def add(
        self,
        kind: str,
        *,
        target: Sample | None = None,
        subject: str = "topic",
        name: str = "test",
        role: str | None = None,
        scope: str = SCOPE,
    ) -> Sample:
        """Register an intended subject and the corresponding evidence scope."""
        role = role or NAMED_ROLES.get(kind, "fact")
        wait: Sample = dict(
            id=name,
            revision=1,
            kind=kind,
            subject=subject,
            source="src-" + name,
            scope=scope,
            role=role,
            author=AUTHOR,
            authority=None if role == "fact" else REVIEWER,
            until=END,
            target=target or {},
            condition=condition(kind, "ABC-2", scope, role),
        )
        wait["from"] = START
        self.plan["waits"].append(wait)
        return wait

    def key(self, name: str) -> str:
        """Select a complete binding with its graph and approval scope."""
        raw = wire(self.plan)
        return Plan.read(raw, pin(raw)).waits[name].key

    def observe(
        self, proof: object, name: str = "test", *, state: str = "known", **changes: object
    ) -> Sample:
        """Record a typed export at an explicit position."""
        row: Sample = dict(
            wait=self.key(name),
            source="src-" + name,
            position=1,
            supersedes=None,
            observed=NOW,
            until=END,
            state=state,
            proof=proof,
        )
        row["from"] = START
        row.update(changes)
        self.cut["observations"].append(row)
        return row

    def decide(self, outcome: str, name: str = "test", **changes: object) -> Sample:
        """Use a separate current record for decisions."""
        row: Sample = dict(
            wait=self.key(name),
            issuer=REVIEWER,
            role="delegated",
            outcome=outcome,
            position=1,
            supersedes=None,
            receipt="1" * 64,
            observed=NOW,
            until=END,
        )
        row["from"] = START
        row.update(changes)
        self.cut["decisions"].append(row)
        return row

    def capture(self) -> Capture:
        """Snapshot caller-certified inputs without persisting the signing identity."""
        raw = wire({**self.cut, "plan": pin(wire(self.plan))})
        return Capture(raw, pin(raw), self.roots.copy(), self.signatures.copy())

    def compare(
        self,
        *,
        reader: Reader | None = None,
        capture: Callable[[], Capture] | None = None,
        previous: Report | None = None,
        simulate: bool = False,
        indexed: bool = False,
    ) -> Report:
        """Use a new reader by default, with an explicit opt-in for simulations."""
        raw = wire(self.plan)
        return (reader or Reader()).compare(
            raw,
            plan_sha256=pin(raw),
            publication=self.publication,
            capture=capture or self.capture,
            previous=previous,
            simulate=simulate,
            indexed=indexed,
        )

    def expect(self, status: str, **options: Any) -> Sample:
        """Check exact equality of a cold and a warm pass."""
        reader = Reader()
        result = self.compare(reader=reader, **options)
        data = result.read()
        assert data["disposition"] == status, data
        assert self.compare(reader=reader, indexed=True, **options).payload == result.payload
        return cast(list[Sample], data["results"])[0]

    def repository(self) -> tuple[Sample, Sample]:
        """Build a predecessor with a real local descendant at refs/heads/main."""
        root = self.path / "product"
        root.mkdir()
        git(root, "init", "-q", "-b", "main")
        (root / "record").write_text("first\n", encoding="utf-8")
        git(root, "add", "record")
        git(root, "commit", "-qm", "first")
        commit, tree = (git(root, "rev-parse", ref) for ref in ("HEAD", "HEAD^{tree}"))
        (root / "record").write_text("second\n", encoding="utf-8")
        git(root, "commit", "-qam", "second")
        head, new_tree = (git(root, "rev-parse", ref) for ref in ("HEAD", "HEAD^{tree}"))
        self.roots["src-test"] = root
        row = self.graph["ABC-1"]
        target = dict(
            repository="ordinantia",
            commit=commit,
            tree=tree,
            signer=None,
            early_candidate=None,
            epoch=4,
            definition=row["definition_sha256"],
        )
        proof = dict(
            main=head,
            main_tree=new_tree,
            verification=None,
            epoch=4,
            definition=row["definition_sha256"],
            disposition="done",
            cleanup=False,
            leased=False,
            early=None,
        )
        return target, proof
