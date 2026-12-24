# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — TLS transport acceptance
"""Exercise the handshake and operator frame boundary over real loopback TLS."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket as net
import sqlite3
import ssl
import subprocess
import sys
from collections.abc import Mapping
from contextlib import ExitStack, closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ordinantia import witness
from ordinantia import witness_outbox as outbox
from ordinantia.core_transport import CoreConnector, CoreSocket, OperatorLease
from ordinantia.delivery import Destination
from ordinantia.journal import Document
from ordinantia.service import ExecutionService, WorkService
from ordinantia.service_host import ReconnectExhausted, TransportLost, supervise_core
from ordinantia.service_runtime import WorkHost
from ordinantia.service_store import ServiceVolume, capture_restart
from ordinantia.storage import Capacity, PressureQueue, StorageMonitor
from ordinantia.witness_destinations import Manifest, Route
from ordinantia.witness_ledger import commission
from ordinantia.witness_recovery import RestartEvidence
from ordinantia.witness_resolution import (
    Hold,
    Resolver,
    commission_floor,
    commission_review,
    install,
)
from tests.hang_guard import HANG_GUARD_NS, HANG_GUARD_SECONDS
from tests.test_journal import claim, initialise
from tests.test_service_store import _append, volume_root
from tests.test_witness import PIN, START
from tests.test_witness_ledger import _ledger
from tests.test_witness_range import LEDGER, Issuer


def _settled(volume: ServiceVolume, stack: ExitStack) -> RestartEvidence:
    log, receiver, ledger_db, floor, review = [
        stack.enter_context(closing(sqlite3.connect(":memory:"))) for _ in range(5)
    ]
    dest = Destination("loop", "listener")
    manifest = Manifest(8, (Route("ABC", dest, 3),))
    with volume.open() as db:
        db.backup(receiver)
        draft = witness.reconstruct(db, START, 1, PIN)
    log.executescript(witness.RETRY_SCHEMA)
    outbox.provision(log)
    install(log)
    commission(ledger_db, LEDGER)
    commission_floor(floor, LEDGER)
    commission_review(review)
    writer = outbox.Writer(lambda _: True, ledger_id=LEDGER)
    rec = outbox.reserve(
        log,
        writer,
        draft,
        tick=1,
        generation=8,
        policy_sha256=PIN,
        destinations_sha256=manifest.digest(),
    )
    issuer = Issuer(rec)
    ledger = _ledger(ledger_db, issuer)
    ack = ledger.register(rec)
    outbox.acknowledge(log, writer, rec, ack, issuer)
    meta = outbox.claim(log, writer, rec, ack, issuer, consume=ledger.consume)
    proof = ledger.accept(rec, meta)
    resolver = Resolver(ledger, floor, review, 8, 12, lambda r, f: r == rec and f == 12)
    resolver.resolve(log, rec, offered=proof)
    return RestartEvidence(
        log=log,
        resolver=resolver,
        record=rec,
        previous=START,
        tip=resolver.position(),
        policy_sha256=PIN,
        manifest=manifest,
        destinations_sha256=manifest.digest(),
        readers={(dest, 3): receiver},
        current=lambda: True,
    )


def contexts(path: Path) -> tuple[ssl.SSLContext, ssl.SSLContext, str]:
    """Make an ephemeral loopback leaf trusted by this client only."""
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=5))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, None)
    )
    leaf, private = path / "cert.pem", path / "key.pem"
    leaf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.touch(mode=0o600)
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(leaf, private)
    client = ssl.create_default_context(cafile=str(leaf))
    return server, client, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class Closed(Exception):
    """Report the received WebSocket close status to the adapter."""

    def __init__(self, code: int) -> None:
        self.rcvd = SimpleNamespace(code=code) if code else None


class Stream:
    """Carry one JSON record per line to isolate TLS and frame policy from WebSocket framing."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self.transport = writer.transport
        self.sent: list[str] = []
        self.withdraw_on_read: OperatorLease | None = None

    async def recv(self) -> str | bytes:
        """Read a line or surface a typed close condition."""
        data = await self.reader.readline()
        if self.withdraw_on_read:
            self.withdraw_on_read.revoke()
        if data == b"reset\n":
            raise Closed(0) from ConnectionResetError()
        if data.startswith(b"close "):
            raise Closed(int(data.split()[1]))
        return data if data == b"binary\n" else data.decode()

    async def send(self, message: str) -> None:
        """Send one record over the live TLS stream."""
        self.sent.append(message)
        self.writer.write(message.encode() + b"\n")
        await self.writer.drain()

    async def close(self) -> None:
        """Wait for socket release."""
        self.writer.close()
        await self.writer.wait_closed()


def test_operator_deadline() -> None:
    """Refuse expired grants synchronously and interrupt idle operation at expiry."""
    with pytest.raises(ValueError, match="aware"):
        OperatorLease(expires_at=datetime(2026, 1, 1))
    expired = OperatorLease(expires_at=datetime.now(UTC) - timedelta(seconds=1))
    with pytest.raises(PermissionError, match="withdrawn"):
        expired.require_current()

    async def exercise() -> None:
        grant = OperatorLease(expires_at=datetime.now(UTC) + timedelta(milliseconds=500))

        async def idle() -> None:
            with grant.supervise():
                await asyncio.Event().wait()

        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(asyncio.create_task(idle()), HANG_GUARD_SECONDS)
        with pytest.raises(PermissionError, match="withdrawn"):
            grant.require_current()

    asyncio.run(exercise())


def test_tls_operator(tmp_path: Path) -> None:
    """Require authenticated TLS before registration, strict welcomes and scoped signatures."""
    server, client, pin = contexts(tmp_path)
    welcome = dict(
        type="welcome",
        sender="SynapseHub",
        target="self",
        protocol_version=7,
        hub_id="loop",
        session_nonce="a" * 24,
        frame_signatures="required",
    )
    messages: list[Document] = []
    greeting = json.dumps(welcome)
    attempts = 0
    keep_open = False

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if await reader.readline():
                writer.write((greeting + "\n").encode())
                await writer.drain()
                while data := await reader.readline():
                    packet = json.loads(data)
                    messages.append(packet)
                    if packet["type"] == "service.register":
                        writer.write(b'{"type":"service.registered","prefix":"work"}\n')
                        if not keep_open:
                            writer.write(b"close 1012\n")
                        await writer.drain()
                        continue
                    writer.write((str(packet.get("reply", "ok")) + "\n").encode())
                    await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    signer = Ed25519PrivateKey.generate()

    public = signer.public_key().public_bytes_raw()

    def registration(**extra: object) -> Document:
        nonlocal attempts
        attempts += 1
        proof: Document = dict(
            version=1,
            key_id="test",
            algorithm="ed25519",
            sequence=attempts,
            nonce=f"{attempts:024d}",
            signed_at=42.5,
        )
        frame: Document = dict(
            type="heartbeat",
            sender="svc",
            target="System",
            payload="online",
            identity_public_key=base64.b64encode(public).decode(),
            signature=proof,
        )
        frame.update(extra)
        data = json.dumps(frame, sort_keys=True, separators=(",", ":")).encode()
        proof["value"] = base64.b64encode(signer.sign(data)).decode()
        return frame

    def sign(frame: Document, hub: str, nonce: str, seq: int) -> Document:
        proof: Document = dict(
            version=1, key_id="test", algorithm="ed25519", hub_id=hub, session_nonce=nonce, seq=seq
        )
        signed = {**frame, "frame_signature": proof}
        data = json.dumps(
            signed, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        proof["value"] = base64.b64encode(
            signer.sign(b"synapse-channel:frame-signature:v1\0" + data)
        ).decode()
        return signed

    async def exercise() -> None:
        nonlocal greeting, keep_open
        async with await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server) as listener:
            port = listener.sockets[0].getsockname()[1]
            sockets: list[Stream] = []

            async def dial() -> CoreSocket:
                socket = Stream(
                    *await asyncio.open_connection(
                        "127.0.0.1", port, ssl=client, server_hostname="localhost"
                    )
                )
                sockets.append(socket)
                return socket

            def build() -> WorkService:
                monitor = StorageMonitor(
                    db,
                    peak_bytes_per_second=1,
                    autonomy_seconds=1,
                    sample=lambda _: Capacity(1, 1, 100, 0),
                    queue=PressureQueue(
                        operations=lambda _: True,
                        compact_cold=lambda _: True,
                        audit_scratch=lambda _: True,
                    ),
                )
                return WorkService(
                    "loop",
                    "ABC",
                    monitor,
                    1000,
                    current=lambda _: None,
                    authorize=lambda *_: False,
                    clock=lambda: datetime.now(UTC),
                    claim_exec=claim,
                )

            connect = CoreConnector(
                "loop",
                "svc",
                "test",
                pin,
                dial,
                Closed,
                registration,
                sign,
                build,
                operator_public_key=public,
            )

            async def require_refusal(candidate: CoreConnector) -> None:
                # Release an unexpectedly admitted socket before the TLS listener drains.
                unexpected = await candidate()
                await unexpected.close()
                pytest.fail("unexpected Core operator admission")

            with pytest.raises(PermissionError, match="TLS"):
                await require_refusal(replace(connect, certificate_sha256="0" * 64))
            assert not attempts
            with pytest.raises(PermissionError, match="registration"):
                await require_refusal(replace(connect, registration=lambda: {}))
            with pytest.raises(PermissionError, match="registration"):
                await require_refusal(replace(connect, operator_public_key=bytes(32)))
            assert not sockets[-1].sent

            damaged: Mapping[str, object]
            defect: Mapping[str, object]
            for damaged in (
                {"unexpected": "extra"},
                {"token": []},
                {"payload": "other"},
                {"identity_public_key": base64.b64encode(bytes(32)).decode()},
            ):
                with pytest.raises(PermissionError, match="registration"):
                    await require_refusal(
                        replace(connect, registration=partial(registration, **damaged))
                    )
                assert not sockets[-1].sent

            for defect in (
                {"sequence": True},
                {"version": True},
                {"nonce": "short"},
                {"signed_at": "42"},
                {"value": base64.b64encode(bytes(64)).decode()},
                {"value": "AB=="},
                {"extra": "forbidden"},
            ):
                packet = registration()
                cast(Document, packet["signature"]).update(defect)
                with pytest.raises(PermissionError):
                    await require_refusal(replace(connect, registration=partial(dict, packet)))
                assert not sockets[-1].sent

            def corrupt(frame: Document, hub: str, nonce: str, seq: int) -> Document:
                signed = sign(frame, hub, nonce, seq)
                cast(Document, signed["frame_signature"])["value"] = base64.b64encode(
                    bytes(64)
                ).decode()
                return signed

            broken = await replace(connect, sign=corrupt)()
            try:
                with pytest.raises(PermissionError, match="unverified"):
                    await broken.send_signed({"type": "service.register"})
                assert len(sockets[-1].sent) == 1
            finally:
                await broken.close()

            lease = OperatorLease()

            def withdrawn() -> Document:
                result = registration()
                lease.revoke()
                return result

            with pytest.raises(PermissionError, match="withdrawn"):
                await replace(connect, lease=lease, registration=withdrawn)()
            assert sockets[-1].writer.is_closing() and not sockets[-1].sent
            lease = OperatorLease()

            def rotate(frame: Document, hub: str, nonce: str, seq: int) -> Document:
                result = sign(frame, hub, nonce, seq)
                lease.revoke()
                return result

            rotating = await replace(connect, lease=lease, sign=rotate)()
            try:
                with pytest.raises(PermissionError, match="withdrawn"):
                    await rotating.send_signed({"type": "service.register"})
                assert len(sockets[-1].sent) == 1
            finally:
                await rotating.close()

            lease = OperatorLease()
            receiving = await replace(connect, lease=lease)()
            try:
                await receiving.send_signed({"type": "service.register"})
                sockets[-1].withdraw_on_read = lease
                with pytest.raises(PermissionError, match="withdrawn"):
                    await receiving.receive()
            finally:
                await receiving.close()
            messages.clear()

            for invalid in (
                "binary",
                json.dumps(dict(welcome, frame_signatures="optional")),
                json.dumps(dict(welcome, hub_id="foreign")),
                json.dumps(dict(welcome, session_nonce="bad")),
            ):
                greeting = invalid
                with pytest.raises(PermissionError):
                    await connect()
            greeting = json.dumps(welcome)
            bad = await replace(connect, sign=lambda *args: {})()
            try:
                with pytest.raises(PermissionError, match="signature"):
                    await bad.send_signed({"type": "service.register"})
            finally:
                await bad.close()
            wrong = await replace(
                connect, sign=lambda frame, hub, nonce, seq: sign(frame, hub, nonce, seq + 1)
            )()
            try:
                with pytest.raises(PermissionError, match="misbound"):
                    await wrong.send_signed({"type": "service.register"})
            finally:
                await wrong.close()
            assert not messages and all(s.writer.is_closing() for s in sockets)
            live = await connect()
            try:
                for code, exc in [
                    (1012, TransportLost),
                    (1013, TransportLost),
                    (1008, Closed),
                    (1000, Closed),
                ]:
                    await live.send_signed(dict(type="service.reply", reply=f"close {code}"))
                    with pytest.raises(exc):
                        await live.receive()
                await live.send_signed(dict(type="service.reply", reply="reset"))
                with pytest.raises(TransportLost):
                    await live.receive()
                await live.send_signed(dict(type="service.reply"))
                assert await live.receive() == "ok\n"
                assert [cast(Document, m["frame_signature"])["seq"] for m in messages] == [
                    1,
                    2,
                    3,
                    4,
                    5,
                    6,
                ]
            finally:
                await live.close()

            with net.socket() as unavailable:
                unavailable.bind(("127.0.0.1", 0))
                count = 0

                async def restarting() -> CoreSocket:
                    nonlocal count, greeting
                    count += 1
                    if count % 2 == 0:
                        await asyncio.open_connection(*unavailable.getsockname())
                        pytest.fail("unbound listener accepted a connection")
                    greeting = json.dumps(dict(welcome, session_nonce=f"{count:024d}"))
                    return await dial()

                for budget in ((1,), (1, 1)):
                    count = 0
                    messages.clear()
                    with pytest.raises(ReconnectExhausted):
                        await supervise_core(
                            "loop", "ABC", replace(connect, dial=restarting), retry_delays_ms=budget
                        )
                    assert count == len(budget) + 1
                    assert [m["type"] for m in messages] == ["service.register"] * len(budget)
                    assert all(s.writer.is_closing() for s in sockets)

            async def stalled() -> CoreSocket:
                async with asyncio.timeout(0):
                    await asyncio.sleep(1)
                pytest.fail("dial timeout ignored")

            with pytest.raises(TransportLost) as lost:
                await replace(connect, dial=stalled)()
            assert isinstance(lost.value.__cause__, TimeoutError)

            def key_timeout() -> Document:
                raise TimeoutError("signing unavailable")

            with pytest.raises(TimeoutError, match="signing unavailable"):
                await replace(connect, registration=key_timeout)()
            assert sockets[-1].writer.is_closing()

            sessions: asyncio.Queue[asyncio.Event] = asyncio.Queue()
            stores: list[sqlite3.Connection] = []

            def execute(monitor: StorageMonitor) -> ExecutionService:
                stores.append(monitor.connection)
                return ExecutionService(
                    "loop",
                    "ABC",
                    monitor,
                    1000,
                    current=lambda _: None,
                    authorize=lambda *_: False,
                    clock=lambda: datetime.now(UTC),
                    build_policy=lambda *_: None,
                )

            def restart() -> tuple[bytes, str]:
                return raw_checkpoint, hashlib.sha256(raw_checkpoint).hexdigest()

            host = WorkHost(
                connect,
                "ABC",
                volume,
                restart,
                1,
                1,
                1,
                PressureQueue(
                    operations=lambda _: True,
                    compact_cold=lambda _: True,
                    audit_scratch=lambda _: True,
                ),
                execute,
                sessions.put_nowait,
            )
            with pytest.raises(ValueError, match="restart pin"):
                await replace(host, restart=lambda: (raw_checkpoint, "0" * 64)).serve_uwg(
                    retry_delays_ms=()
                )
            with pytest.raises(PermissionError, match="foreign service"):
                await replace(host, namespace="DEF").serve_uwg(retry_delays_ms=())

            def wrong_reader(monitor: StorageMonitor) -> ExecutionService:
                service = execute(monitor)
                service._readers = lambda: None
                return service

            with pytest.raises(PermissionError, match="foreign reader"):
                await replace(host, build=wrong_reader).serve_uwg(retry_delays_ms=())

            def reject(event: asyncio.Event) -> None:
                raise PermissionError("observer refused")

            with pytest.raises(PermissionError, match="observer refused"):
                await replace(host, observe=reject).serve_uwg(retry_delays_ms=())
            assert sockets[-1].writer.is_closing()

            with ExitStack() as stack:
                evidence = _settled(volume, stack)
                baseline = len(sockets), len(stores)
                messages.clear()
                # A configured provider losing its evidence must never disable verification.
                with pytest.raises(Hold, match="missing_evidence"):
                    await replace(host, settlement=lambda: cast(RestartEvidence, None)).serve_uwg(
                        retry_delays_ms=()
                    )
                assert (len(sockets), len(stores)) == baseline
                inactive = replace(evidence, current=lambda: False)
                with pytest.raises(Hold, match="stale_fence"):
                    await replace(host, settlement=lambda: inactive).serve_uwg(retry_delays_ms=(1,))
                empty = stack.enter_context(closing(sqlite3.connect(":memory:")))
                with pytest.raises(Hold, match="missing_evidence") as missing:
                    await replace(host, settlement=lambda: replace(evidence, log=empty)).serve_uwg(
                        retry_delays_ms=()
                    )
                assert isinstance(missing.value.__cause__, sqlite3.OperationalError)
                assert (len(sockets), len(stores)) == baseline

                async def rotate_witness_on_dial() -> CoreSocket:
                    socket = await dial()
                    # Revoke the signing key while the host waits for Core.
                    issuer.key = Ed25519PrivateKey.generate()
                    return socket

                issuer = cast(Issuer, evidence.resolver.ledger.roster)
                key = issuer.key
                with pytest.raises(Hold, match="untrusted_proof") as untrusted:
                    await replace(
                        host,
                        endpoint=replace(connect, dial=rotate_witness_on_dial),
                        settlement=lambda: evidence,
                    ).serve_uwg(retry_delays_ms=(1,))
                assert sockets[-1].writer.is_closing()
                assert isinstance(untrusted.value.__cause__, PermissionError)
                assert str(untrusted.value.__cause__) == "untrusted witness signature"
                assert not messages and sessions.empty() and len(stores) == baseline[1]
                issuer.key = key
                attempts_left = iter((evidence, inactive))
                with pytest.raises(Hold, match="stale_fence"):
                    await replace(host, settlement=lambda: next(attempts_left)).serve_uwg(
                        retry_delays_ms=(1,)
                    )
                assert [m["type"] for m in messages] == ["service.register"]
                assert not sessions.get_nowait().is_set()
                assert (len(sockets), len(stores)) == (baseline[0] + 2, baseline[1] + 1)
                assert _other_writer(volume.directory) == 0

            def changed() -> tuple[bytes, str]:
                if not sessions.empty():
                    with volume.open() as other:
                        _append(other, "external")
                return restart()

            with pytest.raises(PermissionError, match="journal changed"):
                await replace(host, restart=changed).serve_uwg(retry_delays_ms=(1,))
            assert not sessions.get_nowait().is_set()

            keep_open = True
            task = asyncio.create_task(host.serve_uwg(retry_delays_ms=()))
            try:
                ready = await asyncio.wait_for(sessions.get(), HANG_GUARD_SECONDS)
                await asyncio.wait_for(ready.wait(), HANG_GUARD_SECONDS)
                with pytest.raises(BlockingIOError):
                    await host.serve_uwg(retry_delays_ms=())
                assert _other_writer(volume.directory) == 1
            finally:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            assert not ready.is_set() and _other_writer(volume.directory) == 0
            lease = OperatorLease()
            expiring = replace(host, endpoint=replace(connect, lease=lease, registration=withdrawn))
            with pytest.raises(PermissionError, match="withdrawn"):
                await asyncio.wait_for(expiring.serve_uwg(retry_delays_ms=()), HANG_GUARD_SECONDS)
            assert sockets[-1].writer.is_closing() and not sockets[-1].sent

            refused = asyncio.Event()

            async def unavailable_dial() -> CoreSocket:
                refused.set()
                raise ConnectionRefusedError

            # Longer than the guard, so that only the withdrawal can end the pause in time.
            pause = HANG_GUARD_NS // 500_000
            offline = replace(connect, lease=OperatorLease(), dial=unavailable_dial)
            retrying = replace(host, endpoint=offline)
            task = asyncio.create_task(retrying.serve_uwg(retry_delays_ms=(pause,)))
            await asyncio.wait_for(refused.wait(), HANG_GUARD_SECONDS)
            offline.lease.revoke()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, HANG_GUARD_SECONDS)
            assert _other_writer(volume.directory) == 0

            task = asyncio.create_task(host.serve_uwg(retry_delays_ms=(pause,)))
            ready = await asyncio.wait_for(sessions.get(), HANG_GUARD_SECONDS)
            await asyncio.wait_for(ready.wait(), HANG_GUARD_SECONDS)
            connect.lease.revoke()
            connect.lease.revoke()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, HANG_GUARD_SECONDS)
            assert not ready.is_set() and sockets[-1].writer.is_closing()
            assert _other_writer(volume.directory) == 0
            with pytest.raises(PermissionError, match="withdrawn"):
                await host.serve_uwg(retry_delays_ms=())
            with pytest.raises(RuntimeError, match="dedicated"):
                lease = OperatorLease()
                with lease.supervise(), lease.supervise():
                    pytest.fail("nested operator accepted")
            with lease.supervise():
                lease.revoke()
                with pytest.raises(PermissionError, match="withdrawn"):
                    lease.require_current()
            for conn in stores:
                with pytest.raises(sqlite3.ProgrammingError):
                    conn.execute("SELECT 1")

    with (
        TemporaryDirectory(dir=volume_root()) as folder,
        closing(sqlite3.connect(tmp_path / "journal.sqlite")) as db,
    ):
        path = Path(folder)
        volume = ServiceVolume(path, path, "non_root_persistent", True, True)
        (path / "index.sqlite").touch(mode=0o600)
        with volume.open(provision=True) as writer:
            _append(writer, "initial")
            raw_checkpoint = capture_restart(writer)
        initialise(db)
        asyncio.run(exercise())


def _other_writer(path: Path) -> int:
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import os,sys,fcntl; fd=os.open(sys.argv[1],os.O_RDONLY);"
            "fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)",
            str(path),
        ],
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert proc.returncode == 0 or b"BlockingIOError" in proc.stderr
    return proc.returncode
