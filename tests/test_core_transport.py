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
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ordinantia.core_transport import CoreConnector, CoreSocket
from ordinantia.journal import Document
from ordinantia.service import WorkService
from ordinantia.service_host import ReconnectExhausted, TransportLost, supervise_core
from ordinantia.storage import Capacity, PressureQueue, StorageMonitor
from tests.test_journal import claim, initialize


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

    async def recv(self) -> str | bytes:
        """Read a line or surface a typed close condition."""
        data = await self.reader.readline()
        if data == b"reset\n":
            raise Closed(0) from ConnectionResetError()
        if data.startswith(b"close "):
            raise Closed(int(data.split()[1]))
        return data if data == b"binary\n" else data.decode()

    async def send(self, message: str) -> None:
        """Send one record over the live TLS stream."""
        self.writer.write(message.encode() + b"\n")
        await self.writer.drain()

    async def close(self) -> None:
        """Wait for socket release."""
        self.writer.close()
        await self.writer.wait_closed()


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

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if await reader.readline():
                writer.write((greeting + "\n").encode())
                await writer.drain()
                while data := await reader.readline():
                    packet = json.loads(data)
                    messages.append(packet)
                    if packet["type"] == "service.register":
                        writer.write(b'{"type":"service.registered","prefix":"work"}\nclose 1012\n')
                        await writer.drain()
                        continue
                    writer.write((str(packet.get("reply", "ok")) + "\n").encode())
                    await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    signer = Ed25519PrivateKey.generate()

    def proof(frame: Document) -> Document:
        data = json.dumps(frame, sort_keys=True).encode()
        return dict(
            key_id="test", algorithm="ed25519", value=base64.b64encode(signer.sign(data)).decode()
        )

    def registration() -> Document:
        nonlocal attempts
        attempts += 1
        frame: Document = dict(type="heartbeat", sender="svc", target="System")
        return {**frame, "signature": proof(frame)}

    def sign(frame: Document, hub: str, nonce: str, seq: int) -> Document:
        return {
            **frame,
            "frame_signature": dict(hub_id=hub, session_nonce=nonce, seq=seq, **proof(frame)),
        }

    async def exercise() -> None:
        nonlocal greeting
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
            )
            with pytest.raises(PermissionError, match="TLS"):
                await replace(connect, certificate_sha256="0" * 64)()
            assert not attempts
            with pytest.raises(PermissionError, match="registration"):
                await replace(connect, registration=lambda: {})()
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

    with closing(sqlite3.connect(tmp_path / "journal.sqlite")) as db:
        initialize(db)
        asyncio.run(exercise())
