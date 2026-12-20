# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — signed Core operator transport
"""Bridge a dedicated TLS WebSocket to a supervised Core service session."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import ssl
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .conformance import release_object
from .jcs import canonicalise_jcs
from .journal import Document
from .service import WorkService
from .service_host import OperatorConnection, TransportLost


class CoreSocket(Protocol):
    """A host-opened, frame-bounded WebSocket with its underlying asyncio transport."""

    @property
    def transport(self) -> asyncio.BaseTransport:
        """Expose the TLS transport for the connected socket."""
        ...

    async def recv(self) -> str | bytes:
        """Receive one complete bounded frame."""
        ...

    async def send(self, message: str) -> None:
        """Send one text frame."""
        ...

    async def close(self) -> None:
        """Release this socket and wait for shutdown."""
        ...


def _pin(socket: CoreSocket, digest: str) -> None:
    tls = socket.transport.get_extra_info("ssl_object")
    if (
        not isinstance(tls, ssl.SSLObject)
        or tls.context.verify_mode != ssl.CERT_REQUIRED
        or not tls.context.check_hostname
        or not tls.server_hostname
        or not (cert := tls.getpeercert(binary_form=True))
        or hashlib.sha256(cert).hexdigest() != digest
    ):
        raise PermissionError("unverified Core TLS peer")


def _welcome(raw: str | bytes, hub: str) -> str:
    if not isinstance(raw, str):
        raise PermissionError("Core text welcome required")
    frame = release_object(raw.encode())
    nonce = frame.get("session_nonce")
    if (
        frame.get("type") != "welcome"
        or frame.get("sender") != "SynapseHub"
        or frame.get("target") != "self"
        or frame.get("hub_id") != hub
        or type(frame.get("protocol_version")) is not int
        or frame["protocol_version"] != 7
        or frame.get("frame_signatures") != "required"
        or not isinstance(nonce, str)
        or not re.fullmatch("[A-Za-z0-9_-]{24}", nonce)
    ):
        raise PermissionError("incompatible Core welcome")
    return nonce


_COMMON = {"version", "key_id", "algorithm", "value"}
_BOOTSTRAP = _COMMON | {"nonce", "sequence", "signed_at"}
_SESSION = _COMMON | {"hub_id", "session_nonce", "seq"}
_HEARTBEAT = {"type", "sender", "target", "payload", "identity_public_key", "signature"}


def _signature(proof: object, key_id: str, fields: set[str]) -> Document:
    if (
        not isinstance(proof, dict)
        or proof.keys() != fields
        or type(proof["version"]) is not int
        or proof["version"] != 1
        or proof["algorithm"] != "ed25519"
        or proof["key_id"] != key_id
        or not isinstance(proof["value"], str)
    ):
        raise PermissionError("invalid Core signature envelope")
    return proof


def _verify(frame: Document, field_name: str, proof: Document, public_key: bytes) -> None:
    unsigned = dict(proof)
    encoded = str(unsigned.pop("value"))
    payload = {**frame, field_name: unsigned}
    if field_name == "signature":
        data = json.dumps(
            payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ).encode()
    else:
        data = b"synapse-channel:frame-signature:v1\x00" + canonicalise_jcs(payload).encode()
    try:
        signature = base64.b64decode(encoded, validate=True)
        if base64.b64encode(signature).decode() != encoded:
            raise ValueError("noncanonical signature")
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, ValueError) as exc:
        raise PermissionError("unverified Core operator signature") from exc


def _bootstrap(proof: Document) -> None:
    if (
        not isinstance(proof["nonce"], str)
        or not re.fullmatch("[A-Za-z0-9_-]{16,128}", proof["nonce"])
        or type(proof["sequence"]) is not int
        or proof["sequence"] < 1
        or type(proof["signed_at"]) not in (float, int)
    ):
        raise PermissionError("invalid Core registration proof")


@contextmanager
def _wire(closed: type[Exception]) -> Iterator[None]:
    try:
        yield
    except closed as exc:
        received = getattr(exc, "rcvd", None)
        if getattr(received, "code", None) in (1012, 1013):
            raise TransportLost("Core requested reconnect") from exc
        if (
            received is None
            and getattr(exc, "sent", None) is None
            and isinstance(exc.__cause__, (EOFError, ConnectionResetError, BrokenPipeError))
        ):
            raise TransportLost("Core socket interrupted") from exc
        raise


class OperatorLease:
    """One host-controlled credential lifetime on the operator event loop."""

    def __init__(self, *, expires_at: datetime | None = None) -> None:
        if expires_at is not None and expires_at.utcoffset() is None:
            raise ValueError("operator expiry requires an aware timestamp")
        self._expires = expires_at.astimezone(UTC) if expires_at is not None else None
        self._deadline = (
            time.monotonic() + (self._expires - datetime.now(UTC)).total_seconds()
            if self._expires is not None
            else None
        )
        self._revoked = False
        self._tasks: set[asyncio.Task[object]] = set()

    def _remaining(self) -> float | None:
        if self._expires is None or self._deadline is None:
            return None
        return min(
            self._deadline - time.monotonic(), (self._expires - datetime.now(UTC)).total_seconds()
        )

    def require_current(self) -> None:
        """Reject reuse after withdrawal, including across reconnects."""
        remaining = self._remaining()
        if remaining is not None and remaining <= 0:
            self.revoke()
        if self._revoked:
            raise PermissionError("operator credentials withdrawn")

    def require_binding(self, peer: CoreEndpoint, namespace: str | None = None) -> None:
        """Check the grant and any provider-specific transport or writer restrictions."""
        self.require_current()

    def revoke(self) -> None:
        """Permanently withdraw this grant and interrupt idle supervisors."""
        if self._revoked:
            return
        self._revoked = True
        for task in self._tasks:
            if task is not asyncio.current_task() and not task.cancelling():
                task.cancel()

    @contextmanager
    def supervise(self) -> Iterator[None]:
        """Bind a dedicated host task until its resources have closed."""
        self.require_current()
        task = asyncio.current_task()
        if task is None or task in self._tasks:
            raise RuntimeError("expected dedicated operator task")
        remaining = self._remaining()
        timer = (
            asyncio.get_running_loop().call_later(remaining, self.revoke)
            if remaining is not None
            else None
        )
        self._tasks.add(task)
        try:
            yield
        finally:
            self._tasks.remove(task)
            if timer is not None:
                timer.cancel()


@dataclass(frozen=True)
class CoreEndpoint:
    """Fixed peer and operator signing configuration across connection attempts."""

    hub: str
    sender: str
    key_id: str
    certificate_sha256: str
    dial: Callable[[], Awaitable[CoreSocket]]
    closed: type[Exception]
    registration: Callable[[], Document]
    sign: Callable[[Document, str, str, int], Document]
    operator_public_key: bytes = field(kw_only=True)
    lease: OperatorLease = field(default_factory=OperatorLease, kw_only=True)


@dataclass(frozen=True)
class CoreConnector(CoreEndpoint):
    """Bind the host's Core signing functions to the verified socket and welcome."""

    build: Callable[[], WorkService]

    async def __call__(self) -> OperatorConnection:
        """Close every failed handshake before propagating the original refusal."""
        self.lease.require_binding(self)
        deadline = asyncio.get_running_loop().time() + 10
        try:
            async with asyncio.timeout_at(deadline):
                socket = await self.dial()
        except (ConnectionRefusedError, TimeoutError) as exc:
            raise TransportLost("Core dial unavailable") from exc
        async with asyncio.timeout_at(deadline):
            try:
                _pin(socket, self.certificate_sha256)
                with _wire(self.closed):
                    await socket.send(self._heartbeat())
                    self.lease.require_current()
                    nonce = _welcome(await socket.recv(), self.hub)
                self.lease.require_current()
                return self._bind(socket, nonce)
            except BaseException:
                await socket.close()
                raise

    def _heartbeat(self) -> str:
        self.lease.require_current()
        wire = json.dumps(self.registration(), allow_nan=False)
        frame = release_object(wire.encode())
        if (
            frame.keys() - {"token"} != _HEARTBEAT
            or ("token" in frame and not isinstance(frame["token"], str))
            or frame["payload"] != "online"
            or frame["identity_public_key"] != base64.b64encode(self.operator_public_key).decode()
            or frame.get("type") != "heartbeat"
            or frame.get("sender") != self.sender
            or frame.get("target") != "System"
        ):
            raise PermissionError("invalid operator registration")
        proof = _signature(frame["signature"], self.key_id, _BOOTSTRAP)
        _bootstrap(proof)
        _verify(frame, "signature", proof, self.operator_public_key)
        self.lease.require_current()
        return wire

    def _bind(self, socket: CoreSocket, nonce: str) -> OperatorConnection:
        seq = 0

        async def receive() -> str | bytes:
            self.lease.require_current()
            with _wire(self.closed):
                raw = await socket.recv()
            self.lease.require_current()
            return raw

        async def send(frame: Document) -> None:
            nonlocal seq
            seq += 1
            message = {**frame, "sender": self.sender, "target": "System"}
            self.lease.require_current()
            wire = json.dumps(self.sign(deepcopy(message), self.hub, nonce, seq), allow_nan=False)
            signed = release_object(wire.encode())
            proof = _signature(signed.get("frame_signature"), self.key_id, _SESSION)
            if (
                proof.get("hub_id") != self.hub
                or proof.get("session_nonce") != nonce
                or type(proof.get("seq")) is not int
                or proof["seq"] != seq
                or json.dumps(signed, sort_keys=True, allow_nan=False)
                != json.dumps(
                    {**message, "frame_signature": proof}, sort_keys=True, allow_nan=False
                )
            ):
                raise PermissionError("misbound Core signature")
            _verify(signed, "frame_signature", proof, self.operator_public_key)
            self.lease.require_current()
            with _wire(self.closed):
                await socket.send(wire)
            self.lease.require_current()

        service = self.build()
        self.lease.require_binding(self, service._namespace)
        service.bind_operator(self.lease.require_current)
        return OperatorConnection(self.hub, nonce, service, receive, send, socket.close)
