# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — immutable private comparison records
"""Publish one complete checkpoint and report, with no reference to the inputs."""

from __future__ import annotations

import fcntl
import os
import stat
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

from ordinantia.journal import Document

from .contracts import LIMIT, digest, document, require
from .records import sealed_bytes


@dataclass(frozen=True)
class Report:
    """Canonical result bytes. Only the approved custodian supplies a restart pin."""

    payload: bytes

    @property
    def pin(self) -> str:
        """Identify both the report and the enclosed checkpoint."""
        return sha256(self.payload).hexdigest()

    def read(self) -> Document:
        """Validate a private receipt before reading even the outer fields."""
        result = document(
            self.payload,
            "version evaluator plan simulation item definition epoch phase cut at clock "
            "inputs results missing unregistered disposition unresolved checkpoint",
            self.pin,
            LIMIT * 2,
        )
        require(result["version"] == "report.v1", "report version")
        return result

    def save(self, directory: Path) -> str:
        """Atomically publish complete bytes within the caller's private output directory."""
        data = self.read()
        require(data["checkpoint"] is not None, "no valid checkpoint")
        _private(directory)
        target = directory / digest(data["cut"])
        # The output belongs to this reader alone. Serialise writers on its
        # directory, so a partial file never has the name of a committed cut.
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if not target.exists(follow_symlinks=False):
                with NamedTemporaryFile(mode="wb", dir=directory, delete_on_close=False) as stream:
                    stream.write(self.payload)
                    stream.flush()
                    os.fchmod(stream.fileno(), 0o400)
                    os.fsync(stream.fileno())
                    os.rename(stream.name, target)
            os.fsync(fd)
            require(sealed_bytes(target, LIMIT * 2) == self.payload, "conflicting result")
        finally:
            os.close(fd)
        return self.pin

    @classmethod
    def load(cls, directory: Path, cut: str, pin: str) -> Report:
        """Read a committed report only with the previously issued receipt."""
        _private(directory)
        result = cls(sealed_bytes(directory / digest(cut), LIMIT * 2))
        require(result.pin == pin and result.read()["cut"] == cut, "incorrect receipt")
        return result


def _private(directory: Path) -> None:
    info = directory.lstat()
    require(
        directory.resolve(strict=True) == directory
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.getuid()
        and not info.st_mode & 0o077,
        "private destination required",
    )
