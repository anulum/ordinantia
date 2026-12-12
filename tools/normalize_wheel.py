# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# ORDINANTIA — reproducible pure Python distribution permissions
"""Set canonical file modes on a fresh unsigned Ordinantia wheel before hashing."""

import io
import sys
from pathlib import Path
from zipfile import ZipFile


def normalize(path: Path) -> None:
    """Keep member content, order, compression and dates while removing group write."""
    buffer = io.BytesIO()
    with ZipFile(path) as source, ZipFile(buffer, "w") as target:
        for entry in source.infolist():
            if entry.external_attr >> 16 not in {0o100600, 0o100644, 0o100664}:
                raise ValueError(f"unexpected wheel member mode for {entry.filename}")
            content = source.read(entry)
            entry.external_attr = 0o100644 << 16
            target.writestr(entry, content)
    path.write_bytes(buffer.getvalue())


if __name__ == "__main__":
    normalize(Path(sys.argv[1]))
