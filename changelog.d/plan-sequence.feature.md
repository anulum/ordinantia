<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — ordered offline plan revisions
-->
In a trusted private directory dedicated to one plan, use
`plan-head --directory DIR` to obtain the current file, digest and base
token. Read the pinned file with `plan-read`. Keep drafts outside DIR.
Use `plan-advance` with the base token and exact saved array from
`plan-write`. Supply `--closed-plan` or `--closed-migration` with the
registry directory, `--expect-registry-sha256` and
`--expect-work-schema-sha256`. Unresolved assignments and incomplete
graphs stay outside history. Start with an empty directory and token
`empty`. Exit 2 with `revision_conflict` signals a competing revision. Read the
latest plan and reconcile before resubmitting. To restore prior content,
submit the old file against the current base as a new revision.

All writers must use the same local directory and this protocol. Never edit,
rename or delete a numbered file. This assumes a trusted append-only history
and a filesystem supporting hard links. No distributed locking, protection
from out-of-band edits or execution authority is provided.
