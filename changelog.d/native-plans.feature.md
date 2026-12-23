<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — offline plan revisions
-->
Use `plan-write --file draft.json --output v1.json` for one native work item or
an array of up to 1000 with `claimable` false. Omit the definition digest on
edited items. Keep each revision in a new file. Use
`plan-read --file v1.json --expect-sha256 DIGEST` with the write receipt
to retrieve that revision locally. This checks definitions only. Dependencies
may remain unresolved. Neither command grants permission to execute work.
