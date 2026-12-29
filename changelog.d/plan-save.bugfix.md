<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — offline save confirmation
-->
`plan-write` and `plan-advance` now sync the directory before reporting
success. If cleanup or confirmation fails after the new file appears,
both commands return `save_unconfirmed`. Check the file before retrying.
