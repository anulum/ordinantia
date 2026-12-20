<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — require a witness ledger ID before reserving work
-->
Pass the independently configured ledger ID to `Writer(current, ledger_id=expected_id)`. This prevents a second ledger using the same trusted signer from occupying a reservation with its registration receipt.
Invalid resolver fence counters now report `stale_fence`.
