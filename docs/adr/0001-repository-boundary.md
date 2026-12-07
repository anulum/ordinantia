<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Decision: Standalone Ordinantia Package Decoupled from Transport Hubs

## Context

Work-graph schemas, offline validation, and compliance generation must remain
usable without importing asynchronous transport or hub dependencies.

## Decision

Ordinantia ships as a standalone Python package (`ordinantia`) registering
`synapse work` through Python `entry_points` (`synapse.cli`).
