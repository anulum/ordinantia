<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Architecture

## Current executable surface

The repository includes the following components.

- the standalone `ordinantia` package (`ordinantia` CLI and `synapse.cli` `work` entry point);
- repository validation tooling and tests;
- workflow definitions and Tier 0 v2 governance files;
- native documentation.

## Coupling boundary

Ordinantia keeps zero runtime import coupling into `synapse-channel`. It exposes
`add_synapse_parsers` through Python `entry_points` (`synapse.cli`), leaving
transport and hub runtimes decoupled.

## Compatibility policy

Python support follows [SPEC 0](https://scientific-python.org/specs/spec-0000/)
with `requires-python = ">=3.12"` and CI verification up to Python 3.15.
