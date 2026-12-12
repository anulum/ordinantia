<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — Offline validation and provenance tutorial
-->

# Tutorial: Offline Validation and Provenance Workflows

This tutorial walks through running Ordinantia offline against synthetic
registries, validating work-graph bundles, and verifying repository provenance
gates without connecting to a network or live hub.

## 1. Validate the Synthetic Registries

Ordinantia ships a purely synthetic example registry (`ALPHA` and `BETA`) for
local testing while keeping live ecosystem registries outside this repository:

```bash
ordinantia validate-registries --synthetic --json
```

With the plugin installed in the Synapse environment, the equivalent command is
`synapse work validate-registries --synthetic --json`. The example data is only
selected with `--synthetic`.

When validating an external private registry directory, supply it explicitly at
runtime via `--registry-dir /path/to/registries` or `ORDINANTIA_REGISTRY_DIR`.

## 2. Verify a Work-Graph Bundle Offline

Run the offline `VAL-01..VAL-33` validator and `CPM-Submodular-WSJF` priority
checks against a JSON work-graph bundle:

```bash
ordinantia validate --bundle path/to/bundle.json --json
```

A clean bundle exits with status `0`; any cycle, missing cross-vendor review,
unregistered seat, or public-surface overclaim fails closed with exit code `2`.

## 3. Run Local Repository Governance Gates

Before committing changes to an Ordinantia checkout, run the full local
preflight suite:

```bash
python3 -B tools/preflight.py --root . --base HEAD --json
```

Preflight verifies repository metadata, diff-aware SPDX copyright headers,
lossless image metadata hygiene, work-graph store isolation, workflow security
policy, and zero suppression markers.
