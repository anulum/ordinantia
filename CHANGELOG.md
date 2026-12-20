<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Changelog

All notable changes to this project will be documented in this file.
News fragments live in `changelog.d/`.

## [Unreleased]

### Changed

- The unreleased constructors `ordinantia.core_transport.CoreEndpoint.__init__`
  and `ordinantia.core_transport.CoreConnector.__init__` now require
  `operator_public_key=` with the 32 raw Ed25519 public bytes from the
  host's trusted identity configuration. Keep the separate TLS certificate
  pin. Use Core's v1 registration and session signers. Rotate the endpoint
  and its grant together when changing keys.

- In the unreleased Python API, pass an explicit `destination=Destination(hub, receiver)`
  to `ordinantia.delivery.pending` and `ordinantia.delivery.record_ack`. When recording
  an acknowledgement, also pass the route from verified transport evidence in
  `authenticated`. Both routes must match. Install `delivery.SCHEMA` once to
  create `uwg_delivery_v2`. Keep the old table for audit. Each new route
  starts with no confirmed deliveries, so consumers must tolerate retries.

### Fixed

- The Python 3.13 job repeats the tests with runtime type checks, and two
  refusals were declared with types their own inputs break. A catalogue entry
  is now declared as the mapping read from the file, since the selection
  itself checks its lists. `verify_rendered_pair` declares that a host may
  hold no renderer, and refuses that case as before.
- Require review for changed follow-up deadlines, reject inconsistent
  deltas and isolate verified results from their source queues.

### Added

- Check a pair of signed release statements against exact wheels,
  manifests and runtime, optional and test dependency pins.

- Verify signed conformance statements against the host's pinned release
  decision, signing delegation and current withdrawals.

- Verify signed work reviews against operator-bound host decisions and revocations.

- Route files and event batches to held receipts or separately reviewed task briefs.

- Hold bounded Synapse event exports as a single receipt without forwarding payloads.

- Receipt-only external intake, separate pinned instruction references
  and screening of decoded work records before projection.

- Optional size-based selection between verified follow-up projections and deltas.

- Incremental follow-up reports with checks for missing or rewritten history.

- Offline follow-up for obligations, handovers, uncertain delivery and revision changes.
- Programme completion checks resolve obligations through the work items that fulfil them.

- Scoped entity and relation exports for offline retrieval.

- Bounded offline task briefs, reviewed skill references and digest-checked handover deltas.
- Priority scoring for nested estimates, mirrored dependencies and deep work graphs.

- Standalone `ordinantia` CLI and `synapse work` plugin entry point with Tier 0 v2 local governance gates.
- Seventeen Draft 2020-12 JSON Schema contracts (work-graph and registry records plus hybrid DSSE, key-bundle, root-trust, delegation, and revocation schemas), RFC 8785 JCS canonicalisation, and the RIGOR v1.1 condition DSL.
- Runtime registry validator (`namespaces`, `repositories`, `lanes`, policies, role-based `OWNERS`) with purely synthetic packaged examples.
- Offline 59-standard `StandardPacks`, `VAL-01..VAL-33` work-bundle validator, `CPM-Submodular-WSJF` priority engine, and `UWGExecution` TLA+ model checker.
- Read-only non-root WAL-safe SQLite/planning importers and discrepancy report generator.
- Evidence scanner, fail-closed publication completeness gate, repository compliance/practices/README generators, and five-locale (`en`, `de`, `sk`, `zh`, `ja`) ecosystem profile aggregate generator with `VAL-30` guards and Slovak `z`/`zo` vocalisation.
- Post-quantum hybrid `Ed25519 + ML-DSA-65/87` DSSE verifier, delegation/revocation chain verifier, NIST ACVP FIPS 204 KAT vectors, and RFC 9162 Merkle inclusion/consistency verifier.
- Diff-aware SPDX copyright-year provenance checks, work-graph store zero-leak guards, lossless image metadata house-set checks with fail-closed non-pixel container parsing (PNG, JPEG, and WebP including C2PA and bounded zlib decompression), hash-locked `cryptography` and `hypothesis` dev dependencies, OpenSSF Security Insights v2.2.0 metadata, Hypothesis property/stateful tests, deterministic benchmarks, and an offline validation tutorial.
- XMP sidecar and SVG metadata provenance checks, animated WebP `ANMF` frame sub-chunk scanning, shared house brand-kit alignment (`fortis_studio_logo.jpg`), hash-locked CI environment installation (`requirements-dev.txt`), and Griffe public API break enforcement (`tools/check_api_breaks.py`).
- Brand Kit v2 alignment for `anulum_logo_company.jpg`, `LicenseRef-Owner-Supplied-Emblem` REUSE annotations for all three brand marks, and UTF-8 / ElementTree decoded character-reference and comment scanning in `.xmp` and `.svg` provenance checks.
