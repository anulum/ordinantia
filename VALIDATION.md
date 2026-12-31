<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Validation Scope

Local validation checks repository metadata, source attribution, REUSE
compliance, strict typing (`mypy --strict`), linting (`ruff`), documentation
build (`mkdocs build --strict`), and behavioural test coverage (`pytest`).

## Service storage and consumer checks

The restart, replay and capacity tests create and remove a private directory
on the checkout filesystem. If the checkout is on the system disk, in a
system temporary directory or on a RAM filesystem, set
`ORDINANTIA_TEST_VOLUME` to an existing writable directory on a separate
persistent filesystem. The service checks the actual device and filesystem
before opening SQLite. An unsuitable directory fails the run.

The hosted Linux job creates a disposable ext4 loop volume before checkout.
This exercises filesystem checks, journal recovery after reopening
and file handling. Its backing file shares the runner disk. Separate physical
fault domains and survival of a host power loss require deployment evidence.

For a standalone checkout, set `RIGOR_FOUNDRY_SRC` to the consumer's
`src` directory and `RIGOR_PYTHON` to a Python 3.13 interpreter provisioned
with its hashed `requirements/runtime.txt`. Use the exact RIGOR revision in
the correctness workflow. Run `python -m pytest -q tests/test_service_store.py
tests/test_standard_packs.py tests/test_rigor_admission.py` in the Ordinantia development environment.

## Support Window Policy (SPEC 0)

Ordinantia follows SPEC 0 (`spec-0000`) for Python support windows, testing across Python 3.12 through Python 3.15.

## Runtime compatibility

The main test run prints a random seed for replay. On Python 3.15 the same
order runs again with Typeguard checking all collection elements. Invalid
calls must fail at the first boundary, either the runtime type contract or
the builder's own validation.

A separate matrix installs the wheel and runs schema, registry and work
bundle tests outside the source import path. It checks the lowest direct
dependencies on Python 3.12 and the latest compatible releases on Python
3.15 and Linux ARM64. The Tuesday run repeats the resolution even when
the source has stayed unchanged. These fresh resolutions are compatibility
checks. Release installations use the reviewed runtime lock.

The Python 3.16 preview exercises the standard-library execution model
and condition language. Full wheel support requires compatible binary
dependencies. The condition tests compare generated interval and override
expressions with a direct Boolean calculation after serialisation.

## Checking the TLA+ specification

Run `make tlc` on Linux with GNU Make, coreutils, curl and Java 21.
The target downloads [TLA+ tools 1.7.4](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4)
over HTTPS. Its files have not changed since August 2024. The label 1.8.0
is no fixed version: its project deletes and replaces the files of that release
with every change of its main branch, so a pinned file of it disappears. Both
versions find the same states. For an offline check, set `TLA2TOOLS_JAR` to a
local copy of the 1.7.4 file.
The target verifies the SHA-256 of the JAR and the configuration before
starting Java. It copies the configuration byte for byte to a temporary
file named `UWGExecution.cfg`, the extension TLC expects.

The Python 3.12 correctness job runs this check separately from the Python
model. TLC checks nine invariants and the property `NoActiveLeaseTakeover`
for two items, two seats, two vendors, three epochs and two log entries.
The target also requires a complete search of 7,590 distinct states and
19,816 transitions. TLC counts the initial state in its 19,817 generated
states. The Python model report checks the same bounds separately.
Review any change to those bounds or checks before updating the configuration
digest in the Makefile. The offline CLI reports only its own model run.
A successful bounded check gives no authority to activate a live hub.

## Recovery and mutation checks

Run `python -m pytest tests/test_model_mutations.py` to check a clean model,
each disabled guard and each source mutation. Every mutation must produce a
trace that violates its expected invariant. The replay test compares the
model's log transitions with the flush, apply, crash and recover rules.

With the pinned Lean toolchain on the search path, run `make replay`.
The command checks the compiler version, treats warnings as errors and
builds the proof in a temporary directory. A second module checks the
initial state, the four transition rules and the types of both theorems.
It also checks their reported axioms against `propext` and `Quot.sound`.
The Python 3.14 job verifies the compiler archive before running the
same command.

The proof covers the log projection for arbitrary trace lengths, assuming fresh sequence
numbers. The applied log is a duplicate-free prefix of the durable log.
They coincide when the hub is online with no pending write. This result
covers the model and makes no claim about storage hardware or a live hub.

## Standard pack interoperability

The standard pack tests send serialised packs and public trust stores to
RIGOR. The plan admission test sends a proposed task change, its earlier
definition digest and the findings. The two projects use independent
dependencies. CI pins the RIGOR commit in `.github/workflows/ci.yml` and
runs it on Python 3.13 with the hashes in `requirements/runtime.txt`.
Two commits with the same package version can support different operations.

Start in the Ordinantia root with its development environment active.
The following POSIX example reads the exact commit from a sibling
checkout. It leaves that checkout untouched. Choose a fresh directory
if an earlier test already used the paths below.

```sh
set -eu
ref=$(sed -n 's/^ *ref=\([0-9a-f]\{40\}\)$/\1/p' .github/workflows/ci.yml)
test "${#ref}" -eq 40
repo="$PWD/.tool-cache/rigor-source"
mkdir -p .tool-cache
mkdir "$repo"
test ! -e .tool-cache/rigor-runtime
git -C ../RIGOR-FOUNDRY archive --output="$repo/input.tar" "$ref" src requirements/runtime.txt
tar -xf "$repo/input.tar" -C "$repo"
uv venv --python 3.13 .tool-cache/rigor-runtime
export RIGOR_PYTHON="$PWD/.tool-cache/rigor-runtime/bin/python"
export RIGOR_FOUNDRY_SRC="$repo/src"
uv pip install --python "$RIGOR_PYTHON" --only-binary :all: --require-hashes -r "$repo/requirements/runtime.txt"
python -m pytest tests/test_standard_packs.py tests/test_rigor_admission.py
```

Without these variables the test uses the current interpreter and the
sibling checkout. An explicit path takes precedence. Each run verifies both
signers and rejects changed controls, crossed stores, a different signature
domain and a second key with the same identifier.

## Plan admission across projects

The emitter uses an in-memory test key. Only its public key bundle and
the signed result return to Ordinantia. The verifier checks the previous
definition, the exact findings and the scope of the delegation. Changed
findings, a blocking finding or a missing or different prior definition
must prevent acceptance. RIGOR also refuses a change that omits the
namespace of the task owner. The test never grants approval, assigns
work or writes to a shared history.

## Wheel reproducibility

For each supported interpreter, CI extracts the committed tree twice into
separate directories. Each wheel build uses an isolated build environment and
the commit timestamp as `SOURCE_DATE_EPOCH`. CI compares both wheels byte for
byte before installing the first wheel and checking its packaged registries.

The comparison covers the wheel for that revision and toolchain. Source
archives, remote release artefacts and signatures require separate checks.

## Distribution checks

The Python 3.15 job checks the package metadata, the source distribution
and the wheel with validate-pyproject, Twine and check-wheel-contents.
The repository hooks job also runs Pyright using the locked development
environment. Ruff measures complexity with `.github/complexity.toml`.
The regression test records individual ceilings for functions above ten.

The model report test compares the complete JSON response with a reviewed
snapshot. Changes in the explored state count or verification engine
require an explicit update to the expected report.

## Local timing reports

Run `PYTHONPATH=src python benchmarks/bench_offline_core.py --iterations 25`.
Each operation records individual wall times in nanoseconds. The registry
uses one fifth of the iteration count, rounded down with a minimum of one.
The report retains the original rounded means in microseconds. Each entry
in `measurements` also gives the sample count, median, unrounded mean and
Type A standard uncertainty of the mean in microseconds.

The estimate divides the sample standard deviation by the square root of
the sample count. A single observation has no estimate and returns `null`.
This calculation assumes independent repetitions under stable conditions.
Shared machine load, timer overhead and correlated observations can affect
the result. It describes local repeatability only.

## Reproduce a release wheel

Start in a clean checkout with the validation environment activated.
Install the hashed development requirements before building. Keep the
output directory private. Normalise permissions inside the build subshell
before extracting the source and running the locked backend.

```bash
set -euo pipefail
uv pip install --require-hashes -r requirements-dev.txt
out=$(mktemp -d)
(
  umask 0022
  export SOURCE_DATE_EPOCH
  SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
  mkdir "$out/source"
  git archive HEAD | tar -xf - -C "$out/source"
  uv build --no-build-isolation --python "$VIRTUAL_ENV/bin/python" --wheel "$out/source" --out-dir "$out"
  python tools/normalize_wheel.py "$out"/*.whl
)
sha256sum "$out"/*.whl
```

Repeat with the same interpreter and tools. Compare both wheels byte for
byte. The validation job also checks that each packaged file has mode 0644.

## Offline retry evidence

Run `python -m pytest tests/test_witness.py` to exercise competing writers,
restart, elapsed time and attempt limits. On a separate connection to the
rehearsal log, call `ordinantia.witness.attempt_trace(log, journal_instance)`.
Rows follow insertion order. Each contains the journal, epoch and sequence
in `key`, plus `digest`, `time`, `attempt`, `result` and a boolean `sent`.
The third failed simulated dispatch and an expired timer both produce
`EXHAUSTED`. Only the former has `sent=true`. No network delivery occurs.

Stop older writers and back up the rehearsal database before upgrading.
The first write adds a nullable column in the same transaction. Historical
rows retain their counters and have unknown dispatch status. Export rejects
an affected journal as a whole. Preserve the updated log if rolling back.
Use a backup only for isolated replay, since resuming from an earlier
counter could repeat attempts. A trace alone grants no authority to migrate.

### Interrupted attempts

The offline simulator commits the exact frame, identifier, tick and
counter in `witness_pending` before evaluating an outcome. It then removes
that reservation and appends the outcome together in a second transaction.
An interrupted or failed second commit leaves the reservation in place.
A database trigger prevents a previous client from writing through it.
Older readers cannot detect pending work. Use the current reader for review.

A competing writer or trace reader may raise `PendingAttempt`. Wait for the
original writer to finish and check the committed trace before resubmitting
any request. If the writer disappeared and the journal still has a pending
reservation, preserve the database for independent reconciliation. Do not
delete the reservation, infer delivery, reset the budget or advance to the
next interval. Other journals can proceed. There is no automatic expiry.

### Checking delivery after an interruption

Use `ordinantia.witness.check_pending_delivery` with quiescent, committed
snapshots of the source journal and attempt log. Supply the previous boundary,
interval end, policy digest, tick and attempt number from an independently
retained record. Supply the observed witness head bytes and a mapping from
each affected namespace to the bytes read from its destination. Keep the
source, witness and destination observations separate. The caller remains
responsible for their provenance and freshness.

The comparison reconstructs the frame locally. It checks the pending
reservation, last recorded boundary, retry history and exact set of affected
namespaces. A different byte, missing recipient or extra recipient fails the
comparison. A match only confirms content. Two attempts can deliver identical
bytes. The function cannot attribute a delivery to a particular attempt,
clear a reservation, authorise publication or trigger another dispatch.

The attempt reader and writer refuse a reservation table without its guard
or a guard without its table. Simultaneous loss of both objects can resemble
a pre-upgrade database. Retain independent snapshots and never infer a fresh
budget from missing storage.

## Reviewing a closed migration batch

Use the same offline registry snapshot that the source review pinned.
Supply a JSON array of 1 to 1,000 work item definitions and the expected
SHA-256 of the exact array file. The existing 8 MiB intake limit applies.

```sh
ordinantia review-drafts --file "$batch" --expect-source-sha256 "$pin" \
  --closed-migration "$registries"
```

The equivalent plugin command starts with `synapse work review-drafts`.
Without `--closed-migration` the command supports partial draft review.
The closed mode requires embedded definition digests, migration intake,
items that cannot be claimed, and a target in the array for each edge and parent.
It applies the offline work and migration grade validators with the
supplied registries. A schema failure stops the graph checks until the
shape is corrected. Findings use one-based positions and omit source text.

Each listed repository must resolve to a registry key. A task can span
registered repositories in multiple groups. The owner namespace must
declare the lane and the draft must match its registered policy.
The respective findings are `unknown_repository`, `unknown_lane` and
`lane_policy_mismatch`. Duplicate or inconsistent lane rosters invalidate
the registry for this check. These checks establish target identity only.
They grant no permission to access a repository or claim a task.

For migration conditions, declare the scope in both `spec.scope_sha256`
and an equality on `binding.scope_sha256`, or omit both. Use the same
64 lowercase hexadecimal digits. The equality may sit inside nested
`all` groups. A mismatch or an optional branch produces
`invalid_gate_condition`. Review checks consistency only. It never opens
the supplied record path. Verify the referenced record, current criteria
and definition digest independently before using any observation.

A blocking edge, parent relationship or fulfilled obligation can propagate
a hold. A parent depends on its children. A `blocks` edge holds its target
when its source is held. The `constrains_only` and `remediates` links still
need targets but do not propagate a hold. The `cycle_or_dependent` code
covers cyclic work and items waiting on it. The `blocked_dependency` code
marks downstream items without a direct finding.

Exit 0 means the supplied batch passed these checks. Exit 2 reports gaps.
Exit 4 refuses invalid input, including unattributable bundle findings.
Review the exact proposed subset again after any edits or exclusions.
The command does not resolve external evidence, verify source spans,
issue permits, prove completeness against the original backlog or import
work. All drafts remain offline with no permitted effects.

### Replaying registry inputs

The closed review returns `registry_sha256` alongside `source_sha256`.
For reproducible review, obtain all three expected digests independently.
Use the `work_item.v1.schema.json` entry of the reviewed `schema-catalog --json`
output. A class shared by two releases can pass with the wrong schema.
A digest computed only from an untrusted submission
cannot establish approval.

```sh
ordinantia review-drafts --file "$batch" --expect-source-sha256 "$pin" \
  --closed-migration "$registries" --expect-registry-sha256 "$registry_pin" \
  --expect-work-schema-sha256 "$schema_pin"
```

The optional schema pin binds item validation and migration grades to one
copy of the contract. A mismatch returns exit code 4. With the pin, reports
include `work_schema_sha256` even for held items. Without it the report
format is unchanged. Never drop the pin to retry on an older client.

The class list comes from `classes.json`. Run
`ORDINANTIA_TEST_REGISTRY_DIR="$registries" pytest tests/test_validator_and_tla.py::test_work_classes_match_registry`
against the extracted candidate before changing either the schema or registry.
The packaged example uses equal synthetic shares. Only the class names must match.

For older drafts, review each proposed change with the item owner.
Consider `security` for `security_advisory`, `quality_debt` for `ratchet`,
`release` for `deployment`, `decision` for `governance` and
`regulatory_clock` for `regulatory`. No aliases apply automatically.
Recompute the definition digest for each edit. Repeat closed review with the
new schema and registry pin even for unchanged items.

Compute the registry digest as SHA-256 of the UTF-8 JCS encoding of an
object mapping relative paths to lowercase SHA-256 hex digests of the
exact file bytes. Include `OWNERS`, `namespaces.json`, `repositories.json`,
`labels.json`, `classes.json`, `priority_policy.json`, `resource_policy.json`
and `lanes/<code>.json` for each declared namespace. Exclude unrelated
files and license sidecars. Even whitespace changes affect this digest.

Use a stable extracted registry tree. The closed command captures each
selected file once and reuses the captured bytes across its checks.
This is not an atomic filesystem snapshot. A mismatched pin, a registry
pin outside closed mode, a duplicate JSON key, an indirect registry root,
a linked lane directory or a linked file causes refusal. The registry
capture has its own 8 MiB aggregate limit. Ordinary partial review still
requires no registries.

## Owning task registers

The Markdown scanner recognises five additional table layouts. The first
cell supplies the draft identifier and its preview when there is no
separate title. Review the original row using the source and row digests.

| First column | Remaining columns in order |
| --- | --- |
| Owning task IDs | Priority, Source-recorded status, Complete owning plan, Original records |
| Task | Priority, Current owner status, Plan |
| ID | Status, Existing ownership, Detailed work package, Dependencies |
| Card | Owner and change, Acceptance and release decision |
| ID | Priority, Status, Finding, Next step |

A qualified key such as `LAB:review` stays intact in the first layout.
Comma-separated groups and unresolved identifiers remain review lines.
Status, dependencies, plan links and release decisions are source evidence.
They grant no approval and satisfy no acceptance gate. The scanner does
not follow plan links. Regenerate and compare receipts on the same input
bytes before adopting a new projection. Retain all prior review decisions
separately and reconcile changed rows by source coordinates and digests.

## Offline public regeneration receipts

Run `python -m pytest tests/test_regeneration.py` in the locked test environment.
The test uses a disposable key and exercises the four repository documents,
localised P12 markdown and a complete profile README. It checks both Git
object formats, the byte digest of the original README including line endings,
the signing domain, explicit nulls, selector choice, inventory coverage and
rejection before signing. The producer accepts UTF-8 paths, including paths
encoded as lowercase hex in the surface inventory.

Use `ordinantia.regeneration.regeneration_receipt` in a fresh, immutable,
verified installation. Supply a Snapshot of independently verified regular
files from the stated source and audited revisions, the original surface
inventory bytes and one Export per listed Ordinantia output. Supply the
original README at its output path and any previous compliance document and
REUSE.toml in the source snapshot. P12 takes a verified RFC 8785 JSON array of sorted,
unique bare public repository names as UTF-8 bytes. Its count comes from
that array. Profile locks are listed in repository name order. Supply an
absolute HTTPS standards URL with a host and no credentials, query or
fragment. Decision dates
must come from verified records keyed by digest. The callback receives a
domain-separated signing message. A successful return proves only that the
given key signed the regenerated content.

The caller and independent verifier remain responsible for repository
ownership, revision ancestry, inventory provenance, decision dates,
generator eligibility, freshness, signer enrolment and revocation. This API
does not provision credentials, publish files or activate a release.

## Checking a task before work starts

Use the source tool in `tools/wait_report` to explain why a task must wait.
The tool compares a published graph with evidence that a trusted host has
already collected. A report has no authority to start work, reserve a path,
notify a peer or publish a change. The installed commands stay unchanged.

### Run the examples

Use the approved RIGOR checkout from
[Standard pack interoperability](#standard-pack-interoperability). The
comparison uses its three-valued condition evaluator at version 1.1.0.
The tests check the module paths. They use disposable local repositories,
in-memory test identities and a private output directory.

```sh
python -m pytest -q tests/test_wait_*.py tests/test_build_policy.py
```

Start with `test_burst_release_and_reassignment` in
`tests/test_wait_leases.py`. The first reservation ends. A different
requester then takes the same space. The old report remains available,
and the next report lists the new obstacle. The tests in
`tests/test_wait_report.py` show how to keep an independent decision
open when another condition is already true.

### Prepare the two readings

The host checks the origin, scope and current authority of each input.
It provides a separate SHA-256 digest for the reviewed plan, an approved
snapshot with its service key and repository list, and a function that
returns a fresh capture. Keep source paths and trusted Git verification
receipts in the host. Never take them from a work item or a message.

| Input | Fields the host must check |
| --- | --- |
| Plan (`waits.v1`) | Graph digest, namespace heads, policy digest, item, definition digest, epoch, phase (`build` or `land`) and waits. |
| Wait | ID and revision, kind, subject, source, scope digest, role, author, authority, validity, target and bound expression. |
| Capture (`capture.v1`) | Plan digest, UTC instant, clock revision, current policy, observations and decisions. Pin the exact bytes independently for each reading. |
| Observation | Wait binding, source, position, preceding digest, observation time, validity, state and proof. Only known observations carry a value. |
| Decision | Wait binding, issuer, role, position, receipt, observation time, validity, outcome and the receipt it replaces. Keep the full history. |

`contracts.Plan.read` computes each wait binding from the plan context
and that wait. Use `contracts.condition` for the item, scope and fact
expression. Use UTC times ending in `Z`. An interval includes its start
and excludes its end. A null end covers the start instant alone.

The four readers apply different checks.

| Kind | Required evidence |
| --- | --- |
| `WORK` | A declared predecessor, definition and epoch, repository, commit, tree, and signature receipt when the plan requires one. The host supplies the policy result, lease and cleanup state. |
| `READ` | A sealed independent review for the requested commit and project. The host verifies independence and scope. The reader checks the header and the detached digest. |
| `DATA` | An approved producer, manifest digest, complete file list, sizes and hashes. The reader checks the whole packet. |
| `TREE` | A complete baseline and journal range for the requester. The host resolves worktree and file aliases and projects each reservation onto the requested scope. |

For `WORK`, the default minimum is `done`. An early input needs the
approved candidate digest, matching record and grant epoch. A verified
interface can satisfy an explicit `needs_artifact` build dependency.
Landing requires the applicable landing receipt or completed work. Implicit
edges and conflicting requirements keep the default minimum.

For `TREE`, compare a historical sequence at its own event time. To advance
the clock without another event, cover the journal through its observed end
and the new instant. A gap, a changed prefix or a different journal requires
a fresh baseline. A denial or a message cannot release a reservation.

The remaining kinds (`REL`, `GATE`, `TIME`, `CAP`, `PEER` and `OWNER`)
have no automatic positive source here. Only an explicit `simulate=True`
accepts test values for them. A peer's availability and a delegated
selection use separate references. A simulation has its own report key.

### Read and retain a result

A host with the inputs above can perform a comparison as follows.
Use a fresh reader for an independent full check.

```python
from wait_report.comparison import Reader

reader = Reader()
report = reader.compare(
    plan_bytes,
    plan_sha256=approved_digest,
    publication=publication,
    capture=read_capture,
)
result = report.read()
```

The two reads must agree on the clock. A contract error raises
`ValueError`. A changed capture or a broken history prevents a checkpoint.
Keep the last verified report when a check fails. Each result lists its
truth value, decision, disposition, reasons, receipt digests and next known
time boundary. Inspect `missing` for declared inputs without a wait and
`unresolved` for waits that still need attention.

An authorised withdrawal can retire an external factual requirement.
For active waits the summary gives priority to `held`, then `blocked`,
then `unknown`. Only a complete positive comparison reports
`would_recheck`. The host must check current policy again before acting.
An entirely retired set reports `retired`.

On a local POSIX filesystem, give `report.save` an absolute, private
directory owned by the caller. It writes the report and checkpoint together.
Keep the returned digest and `result["cut"]` in independent custody.
Use `Report.load(directory, cut, digest)` from `wait_report.archive`
before passing a previous report to `compare`. A conflicting result for
the same cut stops the write.

With `indexed=True`, the reader can reuse one validated plan and unchanged
condition results. It checks the plan bytes, signed graph, current evidence
and decisions on every call. Compare the returned `payload` bytes with
a full run on the same inputs before relying on a measurement.
