<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — repository foundation
-->

# Ordinantia

<p>
  <a href="https://github.com/anulum/ordinantia/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush"><img src="https://github.com/anulum/ordinantia/actions/workflows/ci.yml/badge.svg?branch=main&amp;event=push" alt="Repository correctness"></a>
  <a href="https://github.com/anulum/ordinantia/actions/workflows/docs.yml?query=branch%3Amain+event%3Apush"><img src="https://github.com/anulum/ordinantia/actions/workflows/docs.yml/badge.svg?branch=main&amp;event=push" alt="Documentation checks"></a>
  <a href="https://codecov.io/gh/anulum/ordinantia"><img src="https://codecov.io/gh/anulum/ordinantia/branch/main/graph/badge.svg" alt="Python test coverage on main"></a>
  <a href="https://github.com/sponsors/anulum"><img src="https://img.shields.io/badge/GitHub-Sponsors-ea4aaa?logo=githubsponsors" alt="Sponsor Ordinantia on GitHub"></a>
  <a href="https://buymeacoffee.com/anulum"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-ffdd00?logo=buymeacoffee&logoColor=black" alt="Buy Me a Coffee"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL%20v3-blue.svg" alt="License: AGPL v3"></a>
</p>

Ordinantia is the standalone Unified Work Graph, task architecture, workflow
compilation, and execution governance package for the ANULUM ecosystem. It
registers the optional `synapse work` command family through Python
`entry_points` while keeping runtime dependencies strictly decoupled from
transport hubs.

Ordinantia is part of the **Agentic Coordination, Assurance and Continuity
Systems** group (AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS).

**What this checkout holds:** Standalone `ordinantia` Python package and
`synapse work` CLI plugin (`entry_points`), seventeen JSON Schema Draft 2020-12
work-graph and cryptographic contracts, RFC 8785 JCS canonicalisation, the
RIGOR v1.1 condition DSL, runtime registry validators, signed StandardPacks,
the `VAL-01..VAL-33` offline validator and `CPM-Submodular-WSJF` priority
engine, the `UWGExecution` TLA+ model checker, read-only planning/SQLite
importers, the 59-standard evidence scanner, a registry of 30 engineering
practices with their evidence, the fail-closed publication
completeness gate, five-locale compliance/practices/profile generators, the
hybrid `Ed25519 + ML-DSA` DSSE and RFC 9162 Merkle verifier, deterministic
benchmarks, property-based tests, and local repository checks.

## Write a plan offline

Start with [native work items](#offline-plans-and-task-briefs). Keep the
original notes as evidence. For each task, record the intended result,
owner, dependencies and acceptance criteria. Use `parent` to group work
and `depends_on` to say which results a task needs. Keep `claimable`
false. Save a private draft with `plan-write`. Read it back with
`plan-read` and the digest from the write receipt.
[Check the complete plan](#check-a-complete-private-plan) before
adding that revision to the plan history.

The CLI starts no service. A host application can run
`ordinantia.service_runtime.WorkHost.serve_uwg` with its own transport,
storage and policy. Live coordination, remote publication and package
releases each require separate owner approval.

### Read operating measurements

A node report carries two different scales. For example, a node with
62 percent of its RAM free reports `0.62`. If the Linux memory pressure
reading is 1.2 percent, the node reports `1.2`.

| Field | Unit |
| --- | --- |
| `requires.estimate_hours` | Hours, at least 0.1 |
| `ram_free_ratio` | Fraction of RAM free, from 0 to 1 |
| `scratch_pools[].free_ratio` | Fraction of the pool free, from 0 to 1 |
| `psi_memory_some_avg10` | Percent from 0 to 100, averaged over 10 seconds |
| `scratch_pools[].uwg_store_bytes` | Size of the work graph store in bytes |
| `retry_delays_ms` on the host | Positive whole milliseconds per retry |
| `peak_bytes_per_second` on the host | Peak write rate in whole bytes per second, above zero |
| `autonomy_seconds` on the host | Duration in whole seconds, above zero |
| `critical_bytes` on the host | Minimum free space in bytes, zero or more |

The pressure reading uses the [Linux PSI memory metric](https://docs.kernel.org/accounting/psi.html)
for time when at least one task is waiting for memory. The fields in
`node_heartbeat.v1` describe resources. The host supplies storage limits
and retry delays separately. Estimates, ratios and percentages must be
finite. In Python, pass an `int` or `float` within the finite range of a
`float`. Byte counts, rates and durations use integers. Each retry delay
must convert to a finite number of seconds. An empty tuple disables retries.

The host reserves the larger of twice the combined journal and index
size and the peak write rate times the duration. For example, 1,024 bytes
per second for 60 seconds needs 61,440 bytes. If the journal and index
total 500 bytes, the reserve is 61,440 bytes. At or below the reserve
or `critical_bytes`, the host reports critical pressure. Otherwise it
warns when free space is at most twice the reserve. In this example,
with a floor of 10 bytes, 61,441 through 122,880 free bytes trigger
a warning. At 122,881 bytes the pressure returns to normal.

## Check schemas before an import

Run `ordinantia schema-catalog --json` and `synapse work schema-catalog --json`
on the same host. Both commands run offline without reading a queue. Compare
the filenames and SHA-256 values with the reviewed package. Equal version
numbers alone cannot identify a build. Exit code 2 signals a missing, unreadable,
invalid or misidentified schema. Keep the original queue authoritative and
report the filename and issue code without sharing task data. A matching
catalog does not grant permission to import or execute work.

The catalogue, work item validator and repository registry check each schema
against its expected identifier and dialect. They reject duplicate JSON keys.
If a file is missing or mismatched, restore the reviewed package before retrying.
A matching identifier alone does not establish byte equality. Journal checks
reuse the compiled event validator only while the schema bytes stay identical.

## Review a planning import

Run from a stable source directory and pass only the files under review.
Omit flags for sources you do not have. Repeat a flag for multiple files.

```sh
synapse work import-scan --namespace TEAM --source-root . \
  --planning-file PLAN.md --planning-file owners.tsv \
  --untracked-todo TODO.md --json
```

The standalone `ordinantia import-scan` accepts the same arguments. A missing
file or a path outside the selected root stops the scan. Compare the change
set ID on repeat scans with identical inputs. Pass `--expect-changeset` with
the reviewed ID to refuse a changed draft. The reader rechecks planning
files before returning. It holds no locks against subsequent edits. Preserve the source path, file
digest, line number and row digest for each occurrence. A generated row ID
is local to the snapshot. Keep the original files for full text and history.

Keep each relative path with its input flag when handing off a scan.
For example, if two projects each supply an untracked TODO, pass
`--untracked-todo` twice. The reader sorts paths within each role.
Swapping `--planning-file` and `--untracked-todo` between two files
changes the draft ID even when file hashes and task rows stay the same.
If a repeat scan fails, compare the root, relative paths and roles
before requesting a new review.

For a compact handoff, repeat the scan with `--receipt-only`. The JSON
receipt contains counts, the draft ID and the SHA-256 of the full
`--json` output (UTF-8 with a final LF). Keep that full report private.
To verify a review, obtain the digest from a trusted copy of the reviewed
report and repeat the same scan with `--expect-report-sha256 HEX` using
lowercase hex. This returns only the receipt on success and exits with
code 2 on mismatch. Even a version or discrepancy change requires fresh
review. Both modes require at least one source. A match establishes
reproducibility and grants no approval to migrate.

To bind supporting evidence to a draft, supply `--source-root` and one
`--evidence-file PATH` per attachment alongside the import sources. For
example, keep the original review table and both predecessor obligations.

```console
ordinantia import-scan --namespace TEAM --source-root . --planning-file review.tsv \
  --evidence-file links.json --evidence-file retention.json --receipt-only
```

The reader hashes each attachment twice. Its relative path and digest
enter the full report and draft ID. Attachments count toward the receipt's
source count and create no tasks. Changing or omitting a file invalidates
the previous review. Include the files themselves when their contents
matter. The reader does not follow references inside manifests or evaluate
evidence. Review the obligations separately before approving any work.

Markdown lists, checkboxes and tables produce drafts. Six-column tables
headed ID, Track, Work item, Depends on, Acceptance gate and Status preserve
those fields separately. Recognised Markdown headers also map Item or Work
item, State or Status, Builder or Owner, Acceptance and gates or Gate, and
ledger columns by name. A numeric ledger position stays in the source fields.
Rows without permanent IDs receive snapshot-local keys. Keep a header above
each separate table. Detached rows require review against the source.
For COMPANY, both checked and unchecked boxes require review. Check deadlines
and evidence before triage. Prepare sanitised inputs before scanning.
Pattern redaction cannot guarantee removal of names, amounts or identifiers.
Keep originals restricted and retain a private digest mapping. The original state appears in `source_fields.status`
after redaction. The draft remains under review. Check `column_count_mismatch`
and `unresolved_identifier` lines against the original before mapping them.

Plain TSV expects a unique header, one physical
line per record and one `task` or `tasks` column. A plural cell stays together.
Known task, ownership, scope, revision and gate fields appear as inert text
in `source_fields`. Review any zero-based `unmapped_column_indices` against
the source. In a Markdown work table, a populated acceptance column satisfies the
draft field check. TSV records describe obligations that may cover several
tasks. Their acceptance text remains in `source_fields`, and `missing_fields`
still lists `acceptance` until reviewers define checks for each task.
Neither format proves that a gate passed.
Markdown `review_reasons` identifies structural headers, separators and
project register links by line. These remain review evidence. Match each
review to the source path, file digest, line and row digest within a change
set. Patch positions can shift. Review repeated IDs across scopes individually. Check the discrepancy report
for unmatched lines, excluded examples, truncated previews and missing fields.

Treat all source content as untrusted and keep the JSON private. A source
status grants no authority. The scan never approves, assigns or retires work.

## Check a complete private plan

Save an array of items that nobody can claim yet with `plan-write`. Read it back
with `plan-read` using the SHA-256 from the write receipt. For new work or a mixture of new
and rewritten tasks, keep the original intake source of every item.

```sh
ordinantia review-drafts --file plan.json --closed-plan "$registry" \
  --expect-source-sha256 "$plan_sha256" --expect-registry-sha256 "$registry_sha256" \
  --expect-work-schema-sha256 "$schema_sha256"
```

Give each non-container at least one acceptance gate for closed review.
Every gate needs an ID of its own within the item. Use the same ID in
different items only when the checks are intentionally shared. If a
condition names `binding.item`, bind it to that item. This applies to every
gate kind, including a command with its own specification. Keep the scope
digest in the condition consistent with the gate specification.
Closed review checks the definitions. It never records a passing result
for a gate. An unfinished draft can be stored before closure.

Supply independently reviewed pins. Require exit zero, `closed_plan: true`,
empty findings and no `closure_skipped`. Review missing targets with the
owning project. Include the prerequisite in the reviewed scope when appropriate.
Do not remove a dependency to pass. Findings identify one-based positions
and can include consumers blocked by earlier errors.

For an assigned ID, the prefix before the hyphen must match the task's
`owner_group`. Both closed reviews flag a mismatch as `namespace_mismatch`.
Check the assignment with the namespace owner. Keep draft UUIDs unchanged
during editing. A dependency can target work owned by another namespace.

Use `--closed-migration` separately when the entire batch must carry migration
intake. Only that mode reports `closed_migration`. Both checks are offline
and neither authorises execution or retirement of the source queue.

Both closed checks and `plan-advance` require the same work classes in
the registry and the schema. A missing, extra or repeated code stops the
check even if no task uses it. Order does not matter. Check both snapshot
versions before retrying. Use `validate --offline --migration-grades` to
inspect individual class mismatches without appending a revision.

Use `parent` on a child to group it under a container or programme.
A parent marked done must have every child done. The offline bundle
validator checks both native parent links and legacy child lists.
Use `depends_on` separately when one sibling needs another's output.

### Repository scope of a lane

Both closed reviews use the lane of the declared owner. A lane without
`bound_repositories` allows any registered repository. When present,
the field must be a nonempty array of distinct registered repository
keys. A malformed binding invalidates the registry for closed review.
Each item in that lane must name at least one repository and every
named repository must be on that list.

- `no_bound_target` means no permitted repository appears, including
  when the item names none.
- `additional_target` means at least one repository is permitted and
  at least one is outside the list.

Keep every real target in scope. For a handoff between repositories,
create separate producer and consumer items with their own acceptance
checks. Give the consumer a `depends_on` edge to the producer. Resolve
unknown repository keys with the registry maintainer before review.

## Check a draft definition

Run `ordinantia definition-digest --file item.json` or
`synapse work definition-digest --file item.json` on one local
`work_item.v1` object. The file stays unchanged. Every required field
except the digest must be present, including `requires.estimate_hours`.
Keep incomplete proposals pending until the estimate has a documented basis.

The proposed offline projection removes only the top-level
`definition_sha256`, encodes the remaining object as RFC 8785 canonical
UTF-8 JSON without a trailing newline and hashes those bytes with SHA-256.
Array order and nested fields are significant. A supplied digest must match.
Use `--expect-sha256 HEX` to compare with an independently reviewed pin.
An invalid record or mismatch exits with code 4 without printing task text.
The receipt checks schema and identity only. Bundle validation, approval
and live admission remain separate.

## History-dependent reviews

When review evidence depends on Git history, set `history_required` to
`true` on the work landing and record its `repository` identity and full
`measured_commit`. Supply the checkout and baseline separately from trusted
review records through the Python API.

```python
from ordinantia.history import HistoryPin
from ordinantia.validator import validate_work_bundle

pin = HistoryPin(checkout, measured_commit, baseline_commit)
findings = validate_work_bundle(bundle, history={item_id: {repository: pin}})
```

VAL-08 checks completed code, task and release landings against the measured
HEAD, approved tree and reachable baseline. It traverses all commit parents
including merge branches. A shallow boundary, missing commit or inconsistent
object digest blocks this review even if the files match. Supply a checkout
at the measured revision. The check covers commit ancestry and the root
tree. Reviewers still need to verify the actual evidence and working files.
The offline CLI cannot resolve trusted pins from imported content.

## Offline plans and task briefs

Save native work items with `claimable` set to false. Use a fresh private
output file for each revision. Keep the SHA-256 from the write receipt.

Set `permanence` to `reversible` only when the action can be undone. For
an irreversible action, use `irreversible_public` if it publishes material
and `irreversible_nonpublic` otherwise. This field grants no permission.
Older clients reject the third value. Check both clients against the
approved schema before sharing a plan. Preserve the actual classification
if a reader needs an upgrade.

```sh
ordinantia plan-write --file draft.json --expect-sha256 "$draft_sha" --output v1.json
ordinantia plan-read --file v1.json --expect-sha256 "$sha"
ordinantia brief "$item" --plan v1.json --expect-sha256 "$sha"
```

Use `plan-timing` on a complete revision to compare project slack with
the margin to a hard deadline. Set the start in UTC and supply the same
registry and schema digests as for a closed review. Add `--item-id` to
see which deadline limits a prerequisite. The calculation assumes all
work is outstanding. See the [timing example](docs/tutorials/offline-validation.md#4-check-critical-paths-and-deadlines).

For a new plan, add `--compose` to the write command to use local IDs
such as `@build` in the draft. Use them for parents, edge targets and
`binding.item` condition values. This works on every gate with a condition,
including a command. The writer fills missing condition digests and
leaves the text in `spec` unchanged. Inspect the saved definitions and retain
their generated IDs on revision. Repeating the original composition creates
different IDs. Text outside these references remains unchanged.

For multiple authors on the same machine, dedicate an empty private
directory to one plan. Keep input drafts outside it. Run `plan-head` and
review the file at its reported digest before editing. Use the reported
`base` token (`empty` initially). Save the edited array outside the
directory with `plan-write`. Review that exact output and use its digest.
Supply the registry directory and both independently reviewed digests.

```sh
ordinantia plan-head --directory "$directory"
ordinantia plan-advance --directory "$directory" --base "$base" \
  --file edited.json --expect-sha256 "$edited_sha" \
  --closed-plan "$registry" --expect-registry-sha256 "$registry_sha256" \
  --expect-work-schema-sha256 "$schema_sha256"
```

For an all-migration batch replace `--closed-plan` with `--closed-migration`.
The append checks the complete graph and the exact bytes before linking
a numbered revision. A task that needs a separate owner or restricted
assignment decision stays in its private draft. Preserve every target.
Before appending, add `--check-assignments` to the same pinned
`review-drafts` command with `--closed-plan` or `--closed-migration`.
Look for `assignments_checked` set to true and an empty `findings` array.
An invalid schema skips this check. Fix the input and review the whole
batch again. Without the flag, graph review leaves assignment decisions
to the separate routing review.

Resolve `confirm_repository_owner`, `confirm_cross_group` and
`confirm_restricted_assignment` with the responsible group. The findings
give one-based positions. Follow `blocked_dependency` back to the held
input and preserve its edges. A successful review or append grants no
execution authority.

Use a private directory on local storage that supports hard links and
directory sync. Both `plan-write` and `plan-advance` flush the file before
linking it. They then remove the temporary name and sync the directory
before returning success.

On exit 4 with `save_unconfirmed`, the new name was linked. Keep the
original input. For `plan-write`, check the output with `plan-read`.
For `plan-advance`, read the current head and compare the expected next
revision with the reviewed bytes, even if another writer has since
advanced the head. A matching file confirms what is visible. Check the
storage error before relying on persistence. Never repeat a save based
only on a missing receipt.

If cleanup failed, a temporary name can still point to the saved file.
Pause other writers and verify the saved plan first. Remove only the
extra name from your own save. Check that both names refer to regular
files with identical `st_dev` and `st_ino` values. Check each name with
`lstat` to rule out symbolic links. Keep the saved name. A shared
prefix or matching contents alone cannot identify the extra link.
If in doubt, leave both names in place.

On exit 2 with `revision_conflict`, read the current head. Reconcile both
drafts. A parser error can also exit 2. On any other error verify the
head and the pinned inputs before retrying. Never retry
with a new base without comparing the changes. Run the complete plan check
on the new revision before sharing it. Restoring an earlier version means
submitting its contents as another revision. This requires hard links and
trusted writers who never change or remove numbered files. Separate copies
of the directory do not coordinate with each other.

A history custodian can pause all writers, verify every revision and
protect a schema marker named `work-schema.json` in the directory. Its exact
contents are `{"work_schema_sha256":"<digest>"}` followed by one LF, with
the independently approved lowercase SHA-256 in place of `<digest>`.
Both `plan-head` and `plan-advance` check the marker when present. On
mismatch, stop and consult the custodian. Never delete it to retry.
A well-formed marker naming a different schema returns exit 4 with
`status` set to `invalid_input` and `reason` set to `history_schema_mismatch`.
Compare `schemas["work_item.v1.schema.json"]` from both
`ordinantia schema-catalog --json` and `synapse work schema-catalog --json`
with the approved digest. Older clients can omit the reason.
Unmarked histories work as before. Keep independent receipts
and restrict write access. Individual file reads do not check the marker.

The optional `brief_missing_severity` list in write and read receipts gives
one-based positions in the plan. A draft can be stored before its severity
is known. A brief checks the whole input bundle, so a single missing required
severity can block every brief. Obtain the actual severity, edit a copy of
the full definitions, omit the edited definitions' old digests and save a
new revision. Other bundle rules still apply.

A plan brief reports `plan_sha256` for the whole file and `digest` for the
scoped snapshot. A change to a descendant in a native plan
updates the prerequisite digests in its ancestors' snapshots. An unrelated
edit can leave a card unchanged while changing the file digest.
Compare the full file pin for plan freshness. Keep the full plan for editing.
Use `--plan` only for reviewed private data. External material must go
through held intake.

## Offline task briefs

Run either entry point on a bundle already scoped to the reader. Both write
compact JSON. Use a private directory for snapshots.

```sh
ordinantia brief "$item" --bundle current.json --max-bytes 8192 > first.json
synapse work brief "$item" --bundle updated.json --previous first.json
```

The snapshot includes acceptance criteria, prerequisite revisions, unresolved
references and priority. The item schema result covers the selected record.
Bundle rules run separately. A brief grants no execution rights. Review the
current rules, source evidence, approvals and lease before acting.

For a delta, call `ordinantia.context.apply_delta(previous, delta,
expected_digest=current_digest)` with parsed objects and a current digest
obtained independently from the trusted producer. For a private plan also
pass `expected_plan_sha256` from the reviewed current revision. The task digest
can stay the same while another task changes. Never use the delta itself as
the source of either expected digest. On mismatch fetch a fresh snapshot. Hashes identify content and confer no authority. Exit code 3 means
the UTF-8 byte budget would be exceeded. Code 4 means invalid input. Discard
the error response in either case. No partial task is returned.

Both update formats require an offline `brief` response with an empty
`permitted_effects` list. An ordinary update must list each removal
once and keep removals separate from replacements. If `apply_delta`
raises `ValueError`, keep the previous snapshot and request a fresh
one for the reviewed revision.

### Check a task digest

On the trusted producer, use the same item, plan pin and any catalogue
options used for the full snapshot. Both clients support this command.

```bash
ordinantia brief "$item" --plan "$plan" --expect-sha256 "$sha" --digest-only
```

Check for success and `status` equal to `digest`. The receipt includes the
item ID, `plan_sha256` and snapshot `digest`. Keep it private and send it
through an independent trusted channel. A matching digest alone does not
verify the whole plan. Omit `--previous`, `--compact-dependencies`,
`--graph-dir` and `--external` for this check.

### Several cards from a private plan

Use `--also ITEM` for each additional task that the same reader needs.
This option checks the complete plan once. It returns only the selected
cards in request order. Give each ID once. The same command works with
`synapse work brief`.

```bash
ordinantia brief "$first" --also "$second" --also "$third" \
  --plan "$plan" --expect-sha256 "$sha" --max-bytes 32768
```

The response has `status` equal to `snapshots` and a `cards` array.
Each card has the same content as a separate request. Use
`--digest-only` for an array of independent checks with status
`digests`. Each receipt has status `digest`. Verify its item ID and
plan digest before using it. Request receipts independently of the
sender of a change.

The default 8,192 bytes cover the entire JSON response, including
the final newline. The upper bound for a selection is 8 MiB.
An oversized response returns exit code 3 without any cards.
An invalid selection returns code 4. Retain the full input on
either error. If authorised, request fewer items or raise the byte
limit. Keep the same reviewed plan digest.

Use individual requests for bundles, updates, skill catalogues and
graph output. Never use a private plan to distribute external input.

### Compact dependency updates

Use this option only with a receiver that supports `dependency_delta`.
Keep the previous full snapshot and the independently reviewed current
plan pin. Both clients accept the same arguments.

```bash
ordinantia brief "$item" --plan "$plan" --expect-sha256 "$sha" \
  --previous first.json --compact-dependencies > update.json
```

When only prerequisite records change, the client can send full changed
rows in `changed`, keyed by their stable IDs. The ordered list of IDs must
stay identical. The client keeps the ordinary delta for other edits or
when the compact update would save no bytes. The budget applies to the
complete response. A budget refusal writes no graph.

Use `apply_delta` as above for either response. The receiver checks the
base, reconstructs the full view and checks both current digests. Save
the reconstructed full snapshot for the next request. If either endpoint
lacks support, omit the option. Never interpret an unrecognised response
as an empty update.

For local skill references, pass `--catalogue index.json`, its independently
reviewed RFC 8785 SHA-256 via `--catalogue-digest` and an exact `--runtime`.
Map each skill name to a version, status, arrays of runtimes and classes, and
a lowercase sha256 field. Store each procedure beside the index under its
digest. Only matching reviewed entries with intact files produce references.
Use regular files in an operator-controlled directory. Each brief streams
each distinct matching procedure once, checks its complete digest and
keeps every matching name and version. A subsequent request verifies the
files again. Refresh the pin on withdrawal. The command neither runs nor
transmits bodies.

For local retrieval add `--graph-dir` with a new directory in a private
parent. The directory contains REMANENTIA-compatible `entities.jsonl` and
`relations.jsonl` plus `manifest.json` binding both files to the brief
digest. Only the selected task and resolved prerequisites appear. Graph
edges point from consumers to prerequisites. Treat retrieval matches as
suggestions. Check exact IDs and revisions against the authorised source
before reuse. Delete obsolete projections when the scope changes.

## External material

Route material from outside the trusted work store to a separate offline
intake. Choose this route in the trusted caller, before looking at claims
of authority in the document.

```sh
ordinantia intake --file material.txt
synapse work intake --file material.txt
```

Both return a receipt with status `held`, the SHA-256 of the original bytes,
a screening signal and no permitted effects. Exit zero means a receipt was
produced. Nothing is approved. The original stays in caller custody. Keep
receipts private. This command stores no copy, returns no document text and
does not select tools, skills or graph entries. For a work export,
`brief ITEM --bundle input.json --external` takes the same receipt-only
route before resolving any task or catalogue.

An operator may pass both `--instruction-file` and `--instruction-sha256`
to `intake` to reference a separate internal procedure. Obtain its path
and approved digest from trusted configuration outside the document.
The receipt contains only the matched digest. A match cannot establish
authorship, grant permission or execute instructions. Both files must be
regular local files of at most 8 MiB in operator-controlled directories.

The offline screen flags selected English and Slovak instruction changes
and hidden control characters. It checks UTF-8 text without rewriting it.
Binary or unreadable encodings may go without assessment. A missed signal has the
same hold as a positive one. Work JSON readers also screen decoded keys
and values. Ordinary work commands require independently admitted records.
Never feed external bytes directly to those commands or treat a receipt
as a work item. Review source, scope and evidence separately before creating
a new authorised record. Recheck the original digest before reuse.

### Holding Synapse events

Pipe a finite, authorised JSON Lines export straight into the receiver.
The receiver takes no instruction, destination or routing options.

```bash
set -o pipefail
synapse ingest events.db --limit 100 | synapse work intake-events
```

The standalone receiver is `ordinantia intake-events`. It reads standard
input to EOF. Send 1 to 1,024 complete UTF-8 event lines per batch, up to
8 MiB in total. Sequence numbers must increase. Filtered streams may have
gaps. Each event must have exactly the Synapse fields `seq`, `ts`, `kind`
and `payload`. A malformed event rejects the whole batch with code 4.
The receipt binds the exact batch and each line including its terminator
by SHA-256, in order. Only hashes and screening labels leave the receiver
alongside fixed metadata. Every event stays held regardless of sender,
role, kind or detector verdict.

Check both process statuses. Discard the receipt on any upstream failure.
A receipt proves neither producer identity nor completeness. Keep source
custody and cursor management separate. Do not advance a cursor based
on this receipt. Avoid logging or displaying the raw producer stream.

### Connecting a reviewed work record

Use `receive --file FILE` for a document or `receive --events` for a finite
Synapse export on standard input. Both `ordinantia` and `synapse work`
return the original held receipt by default. The source cannot nominate
a reviewer, route, audience or work item.

A trusted launcher can add `--review RECORD --review-sha256 PIN --audience ID`.
Configure all three outside the source and outside model control. The pin
is the independently approved SHA-256 of the exact UTF-8 review file.
The operator must verify the reviewer, current approval, audience identity
and clock before invoking the command. A self-supplied pin proves no authority.

Use exactly these fields in the review object.

| Field | Value |
| --- | --- |
| version | `reviewed-brief.v1` |
| `source_kind` | `intake` for files or `intake-events` for exports |
| `source_sha256` | Exact original byte digest from custody |
| audience | The approved receiver ID |
| `valid_from_utc`, `expires_utc` | Inclusive start and exclusive end in YYYY-MM-DDTHH:MM:SSZ |
| `item_id` | The reviewed task in the separate bundle |
| bundle | An independently prepared work bundle containing the complete task |

Only a matching, current review returns a `reviewed_brief` with a snapshot
from that bundle. The external source stays held even on success. The
response must fit 8,192 bytes. Invalid reviews return code 4 without a
partial task. Recheck expiry and withdrawal before reuse. No receipt
authorises execution. Use a new review for a changed source or audience.

### Host verification for signed reviews

Use the Python entry point `ordinantia.admission.admit` in an isolated
trusted host. The offline CLI can check matching files but cannot establish
who is connected. No CLI flag or document field supplies host identity to
the verifier.

The host provides a function returning its current `HostDecision` or
`None` for withdrawal. Obtain the exact bound name, pinned key ID and
operator posture from authenticated transport. Resolve the seat and
reviewer stems, current review hash, independently trusted UTC anchor,
expiry and canonical root and revocation digests from operator state.
Keep a stable decision for a delivery. Any change during processing
requires a new evaluation. The host must reject stale policy and time
evidence and keep the decision lifetime within the review window.

Pass the original input, the separate review file and `ReviewEvidence`
containing public trust material, both delegation chains, the current
root-signed global revocations and a reviewer envelope. The signed bytes
are `binding_payload(decision)` under `REVIEW_TYPE`. The verifier checks
both chains at the anchored time and refuses a decision that crosses a
certificate expiry or scheduled withdrawal. A changed or missing decision
withholds the result. Treat any verification error as refusal and never
fall back to the unsigned CLI.

The returned brief remains read-only. Recheck before subsequent use.
On a shared operating system account, seat keys establish host and account
custody only. Different logical roles alone cannot prove independent people
or process isolation. The library does not install an identity service.

## Checking release statements

Use `ordinantia.conformance.ReleaseVerifier` as the trusted callback for
the release renderer. Supply the pinned public root, delegation chain,
signed global withdrawal list and a function returning the current
`ReleaseDecision` or `None`. Resolve the exact delegation scope, signing
stem, repository, revision, root and withdrawal digests, trusted time
anchor and expiry from independent host policy. Pin the SHA-256 digest
of the statement regenerated from authenticated evidence.

The callback checks both signatures for the delegated `rigor_gate` role,
the in-toto conformance predicate and the host decision before returning
the media type and statement bytes. The renderer must still compare
every staged file with its regenerated bytes. Refuse release on any
error or change of authority. The callback never publishes artefacts.

### Paired distribution checks

Use `ordinantia.paired_release.verify_pair` for a public provider and a
private consumer. Supply two immutable snapshots as `Candidate` objects.
Each contains its public trust evidence, detached envelope, exact
pyproject.toml and wheel bytes, and the five regenerated subject files.
Supply the consumer's pylock.toml bytes in its lock field and independently
pin their SHA-256 digest. The provider entry must unconditionally select
one wheel matching the provider version and exact artefact digest.
This profile requires the Fleet v3 compatibility record inside the wheel.
Its product requirement, test window and versioned capability declarations
must agree with the selected Core release.
For a release host, call `verify_rendered_pair(provider, consumer,
current=current, render=render)`. The host supplies a trusted renderer
that takes a `ReleaseDecision`, selects the corresponding independent
checkout by repository and revision, and returns fresh bytes from
`rigor_foundry.addendum_g.generate`. Use the host's reviewed inputs.
Never derive expected files from the candidate. The adapter compares all
five files and the signed `conformance.intoto.json` byte for byte for
each project before returning a single decision. Any rendering error or
disagreement stops the check. Use the exact verified bytes downstream.

The lower-level `verify_pair` requires prior independent verification
of both releases. Keep the private consumer and the combined result
inside the private release environment. Neither call authorises publication.

Pass a trusted function returning the current `PairDecision` or `None`.
Both pair checks require signed SHA-256 digests in `predicate.files` for
each `pyproject.toml` and the consumer's `pylock.toml`. Regenerate and
sign older statements before using them. Even a whitespace-only change
to these files requires new evidence for the affected revision.

Pin each statement, manifest and wheel from independently authenticated
build evidence. Select the required extra and test group. The check
requires canonical distribution names, three-part versions, one exact
runtime pin, the matching optional pin and a test dependency on the same
provider version. Both wheel metadata and source declarations must agree.
Each release may have a different version. Select the intended versions
through the host pins. Reject any error and repeat after a change.

The result identifies the checked inputs. It grants no authority to
publish. Installed compatibility tests and build provenance remain
separate release requirements.

## Following obligations after a handover

Run `ordinantia follow-up --bundle current.json` or
`synapse work follow-up --bundle current.json` on an authorised, complete
offline export. Both print the same JSON view of outstanding work. The
view remains readable when a programme was marked done too early. Run
`validate` separately before trusting completion or acting on any record.
An empty queue alone proves neither delivery nor approval.

Declare sub-IDs such as `CASE-1/ob-01` in the parent’s `obligations`.
Each responsible work item lists the sub-IDs it `fulfils`. Coverage needs
at least one such item per obligation and every one must be done. The
normal child checks still apply. Cyclic or foreign declarations fail.

For external commitments, add `--require-history` to either command.
Without history, a finished task can remove an obligation from the open
list. The flag rejects a missing timestamp, a missing history map or an
entry missing from that map with exit code 4. It leaves the output of
a complete tracked export unchanged. Keep the previous export and use
`--since-bundle` to detect a lost obligation or a rewritten event.

For delivery tracking supply `as_of_utc` and an `obligation_history` map
covering every declared sub-ID. Keep the authoritative history outside
the CLI. Use UTC times with second precision and a trailing Z. Each map
entry has an initial `owner`, a `due_utc`, the `initial_revision` and
`current_revision` of the complete subject including annexes, and an
ordered `events` array. Revisions and evidence references use lowercase
SHA-256 hex. Store no document bodies here.

Each observation carries a contiguous integer `seq` starting at 1, the
`actor`, the current `revision` before the observation and a `kind`.
Exact repeats are idempotent. Conflicting repeats and gaps fail.

| Kind | Extra fields | Meaning |
| --- | --- | --- |
| approve | evidence | Record evidence from a separate approver for this revision |
| attempt | operation | Remember an observed attempt until its result is established |
| offer, accept | successor on offer | Retain custody until the named successor accepts |
| revise | replacement | Invalidate old approval and verification while preserving uncertain delivery |
| observe | operation, outcome, evidence | An independent observer reports delivered or absent for the original operation |
| verify | evidence | A separate verifier confirms delivery of the current revision |

An offer covers only the revision that the owner offered. After an
amendment the current owner keeps the duty and must make a new offer
before the successor can accept. If an older history contains an
acceptance across revisions, retain the original and refer it to the
owner for review. Never insert a missing offer during replay.

Each actor keeps one role within the history. A prior delivery of a
superseded revision remains open for corrective review. An overdue item
escalates without disappearing. The projection cannot send, retry, sign
or transfer a live lease. It checks structure and consistency only.
Verify identity, chronology, source completeness and evidence against
the authoritative store. Retain the history and refresh the observation
time on each export. Without history only work coverage is evaluated.

After the first handover, include `--since-bundle previous.json` to send
only changed open rows and IDs resolved since the prior export. Both
exports must pass validation and cover the same authorised scope with
complete histories. Earlier timestamps, deleted responsibilities,
changed deadlines, removed fulfilment links and rewritten observations
require fresh review. For an authorised deadline change, preserve the
prior evidence and establish a fresh reviewed baseline. A single export
cannot establish continuity.
Use `ordinantia.obligations.apply_queue_delta` with the previous full
projection, the delta and an independently obtained `expected_digest`
of the current full projection. If verification fails, refresh the
authorised snapshot. Comparing both exports requires local processing.

A small queue can cost more bytes to describe as a change than to resend.
Use the following command when the consumer supports both formats.

```sh
ordinantia follow-up --bundle current.json --since-bundle previous.json --smallest
```

The same option is available under `synapse work follow-up`. After all
comparison checks succeed, the shorter canonical UTF-8 response wins.
A tie or an initial read returns a complete `projection`. Otherwise the
status identifies either a `projection` or a `delta`. An invalid comparison
still fails. Without this option a comparison always returns a delta.

For either form, call `ordinantia.obligations.apply_queue_update` with
the previous full queue, the received object and an independent trusted
`expected_digest` of the current full queue. Replace the prior view only
after successful verification. The receiver checks the exact ordered
changes as well as the resulting digest. Contradictory resolutions,
redundant edits and altered metadata fail verification. The returned
queue is independent of both inputs. Always recheck access before delivery.

## Boundary

Ordinantia owns the work-graph schemas, offline validation rules, compliance
generators, and hybrid cryptographic verification primitives.

- work-item, event, receipt, checkpoint, request, change-set, SARIF, proposal,
  heartbeat, conformance predicate, permit, and registry-repository contracts
  (`ordinantia.*.v1`);
- post-quantum hybrid DSSE key-bundle, root-trust, delegation, and revocation
  schemas (`gotm_key_bundle.v1`, `root_trust.v1`, `delegation_certificate.v1`,
  `revocations.v1`, `hybrid_dsse.v1`);
- strict separation of engine and data: live ecosystem work graphs and internal
  plans remain outside this repository in private runtime stores.

**Runtime coupling boundary:** `ordinantia` is a standalone Python package with
zero mandatory runtime dependencies on `synapse-channel`.

## Documentation and support

Start with these guides.

- [Architecture](ARCHITECTURE.md);
- [Support](SUPPORT.md);
- [Security reporting](SECURITY.md);
- [Maintainers](MAINTAINERS.md);
- [Citation metadata](CITATION.cff).

## Licence

Source is licensed under [AGPL-3.0-or-later](LICENSE). Hybrid and bespoke
licensing are reserved by the rights holder; commercial licences are available
through the contact in [NOTICE](NOTICE.md).

<!-- standards:start -->
## Standards

Generated standards summary pending initial conformance scan.
<!-- standards:end -->

<!-- logo-block:start -->
<p align="center">
  <img src="docs/assets/anulum_logo_company.jpg" alt="ANULUM" width="220">
  <img src="docs/assets/fortis_studio_logo.jpg" alt="Fortis Studio" width="220">
</p>
<!-- logo-block:end -->

## Text and data mining reservation

The rightsholder, Miroslav Šotek (ANULUM), expressly reserves the use of the
works in this repository for text and data mining, including the collection of
this content for, and its use in, training, fine-tuning or evaluating machine
learning and artificial intelligence models, in accordance with Article 4(3) of
Directive (EU) 2019/790 and the national provisions transposing it.

No permission for such use has been granted beyond what the licence in
`LICENSE` grants. This reservation does not change that licence: uses the
licence permits remain permitted on its terms, including its attribution and
share-alike conditions.

Reservation made on 2026-12-07. Requests for permission: contact the
rightsholder through the contact listed in this repository.
