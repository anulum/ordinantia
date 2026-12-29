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
- workflow definitions and repository policy files;
- native documentation.

## Coupling boundary

Ordinantia keeps zero runtime import coupling into `synapse-channel`. It exposes
`add_synapse_parsers` through Python `entry_points` (`synapse.cli`), leaving
transport and hub runtimes decoupled.

## Compatibility policy

Python support follows [SPEC 0](https://scientific-python.org/specs/spec-0000/)
with `requires-python = ">=3.12"` and CI verification up to Python 3.15.

## Release host

This profile requires a Synapse Fleet consumer wheel containing
`synapse_fleet/core_compatibility.json` with schema
`synapse-fleet.core-compatibility.v3`. The Fleet version, Core requirement,
test window and every capability declaration must agree with the selected
builds. Other consumer profiles need their own verifier.

The host selects two revisions and their exact build inputs. It supplies
the current decision and a renderer to
`ordinantia.paired_release.verify_rendered_pair`. Only the host imports
RIGOR-FOUNDRY. The offline package receives a function that maps one
release decision to six freshly generated files.

| Stage | Independent input | Reason to withhold the pair |
| --- | --- | --- |
| Identify each build | Approved revision, manifest and wheel digests | A file belongs to another build |
| Verify the statement | Trust root, delegation, revocations and validity window | The signer, scope or signed subject differs |
| Reproduce the files | Reviewed profile and scan at the selected revision | Any file differs from the authenticated bytes |
| Compare the packages | Consumer lock, dependency declarations and packaged support record | Any record selects a different provider |
| Bind the build inputs | Signed source digests and independent host pins | Either manifest or the consumer lock differs from its committed bytes |
| Return the decision | Current host policy and staged files | Approval changed, expired or a file changed during the check |

A successful check covers only the bytes provided. The host keeps the
private consumer and the combined decision in its release environment.
Before taking any action it rechecks current authority and uses the exact
verified artefacts. The decision grants no right to publish or deploy.

See [the host example](validation-tooling.md#check-a-release-pair).

## Recover a task board after a disconnect

Use an independently pinned restart bundle. Run `ServiceVolume.replay_events`
until the receiver has acknowledged every event. Each commit survives a later
disconnect. A board refresh in the returned plan is a hint that can go stale.

Call `ServiceVolume.replay_board` with the same bundle, the verified peer and
connection nonce, the namespace and the complete definition snapshot. The
service checks the durable event position again. A newer event requires
another catch-up. An existing receipt for this namespace at the current head
skips the send. Receipts for other namespaces cannot suppress it.

The trusted host supplies an expiring `BoardAdmission` through `current` and
keeps its identity stable until withdrawal. The synchronous `exchange`
callback must bound I/O and return independently verified connection metadata
and the acknowledgement body. No database writer lock spans that callback.
If a response is lost, retry with a fresh attempt. The receiver must tolerate
duplicate snapshots. A successful receipt advances only the board position.
This offline interface neither starts a listener nor grants a work lease.

## Page through ranked tasks offline

The board shows up to 25 candidates. For a longer list use
`ordinantia.listing.rebuild_index` in a context manager. Supply an
independently pinned restart bundle, validated definitions for the complete
ranking graph and a trusted callback bound to one reader and connection.
The callback must return the same unexpired `ReadGrant` instance until
withdrawal. The reader cannot select its own grant or source pins.

The service volume must contain a dedicated, operator-controlled
`index.sqlite`. Start with an empty file. Rebuilding replaces only a
recognised listing schema. It checks the journal head and all supplied
definition digests, including dependencies outside the visible set.
Only visible rows enter the index. A hidden consumer can raise a visible
prerequisite's priority. The host must authorise that derived score.

Call `reader.list_items(namespace, state=state, cursor=cursor, limit=100)`.
Start with a null cursor and stop when the returned cursor is null. Each
page is ordered by inherited band, descending score and ascending ID.
The two keys per row support filtered and unfiltered reads without offsets.
Each cursor belongs to one generation and filter. It conveys no authority.

The companion database is a disposable projection, never a second journal.
Use one active generation per volume. Rebuild on startup, after revocation
or after any external write to either database, including a new receipt.
A failed grant lookup retires the reader. No persistent cursor survives a
rebuild. This interface provides no live RPC, execution lease or migration.

### Serve several registered readers

The optional `work.list_items` route runs on the authenticated service
stream. It is disabled unless the host supplies a `readers` callback
to the service. Keep it disabled until the host can verify the connection,
resolve current policy and supply an independently pinned journal.

Use `listing.rebuild_pool` instead of the single-reader rebuild on that
volume. It verifies one committed snapshot and scores the complete graph
once. Keep the pool and service on the same event loop. Each live seat
enters `pool.attach(binding, current=resolve_grant)` with the exact
`SeatBinding` object returned by the host for that connection. Its grant
must match the head and all definition pins. Opening or retiring a seat
changes only its own rows. Closing a connection requires withdrawing its
binding and leaving its attachment context. One service can interleave
requests from several seats. It handles one forwarded frame at a time.

For example, the body of a Core call with prefix `work` and method
`list_items` can request up to 20 ready tasks in the ABC namespace.

```json
{"key":"read-1","subject":"ABC","params":{"state":"ready","limit":20}}
```

The authenticated host sets the caller. The subject must equal the service
namespace. The optional parameters are `state`, `cursor` and `limit`.
A fresh response contains the namespace, event sequence and digest, a
list of items and the next cursor. Continue under the same seat and filter.
An invalid or denied response contains no page. A read appends no event
and creates no idempotency receipt. Its key cannot replay old permissions.

The service checks seat registration and host permission on both sides of
the lookup. It also rechecks the pool and grant before returning. The
journal transaction ends before sending. After any journal write, withdraw
the pool, discard old cursors and rebuild with a fresh snapshot. Keep the
companion database exclusively under the host's control. A pool rebuild
replaces the previous generation. The read route never grants a claim.

### Renewing registered readers

Pass a single `ReaderHost(volume)` as the service's `readers` callback.
On a trusted checkpoint notification, call its `refresh` method outside
request handling on the same service loop. Supply independent restart
bytes and digest, the current event watermark, all pinned definitions,
the exact active bindings and a host grant resolver. The host withdraws
the previous generation first. If a grant changes during attachment, a
pin fails or a seat is missing, no replacement is exposed. Correct the
inputs and retry. Close the host on shutdown or loss of trust. Refresh
is synchronous. Never accept refresh inputs from a service caller.

A grant covering only part of the graph now requires the host decision
`allow_derived_priority=True`. This permits disclosure of the ranked
order, inherited band and score, including effects of hidden consumers.
Without that permission, decline the partial view. Dropping hidden edges
would change the actual prioritisation. The request has no such switch.

### Following a trusted checkpoint stream

Create one `ReaderFeed(volume)` per service volume and pass the feed
as the service's `readers` resolver. Run `feed.follow(updates,
current=resolve_grant)` in a separate task on the service event loop.
Only the host supplies this ordered asynchronous stream. The producer
transfers ownership of each `ReaderUpdate`, including the definitions,
exact bindings and externally retained digest. Resolve current grants
from trusted host state. Never derive the trusted digest from incoming
bytes or treat a client message as a checkpoint.

Emit `None` on a known gap or trust loss. Cancel and await the task
when disconnecting a stalled producer. A gap withdraws the view until
the next valid update. A failed update, end of stream or cancellation
withdraws the view and ends the subscription. Supervise the task and
restart only with verified inputs. Only one subscription can run per feed.

Writer restart accepts a valid pinned prefix followed by consistent
local progress. A reader requires the exact cumulative event root and
receipt set, including advances without new events. The journal connection
records its SQLite data version inside that same startup transaction.
A later external commit invalidates the view even during index creation.
These checks still require independent host approval of definitions,
permissions and the event watermark. The offline bundle grants no live
authority.

Use the feed for an asynchronous service. It withdraws the current pool
before starting a replacement. It captures the exact grant objects on
the service loop, builds the projection in the default thread executor
and checks grant identity, expiry and both database versions on the loop
before publication. The resolver returns no pool during refresh. Keep
the live grant resolver current independently of stream delivery. Revoke
a grant immediately on trust loss, even while a notification is queued.

The feed requires SQLite with threading support. Only the feed opts into
connection transfer between threads. A worker exclusively owns both
connections during preparation. The service loop owns them after handoff.
Withdrawal disables retained pool references before the cleanup worker
takes ownership. Cancellation waits for outstanding operations to finish
and cleanup to run. Keep the executor available until shutdown completes.
Direct ReaderHost refresh stays synchronous. Reader checkpoints use a
deferred WAL read transaction to avoid reserving the service writer
during verification. The service journal still serialises mutations.

The host stages all initial seat ranges in a single transaction on the
private index. Other connections cannot see a partial generation. A failed
grant or duplicate binding rolls back the entire batch. After withdrawal
the host clears all rows together only if the companion database still
belongs to this generation. An external write invalidates the view and
prevents this cleanup from deleting another generation. Keep the index
private even after a failure. Independently attached readers still remove
only their own range on detach.

Use `pool.attach_group(bindings, current=resolve_grant)` to scope several
readers together. A failed attachment leaves no registration behind.
Leaving the group revokes only its members. Other attachments to the same
open pool retain their rows and cursors. The last departure can clear the
whole unchanged index. Closing the pool ends every remaining attachment
before closing SQLite. A delayed context exit cannot affect a new pool.

### Recover readers from signed work repositories

Use `ReaderFeed.follow_signed(updates, publication=active_update,
current=resolve_grant)` when the host owns the publication roster.
Supply a `SignedReaderUpdate` with the independently retained restart
bytes and digest, journal watermark, exact bindings, approved
`work_graph.Snapshot`, signature envelope and delegated service public
key. Keep all nested inputs immutable during use. Take the repository
paths, key and accepted revisions from host policy. Never accept them
from the reader or allow a failed signature to select the unsigned path.

Keep the host Git configuration stable under the publication lock. The
reader checks each bare repository, local settings, enabled worktree
configuration and push refusal hook on every pass. Each pass reads the
shared Git configuration once across all namespaces. The second pass
after graph verification reloads the shared configuration and includes.
No configuration result survives into the next publication.

The feed withdraws all readers before loading Git objects on a worker.
Every binding must belong to the signed hub. The worker verifies the
signature, heads, graph closure and definitions, then derives the pins.
Each grant must agree on all pins, including hidden dependencies. The
journal and receipt checks still apply independently.

The host must return the exact approved update from `active_update()`.
Clear that decision on the service loop **before** moving a head,
withdrawing a key or changing publication policy. Keep it cleared until
the new publication is approved. Never reuse a revoked object. No file
watcher or delegation authority is implied. Every page checks this
decision together with its live grant, even during a stream gap.

For a lost index, stop all users of the volume. Preserve any old index
and its SQLite sidecars together outside the service directory. Provision
a private empty `index.sqlite` on the same approved volume. Restart with
the external checkpoint and replay the approved publication. Resume
reading only after the feed publishes the new pool. This rehearsal does
not regenerate lost journal events or authorise production startup.

### Rebuild an offline index from the command line

Stop the service and all readers. Keep the volume and publication
directories under exclusive operator control until the command exits.
Use a private directory and an independently approved manifest digest.
Do not accept paths, keys, digests or visibility decisions from clients.

```sh
ordinantia rebuild-index --allowed-root "$DATA_ROOT" \
  --manifest "$RECOVERY_MANIFEST" --expect-sha256 "$APPROVED_MANIFEST_SHA256" \
  --checkpoint "$RESTART_BUNDLE" --json
```

The same arguments work with `synapse work rebuild-index`. Both commands
operate locally. The manifest is one RFC 8785 canonical JSON object
encoded in UTF-8 without a trailing newline. Pin its exact bytes out of
band. All fields below are required and unknown fields are refused.

| Field | Operator input |
| --- | --- |
| `schema` | `ordinantia.index-recovery.offline.v1` |
| `directory` | Physical absolute service directory under the approved data root |
| `checkpoint_sha256` | Lowercase SHA-256 of the externally retained restart bundle |
| `uwgseq`, `event_sha256` | Integer sequence and full event digest at that exact head |
| `hub`, `graph_sha256` | Approved hub and complete graph digest in the signed statement |
| `namespaces` | Object keyed by owner group, each value containing only `repository` (physical absolute bare Git path) and `commit` (approved head) |
| `service_key`, `envelope` | Delegated public service key bundle and signed work graph envelope as JSON objects |
| `namespace`, `visible` | One approved group and a nonempty array of distinct item IDs from that group |
| `allow_derived_priority` | Boolean. A partial view requires explicit approval of priority information derived from hidden tasks |

The operator must verify key delegation and revocation before approving
the manifest. Supply all dependency repositories, including hidden ones.
The command rechecks publication heads before committing the index and
holds the journal writer reservation during projection. Existing indexes
must have no group or other permissions and contain only the recognised
schema or be empty. A missing index can be created with mode 0600 if no
orphan sidecars remain. Failure can leave an empty newly created file.
Preserve unrecognised files for diagnosis.

Exit 0 reports the visible item count, sequence and manifest digest.
Exit 2 refuses recovery. Verify the manifest, service stop, volume,
checkpoint, permissions and publication heads before retrying. The index
is disposable. It cannot substitute for a journal, grant, live reader
subscription or approval to migrate. Startup still verifies fresh inputs.

### Supervise signed readers on one Core connection

Pass a fresh `ReaderSession(volume, updates, publication=active_update,
current=resolve_grant, rejected=record_failure)` directly as the service
constructor's `readers` argument. A wrapper callback only resolves a
pool and does not attach the session lifecycle. Supply an asynchronous
generator of complete signed updates or gaps. Keep publication and
grant decisions independent of the stream as described above.

The service starts supervision after authenticated prefix registration.
An update for another hub, even if correctly signed, cannot activate.
Before every replacement the session withdraws the previous pool.
For a rejected update, `record_failure` receives only the exception
class name. The session waits for the next host notification. It never
rereads the failed update automatically. Send a newly verified decision
after correcting the inputs. Sending a gap withdraws the view immediately
when consumed. Revoke host authority first to cover queued notifications.

Stream exhaustion leaves reads unavailable. Unexpected producer,
cleanup or failure-handler errors terminate the supervised service.
Handle task group exceptions at the connection boundary. On transport
loss or shutdown the session stops serving, drains its worker and closes
the update generator. Keep the executor available through cleanup.
Use a new writer, new session, fresh authenticated bindings and fresh
decisions on reconnect. No connection lifecycle is inferred for direct
dispatch or a manually supplied reader callback.

### Reconnect an authenticated Core operator

Use `ordinantia.service_host.supervise_core` only from the trusted host.
Supply the fixed hub, namespace, asynchronous connection factory and a
finite tuple of positive retry delays in milliseconds. Each delay permits
one more attempt. An empty tuple permits only the initial attempt.
Registration does not refill the budget. Choose a staggered schedule
across hosts. Exhaustion raises `ReconnectExhausted`. Cancel and await the
supervisor before stopping its executor or releasing the service volume.

Each factory call must authenticate Core again, check the operator role,
verify the journal and current policy, and build a fresh service and writer.
Return an `OperatorConnection` containing the verified hub ID, the actual
Core session nonce, the service and the socket's receive, signed-send and
close callbacks. Give the service a new `ReaderSession` or leave reads
disabled. Supply fresh bindings and approvals. Do not pass an unmanaged
reader callback. Only expose the connection's readiness event for that
attempt. Bound handshakes, socket reads, frame sizes and cleanup in the
transport adapter. The factory owns incomplete handshakes and must close
them before raising.

Translate only known transient network failures in the factory or wire
callbacks to `TransportLost`. Leave trust, protocol and cleanup failures
intact. A generic connection exception does not request a retry. Cleanup
must release all attempt resources before the next handshake. Reusing a
nonce in one supervision run, changing the target namespace or hub, or
failing identity validation stops the run. The host remains responsible
for nonce freshness across process restarts.

The supervisor never buffers or resends RPC bodies. A response may be
lost after the journal commits. Clients retry the same request with the
original idempotency key and unchanged parameters through a currently
authorised connection. A new client connection must register its own
seat binding before receiving any new authority.

### Enroll the work operator from Core trust records

Use one `ordinantia.operator_provider.OperatorProvider` per supervised
host. Supply independently authenticated public Core bundles, the
service router's grants and a finite credential deadline from the
issuer. Bind the namespace separately because a Core prefix grant
does not identify a work namespace.

```python
from ordinantia.operator_provider import CoreEnrollment, OperatorProvider

provider = OperatorProvider()
enrollment = CoreEnrollment(
    hub=hub_id,
    namespace=namespace,
    sender=service_name,
    key_id=key_id,
    certificate_sha256=tls_pin,
    expires_at=issuer_deadline,
    identities=identity_bundle.keys,
    services=service_bundle.keys,
    grants=service_grants,
)
endpoint = provider.install(
    enrollment,
    dial=dial,
    closed=ConnectionClosed,
    registration=registration,
    sign=sign,
)
```

Pass the endpoint to `WorkHost`. Both bundles must authorise the exact
sender with the same public key and key ID. Supply an immutable set of
`(prefix, sender, key_id)` tuples including the exact `work` grant.
The earliest of both key expiry times and the issuer deadline applies.
Use stable Core key records. Replacing even an equivalent record in
either mapping retires the lease at its next check.

Call `provider.withdraw()` on the host loop when trust changes, when
a reload starts or when the issuer becomes unavailable. Await the old
host's shutdown before starting another. A failed `install` also retires
the previous lease. Replacing an entire bundle elsewhere cannot notify
an idle host by itself. The host must forward those events and reject
stale snapshots. Keep signing keys with the issuer and authorise only
the two signing callbacks. This adapter neither loads private keys
nor authenticates the origin of the supplied public records.

### Authenticate a signed operator enrollment

For an externally issued enrollment use `install_signed` from
`ordinantia.operator_issuer` in place of the lower-level
`provider.install`. Do not fall back to an unsigned installation on
failure. The host must already trust both Core bundles, the exact work
grant and the retained decision. A service signature alone cannot grant
access or promote a rehearsal into production.

1. The approval authority computes `operator_statement` from the approved
   enrollment, positive generation, issuer key stem, anchored time, root
   and revocation list. Preserve its SHA-256 with those decision fields
   independently of the candidate and the work volume. Never restore
   the expected generation from a submitted envelope.
2. The delegated `uwg_service` issuer signs those canonical bytes with
   hybrid DSSE using the module's `DOMAIN`. The service delegation must
   cover the Core sender. Use a separate Ed25519 key for transport.
3. Provide the root, revocations, delegation chain and signed envelope
   in `OperatorEvidence`. Keep the host decision available as a stable
   immutable object, including across reconnects. Reconstruct it after
   restart only from the independent authority.

```python
endpoint = install_signed(
    provider, enrollment, evidence,
    current=active_decision,
    dial=dial, closed=ConnectionClosed,
    registration=registration, sign=sign,
)
```

The verifier checks the signature, identity, trust lifetime and scheduled
withdrawals at installation. Every subsequent grant check, including the
final transaction check, compares the retained decision by identity.
Keep `active_decision()` local, synchronous and free of I/O. Return
`None` on loss of authority. Forward withdrawal to the provider on
the event loop to stop idle sessions too. Changes to the approval,
revocations or trust root require a new decision. Rolling back the host's
independent decision store together with the service remains outside
this protection.

### Recover operator approval after restart

Use a separate slot for each operator and work scope. The independent
authority stores the canonical bytes returned by
`operator_checkpoint(slot, generation, decision)`. An explicit withdrawal
uses `None` and consumes its own generation. Commit the record durably
before publishing its SHA-256 through the trusted host channel. Retain
the latest digest independently of the record and work database. If
the write outcome is uncertain, stop serving until the authority resolves it.

On restart fetch the latest digest from the authority and load the
corresponding bytes. Never compute the expected digest from the input.
Use one provider and one follower per slot on the operator event loop.

```python
from ordinantia.operator_recovery import OperatorAuthority

authority = OperatorAuthority(provider, slot, checkpoint, pin=trusted_digest)
```

Pass `current=authority.current` to `install_signed`. Deliver each new
committed decision with `authority.advance(raw, pin=next_digest)`.
Every update retires existing connections before validation. A new
approval requires fresh signed enrollment. A gap, replay or invalid
update closes the follower. On feed loss call `authority.close()`
immediately, including while idle. Close the old follower before
replacing it. Recover with a fresh provider and the latest independent
digest. If the digest is unavailable, keep the service stopped.

### Bind a Core WebSocket over TLS

Pass an `ordinantia.core_transport.CoreConnector` to `supervise_core`.
Configure the expected hub, service sender, signing key ID and lowercase
SHA-256 digest of the leaf certificate in DER form out of band. Review
the pin again before certificate rotation.

The host's `dial` opens a fresh dedicated WSS socket with certificate
chain and hostname checks, bounded frames, connect and close timeouts
and keep-alive pings. Use the approved endpoint directly. Keep credentials out
of URLs, proxies, redirects and handshake headers. Pass
`websockets.exceptions.ConnectionClosed` as `closed`. The connector
checks the TLS peer before calling `registration`. The ten-second opening
budget includes the heartbeat and welcome.

Pass the mandatory keyword `operator_public_key` to `CoreEndpoint` or
`CoreConnector`. Use the 32 raw Ed25519 public bytes from an independently
trusted host binding. Never take the pin from the registration callback.
A rotation needs a new endpoint and grant. This changes the pre-release
host constructor and leaves CLI and wire formats unchanged.

Use Core's `identity_keys.sign_registration` for each fresh heartbeat
from the service to `System`, including the online payload, public
identity key, fresh registration nonce and increasing registration
sequence. Use a fresh 16 to 128 character base64url nonce without
padding. The dedicated heartbeat permits only those fields, its signature
and an optional string `token` when Core requires host authentication.
Supply credentials only after TLS verification.
Expect a protocol 7 welcome from `SynapseHub` to `self` for the configured
hub with mandatory frame signatures and a 24-character base64url nonce.
Then `build` constructs a fresh authenticated `WorkService`. Use
`frame_signature.sign_session_frame` with the same key for
`sign(frame, hub, nonce, seq)`. The connector checks the envelope and
message binding. It verifies the legacy v1 registration and the
domain-separated v1 session signature against the same operator key
before transmission. Core independently enforces trust, freshness,
replay protection and permissions.

If Core is still starting, a TCP connection refusal or a timeout while
opening the socket consumes the next available retry. The ten-second
deadline is shared across dialing and authentication. A timeout after
the socket opens, including a timeout in the signing provider, stops
the run. Every attempt counts against the same finite retry schedule.

Received close codes 1012 and 1013 request a bounded retry. A connection
lost without either close frame also qualifies when the cause is EOF,
a reset or a broken pipe. Normal closure, policy refusal, failed pinning
and incompatible welcomes stop the run. This adapter grants no authority
to activate the service or migrate queues.

### Host the work service on an existing volume

Use the asynchronous `WorkHost.serve_uwg(retry_delays_ms=...)` in
`ordinantia.service_runtime` from a trusted operator process. Configure a
`CoreEndpoint` with the same transport and signing callbacks as above.
The host supplies the namespace, service volume, peak write rate, autonomy
period, critical reserve in bytes and pressure queue. Keep the admission
policy, seat bindings and signing providers outside incoming frames.

Run each host in a dedicated asyncio task. Bind the trusted credential
provider's withdrawal or expiry notification to `endpoint.lease.revoke`
on that event loop. From another thread schedule that call with
`loop.call_soon_threadsafe`. Withdrawal is permanent for this lease.
It cancels idle host tasks and retry sleeps. Await shutdown before
replacing the endpoint and its signing callbacks. A copy of the endpoint
shares the old lease unless given a fresh `OperatorLease()`.

For time-limited credentials pass `lease=OperatorLease(expires_at=expiry)`
with the issuer's timezone-aware deadline. The earlier of UTC expiry
and the initial monotonic lifetime controls admission. Reconnecting
never renews the grant. A timer interrupts idle supervised hosts.
Continue forwarding provider withdrawals and clock-change notifications.
Without a deadline the host must signal expiry itself.

The connector binds the service once, checks the grant around signing
and checks it before delivering received frames. Forwarded writes check
it again inside the transaction after the receipt and all other
permission checks. Withdrawal there rolls back the write. Previously
committed receipts and transmitted bytes cannot be recalled. Local
maintenance has its own authority. Direct connector users manage idle
cancellation themselves. The transport never polls a credential store.

Before each dial the host obtains the restart bytes and independently
retained digest from `restart()`. The journal must already contain events.
The service verifies the checkpoint, history and acknowledged positions.
A new attempt also compares the last disconnected session's cumulative
snapshot to the current one. Any difference stops the run. Retain new
checkpoints independently across process restarts. The in-memory comparison
cannot detect whole-machine rollback.

After the verified welcome, `build(monitor)` must return a fresh
`ExecutionService` for that exact monitor, hub and namespace. Use the
same volume for its optional `ReaderSession`. The synchronous
`observe(event)` callback receives a new readiness event before service
registration. Only inspect or await the event. Clear any cached access
decisions on disconnect. Cancel and await the host task on shutdown.

On local Linux storage the host holds a non-blocking advisory lock on the
service directory through all retries and cleanup. A competing host
raises `BlockingIOError`. The offline `rebuild-index` command uses the
same lock and returns a refusal while the service owns it. Stop the host
before maintenance. Keep the directory private and stable. This mechanism
requires cooperating processes and local filesystem lock support. It does
not fence raw SQLite clients, directory replacement or other machines.

This is a pre-K2 host API for controlled integration runs. It does not
provision an empty journal, obtain production credentials, start a daemon
or authorise migration.

### Request final review after an interface decision

A verified interface can unblock implementation while the producer
still needs final review. For the same retained submission the host can
issue a new ReviewPermit with `after_interface=(current_epoch, digest)`.
Use the item epoch immediately after verification and the approved
interface review record SHA-256. Keep these inputs in host policy.
Send an ordinary `claim_review` with a fresh request key. No worker
parameter can select or supersede an earlier decision.

The claim checks the current interface verification, definition and
candidate in the writer transaction. Once a blind review lease has been
granted, every review of that same item, definition and candidate must
remain blind, even after expiry and cleanup. An ordinary review can still
be followed by a blind one.

Independence from every builder and the normal resource,
seat and cleanup checks still apply. The service retains both decisions.
Only a fresh final review can support landing. If the candidate bytes
change, this path is unavailable. A new submission requires separate
authorisation. If the new review expires, use the normal cleanup and
submitted review path with the host's required review policy.

### Withdraw a seat or permission during a write

The trusted host supplies a current seat resolver and a repeatable,
side-effect-free `authorize(binding, request)` predicate. Maintain the
same binding object only while that exact session remains trusted.
Replace or withdraw it on disconnect or revocation. Keep the predicate
independent of the task's pre-transition state. A fresh write evaluates
it under the journal lock both before the transition and after inserting
the receipt. Reserve resources in the transition itself.

At the final check the service validates the binding and registration again
against the current clock. A new execution or review lease must still
belong to the same seat at the granted epoch and remain unexpired.
Publication also checks its original time window. Failure rolls back
the transition, history, event and receipt together. A retry after a
rollback needs current authority. A committed receipt requires current
admission on replay and never recreates or extends a lease.

The final check samples the host's current decision. Coordinate external
authority changes with the writer when they must be serialised through
the actual SQLite commit. Revoke future access separately from handling
already committed effects.

### Supply a repository profile to the generators

Use a UTF-8 JSON object with unique member names at every depth. Both
generator commands reject duplicate keys and non-finite numbers before
writing output. For `generate-profile-aggregate`, each manifest entry
in `profiles` must itself be an object.

When present, `production_k2_release_attested`, `deployable_and_sellable`
and `is_public` must be JSON booleans. Quoted strings and numbers are
refused even in a preview. A private profile cannot contribute to public
output. An invalid flag invalidates the input even if another profile
already prevented an aggregate attestation claim.

Treat the profile as reviewed input. A literal true is a statement by
its supplier. The generator cannot verify a ceremony or authorise a
release. For pre-K2 regeneration supply an explicit false for
`production_k2_release_attested`. The effective profile digest covers
the complete original parsed profile in JCS form. Preserve repository
name case and every optional member when computing it. Case folding
for repository lookup happens separately. A raw file digest and a
RIGOR standards lock identify different objects.

### Read the engineering practices of the registry

`src/ordinantia/data/standards.json` holds two lists. `standards` has the 59
standards that the scanner and `COMPLIANCE.md` read. `practices` has 30
engineering practices, such as mutation testing or signed commits, and they
form the pack `uwg-practices`. The scanner never treats a practice as a standard.

A practice names the checker rows that prove it. `PRACTICES.md` and the profile
aggregate print it only when every one of those rows has the status `y`.
Signed releases also need a true `production_k2_release_attested`. Linting,
automated tests and independent review have no checker row, so these two
generators never print them. RIGOR can prove them from a CI job.

Each practice also names its counterparts in the OpenSSF Best Practices
criteria and in NIST SP 800-218, or the reason why there is none.
`practice_sources` records the edition, the address, the SHA-256 and all
identifiers of both documents. The registry does not load if a practice names
an identifier that its source lacks. A counterpart shows which criterion a
practice belongs to. It does not claim that the criterion is met.

To add a practice, add its entry to the list and its sentences in five
languages to `src/ordinantia/practices.py`. A test fails if one of the two
is missing. RIGOR pins the SHA-256 of this file, so its pin moves with it.

### Decide which standards apply to a repository

The `repository_kinds` object in `standards.json` lists every accepted name
and its meaning. A repository that delivers a website, even if it also
provides build tools, has kind `website`. A repository that provides tools
to build or check other projects and only has a local handbook has kind
`tool`. Check what the repository delivers before choosing a kind.

For either project, keep `web-publishing` in the scope of the audit.
Pass the kind explicitly to the candidate scanner.

```python
from ordinantia.scanner import scan_repository_evidence

scan = scan_repository_evidence(
    scope_domains={"general", "web-publishing"},
    repository_kind="tool",
)
```

The website rule applies to the site. It does not apply to the tool.
Omit the kind when it is unknown. The rule then stays in
`pending_applicability_signoff` even if someone approves every standard.
An unlisted kind raises `ValueError`. The same distinction between scope
and fact applies when a condition refers to `repo.domain`. Supply that
fact with `repository_domain`. The scanner emits candidates only.

Validate a profile's list before converting it to a set. The function
`validate_scope_domains(registry, names)` returns a frozen set and
refuses repeated or unknown names. It reads the names from all standards
and practices. For example, `web-publisher` fails validation and the
error lists `web-publishing` among the valid names. An absent list gives
no scope evidence. Keep such a profile pending. A direct call to the
scanner without a scope requests the default audit of `general`.

A repository domain can describe a field with no rule of its own.
Use printable names with no surrounding spaces for both fields.

When RIGOR has already parsed the repository profile, pass that object
directly. Keep the list and both flags as supplied by its reader.

```python
from ordinantia.scanner import scan_repository_evidence

scan = scan_repository_evidence(repository_profile=profile)
```

The scan reads the repository name, audit scopes, kind, domain and the
two flags from the same profile. Omit all six direct arguments when
passing a profile. Even an explicit `False`, `None` or default scope
would give the scanner two sources for the same decision. A repository
name must be printable and have no surrounding spaces, just like its
domain. Evidence and approval settings still apply. A missing
`include_watch` holds WATCH rules for review. A missing
`deployable_and_sellable` holds WHEN rules. An explicit false excludes
the corresponding class. An omitted scope holds all standards. An
explicit empty list still selects the default general rules. Group
approval cannot supply missing facts.

To add a kind, declare its name and definition in the registry. Names
start with a lowercase ASCII letter and contain lowercase letters and
digits, with single hyphens between parts. A condition may test whether
`repo.kind` exists or compare it to a declared name with a positive
equality. The reader checks all branches. RIGOR pins the complete registry
digest, so check both readers before changing that pin, even if all five
packs have the same controls.

### Bind a regeneration receipt to a RIGOR inventory

Supply a verified `owner/repository` in `Snapshot.repository`. For the
RIGOR surface audit use the exact short repository name in the inventory
and the exact audited commit. The regeneration signs the full subject and the
digest of the original inventory bytes. A short name carries no evidence
of ownership. Verify the owner independently before signing.

The producer also accepts an existing inventory with the identical
qualified name for replay. RIGOR compares inventory names with its short
audit name. Regenerate and sign a new inventory for that audit. Never
rewrite an inventory underneath an existing receipt. Matching the subject
does not establish signer eligibility or independent input verification.

## Verify a witness delivery offline

A matching checkpoint cannot tell which attempt reached the witness.
For an independently retained reservation, use
`ordinantia.witness_range.verify_delivery` to check the registration,
its linked delivery and the intervening ledger entries.

1. Reconstruct the exact original draft from the trusted journal and
   compare its bytes with the durable reservation. Supply that draft,
   its original ID, attempt, tick, snapshot generation, policy digest
   and destination manifest digest in `Reservation`. Never fill missing
   reservation fields from an offered receipt.
2. Load the ledger floor and latest head from the independent authority.
   Check the head pin against canonical head bytes in the same fenced
   read. Supply both heads in `Snapshot`. Its synchronous `current`
   callback must check continued ownership of the read lease and the
   same active trust and policy snapshot. Never take the tip from
   the offered range.
3. Pass a RIGOR-FOUNDRY `VerificationTrustStore` containing only current
   witness keys. The host must exclude revoked identities and principals
   or keys used for dispatch, review or receipt signing. Keep the roster
   and authority separate from the evidence.
4. Pass exact canonical UTF-8 bytes as `registration`, `delivery` and
   `evidence`. Cap transport input before buffering. Envelopes are
   limited to 65,536 bytes each. The range verifier processes one entry
   at a time with a default budget of 65,536 entries. Set
   `Snapshot.max_entries` to the authorised local verification budget.
   Refuse over-budget ranges in full. Never skip a prefix to fit.

The range starts immediately after the earlier of the retained floor
and the position preceding registration. It must reach the independent
tip, including entries after delivery. The lower-level `verify_range`
requires two previously authenticated observations.

Both checks are read-only. Failure leaves the hold in place. Success
alone cannot advance the independent floor, write a resolution event,
clear a pending attempt, permit a retry or release a checkpoint.

## Reserve an offline witness handoff

Use `ordinantia.witness_outbox` on a dedicated, durable SQLite retry log.
Initialise a new log with `witness.RETRY_SCHEMA` and call `provision` once.
Do not run setup during recovery or adopt a previous simulator database.
Keep the retry log separate from the independent witness account.

1. Hold the exclusive writer fence. Keep one private `Writer` instance
   in memory. Construct it with `Writer(current, ledger_id=expected_id)`.
   Obtain the required 64-character lowercase hexadecimal ID from the
   independently authenticated witness snapshot before reserving work.
   An unpinned writer refuses reserve, acknowledge and claim before any
   database or external consumption. Invalid resolver fence counters
   return `stale_fence` before the host callback runs.
   A standalone `Registration.verify` call without the pin only checks
   the signed chain. It cannot establish membership in the intended ledger.
   Its synchronous `current(record)` must verify current
   ownership, snapshot generation, policy, destination membership and
   budget from trusted local state. For retries require independent
   evidence of the preceding outcome. An unknown outcome remains held.
2. Supply a trusted reconstructed draft to `reserve`. The returned
   reservation contains the original frame and a fresh random ID.
   Only after commit may the host register the exact binding with the
   witness. On a lost reply, consult the independent retained history.
   Never allocate a new ID for an unresolved slot.
3. Pass the authenticated registration head, full envelope and retained
   digest as `Registration` to `acknowledge` with the current witness
   roster. Use the exact previous head returned by the ledger. Only
   position one permits an omitted predecessor, derived from genesis.
   The sender recomputes the head from the predecessor and canonical
   entry at acknowledgement and claim, before consuming any right.
   Repeating an identical acknowledgement before claim is
   read-only. A competing writer cannot inherit the original commitment.
4. Supply `claim` with the same record, registration and roster. The
   host's `consume(record, digest)` must atomically consume the original
   independent dispatch right only once for the exact registered tuple,
   attempt, ID and receipt. It runs outside the SQLite transaction.
   Return true only on the first successful durable transition. Never
   grant a second right on replay or an ambiguous response.
5. A successful claim returns the ID and registration digest as canonical
   metadata outside the original frame. No transport runs here. The
   pending row remains held even if the process stops before network I/O.

After restart, `recover` compares the durable binding against the supplied
original draft. Its result permits reconciliation only. Never persist,
copy or reconstruct the writer capability. A missing guard, expired fence,
lost response or failure after external consumption requires independent
resolution. These operations do not infer delivery or clear a pending row.

## Keep the witness ledger independent

Use `ordinantia.witness_ledger` only under the independent witness account.
The sender and resolver must not have access to its database or signing
key. The offline API supplies storage and verification operations. It
does not create accounts, establish a trusted channel or enable dispatch.

Commission a dedicated empty durable SQLite database once with
`commission(db, ledger_id)`. Generate the ID from 32 random bytes
encoded as lowercase hex and pin it independently. Preserve the ledger
and its current head together, outside the sender's restore domain.
Never recommission on a read error. Use one connection per operation
owner with durable commits and no enclosing transaction.

Construct `WitnessLedger` with that connection, the commissioned ID,
the current witness-only RIGOR roster and two trusted callbacks.

- `authorize(record)` checks the authenticated caller, exact binding,
  current authority and policy under a host-held fence. It runs locally
  and synchronously. Receipt metadata is public and proves no caller
  identity. Only an authenticated dispatcher may submit a delivery.
- `sign(schema, statement)` receives canonical statement bytes after
  the entry has committed. Return a complete canonical registration or
  delivery envelope signed using the RIGOR v1 domain and digest framing.
  The key stays outside this module. The ledger verifies the result
  before retaining it. Never expose unsigned pending entries as receipts.

Additional attempts are disabled unless the independent host supplies
`retry_confirmed(previous_binding_bytes, next_record)`. Return true only
for conclusive evidence that the preceding attempt did not deliver and
that the next slot remains authorised. Missing replies and elapsed time
alone never establish this.

Call `register` for the exact reserved record. Use `consume` as the
independent single-use operation during the sender claim. Only after
that local claim commits may the authenticated sender present the
unchanged record and handoff metadata to `accept`. If the signer stops
after the ledger append, repeating the same operation completes the
original entry. Already retained receipts replay byte for byte. A
repeated consumption request always fails.

Use `with ledger.read(record, floor) as proof` with the independently
retained resolution floor. The witness serialises updates during this
scope. Check `proof.snapshot.check()` immediately before the local
decision commits, inside the scope. Never reuse the snapshot afterwards.
Bound the range to local resources. The returned proof neither advances
the floor nor clears the sender's hold. Whole-host rollback still
requires an independently protected recovery anchor.

### Recover a confirmed delivery offline

Before the first reservation, call `witness_resolution.install(log)` after
outbox provisioning. Commission the floor and restricted review databases
once with `commission_floor(floor, ledger_id)` and
`commission_review(review)`. Give each store separate custody. Pin
`Writer.ledger_id` to the commissioned ledger. Never initialise an empty
replacement to recover from a missing store.

The host must fence earlier writers and hold exclusive authority throughout
`Resolver.resolve(log, record)`. Its synchronous `current(record, fence)`
must check the lease, original generation, policy, destinations, builds and
trust configuration against an independent snapshot. Keep callbacks local.
The resolver verifies the signed range under the witness lock and persists
the delivery position separately before committing the local outcome.

| Last durable state | Recovery action |
| --- | --- |
| Claim without confirmed delivery | Preserve the pending row and investigate the witness |
| Confirmed delivery without a local result | Verify the range and advance the independent floor |
| Floor already at the same delivery | Match the original binding and receipts, then finish the local transaction |
| Local outcome and resolution committed | Return the recorded resolution after authorisation and evidence checks |
| Competing proof | Preserve both byte strings in restricted storage and hold for review |

A failed local commit can leave the floor ahead. Retry with the original
reservation under a current fence. Never dispatch again on this path.
An offered receipt is comparison input only. Keep raw evidence private.
These offline primitives do not enable a worker or protect against rollback
of all stores together.

### Verify the destination set before reserving work

The offline host can compare an interval against every affected receiver
using `ordinantia.witness_destinations.compare`. Obtain the complete
`Manifest` and its expected digest independently of the sender. A manifest
contains a positive snapshot generation and one `Route` per namespace and
destination. A destination consists of its hub and receiver. Each route
also names the positive generation of that receiver. All routes to the
same receiver must agree on that generation.

The local draft digest covers the JCS object with schema
`uwg.destinations.draft1`, `generation` and `routes`. Each row contains
namespace, hub, receiver and receiver generation, in order. Sort by the
first three fields in Unicode code point order. Keep untouched namespaces
in the digest. The comparison reads only receivers serving namespaces
present in the reconstructed interval, once per distinct destination.

1. Acquire a host fence covering the source, receiver incarnations,
   membership, trust and policy. Provide independently authenticated
   SQLite readers keyed by `(Destination, generation)`. Each receiver
   must expose the same global journal prefix for the comparison.
   A namespace projection alone cannot verify a cumulative root.
2. Enter `compare` with the trusted prior boundary, end sequence, policy
   pin, manifest, external digest, readers and a synchronous local
   `current` check for the fence. All journal reads for this comparison
   finish before the first sender transaction.
3. Within the scope, use the resulting draft, generation, policy and
   destination digest for the reservation. Require `agreement.matches(record)`
   alongside the writer, witness and resolver authority checks. Keep the
   fence until the decision commits. A revoked fence requires a fresh
   comparison. A retry must still match the original reservation.
4. On restart, reacquire the inputs from trusted storage and repeat the
   comparison. Never derive membership from delivery progress or from
   the reservation itself. Separate SQLite handles cannot authenticate
   operating system accounts. The host is responsible for that boundary.

This comparison does not grant dispatch authority or activate a worker.

### Check a settled restart against the witness

Use `ordinantia.witness_recovery.verify_restart` after resolving the final
delivery of a paused offline journal. Keep the writer fence and stable
snapshots across the entire call. The host must authenticate each store
and supply separate connections to independent stores. Connection identity
alone cannot distinguish two handles to one file.

1. Obtain the restart bundle and its independent digest, the trusted prior
   boundary, policy and membership pins, and the independently retained
   current ledger head. Never derive the expected head from the backup.
2. Supply the original reservation and a resolver with current trust and
   lease checks. The verifier reconstructs the interval at each affected
   receiver and compares the exact source restart bytes, including receipts.
3. The final delivery must coincide with both the retained floor and the
   witness tip. The verifier checks the signed range again under current
   trust and compares the registration and delivery with the stored result.
   A later registration, even without a delivery, prevents this check.
4. The sender log must hold no newer interval of the same journal, neither
   a reservation that waits nor a later attempt. Such an interval can be
   durable before the witness knows of it. Its original dispatcher
   recovers it. Work that waits in other journals does not matter.

Success returns the original resolution bytes for comparison only. On any
error keep the journal paused. Investigate conflicting evidence in the
review store. Recover outstanding attempts separately before trying again.
This check neither sends events nor authorises a live restart.

### Rehearse startup with a settled journal

For an offline rehearsal, pass a trusted factory as the keyword argument
`WorkHost(settlement=..., ...)`. Each connection attempt calls it once
to obtain a `witness_recovery.RestartEvidence` with the inputs above.
The host supplies the open journal and the exact bytes and digest from
its restart provider. Configure both providers outside the RPC surface.
A factory that returns anything else, such as `None` after it lost its
inputs, is refused with `missing_evidence` before the host dials.

The host verifies settlement before dialing Core. After receiving the
welcome frame, it verifies the same evidence again before constructing
the service or registering the work prefix. The host holds its directory
lock across both checks. Each database transaction ends before network
I/O. Keep the independent inputs stable and make `current` reject any
loss of the external fence, including during the handshake. Retain the
connections in the owning process and close them after supervision.

A reconnect requires a fresh check even if the service journal has not
changed. After new events or receipts, supply an updated restart bundle
and matching evidence. On refusal keep the service offline and reconcile
the journal separately. Never retry by removing the factory. Omitting it
selects the original rehearsal path without witness verification. Neither
path provides production activation or ongoing authorisation after startup.

During the settlement check, `RestartEvidence.verify` preserves the
existing `Hold` of a resolver. It reports loss of the external fence as
`stale_fence`, a conflicting ledger tip as `stale_witness`, and missing
ledger entries or SQLite access failures as `missing_evidence`. Other
invalid or untrusted inputs yield `untrusted_proof`. Keep the chained
exception local. A hold never permits automatic fallback.

### Public key bundle interoperability

For the current hybrid profile use an integer epoch from 1 through
9007199254740991 in the public bundle and its identifiers. The ordered
`algs` list is `["ed25519", "ml-dsa-87"]` for the root and
`["ed25519", "ml-dsa-65"]` for operational roles. The `pubkeys` object
must contain exactly those names. Object member order has no effect on
the canonical digest. Array order does.

`compute_key_bundle_digest64` supports structural reference vectors.
A digest match alone does not validate operational key material.
Use `decode_key_bundle_pubkeys` to check the profile, encoding and
lengths before verification. Quarantine a mismatched bundle for issuer
review. Reordering the array or removing a component would change its
identity. Never silently rewrite an enrolled bundle.

### Roles of one governed change

Three roles sign a statement of their own about one change. An `approver`
signs the decision that lets the operation start, an `observer` what it saw
of the result, and a `custodian` that the result is kept. Each has a
certificate of the root key and signs like every other operational role.
None of them stands in for an author or a reviewer: the check of a receipt
refuses their key names, as it refused them before the roles existed.

### Compare a witness public bundle offline

The public role registry and the two role enumerations in the bundle
and delegation schemas recognise `uwg_witness` for rehearsal. Its public
algorithm pair is `["ed25519", "ml-dsa-65"]`. Compare the canonical bundle
digest, full stem and both component identifiers with the Core rehearsal
output. Older readers that lack this role reject it. Never relabel it
as a service key to obtain compatibility.

The registry describes the public format. A schema match grants no
authority. The signing and verification APIs refuse the witness role
even when dry runs are requested. Delegation verification rejects an
allowed-role list containing the witness, including a mixed list with an
existing operational role. Author and reviewer checks also refuse witness
stems. Existing handoff receipts do not change these restrictions.

### Comparing consecutive witness policies offline

While the caller holds the receiver snapshots in `witness_destinations.compare`,
call `witness_policy.policy_pair` with the retained start and end boundaries
of the prior interval and the independently pinned active policy digest.
The first interval needs a separate genesis review. A genesis marker alone
cannot serve as the prior checkpoint. The function reconstructs the prior
interval and the entire offered frame, including its consistency proof.
It rejects a changed predecessor, a different offer or an expired snapshot.

Pass the returned `prior` and `offered` bytes directly to RIGOR-FOUNDRY's
`WitnessTransitionInputs`. Each digest covers the canonical payload alone.
Supply the active pin, profiles, reviewed registry and registry digest
independently. Keep the snapshots stable through the assessment. An empty
registry gives `UNASSESSED`. Even a structural match for a transition and
its approval record cannot authorise a policy change. The comparison
writes no state and grants no signing or migration privileges.

## Require completed prerequisites before an execution claim

For a host that requires all direct inputs to be done, wrap its existing
build policy with `ordinantia.build_policy.require_completed_inputs`.
Pass the approved snapshot, its envelope, the trusted service key and
a `current` callback. Supply the returned policy to ExecutionService.
Install it once per signed snapshot. Withdraw the old policy before
changing a namespace head, trust decision or repository configuration.
On restart, verify a fresh snapshot before serving claims.

The host must hold the same publication lock during installation and
each entire claim transaction. Return the identical snapshot object while
it remains approved and None on withdrawal. Never reuse a withdrawn
object. The wrapper checks the hub and heads and binds the permit to
the selected definition. Within the writer transaction it checks each
direct prerequisite against the journal for the pinned definition,
done state, no outstanding lease and no pending cleanup.

This optional policy disallows pipelining, even for edges that would
otherwise allow an earlier start. Use it only where that is intended.
The underlying policy still checks placement, capability and capacity.
Board admission is independent. A ready listing alone cannot grant a lease.

### Starting work on an approved input

A host that permits parallel implementation can instead install **both**
policies returned by `pipeline_inputs` under that same publication lock.
Supply a private mapping from (consumer ID, producer ID) to
`InputProof(current_epoch, digest)`. Verify publication, signatures and
scope independently before approving each pair. Revoke and replace both
policies together when the approval changes. The journal is trusted local
service state. A digest supplied by a worker cannot authorise a start.

| Explicit blocking requirement | Host-approved digest | Start | Land |
| --- | --- | --- | --- |
| `needs_artifact` with `verified_interface` | Published interface review record | Verified interface | Done |
| landed | Local landing receipt | Landed | Landed |
| Absent, conflicting, implicit or unsupported | None | Done | Done |

A completed clean input always satisfies these checks. Interface approval
alone never permits landing. This conservative host waits for completion
on that edge because a later landing receipt alone cannot attest that the
published interface was preserved. Final closure still requires done on
every blocking input. Neither policy admits a plan or activates a host.

### Final review and acceptance

For a qualified final decision, the host resolver must supply the current
approved work item as `ReviewEvidence.definition`. Load it from the signed
graph retained for the grant. The service checks the item ID and the digest
against the grant and refuses a qualified decision if any acceptance gate
requires exact verification. A missing or stale definition also stops the
decision before the journal releases the review lease. Correct the host
input before retrying within the lease. A blind review remains bound to its
original commitment and follows the existing expiry and retry rules.

An interface decision can still precede a final review. An exact decision
satisfies either level. The host must independently supply the approved
definition as `LocalEvidence.definition` for local landing. The service
checks the review level and passed gates again before signing the receipt
and at closure. No additional request fields are accepted.

A gate that omits `required_verification` permits a qualified decision. Write
`verified_exact` for every gate where a qualification is not acceptable.
