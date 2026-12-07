\* SPDX-License-Identifier: AGPL-3.0-or-later
\* Commercial license available
\* © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
\* © Code 2020–2026 Miroslav Šotek. All rights reserved.
\* ORCID: 0009-0009-3560-0851
\* Contact: www.anulum.li | protoscience@anulum.li
\* ORDINANTIA — formal TLA+ specification of UWG execution, leases, fencing and cross-partition edges
---------------------------- MODULE UWGExecution ----------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
  Items,          \* Finite set of work items: {"NS1-1", "NS2-1"}
  Seats,          \* Finite set of seats: {"seat-a", "seat-b"}
  Vendors,        \* Finite set of vendor IDs: {"vendor-a", "vendor-b"}
  SeatVendor,     \* Function Seats -> Vendors
  LanderSeats,    \* Subset of Seats holding the 'land' capability (VAL-32)
  MaxTotalEpochs, \* Sum bound across all items for finite model checking (3)
  MaxWalEntries   \* Bounded durable WAL sequence length for finite checking (2)

VARIABLES
  state,               \* Item -> {"ready","claimed","submitted","review_claimed","landed","done"}
  execLease,           \* Item -> SUBSET Seats (at most 1)
  reviewLease,         \* Item -> SUBSET Seats (at most 1)
  epoch,               \* Item -> 0..MaxTotalEpochs (authoritative fencing epoch, STD-06 #2)
  holderToken,         \* (Items \X Seats) -> 0..MaxTotalEpochs (per-holder retained token)
  lastSubmittedEpoch,  \* Item -> 0..MaxTotalEpochs (epoch presented by last SubmitWork)
  execVendors,         \* Item -> SUBSET Vendors (all contributing execution segments, STD-06 #3)
  reviewerVendor,      \* Item -> Vendors \cup {"NONE"}
  receiptComplete,     \* Item -> BOOLEAN (TRUE iff transcripts & work commits complete)
  landerUsed,          \* Item -> Seats \cup {"NONE"}
  hubOnline,           \* BOOLEAN (offline mode never grants a lease, A3.1 #4)
  offlineLeaseGranted, \* History flag set by ClaimExec when ~hubOnline
  durableLog,          \* Seq(1..MaxWalEntries): fsynced durable WAL entries surviving crash
  appliedLog,          \* Seq(1..MaxWalEntries): volatile in-memory applied log (lost on crash)
  walPending,          \* BOOLEAN (fsynced tail entry awaiting WalApplyStep or HubRecover replay)
  edges                \* SUBSET (Items \X Items): directed blocking edges (acyclic, STD-06 #1)

vars == <<state, execLease, reviewLease, epoch, holderToken, lastSubmittedEpoch,
          execVendors, reviewerVendor, receiptComplete, landerUsed, hubOnline,
          offlineLeaseGranted, durableLog, appliedLog, walPending, edges>>

\* Full recursive transitive closure over finite Items (valid for any |Items|)
RECURSIVE ReachFrom(_, _, _)
ReachFrom(E, frontier, visited) ==
  IF frontier = {} THEN visited
  ELSE LET next == { dst \in Items : \E u \in frontier : <<u, dst>> \in E } \ visited
       IN ReachFrom(E, next, visited \cup next)

HasCycle(E) == \E u \in Items : u \in ReachFrom(E, {u}, {})

RECURSIVE SumEpochs(_)
SumEpochs(S) ==
  IF S = {} THEN 0
  ELSE LET x == CHOOSE y \in S : TRUE
       IN epoch[x] + SumEpochs(S \ {x})

TotalEpochs == SumEpochs(Items)

Init ==
  /\ state = [i \in Items |-> "ready"]
  /\ execLease = [i \in Items |-> {}]
  /\ reviewLease = [i \in Items |-> {}]
  /\ epoch = [i \in Items |-> 0]
  /\ holderToken = [p \in Items \X Seats |-> 0]
  /\ lastSubmittedEpoch = [i \in Items |-> 0]
  /\ execVendors = [i \in Items |-> {}]
  /\ reviewerVendor = [i \in Items |-> "NONE"]
  /\ receiptComplete = [i \in Items |-> FALSE]
  /\ landerUsed = [i \in Items |-> "NONE"]
  /\ hubOnline = TRUE
  /\ offlineLeaseGranted = FALSE
  /\ durableLog = <<>>
  /\ appliedLog = <<>>
  /\ walPending = FALSE
  /\ edges = {}

HubCrash ==
  /\ hubOnline = TRUE
  /\ hubOnline' = FALSE
  /\ appliedLog' = <<>> \* Volatile memory lost on crash; durableLog and walPending persist
  /\ UNCHANGED <<state, execLease, reviewLease, epoch, holderToken, lastSubmittedEpoch,
                 execVendors, reviewerVendor, receiptComplete, landerUsed,
                 offlineLeaseGranted, durableLog, walPending, edges>>

HubRecover ==
  /\ hubOnline = FALSE
  /\ hubOnline' = TRUE
  /\ appliedLog' = durableLog \* Guard G5: idempotent replay of durableLog before serving
  /\ walPending' = FALSE
  /\ UNCHANGED <<state, execLease, reviewLease, epoch, holderToken, lastSubmittedEpoch,
                 execVendors, reviewerVendor, receiptComplete, landerUsed,
                 offlineLeaseGranted, durableLog, edges>>

WalFsyncStep ==
  /\ hubOnline = TRUE
  /\ walPending = FALSE
  /\ Len(durableLog) < MaxWalEntries
  /\ durableLog' = Append(durableLog, Len(durableLog) + 1)
  /\ walPending' = TRUE
  /\ UNCHANGED <<state, execLease, reviewLease, epoch, holderToken, lastSubmittedEpoch,
                 execVendors, reviewerVendor, receiptComplete, landerUsed, hubOnline,
                 offlineLeaseGranted, appliedLog, edges>>

WalApplyStep ==
  /\ hubOnline = TRUE
  /\ walPending = TRUE
  /\ appliedLog' = Append(appliedLog, durableLog[Len(durableLog)])
  /\ walPending' = FALSE
  /\ UNCHANGED <<state, execLease, reviewLease, epoch, holderToken, lastSubmittedEpoch,
                 execVendors, reviewerVendor, receiptComplete, landerUsed, hubOnline,
                 offlineLeaseGranted, durableLog, edges>>

ClaimExec(i, s) ==
  /\ hubOnline = TRUE                         \* Guard G1: offline never grants a lease
  /\ state[i] = "ready" /\ execLease[i] = {}  \* Guard G2: at most one exec lease / no takeover
  /\ s \notin execLease[i]
  /\ TotalEpochs < MaxTotalEpochs
  /\ execLease' = [execLease EXCEPT ![i] = @ \cup {s}]
  /\ epoch' = [epoch EXCEPT ![i] = @ + 1]
  /\ holderToken' = [holderToken EXCEPT ![<<i, s>>] = epoch[i] + 1]
  /\ state' = [state EXCEPT ![i] = "claimed"]
  /\ execVendors' = [execVendors EXCEPT ![i] = @ \cup {SeatVendor[s]}]
  /\ offlineLeaseGranted' = offlineLeaseGranted \/ ~hubOnline
  /\ UNCHANGED <<reviewLease, lastSubmittedEpoch, reviewerVendor, receiptComplete,
                 landerUsed, hubOnline, durableLog, appliedLog, walPending, edges>>

PreemptOrYield(i) ==
  /\ hubOnline = TRUE
  /\ state[i] = "claimed"
  /\ execLease[i] # {}
  /\ TotalEpochs < MaxTotalEpochs
  /\ execLease' = [execLease EXCEPT ![i] = {}]
  /\ epoch' = [epoch EXCEPT ![i] = @ + 1] \* Revokes old epoch; preempted seat keeps stale token
  /\ state' = [state EXCEPT ![i] = "ready"]
  /\ UNCHANGED <<reviewLease, holderToken, lastSubmittedEpoch, execVendors, reviewerVendor,
                 receiptComplete, landerUsed, hubOnline, offlineLeaseGranted,
                 durableLog, appliedLog, walPending, edges>>

SubmitWork(i, s) ==
  /\ hubOnline = TRUE
  /\ holderToken[<<i, s>>] > 0
  /\ state[i] \in {"ready", "claimed"}
  /\ state[i] = "claimed" /\ s \in execLease[i] /\ holderToken[<<i, s>>] = epoch[i] \* Guard G3
  /\ execLease' = [execLease EXCEPT ![i] = {}]
  /\ lastSubmittedEpoch' = [lastSubmittedEpoch EXCEPT ![i] = holderToken[<<i, s>>]]
  /\ state' = [state EXCEPT ![i] = "submitted"]
  /\ UNCHANGED <<reviewLease, epoch, holderToken, execVendors, reviewerVendor,
                 receiptComplete, landerUsed, hubOnline, offlineLeaseGranted,
                 durableLog, appliedLog, walPending, edges>>

ClaimReview(i, s) ==
  /\ hubOnline = TRUE
  /\ state[i] = "submitted"
  /\ reviewLease[i] = {}
  /\ SeatVendor[s] \notin execVendors[i] \* Guard G7: all-segment cross-vendor separation
  /\ reviewLease' = [reviewLease EXCEPT ![i] = {s}]
  /\ reviewerVendor' = [reviewerVendor EXCEPT ![i] = SeatVendor[s]]
  /\ state' = [state EXCEPT ![i] = "review_claimed"]
  /\ UNCHANGED <<execLease, epoch, holderToken, lastSubmittedEpoch, execVendors,
                 receiptComplete, landerUsed, hubOnline, offlineLeaseGranted,
                 durableLog, appliedLog, walPending, edges>>

VerifyAndLand(i, s, hasTranscripts) ==
  /\ hubOnline = TRUE
  /\ state[i] = "review_claimed"
  /\ s \in LanderSeats \* Guard G8: lease capability separation (quantified over all Seats)
  /\ reviewLease' = [reviewLease EXCEPT ![i] = {}]
  /\ landerUsed' = [landerUsed EXCEPT ![i] = s]
  /\ receiptComplete' = [receiptComplete EXCEPT ![i] = hasTranscripts]
  /\ state' = [state EXCEPT ![i] = "landed"]
  /\ UNCHANGED <<execLease, epoch, holderToken, lastSubmittedEpoch, execVendors,
                 reviewerVendor, hubOnline, offlineLeaseGranted,
                 durableLog, appliedLog, walPending, edges>>

MarkDone(i) ==
  /\ hubOnline = TRUE
  /\ state[i] = "landed"
  /\ receiptComplete[i] = TRUE \* Guard G4: no done without complete receipt
  /\ state' = [state EXCEPT ![i] = "done"]
  /\ UNCHANGED <<execLease, reviewLease, epoch, holderToken, lastSubmittedEpoch, execVendors,
                 reviewerVendor, receiptComplete, landerUsed, hubOnline, offlineLeaseGranted,
                 durableLog, appliedLog, walPending, edges>>

PublishCrossEdge(src, dst) ==
  /\ hubOnline = TRUE
  /\ src # dst
  /\ <<src, dst>> \notin edges
  /\ ~HasCycle(edges \cup {<<src, dst>>}) \* Guard G6: ordered 2-partition cycle check
  /\ edges' = edges \cup {<<src, dst>>}
  /\ UNCHANGED <<state, execLease, reviewLease, epoch, holderToken, lastSubmittedEpoch,
                 execVendors, reviewerVendor, receiptComplete, landerUsed, hubOnline,
                 offlineLeaseGranted, durableLog, appliedLog, walPending>>

Next ==
  \/ HubCrash
  \/ HubRecover
  \/ WalFsyncStep
  \/ WalApplyStep
  \/ \E i \in Items, s \in Seats : ClaimExec(i, s)
  \/ \E i \in Items : PreemptOrYield(i)
  \/ \E i \in Items, s \in Seats : SubmitWork(i, s)
  \/ \E i \in Items, s \in Seats : ClaimReview(i, s)
  \/ \E i \in Items, s \in Seats, ok \in BOOLEAN : VerifyAndLand(i, s, ok)
  \/ \E i \in Items : MarkDone(i)
  \/ \E src \in Items, dst \in Items : PublishCrossEdge(src, dst)

\* --- All 8 Safety Invariants + PendingWalOnlineApplyEnabled + NoActiveLeaseTakeover ---
AtMostOneExecLease ==
  \A i \in Items : Cardinality(execLease[i]) <= 1

NoActiveLeaseTakeover ==
  [][\A i \in Items :
    (execLease[i] # {} /\ execLease'[i] # {}) => (execLease'[i] = execLease[i])]_vars

NoDoneWithoutCompleteReceipt ==
  \A i \in Items : (state[i] = "done") => receiptComplete[i]

NoLostOrDuplicateTransitionAcrossCrash ==
  /\ Len(appliedLog) <= Len(durableLog)
  /\ \A k \in 1..Len(appliedLog) : appliedLog[k] = durableLog[k]
  /\ (hubOnline /\ ~walPending) => (appliedLog = durableLog)

PendingWalOnlineApplyEnabled ==
  (hubOnline /\ walPending) => ENABLED WalApplyStep

OfflineNeverGrantsLease ==
  ~offlineLeaseGranted

AcyclicBlockingGraphAndTerminatingPriorityInheritance ==
  ~HasCycle(edges)

FencingTokenMonotonicity ==
  \A i \in Items :
    (state[i] \in {"submitted", "review_claimed", "landed", "done"}) =>
      (lastSubmittedEpoch[i] = epoch[i])

AllSegmentCrossVendorSeparation ==
  \A i \in Items :
    (reviewerVendor[i] # "NONE") => (reviewerVendor[i] \notin execVendors[i])

LeaseCapabilitySeparation ==
  \A i \in Items :
    (landerUsed[i] # "NONE") => (landerUsed[i] \in LanderSeats)

DefaultSeatVendor ==
  [s \in Seats |-> IF s = "seat-a" THEN "vendor-a" ELSE "vendor-b"]

Spec == Init /\ [][Next]_vars
=============================================================================
