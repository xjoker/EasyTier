--------------------------- MODULE PublicationHead ---------------------------
(*
 * Formal model of PeerMap peer publication, pending-admission guard,
 * two-read cleanup predicate ordering, generation-safe handle removal,
 * force_evict_peer handle abortion, and PeerAdded/PeerRemoved event agreement.
 *
 * Pinned HEAD revision: e57e1e53
 * Modeled Rust source ranges:
 *   - easytier-core/src/peers/conn/peer_map.rs:39-54
 *       (PendingAdmissionGuard RAII begin/end_admission)
 *   - easytier-core/src/peers/conn/peer_map.rs:88-131
 *       (add_new_peer_conn: entry, register_conn_abort_handle, add_peer_conn,
 *        error-path pending-first remove_if, mark_announced_once + PeerAdded)
 *   - easytier-core/src/peers/conn/peer_map.rs:452-476
 *       (force_evict_peer: remove peer_map, abort active_conn_handles, PeerRemoved)
 *   - easytier-core/src/peers/conn/peer_map.rs:497-539
 *       (clean_peer_without_conn: pending-first predicate, conditional
 *        active_conn_handles remove_if, PeerRemoved)
 *   - easytier-core/src/peers/conn/peer.rs:706-720
 *       (begin_admission, end_admission, pending_admissions, mark_announced_once)
 *
 * Historical controls:
 *   - PublicationHead_pass.cfg          (HEAD: CheckOrder = "pending_first")
 *   - PublicationHead_neg_livefirst.cfg (3e7b3067: CheckOrder = "live_first"
 *                                        allows cleanup to orphan a live conn)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,          \* Set of concurrent admission workers (e.g. {1, 2})
    MaxGen,           \* Maximum peer instance generations for ABA coverage
    CheckOrder        \* "pending_first" (HEAD) or "live_first" (3e7b3067 bug)

VARIABLES
    mapped,           \* Current generation in peer_map (0 = vacant, 1..MaxGen)
    nextGen,          \* Next fresh peer generation ID
    pending,          \* [1..MaxGen -> Nat] pending_admissions count per generation
    live,             \* [1..MaxGen -> Nat] live connections per generation
    announced,        \* [1..MaxGen -> BOOLEAN] Peer::announced flag
    addedCount,       \* [1..MaxGen -> Nat] number of PeerAdded events emitted
    lastEvent,        \* [1..MaxGen -> {"none", "added", "removed"}]
    evictedOrCleaned, \* [1..MaxGen -> BOOLEAN] removed by cleanup or force_evict
    wState,           \* [Workers -> {"idle", "admitting", "done"}]
    wGen,             \* [Workers -> 0..MaxGen] generation held by admitting worker
    handles,          \* SUBSET (1..MaxGen \X Workers) registered active_conn_handles
    cPhase,           \* Cleanup worker phase: "idle" | "checked1"
    cGen              \* Generation snapshotted by cleanup worker in phase 1

vars == <<mapped, nextGen, pending, live, announced, addedCount, lastEvent,
          evictedOrCleaned, wState, wGen, handles, cPhase, cGen>>

Gens == 1..MaxGen
EventKinds == {"none", "added", "removed"}

TypeOK ==
    /\ mapped \in 0..MaxGen
    /\ nextGen \in 1..(MaxGen + 1)
    /\ pending \in [Gens -> Nat]
    /\ live \in [Gens -> Nat]
    /\ announced \in [Gens -> BOOLEAN]
    /\ addedCount \in [Gens -> Nat]
    /\ lastEvent \in [Gens -> EventKinds]
    /\ evictedOrCleaned \in [Gens -> BOOLEAN]
    /\ wState \in [Workers -> {"idle", "admitting", "done"}]
    /\ wGen \in [Workers -> 0..MaxGen]
    /\ handles \subseteq (Gens \X Workers)
    /\ cPhase \in {"idle", "checked1"}
    /\ cGen \in 0..MaxGen

Init ==
    /\ mapped = 0
    /\ nextGen = 1
    /\ pending = [g \in Gens |-> 0]
    /\ live = [g \in Gens |-> 0]
    /\ announced = [g \in Gens |-> FALSE]
    /\ addedCount = [g \in Gens |-> 0]
    /\ lastEvent = [g \in Gens |-> "none"]
    /\ evictedOrCleaned = [g \in Gens |-> FALSE]
    /\ wState = [w \in Workers |-> "idle"]
    /\ wGen = [w \in Workers |-> 0]
    /\ handles = {}
    /\ cPhase = "idle"
    /\ cGen = 0

\* Worker enters add_new_peer_conn (peer_map.rs:97-114):
\* Atomically looks up or inserts Peer in peer_map, increments pending_admissions,
\* and registers its conn abort handle before awaiting add_peer_conn.
Enter(w) ==
    /\ wState[w] = "idle"
    /\ IF mapped = 0 THEN
           /\ nextGen <= MaxGen
           /\ LET g == nextGen IN
              /\ mapped' = g
              /\ nextGen' = nextGen + 1
              /\ pending' = [pending EXCEPT ![g] = @ + 1]
              /\ wGen' = [wGen EXCEPT ![w] = g]
              /\ handles' = handles \cup {<<g, w>>}
       ELSE
           /\ LET g == mapped IN
              /\ mapped' = mapped
              /\ nextGen' = nextGen
              /\ pending' = [pending EXCEPT ![g] = @ + 1]
              /\ wGen' = [wGen EXCEPT ![w] = g]
              /\ handles' = handles \cup {<<g, w>>}
    /\ wState' = [wState EXCEPT ![w] = "admitting"]
    /\ UNCHANGED <<live, announced, addedCount, lastEvent, evictedOrCleaned, cPhase, cGen>>

\* Worker completes add_peer_conn successfully (peer_map.rs:115, 126-129).
\* If force_evict_peer already aborted this worker's registered handle, the conn
\* is aborted and does not become live; otherwise live increments, guard drops,
\* and mark_announced_once synchronously emits PeerAdded at most once.
AddOk(w) ==
    /\ wState[w] = "admitting"
    /\ LET g == wGen[w] IN
       /\ IF <<g, w>> \in handles THEN
              /\ live' = [live EXCEPT ![g] = @ + 1]
              /\ pending' = [pending EXCEPT ![g] = @ - 1]
              /\ IF ~announced[g] THEN
                     /\ announced' = [announced EXCEPT ![g] = TRUE]
                     /\ addedCount' = [addedCount EXCEPT ![g] = @ + 1]
                     /\ lastEvent' = [lastEvent EXCEPT ![g] = "added"]
                 ELSE
                     /\ UNCHANGED <<announced, addedCount, lastEvent>>
          ELSE
              \* Handle was force-aborted by force_evict_peer before completion
              /\ pending' = [pending EXCEPT ![g] = @ - 1]
              /\ UNCHANGED <<live, announced, addedCount, lastEvent>>
       /\ wState' = [wState EXCEPT ![w] = "done"]
       /\ wGen' = [wGen EXCEPT ![w] = 0]
       /\ UNCHANGED <<mapped, nextGen, evictedOrCleaned, handles, cPhase, cGen>>

\* Worker's add_peer_conn returns Err (peer_map.rs:115-124):
\* Drops PendingAdmissionGuard and conditionally removes peer_map entry if
\* Arc::ptr_eq (mapped = g) /\ pending[g] == 0 /\ live[g] == 0.
AddErr(w) ==
    /\ wState[w] = "admitting"
    /\ LET g == wGen[w]
           newPending == pending[g] - 1
       IN
       /\ pending' = [pending EXCEPT ![g] = newPending]
       /\ handles' = handles \ {<<g, w>>}
       /\ IF mapped = g /\ newPending = 0 /\ live[g] = 0 THEN
              mapped' = 0
          ELSE
              mapped' = mapped
       /\ wState' = [wState EXCEPT ![w] = "done"]
       /\ wGen' = [wGen EXCEPT ![w] = 0]
       /\ UNCHANGED <<nextGen, live, announced, addedCount, lastEvent,
                      evictedOrCleaned, cPhase, cGen>>

\* A live connection on a mapped generation closes naturally.
ConnClose(g) ==
    /\ g \in Gens
    /\ live[g] > 0
    /\ live' = [live EXCEPT ![g] = @ - 1]
    /\ UNCHANGED <<mapped, nextGen, pending, announced, addedCount, lastEvent,
                   evictedOrCleaned, wState, wGen, handles, cPhase, cGen>>

\* Cleanup Phase 1 (first atomic read inside remove_if predicate, peer_map.rs:512-514):
\* Under "pending_first" (HEAD 7bf8b760), reads pending_admissions() == 0 first.
\* Under "live_first" (3e7b3067 bug), reads !has_live_conns() first.
CleanCheck1 ==
    /\ cPhase = "idle"
    /\ mapped > 0
    /\ LET g == mapped IN
       /\ IF CheckOrder = "pending_first" THEN
              pending[g] = 0
          ELSE
              live[g] = 0
       /\ cPhase' = "checked1"
       /\ cGen' = g
    /\ UNCHANGED <<mapped, nextGen, pending, live, announced, addedCount,
                   lastEvent, evictedOrCleaned, wState, wGen, handles>>

\* Cleanup Phase 2 (second atomic read + remove_if commit, peer_map.rs:512-530):
\* If the entry was already replaced or removed, cleanup aborts cleanly.
\* Otherwise evaluates the second predicate check; if true, removes peer_map,
\* conditionally clears handles only when peer_map is vacant (protecting any
\* replacement generation), and emits PeerRemoved.
CleanCheck2 ==
    /\ cPhase = "checked1"
    /\ LET g == cGen IN
       /\ IF mapped = g /\
             (IF CheckOrder = "pending_first" THEN live[g] = 0 ELSE pending[g] = 0)
          THEN
              /\ mapped' = 0
              /\ handles' = {}  \* peer_map is vacant -> safe to clear handles
              /\ evictedOrCleaned' = [evictedOrCleaned EXCEPT ![g] = TRUE]
              /\ lastEvent' = [lastEvent EXCEPT ![g] = "removed"]
          ELSE
              \* Predicate failed or peer was already replaced by newer generation
              /\ UNCHANGED <<mapped, handles, evictedOrCleaned, lastEvent>>
       /\ cPhase' = "idle"
       /\ cGen' = 0
    /\ UNCHANGED <<nextGen, pending, live, announced, addedCount, wState, wGen>>

\* force_evict_peer (peer_map.rs:452-476):
\* Removes mapped peer, aborts all registered handles (killing live conns on
\* that peer and any in-flight handle registered before eviction), and emits
\* PeerRemoved.
ForceEvict ==
    /\ mapped > 0
    /\ LET g == mapped IN
       /\ mapped' = 0
       /\ live' = [live EXCEPT ![g] = 0]
       /\ handles' = {}
       /\ evictedOrCleaned' = [evictedOrCleaned EXCEPT ![g] = TRUE]
       /\ lastEvent' = [lastEvent EXCEPT ![g] = "removed"]
    /\ UNCHANGED <<nextGen, pending, announced, addedCount, wState, wGen, cPhase, cGen>>

\* Quiescent stutter when all workers are done and no cleanup is mid-flight.
Quiescent ==
    /\ \A w \in Workers : wState[w] = "done"
    /\ cPhase = "idle"
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers : Enter(w) \/ AddOk(w) \/ AddErr(w)
    \/ \E g \in Gens : ConnClose(g)
    \/ CleanCheck1
    \/ CleanCheck2
    \/ ForceEvict
    \/ Quiescent

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* No live connection may ever exist on an unmapped (orphaned) peer generation.
\* Violated under CheckOrder = "live_first" (3e7b3067 historical bug).
NoOrphanLiveConn ==
    \A g \in Gens : live[g] > 0 => mapped = g

\* Any currently mapped peer with live connections must still have at least one
\* registered abort handle (conditional handle removal protects replacement peers).
NoReplacementHandleLost ==
    \A g \in Gens : (mapped = g /\ live[g] > 0) => \E w \in Workers : <<g, w>> \in handles

\* PeerAdded is emitted at most once per peer generation (mark_announced_once).
AnnouncedAtMostOnce ==
    \A g \in Gens : addedCount[g] <= 1

\* Event agreement: a mapped peer with live conns has lastEvent = "added",
\* and any peer removed by cleanup or force_evict has lastEvent = "removed".
EventAgreement ==
    /\ \A g \in Gens : (mapped = g /\ live[g] > 0) => lastEvent[g] = "added"
    /\ \A g \in Gens : evictedOrCleaned[g] => lastEvent[g] = "removed"

=============================================================================
