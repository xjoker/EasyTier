--------------------------- MODULE PublicationHead ---------------------------
(*
 * Formal model of PeerMap peer publication, pending-admission guard,
 * peer_lifecycle_locks serialization, per-Peer evicted flag & abort handles,
 * two-read cleanup predicate ordering, error-path PeerRemoved,
 * force_evict_peer handle abortion, and PeerAdded/PeerRemoved event agreement.
 *
 * Pinned HEAD revision: d2df88dd
 * Modeled Rust source ranges:
 *   - easytier-core/src/peers/conn/peer_map.rs:39-54
 *       (PendingAdmissionGuard RAII begin/end_admission)
 *   - easytier-core/src/peers/conn/peer_map.rs:131,158-160
 *       (peer_lifecycle_locks sharded per-peer lifecycle serialization)
 *   - easytier-core/src/peers/conn/peer_map.rs:251-323
 *       (add_new_peer_conn: lifecycle-locked entry + PendingAdmissionGuard,
 *        register_conn_abort_handle eviction check, add_peer_conn,
 *        error-path pending-first remove_if + evict_and_abort_conns +
 *        conditional PeerRemoved, lifecycle-locked is_evicted +
 *        mark_announced_once + PeerAdded)
 *   - easytier-core/src/peers/conn/peer_map.rs:613-637
 *       (force_evict_peer: lifecycle-locked remove peer_map,
 *        evict_and_abort_conns, conditional PeerRemoved if announced)
 *   - easytier-core/src/peers/conn/peer_map.rs:658-698
 *       (clean_peer_without_conn: pending-first predicate, lifecycle-locked
 *        remove_if, evict_and_abort_conns, conditional PeerRemoved if announced)
 *   - easytier-core/src/peers/conn/peer.rs:747-808
 *       (begin_admission, end_admission, pending_admissions, mark_announced_once,
 *        is_announced, is_evicted, register_conn_abort_handle,
 *        evict_and_abort_conns)
 *
 * Historical / mutation controls:
 *   - PublicationHead_pass.cfg                  (HEAD d2df88dd: pending_first +
 *                                                serialized lifecycle -> MUST PASS)
 *   - PublicationHead_neg_livefirst.cfg         (3e7b3067: live_first cleanup
 *                                                orphans live conn -> MUST FAIL NoOrphanLiveConn)
 *   - PublicationHead_neg_unserialized_evict.cfg (Opus B2: unserialized eviction &
 *                                                announcement emits stale PeerAdded
 *                                                after eviction -> MUST FAIL EventsAgree)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,            \* Set of concurrent admission workers (e.g. {1, 2})
    MaxGen,             \* Maximum peer instance generations for ABA coverage
    CheckOrder,         \* "pending_first" (HEAD) or "live_first" (3e7b3067 bug)
    SerializeLifecycle  \* TRUE (HEAD peer_lifecycle_locks + is_evicted) or FALSE (Opus B2)

VARIABLES
    mapped,             \* Current generation in peer_map (0 = vacant, 1..MaxGen)
    nextGen,            \* Next fresh peer generation ID
    pending,            \* [1..MaxGen -> Nat] pending_admissions count per generation
    live,               \* [1..MaxGen -> Nat] live connections per generation
    announced,          \* [1..MaxGen -> BOOLEAN] Peer::announced flag
    evicted,            \* [1..MaxGen -> BOOLEAN] Peer::evicted flag
    addedCount,         \* [1..MaxGen -> Nat] number of PeerAdded events emitted
    lastEvent,          \* [1..MaxGen -> {"none", "added", "removed"}]
    wState,             \* [Workers -> {"idle", "entered", "admitting", "announcing", "done"}]
    wGen,               \* [Workers -> 0..MaxGen] generation held by admitting worker
    handles,            \* SUBSET (1..MaxGen \X Workers) per-Peer active_conn_handles
    cPhase,             \* Cleanup worker phase: "idle" | "checked1"
    cGen                \* Generation snapshotted by cleanup worker in phase 1

vars == <<mapped, nextGen, pending, live, announced, evicted, addedCount,
          lastEvent, wState, wGen, handles, cPhase, cGen>>

Gens == 1..MaxGen
EventKinds == {"none", "added", "removed"}
WorkerStates == {"idle", "entered", "admitting", "announcing", "done"}

TypeOK ==
    /\ mapped \in 0..MaxGen
    /\ nextGen \in 1..(MaxGen + 1)
    /\ pending \in [Gens -> Nat]
    /\ live \in [Gens -> Nat]
    /\ announced \in [Gens -> BOOLEAN]
    /\ evicted \in [Gens -> BOOLEAN]
    /\ addedCount \in [Gens -> Nat]
    /\ lastEvent \in [Gens -> EventKinds]
    /\ wState \in [Workers -> WorkerStates]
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
    /\ evicted = [g \in Gens |-> FALSE]
    /\ addedCount = [g \in Gens |-> 0]
    /\ lastEvent = [g \in Gens |-> "none"]
    /\ wState = [w \in Workers |-> "idle"]
    /\ wGen = [w \in Workers |-> 0]
    /\ handles = {}
    /\ cPhase = "idle"
    /\ cGen = 0

\* Worker enters add_new_peer_conn under peer_lifecycle_locks (peer_map.rs:260-279):
\* Atomically looks up or inserts Peer in peer_map and increments pending_admissions.
Enter(w) ==
    /\ wState[w] = "idle"
    /\ IF mapped = 0 THEN
           /\ nextGen <= MaxGen
           /\ LET g == nextGen IN
              /\ mapped' = g
              /\ nextGen' = nextGen + 1
              /\ pending' = [pending EXCEPT ![g] = @ + 1]
              /\ wGen' = [wGen EXCEPT ![w] = g]
       ELSE
           /\ LET g == mapped IN
              /\ mapped' = mapped
              /\ nextGen' = nextGen
              /\ pending' = [pending EXCEPT ![g] = @ + 1]
              /\ wGen' = [wGen EXCEPT ![w] = g]
    /\ wState' = [wState EXCEPT ![w] = "entered"]
    /\ UNCHANGED <<live, announced, evicted, addedCount, lastEvent, handles, cPhase, cGen>>

\* Worker registers conn abort handle on Peer (peer_map.rs:280-286, peer.rs:771-795):
\* Under Peer::active_conn_handles lock, rejects registration if peer.is_evicted().
RegisterHandle(w) ==
    /\ wState[w] = "entered"
    /\ LET g == wGen[w] IN
       IF evicted[g] THEN
           \* Evicted before registration -> drop PendingAdmissionGuard & return Err
           /\ pending' = [pending EXCEPT ![g] = @ - 1]
           /\ wState' = [wState EXCEPT ![w] = "done"]
           /\ wGen' = [wGen EXCEPT ![w] = 0]
           /\ UNCHANGED handles
       ELSE
           /\ handles' = handles \cup {<<g, w>>}
           /\ wState' = [wState EXCEPT ![w] = "admitting"]
           /\ UNCHANGED <<pending, wGen>>
    /\ UNCHANGED <<mapped, nextGen, live, announced, evicted, addedCount, lastEvent, cPhase, cGen>>

\* Worker completes peer.add_peer_conn(peer_conn).await (peer_map.rs:287):
\* Runs outside peer_lifecycle_locks. If evict_and_abort_conns already aborted
\* this worker's handle, the conn does not become live; otherwise live increments.
\* Worker then proceeds to the post-add announcement critical section.
AddConnOk(w) ==
    /\ wState[w] = "admitting"
    /\ LET g == wGen[w] IN
       /\ IF <<g, w>> \in handles /\ ~evicted[g] THEN
              live' = [live EXCEPT ![g] = @ + 1]
          ELSE
              live' = live
       /\ wState' = [wState EXCEPT ![w] = "announcing"]
    /\ UNCHANGED <<mapped, nextGen, pending, announced, evicted, addedCount,
                   lastEvent, wGen, handles, cPhase, cGen>>

\* Post-add announcement critical section (peer_map.rs:308-321):
\* Under SerializeLifecycle = TRUE (HEAD d2df88dd), holds peer_lifecycle_locks,
\* checks peer.is_evicted() before mark_announced_once() + PeerAdded, then drops
\* PendingAdmissionGuard.
\* Under SerializeLifecycle = FALSE (Opus B2 bug), announces without checking
\* peer.is_evicted() under peer_lifecycle_locks, allowing stale PeerAdded after
\* force_evict_peer.
Announce(w) ==
    /\ wState[w] = "announcing"
    /\ LET g == wGen[w] IN
       /\ pending' = [pending EXCEPT ![g] = @ - 1]
       /\ IF SerializeLifecycle /\ evicted[g] THEN
              /\ UNCHANGED <<announced, addedCount, lastEvent>>
          ELSE IF ~announced[g] THEN
              /\ announced' = [announced EXCEPT ![g] = TRUE]
              /\ addedCount' = [addedCount EXCEPT ![g] = @ + 1]
              /\ lastEvent' = [lastEvent EXCEPT ![g] = "added"]
          ELSE
              /\ UNCHANGED <<announced, addedCount, lastEvent>>
       /\ wState' = [wState EXCEPT ![w] = "done"]
       /\ wGen' = [wGen EXCEPT ![w] = 0]
    /\ UNCHANGED <<mapped, nextGen, live, evicted, handles, cPhase, cGen>>

\* Worker's add_peer_conn returns Err (peer_map.rs:287-307):
\* Under peer_lifecycle_locks, drops PendingAdmissionGuard and conditionally
\* removes peer_map entry if Arc::ptr_eq (mapped = g) /\ pending[g] == 0 /\
\* live[g] == 0, calling evict_and_abort_conns and emitting PeerRemoved if
\* the peer had already been announced.
AddErr(w) ==
    /\ wState[w] = "admitting"
    /\ LET g == wGen[w]
           newPending == pending[g] - 1
       IN
       /\ pending' = [pending EXCEPT ![g] = newPending]
       /\ IF mapped = g /\ newPending = 0 /\ live[g] = 0 THEN
              /\ mapped' = 0
              /\ evicted' = [evicted EXCEPT ![g] = TRUE]
              /\ handles' = { hw \in handles : hw[1] /= g }
              /\ lastEvent' = IF announced[g]
                              THEN [lastEvent EXCEPT ![g] = "removed"]
                              ELSE lastEvent
          ELSE
              /\ mapped' = mapped
              /\ evicted' = evicted
              /\ handles' = handles \ {<<g, w>>}
              /\ lastEvent' = lastEvent
       /\ wState' = [wState EXCEPT ![w] = "done"]
       /\ wGen' = [wGen EXCEPT ![w] = 0]
    /\ UNCHANGED <<nextGen, live, announced, addedCount, cPhase, cGen>>

\* A live connection on a mapped generation closes naturally.
ConnClose(g) ==
    /\ g \in Gens
    /\ live[g] > 0
    /\ live' = [live EXCEPT ![g] = @ - 1]
    /\ UNCHANGED <<mapped, nextGen, pending, announced, evicted, addedCount,
                   lastEvent, wState, wGen, handles, cPhase, cGen>>

\* Cleanup Phase 1 (first predicate read in clean_peer_without_conn, peer_map.rs:664, 676):
\* Under "pending_first" (HEAD d2df88dd), reads pending_admissions() == 0 first.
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
    /\ UNCHANGED <<mapped, nextGen, pending, live, announced, evicted,
                   addedCount, lastEvent, wState, wGen, handles>>

\* Cleanup Phase 2 (second predicate read + remove_if commit, peer_map.rs:674-688):
\* Under peer_lifecycle_locks, removes peer_map if still mapped to g and second
\* predicate holds, calls per-Peer evict_and_abort_conns (clearing only g's
\* handles), and emits PeerRemoved iff peer.is_announced().
\* Note: live is left unchanged so live_first (3e7b3067) exposes orphaned live
\* connections; under pending_first, live[g] is already 0 on removal.
CleanCheck2 ==
    /\ cPhase = "checked1"
    /\ LET g == cGen IN
       /\ IF mapped = g /\
             (IF CheckOrder = "pending_first" THEN live[g] = 0 ELSE pending[g] = 0)
          THEN
              /\ mapped' = 0
              /\ evicted' = [evicted EXCEPT ![g] = TRUE]
              /\ handles' = { hw \in handles : hw[1] /= g }
              /\ lastEvent' = IF announced[g]
                              THEN [lastEvent EXCEPT ![g] = "removed"]
                              ELSE lastEvent
          ELSE
              /\ UNCHANGED <<mapped, evicted, handles, lastEvent>>
       /\ cPhase' = "idle"
       /\ cGen' = 0
    /\ UNCHANGED <<nextGen, pending, live, announced, addedCount, wState, wGen>>

\* force_evict_peer (peer_map.rs:613-637):
\* Under peer_lifecycle_locks, removes mapped peer, calls per-Peer
\* evict_and_abort_conns (setting evicted[g], aborting live conns and g's
\* handles without touching any other generation), and emits PeerRemoved
\* iff peer.is_announced().
ForceEvict ==
    /\ mapped > 0
    /\ LET g == mapped IN
       /\ mapped' = 0
       /\ evicted' = [evicted EXCEPT ![g] = TRUE]
       /\ live' = [live EXCEPT ![g] = 0]
       /\ handles' = { hw \in handles : hw[1] /= g }
       /\ lastEvent' = IF announced[g]
                       THEN [lastEvent EXCEPT ![g] = "removed"]
                       ELSE lastEvent
    /\ UNCHANGED <<nextGen, pending, announced, addedCount, wState, wGen, cPhase, cGen>>

\* Quiescent stutter when all workers are done and no cleanup is mid-flight.
Quiescent ==
    /\ \A w \in Workers : wState[w] = "done"
    /\ cPhase = "idle"
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers :
        \/ Enter(w)
        \/ RegisterHandle(w)
        \/ AddConnOk(w)
        \/ Announce(w)
        \/ AddErr(w)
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
\* registered per-Peer abort handle (evicting an older generation never clears
\* a replacement generation's handles).
NoReplacementHandleLost ==
    \A g \in Gens : (mapped = g /\ live[g] > 0) => \E w \in Workers : <<g, w>> \in handles

\* PeerAdded is emitted at most once per peer generation (mark_announced_once).
AnnouncedAtMostOnce ==
    \A g \in Gens : addedCount[g] <= 1

\* Event agreement:
\*   - Any mapped & announced peer has lastEvent = "added".
\*   - Any evicted & announced peer has lastEvent = "removed" (no stale PeerAdded
\*     after eviction; violated under SerializeLifecycle = FALSE / Opus B2).
\*   - Any unannounced peer never emits PeerRemoved (lastEvent = "none").
EventsAgree ==
    /\ \A g \in Gens : (mapped = g /\ announced[g]) => lastEvent[g] = "added"
    /\ \A g \in Gens : (evicted[g] /\ announced[g]) => lastEvent[g] = "removed"
    /\ \A g \in Gens : (~announced[g]) => lastEvent[g] = "none"

=============================================================================
