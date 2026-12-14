------------------------------ MODULE SlotsHead ------------------------------
(*
 * Formal model of DirectConnector slot reservation & RAII refund guard.
 *
 * Pinned HEAD revision: e57e1e53
 * Modeled Rust source ranges:
 *   - easytier-core/src/connectivity/direct/mod.rs:98-128
 *       (try_claim_slot, SlotReservationGuard::try_claim, commit, Drop)
 *   - easytier-core/src/connectivity/direct/mod.rs:1000-1004
 *       (peer-mismatch slot refund after commit)
 *   - easytier-core/src/connectivity/direct/mod.rs:1263-1284
 *       (DirectConnector::admit)
 *
 * Historical controls:
 *   - SlotsHead_pass.cfg        (HEAD: lazy then(|| ...), RAII Drop refund)
 *   - SlotsHead_neg_eager.cfg   (3e7b3067: eager then_some over-refunds on failed claim)
 *   - SlotsHead_neg_noraii.cfg  (08495224: no RAII Drop leaks slot on task cancel)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,          \* Set of concurrent direct-connect workers
    Capacity,         \* Initial remaining_slots budget (>= 1)
    EagerThenSome,    \* TRUE models 3e7b3067 eager then_some bug; FALSE is HEAD lazy then(|| ...)
    RaiiDropRefund    \* TRUE is HEAD RAII Drop; FALSE models 08495224 missing cancel refund

VARIABLES
    rem,              \* AtomicUsize remaining_slots
    pc,               \* Per-worker lifecycle state
    admitted          \* Count of live committed connections for dst_peer_id

vars == <<rem, pc, admitted>>

States == {"idle", "claimed", "committed", "done", "cancelled", "failed"}
Terminal == {"done", "cancelled", "failed"}

TypeOK ==
    /\ rem \in Nat
    /\ pc \in [Workers -> States]
    /\ admitted \in Nat

Init ==
    /\ rem = Capacity
    /\ pc = [w \in Workers |-> "idle"]
    /\ admitted = 0

\* SlotReservationGuard::try_claim succeeds (fetch_update checked_sub(1) == Ok)
TryClaimOk(w) ==
    /\ pc[w] = "idle"
    /\ rem > 0
    /\ rem' = rem - 1
    /\ pc' = [pc EXCEPT ![w] = "claimed"]
    /\ UNCHANGED admitted

\* SlotReservationGuard::try_claim fails (remaining_slots == 0).
\* Under EagerThenSome (3e7b3067), `false.then_some(Self { remaining, committed: false })`
\* eagerly constructs the guard and immediately drops it, calling fetch_add(1).
TryClaimFail(w) ==
    /\ pc[w] = "idle"
    /\ rem = 0
    /\ rem' = IF EagerThenSome THEN rem + 1 ELSE rem
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED admitted

\* add_client_tunnel_with_peer_id_hint succeeds and slot_guard.commit() runs.
AdmitOk(w) ==
    /\ pc[w] = "claimed"
    /\ pc' = [pc EXCEPT ![w] = "committed"]
    /\ admitted' = admitted + 1
    /\ UNCHANGED rem

\* add_client_tunnel_with_peer_id_hint returns Err; both RAII and pre-RAII refund on Err.
AdmitErr(w) ==
    /\ pc[w] = "claimed"
    /\ rem' = rem + 1
    /\ pc' = [pc EXCEPT ![w] = "failed"]
    /\ UNCHANGED admitted

\* Future cancelled while awaiting add_client_tunnel_with_peer_id_hint.
\* Only RAII Drop refunds the slot; 08495224 leaked it.
Cancel(w) ==
    /\ pc[w] = "claimed"
    /\ rem' = IF RaiiDropRefund THEN rem + 1 ELSE rem
    /\ pc' = [pc EXCEPT ![w] = "cancelled"]
    /\ UNCHANGED admitted

\* Admitted peer_id != dst_peer_id (direct/mod.rs:1000-1004): close conn and refund slot.
PeerMismatch(w) ==
    /\ pc[w] = "committed"
    /\ admitted > 0
    /\ rem' = rem + 1
    /\ admitted' = admitted - 1
    /\ pc' = [pc EXCEPT ![w] = "done"]

\* Admitted peer_id == dst_peer_id: keep connection, worker completes.
FinishCommitted(w) ==
    /\ pc[w] = "committed"
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<rem, admitted>>

\* Quiescent stutter once every worker reaches a terminal state.
Quiescent ==
    /\ \A w \in Workers : pc[w] \in Terminal
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers :
        \/ TryClaimOk(w)
        \/ TryClaimFail(w)
        \/ AdmitOk(w)
        \/ AdmitErr(w)
        \/ Cancel(w)
        \/ PeerMismatch(w)
        \/ FinishCommitted(w)
    \/ Quiescent

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants (none implied by action guards) ---

InFlight == Cardinality({w \in Workers : pc[w] = "claimed"})

\* Every slot is accounted for: either still available, held in-flight, or committed.
Conservation == rem + InFlight + admitted = Capacity

\* Live admitted connections never exceed the target slot budget.
Bound == admitted <= Capacity

\* Remaining slots never exceed the initial budget (catches over-refund).
NoOverflow == rem <= Capacity

=============================================================================
