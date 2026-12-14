------------------------------ MODULE SlotsHead ------------------------------
(*
 * Formal model of DirectConnector closed-aware SlotBudget & RAII refund guard.
 *
 * Pinned HEAD revision: d2df88dd
 * Modeled Rust source ranges:
 *   - easytier-core/src/connectivity/direct/mod.rs:97-169
 *       (SlotBudgetState, SlotBudget::new/remaining/is_exhausted/close/refund,
 *        SlotReservationGuard::try_claim, commit, Drop)
 *   - easytier-core/src/connectivity/direct/mod.rs:1093-1097
 *       (peer-mismatch slot refund after commit)
 *   - easytier-core/src/connectivity/direct/mod.rs:1400-1449
 *       (DirectConnector::admit: try_reserve_conn_slot / try_drop_excess_conn
 *        calling remaining_slots.close() + SlotReservationGuard)
 *   - easytier-core/src/connectivity/manual/mod.rs:259-331
 *       (identical closed-aware ManualSlotBudget + ManualSlotReservationGuard)
 *
 * Historical / mutation controls:
 *   - SlotsHead_pass.cfg          (HEAD d2df88dd: lazy claim + RAII Drop +
 *                                  closed-aware SlotBudget -> MUST PASS)
 *   - SlotsHead_neg_eager.cfg     (3e7b3067: eager then_some over-refunds on
 *                                  failed claim -> MUST FAIL Conservation)
 *   - SlotsHead_neg_noraii.cfg    (08495224: no RAII Drop leaks slot on task
 *                                  cancel -> MUST FAIL Conservation)
 *   - SlotsHead_neg_resurrect.cfg (Opus A5: store(0) without closed flag lets
 *                                  late RAII drop refund resurrect slots after
 *                                  close() -> MUST FAIL Conservation)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,          \* Set of concurrent direct-connect workers
    Capacity,         \* Initial remaining_slots budget (>= 1)
    EagerThenSome,    \* TRUE models 3e7b3067 eager then_some bug; FALSE is HEAD
    RaiiDropRefund,   \* TRUE is HEAD RAII Drop; FALSE models 08495224 cancel leak
    ClosedFlag        \* TRUE is HEAD closed-aware SlotBudget; FALSE models Opus A5 store(0)

VARIABLES
    rem,              \* Remaining slot budget
    closed,           \* Ground-truth flag: TRUE once SlotBudget::close() was called
    pc,               \* Per-worker lifecycle state
    admitted          \* Count of live committed connections for dst_peer_id

vars == <<rem, closed, pc, admitted>>

States == {"idle", "claimed", "committed", "done", "cancelled", "failed"}
Terminal == {"done", "cancelled", "failed"}

\* Under ClosedFlag = TRUE (HEAD d2df88dd), SlotBudget::refund() is a no-op once closed.
\* Under ClosedFlag = FALSE (Opus A5 store(0) bug), refund() increments rem even after close().
RefundedRem == IF ClosedFlag /\ closed THEN rem ELSE rem + 1

TypeOK ==
    /\ rem \in Nat
    /\ closed \in BOOLEAN
    /\ pc \in [Workers -> States]
    /\ admitted \in Nat

Init ==
    /\ rem = Capacity
    /\ closed = FALSE
    /\ pc = [w \in Workers |-> "idle"]
    /\ admitted = 0

\* SlotReservationGuard::try_claim succeeds (direct/mod.rs:145-156)
TryClaimOk(w) ==
    /\ pc[w] = "idle"
    /\ rem > 0
    /\ ~(ClosedFlag /\ closed)
    /\ rem' = rem - 1
    /\ pc' = [pc EXCEPT ![w] = "claimed"]
    /\ UNCHANGED <<closed, admitted>>

\* SlotReservationGuard::try_claim fails (closed or remaining == 0).
\* Under EagerThenSome (3e7b3067), eager guard construction immediately drops and refunds.
TryClaimFail(w) ==
    /\ pc[w] = "idle"
    /\ (rem = 0 \/ (ClosedFlag /\ closed))
    /\ rem' = IF EagerThenSome THEN RefundedRem ELSE rem
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<closed, admitted>>

\* External exhaustion (try_reserve_conn_slot == None or try_drop_excess_conn == true)
\* closes the batch-local SlotBudget (direct/mod.rs:125-129, 1421, 1443).
CloseBudget ==
    /\ ~closed
    /\ closed' = TRUE
    /\ rem' = 0
    /\ UNCHANGED <<pc, admitted>>

\* add_client_tunnel_with_peer_id_hint succeeds and slot_guard.commit() runs.
AdmitOk(w) ==
    /\ pc[w] = "claimed"
    /\ pc' = [pc EXCEPT ![w] = "committed"]
    /\ admitted' = admitted + 1
    /\ UNCHANGED <<rem, closed>>

\* add_client_tunnel_with_peer_id_hint returns Err; RAII Drop calls budget.refund().
AdmitErr(w) ==
    /\ pc[w] = "claimed"
    /\ rem' = RefundedRem
    /\ pc' = [pc EXCEPT ![w] = "failed"]
    /\ UNCHANGED <<closed, admitted>>

\* Future cancelled while awaiting add_client_tunnel_with_peer_id_hint.
\* Only RAII Drop calls budget.refund(); 08495224 leaked it.
Cancel(w) ==
    /\ pc[w] = "claimed"
    /\ rem' = IF RaiiDropRefund THEN RefundedRem ELSE rem
    /\ pc' = [pc EXCEPT ![w] = "cancelled"]
    /\ UNCHANGED <<closed, admitted>>

\* Admitted peer_id != dst_peer_id (direct/mod.rs:1093-1097): close conn and refund slot.
PeerMismatch(w) ==
    /\ pc[w] = "committed"
    /\ admitted > 0
    /\ rem' = RefundedRem
    /\ admitted' = admitted - 1
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED closed

\* Admitted peer_id == dst_peer_id: keep connection, worker completes.
FinishCommitted(w) ==
    /\ pc[w] = "committed"
    /\ pc' = [pc EXCEPT ![w] = "done"]
    /\ UNCHANGED <<rem, closed, admitted>>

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
    \/ CloseBudget
    \/ Quiescent

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants (none implied by action guards) ---

InFlight == Cardinality({w \in Workers : pc[w] = "claimed"})

\* While open, every slot is accounted for across remaining, in-flight, and admitted.
\* Once closed, remaining must stay permanently 0 (no late RAII drop resurrection).
Conservation ==
    IF closed THEN rem = 0
    ELSE rem + InFlight + admitted = Capacity

\* Live admitted connections never exceed the target slot budget.
Bound == admitted <= Capacity

\* Remaining slots never exceed the initial budget (catches over-refund).
NoOverflow == rem <= Capacity

=============================================================================
