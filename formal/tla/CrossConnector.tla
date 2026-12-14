--------------------------- MODULE CrossConnector ---------------------------
(*
 * Formal model of concurrent peer connection admission across ManualConnector
 * and DirectConnector targeting the same peer with desired connection count Target.
 *
 * Pinned HEAD revision: d2df88dd
 * Modeled Rust source ranges:
 *   - easytier-core/src/peers/conn/peer_map.rs:59-122,164-370
 *       (PeerConnBudget incl. DirectClientSameProtocol scoping, PeerConnSlotState,
 *        PeerConnSlotGuard RAII release, PeerMap::try_reserve_conn_slot,
 *        PeerMap::try_drop_excess_conn, PeerMap::add_new_peer_conn_with_budget)
 *   - easytier-core/src/connectivity/manual/mod.rs:247-257,333-355,1219-1272,1468-1544
 *       (manual_post_admit_budget DirectClientSameProtocol scoping,
 *        missing_conns_for_url, reconnect_url ManualSlotBudget,
 *        admit_manual_tunnel try_reserve_conn_slot + pre-insert budget + try_drop_excess_conn)
 *   - easytier-core/src/connectivity/direct/mod.rs:680-693,1400-1460
 *       (missing_slots & SlotBudget, DirectConnector::admit
 *        try_reserve_conn_slot + pre-insert budget + try_drop_excess_conn + SlotReservationGuard)
 *
 * Controls:
 *   - CrossConnector_pass.cfg            (HEAD d2df88dd: SharedBudget = TRUE via
 *                                         PeerMap::try_reserve_conn_slot +
 *                                         try_drop_excess_conn -> MUST PASS)
 *   - CrossConnector_neg_independent.cfg (SharedBudget = FALSE: independent budgets
 *                                         overshoot Target -> MUST FAIL BoundedTotal)
 *)
EXTENDS Naturals

CONSTANTS
    Target,         \* Desired aggregate connections to the peer (e.g. 2)
    SharedBudget    \* TRUE = shared atomic per-peer budget; FALSE = independent budgets

VARIABLES
    live,           \* Current live connections to the peer
    sharedRem,      \* Shared remaining slot budget (used when SharedBudget = TRUE)
    manualInFlight, \* In-flight manual connector admission attempts
    directInFlight, \* In-flight direct connector admission attempts
    manualRounds,   \* Bounded reconnect rounds initiated by manual connector
    directRounds    \* Bounded reconnect rounds initiated by direct connector

vars == <<live, sharedRem, manualInFlight, directInFlight, manualRounds, directRounds>>

MaxRounds == 2

TypeOK ==
    /\ live \in Nat
    /\ sharedRem \in Nat
    /\ manualInFlight \in Nat
    /\ directInFlight \in Nat
    /\ manualRounds \in 0..MaxRounds
    /\ directRounds \in 0..MaxRounds

Init ==
    /\ live = 0
    /\ sharedRem = Target
    /\ manualInFlight = 0
    /\ directInFlight = 0
    /\ manualRounds = 0
    /\ directRounds = 0

\* Manual connector starts a reconnect round.
\* Under SharedBudget = TRUE (HEAD d2df88dd), it atomically claims shared slots
\* via PeerMap::try_reserve_conn_slot / try_drop_excess_conn.
\* Under SharedBudget = FALSE (pre-d2df88dd independent budgets), it computes
\* missing = max(1, Target - live) independently without coordinating with direct.
ManualStart ==
    /\ manualInFlight = 0
    /\ manualRounds < MaxRounds
    /\ IF SharedBudget THEN
           /\ sharedRem > 0
           /\ LET claim == sharedRem IN
              /\ manualInFlight' = claim
              /\ sharedRem' = 0
       ELSE
           /\ live < Target
           /\ LET missing == IF Target > live THEN Target - live ELSE 1 IN
              /\ manualInFlight' = missing
              /\ UNCHANGED sharedRem
    /\ manualRounds' = manualRounds + 1
    /\ UNCHANGED <<live, directInFlight, directRounds>>

\* Direct connector starts a reconnect round.
\* Under SharedBudget = TRUE (HEAD d2df88dd), it atomically claims shared slots
\* via PeerMap::try_reserve_conn_slot / try_drop_excess_conn.
\* Under SharedBudget = FALSE (pre-d2df88dd independent budgets), it initializes a
\* local remaining_slots = Target - live independently of manualInFlight.
DirectStart ==
    /\ directInFlight = 0
    /\ directRounds < MaxRounds
    /\ IF SharedBudget THEN
           /\ sharedRem > 0
           /\ LET claim == sharedRem IN
              /\ directInFlight' = claim
              /\ sharedRem' = 0
       ELSE
           /\ live < Target
           /\ directInFlight' = Target - live
           /\ UNCHANGED sharedRem
    /\ directRounds' = directRounds + 1
    /\ UNCHANGED <<live, manualInFlight, manualRounds>>

\* One in-flight manual attempt succeeds and commits a live connection.
ManualAdmitOk ==
    /\ manualInFlight > 0
    /\ manualInFlight' = manualInFlight - 1
    /\ live' = live + 1
    /\ UNCHANGED <<sharedRem, directInFlight, manualRounds, directRounds>>

\* One in-flight manual attempt fails or is cancelled (refunds shared slot if shared).
ManualAdmitFail ==
    /\ manualInFlight > 0
    /\ manualInFlight' = manualInFlight - 1
    /\ sharedRem' = IF SharedBudget THEN sharedRem + 1 ELSE sharedRem
    /\ UNCHANGED <<live, directInFlight, manualRounds, directRounds>>

\* One in-flight direct attempt succeeds and commits a live connection.
DirectAdmitOk ==
    /\ directInFlight > 0
    /\ directInFlight' = directInFlight - 1
    /\ live' = live + 1
    /\ UNCHANGED <<sharedRem, manualInFlight, manualRounds, directRounds>>

\* One in-flight direct attempt fails or is cancelled (refunds shared slot if shared).
DirectAdmitFail ==
    /\ directInFlight > 0
    /\ directInFlight' = directInFlight - 1
    /\ sharedRem' = IF SharedBudget THEN sharedRem + 1 ELSE sharedRem
    /\ UNCHANGED <<live, manualInFlight, manualRounds, directRounds>>

\* A live connection drops; frees a slot in the shared budget.
ConnDrop ==
    /\ live > 0
    /\ live' = live - 1
    /\ sharedRem' = IF SharedBudget THEN sharedRem + 1 ELSE sharedRem
    /\ UNCHANGED <<manualInFlight, directInFlight, manualRounds, directRounds>>

\* Quiescent stutter when both connectors have no in-flight work.
Quiescent ==
    /\ manualInFlight = 0
    /\ directInFlight = 0
    /\ UNCHANGED vars

Next ==
    \/ ManualStart
    \/ DirectStart
    \/ ManualAdmitOk
    \/ ManualAdmitFail
    \/ DirectAdmitOk
    \/ DirectAdmitFail
    \/ ConnDrop
    \/ Quiescent

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* Aggregate live connections across manual + direct never overshoot Target.
\* Violated when SharedBudget = FALSE (independent budgets reach live = 3..4 > Target = 2).
BoundedTotal == live <= Target

\* Under a shared budget, every slot is conserved across live, in-flight, and remaining.
BudgetConservation ==
    SharedBudget => (live + manualInFlight + directInFlight + sharedRem = Target)

=============================================================================
