--------------------------- MODULE CrossConnector ---------------------------
(*
 * Formal model of concurrent peer connection admission across ManualConnector
 * and DirectConnector targeting the same peer with desired connection count Target.
 *
 * Pinned HEAD revision: e57e1e53
 * Modeled Rust source ranges:
 *   - easytier-core/src/connectivity/manual/mod.rs:209-220
 *       (missing_conns_for_url: desired.saturating_sub(current).max(1))
 *   - easytier-core/src/connectivity/manual/mod.rs:1084-1113
 *       (reconnect_url: spawns `slots` concurrent reconnect tasks)
 *   - easytier-core/src/connectivity/direct/mod.rs:638-651
 *       (missing_slots & batch-local Arc<AtomicUsize> remaining_slots)
 *   - easytier-core/src/connectivity/direct/mod.rs:1263-1284
 *       (DirectConnector::admit with SlotReservationGuard)
 *
 * Controls:
 *   - CrossConnector_pass.cfg            (SharedBudget = TRUE: unified per-peer
 *                                         reservation budget bounds live <= Target)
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
\* Under SharedBudget = TRUE, it atomically claims available shared slots.
\* Under SharedBudget = FALSE (manual/mod.rs:219, 1084-1102), it computes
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
\* Under SharedBudget = TRUE, it atomically claims available shared slots.
\* Under SharedBudget = FALSE (direct/mod.rs:646-651), it initializes a local
\* remaining_slots = Target - live independently of manualInFlight.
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
