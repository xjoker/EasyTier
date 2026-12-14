--------------------------- MODULE CrossConnector ---------------------------
(*
 * Formal model of concurrent per-protocol peer connection admission across
 * ManualConnector and DirectConnector targeting the same peer across two
 * protocols ({"tcp", "udp"}) with desired connection count Target per protocol
 * bucket.
 *
 * Pinned HEAD revision: 89c7da54
 * Modeled Rust source ranges:
 *   - easytier-core/src/peers/conn/peer_map.rs:59-122,164-372
 *       (PeerConnBudget incl. DirectClientProtocol & DirectClientSameProtocol
 *        per-protocol scoping at lines 187-195,230-242,277-297;
 *        PeerConnSlotState, PeerConnSlotGuard RAII release,
 *        PeerMap::try_reserve_conn_slot, PeerMap::try_drop_excess_conn,
 *        PeerMap::add_new_peer_conn_with_budget)
 *   - easytier-core/src/connectivity/manual/mod.rs:247-257,333-355,1219-1272,1468-1544
 *       (manual_post_admit_budget DirectClientSameProtocol scoping,
 *        missing_conns_for_url, reconnect_url ManualSlotBudget,
 *        admit_manual_tunnel try_reserve_conn_slot + pre-insert budget + try_drop_excess_conn)
 *   - easytier-core/src/connectivity/direct/mod.rs:680-693,1400-1458
 *       (missing_slots & SlotBudget, DirectConnector::admit
 *        try_reserve_conn_slot + pre-insert budget + try_drop_excess_conn + SlotReservationGuard)
 *
 * Controls:
 *   - CrossConnector_pass.cfg                (HEAD 89c7da54: SharedBudget = TRUE,
 *                                             ScopePerProtocol = TRUE -> MUST PASS
 *                                             BoundedPerProtocol, NoCrossProtocolSelfKill,
 *                                             BudgetConservation)
 *   - CrossConnector_neg_independent.cfg     (SharedBudget = FALSE, ScopePerProtocol = TRUE:
 *                                             same-protocol Manual + Direct independent
 *                                             budgets overshoot Target -> MUST FAIL
 *                                             BoundedPerProtocol)
 *   - CrossConnector_neg_cross_proto_kill.cfg (SharedBudget = TRUE, ScopePerProtocol = FALSE:
 *                                             aggregate cross-protocol check causes newly
 *                                             admitted tcp conn to self-kill when udp is
 *                                             already live -> MUST FAIL
 *                                             NoCrossProtocolSelfKill)
 *)
EXTENDS Naturals

CONSTANTS
    Target,           \* Desired connections per protocol bucket (e.g. 1)
    SharedBudget,     \* TRUE = shared pre-insert atomic per-protocol budget; FALSE = independent
    ScopePerProtocol  \* TRUE = DirectClientSameProtocol scoped per protocol (89c7da54);
                      \* FALSE = aggregate cross-protocol count (Opus B1 self-kill bug)

Protos == {"tcp", "udp"}

VARIABLES
    live,                 \* [Protos -> Nat]: live connections per protocol
    sharedRem,            \* [Protos -> Nat]: remaining shared slot budget per protocol
    manualInFlight,       \* [Protos -> Nat]: in-flight manual attempts per protocol
    directInFlight,       \* [Protos -> Nat]: in-flight direct attempts per protocol
    manualRounds,         \* [Protos -> 0..MaxRounds]: bounded manual reconnect rounds
    directRounds,         \* [Protos -> 0..MaxRounds]: bounded direct reconnect rounds
    crossProtoSelfKilled  \* BOOLEAN: TRUE if a newly admitted conn of proto p was
                          \* dropped while live[p] < Target because another proto was live

vars == <<live, sharedRem, manualInFlight, directInFlight,
          manualRounds, directRounds, crossProtoSelfKilled>>

MaxRounds == 2

TotalLive == live["tcp"] + live["udp"]

TypeOK ==
    /\ live \in [Protos -> Nat]
    /\ sharedRem \in [Protos -> Nat]
    /\ manualInFlight \in [Protos -> Nat]
    /\ directInFlight \in [Protos -> Nat]
    /\ manualRounds \in [Protos -> 0..MaxRounds]
    /\ directRounds \in [Protos -> 0..MaxRounds]
    /\ crossProtoSelfKilled \in BOOLEAN

Init ==
    /\ live = [p \in Protos |-> 0]
    /\ sharedRem = [p \in Protos |-> Target]
    /\ manualInFlight = [p \in Protos |-> 0]
    /\ directInFlight = [p \in Protos |-> 0]
    /\ manualRounds = [p \in Protos |-> 0]
    /\ directRounds = [p \in Protos |-> 0]
    /\ crossProtoSelfKilled = FALSE

\* Manual connector starts a reconnect round for protocol p.
\* Under SharedBudget = TRUE (89c7da54), it atomically claims from p's shared
\* pre-insert slot budget via PeerMap::try_reserve_conn_slot /
\* add_new_peer_conn_with_budget (resolved to DirectClientProtocol { p, Target }).
\* Under SharedBudget = FALSE, it computes missing = Target - live[p] locally
\* without coordinating with DirectConnector.
ManualStart(p) ==
    /\ manualInFlight[p] = 0
    /\ manualRounds[p] < MaxRounds
    /\ IF SharedBudget THEN
           /\ sharedRem[p] > 0
           /\ LET claim == sharedRem[p] IN
              /\ manualInFlight' = [manualInFlight EXCEPT ![p] = claim]
              /\ sharedRem' = [sharedRem EXCEPT ![p] = 0]
       ELSE
           /\ live[p] < Target
           /\ manualInFlight' = [manualInFlight EXCEPT ![p] = Target - live[p]]
           /\ UNCHANGED sharedRem
    /\ manualRounds' = [manualRounds EXCEPT ![p] = @ + 1]
    /\ UNCHANGED <<live, directInFlight, directRounds, crossProtoSelfKilled>>

\* Direct connector starts a reconnect round for protocol p.
\* Under SharedBudget = TRUE (89c7da54), it atomically claims from p's shared
\* pre-insert slot budget. Under SharedBudget = FALSE, it uses an independent
\* local SlotBudget = Target - live[p].
DirectStart(p) ==
    /\ directInFlight[p] = 0
    /\ directRounds[p] < MaxRounds
    /\ IF SharedBudget THEN
           /\ sharedRem[p] > 0
           /\ LET claim == sharedRem[p] IN
              /\ directInFlight' = [directInFlight EXCEPT ![p] = claim]
              /\ sharedRem' = [sharedRem EXCEPT ![p] = 0]
       ELSE
           /\ live[p] < Target
           /\ directInFlight' = [directInFlight EXCEPT ![p] = Target - live[p]]
           /\ UNCHANGED sharedRem
    /\ directRounds' = [directRounds EXCEPT ![p] = @ + 1]
    /\ UNCHANGED <<live, manualInFlight, manualRounds, crossProtoSelfKilled>>

\* One in-flight manual attempt for protocol p completes handshake and enters
\* admission (add_new_peer_conn_with_budget + try_drop_excess_conn).
\* Under ScopePerProtocol = TRUE (89c7da54), DirectClientSameProtocol resolves to
\* protocol p's bucket (peer_map.rs:187-195,230-242,277-295), so admitting tcp
\* while udp is live succeeds and never drops tcp or udp.
\* Under ScopePerProtocol = FALSE (Opus B1), counting all protocols together
\* against Target causes try_drop_excess_conn to self-kill the newly admitted p
\* connection even though live[p] < Target.
ManualAdmitOk(p) ==
    /\ manualInFlight[p] > 0
    /\ manualInFlight' = [manualInFlight EXCEPT ![p] = @ - 1]
    /\ IF ~ScopePerProtocol /\ (TotalLive + 1 > Target) /\ (live[p] < Target) THEN
           /\ live' = live
           /\ sharedRem' = IF SharedBudget
                           THEN [sharedRem EXCEPT ![p] = @ + 1]
                           ELSE sharedRem
           /\ crossProtoSelfKilled' = TRUE
       ELSE
           /\ live' = [live EXCEPT ![p] = @ + 1]
           /\ UNCHANGED <<sharedRem, crossProtoSelfKilled>>
    /\ UNCHANGED <<directInFlight, manualRounds, directRounds>>

\* One in-flight manual attempt for protocol p fails or is cancelled
\* (RAII PeerConnSlotGuard refunds the shared per-protocol slot).
ManualAdmitFail(p) ==
    /\ manualInFlight[p] > 0
    /\ manualInFlight' = [manualInFlight EXCEPT ![p] = @ - 1]
    /\ sharedRem' = IF SharedBudget
                    THEN [sharedRem EXCEPT ![p] = @ + 1]
                    ELSE sharedRem
    /\ UNCHANGED <<live, directInFlight, manualRounds, directRounds, crossProtoSelfKilled>>

\* One in-flight direct attempt for protocol p completes handshake and enters
\* admission. Symmetric with ManualAdmitOk(p).
DirectAdmitOk(p) ==
    /\ directInFlight[p] > 0
    /\ directInFlight' = [directInFlight EXCEPT ![p] = @ - 1]
    /\ IF ~ScopePerProtocol /\ (TotalLive + 1 > Target) /\ (live[p] < Target) THEN
           /\ live' = live
           /\ sharedRem' = IF SharedBudget
                           THEN [sharedRem EXCEPT ![p] = @ + 1]
                           ELSE sharedRem
           /\ crossProtoSelfKilled' = TRUE
       ELSE
           /\ live' = [live EXCEPT ![p] = @ + 1]
           /\ UNCHANGED <<sharedRem, crossProtoSelfKilled>>
    /\ UNCHANGED <<manualInFlight, manualRounds, directRounds>>

\* One in-flight direct attempt for protocol p fails or is cancelled.
DirectAdmitFail(p) ==
    /\ directInFlight[p] > 0
    /\ directInFlight' = [directInFlight EXCEPT ![p] = @ - 1]
    /\ sharedRem' = IF SharedBudget
                    THEN [sharedRem EXCEPT ![p] = @ + 1]
                    ELSE sharedRem
    /\ UNCHANGED <<live, manualInFlight, manualRounds, directRounds, crossProtoSelfKilled>>

\* A live connection of protocol p drops, freeing a slot in p's shared budget.
ConnDrop(p) ==
    /\ live[p] > 0
    /\ live' = [live EXCEPT ![p] = @ - 1]
    /\ sharedRem' = IF SharedBudget
                    THEN [sharedRem EXCEPT ![p] = @ + 1]
                    ELSE sharedRem
    /\ UNCHANGED <<manualInFlight, directInFlight, manualRounds, directRounds, crossProtoSelfKilled>>

\* Quiescent stutter when no connector has in-flight work on any protocol.
Quiescent ==
    /\ \A p \in Protos : manualInFlight[p] = 0 /\ directInFlight[p] = 0
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Protos :
           \/ ManualStart(p)
           \/ DirectStart(p)
           \/ ManualAdmitOk(p)
           \/ ManualAdmitFail(p)
           \/ DirectAdmitOk(p)
           \/ DirectAdmitFail(p)
           \/ ConnDrop(p)
    \/ Quiescent

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* Live connections in every protocol bucket never exceed Target.
\* Violated when SharedBudget = FALSE (independent same-protocol Manual + Direct
\* budgets overshoot live["tcp"] > Target).
BoundedPerProtocol ==
    \A p \in Protos : live[p] <= Target

\* Admitting tcp while udp is live (or vice versa) never drops either connection.
\* Violated when ScopePerProtocol = FALSE (Opus B1: aggregate count > Target
\* causes the newly admitted protocol connection to self-kill).
NoCrossProtocolSelfKill ==
    ~crossProtoSelfKilled

\* Under a shared per-protocol budget, every slot in every protocol bucket is
\* conserved across live, in-flight, and remaining.
BudgetConservation ==
    SharedBudget =>
        \A p \in Protos :
            live[p] + manualInFlight[p] + directInFlight[p] + sharedRem[p] = Target

=============================================================================
