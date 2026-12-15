---------------------------- MODULE FastFailover ----------------------------
(*
 * Formal model of EasyTier Route 1 Dual-IX (`ix_hk`, `ix_jp`) fast dead-peer
 * detection and failover with anti-flap hysteresis:
 *   - Consecutive missed keepalives >= MissThreshold marks primary (`ix_hk`)
 *     unusable and switches active route to healthy backup IX (`ix_jp`)
 *   - Anti-flap hysteresis: a single transient keepalive drop while primary is
 *     alive resets on the next pong and does NOT switch routes
 *   - Weak-fairness (WF) liveness: if primary dies, active route eventually
 *     fails over to healthy backup `ix_jp`
 *
 * Pinned HEAD revision: 029bfc0e
 * Modeled specification:
 *   - Route 1 Dual-IX (`ix_hk`, `ix_jp`) fast dead-peer detection,
 *     anti-flap hysteresis, and active-route eviction design
 *
 * Historical / mutation controls:
 *   - FastFailover_pass.cfg               (MissThreshold = 3 + eviction + WF liveness -> MUST PASS)
 *   - FastFailover_neg_spurious_flap.cfg  (MissThreshold = 1 flaps on single transient drop ->
 *                                          MUST FAIL NoSpuriousFlapOnSingleMiss)
 *   - FastFailover_neg_no_switch.cfg      (dead primary never evicted from active route ->
 *                                          MUST FAIL ActiveRouteValid)
 *)
EXTENDS Naturals

CONSTANTS
    MissThreshold,          \* Consecutive missed keepalives before declaring primary dead (e.g. 3)
    EvictDeadPrimary        \* TRUE: switch active route to backup when primary marked unusable

VARIABLES
    primaryAlive,           \* Ground-truth reachability of primary IX ("ix_hk")
    primaryUsable,          \* Detector health state for primary IX ("ix_hk")
    backupUsable,           \* Detector health state for backup IX ("ix_jp")
    consecutiveMisses,      \* Consecutive missed keepalives observed on primary (0..MissThreshold)
    activeRoute             \* Currently selected IX route ("ix_hk" | "ix_jp")

vars == <<primaryAlive, primaryUsable, backupUsable, consecutiveMisses, activeRoute>>

Peers == {"ix_hk", "ix_jp"}

TypeOK ==
    /\ primaryAlive \in BOOLEAN
    /\ primaryUsable \in BOOLEAN
    /\ backupUsable \in BOOLEAN
    /\ consecutiveMisses \in 0..MissThreshold
    /\ activeRoute \in Peers

Init ==
    /\ primaryAlive = TRUE
    /\ primaryUsable = TRUE
    /\ backupUsable = TRUE
    /\ consecutiveMisses = 0
    /\ activeRoute = "ix_hk"

\* Single transient keepalive drop while primary IX is actually alive.
TransientDrop ==
    /\ primaryAlive
    /\ primaryUsable
    /\ consecutiveMisses = 0
    /\ LET nextMisses == consecutiveMisses + 1 IN
       /\ consecutiveMisses' = nextMisses
       /\ IF nextMisses >= MissThreshold THEN
              /\ primaryUsable' = FALSE
              /\ activeRoute' = IF EvictDeadPrimary THEN "ix_jp" ELSE activeRoute
          ELSE
              /\ UNCHANGED <<primaryUsable, activeRoute>>
    /\ UNCHANGED <<primaryAlive, backupUsable>>

\* Next pong arrives from alive primary IX -> resets consecutive miss counter (anti-flap).
ReceivePong ==
    /\ primaryAlive
    /\ primaryUsable
    /\ consecutiveMisses > 0
    /\ consecutiveMisses' = 0
    /\ UNCHANGED <<primaryAlive, primaryUsable, backupUsable, activeRoute>>

\* Primary IX link/node fails.
PrimaryCrash ==
    /\ primaryAlive
    /\ primaryAlive' = FALSE
    /\ UNCHANGED <<primaryUsable, backupUsable, consecutiveMisses, activeRoute>>

\* Keepalive probe misses against dead primary IX; once consecutive misses reach
\* MissThreshold, mark primary unusable and evict it to healthy backup `ix_jp`.
KeepaliveMissDead ==
    /\ ~primaryAlive
    /\ primaryUsable
    /\ consecutiveMisses < MissThreshold
    /\ LET nextMisses == consecutiveMisses + 1 IN
       /\ consecutiveMisses' = nextMisses
       /\ IF nextMisses >= MissThreshold THEN
              /\ primaryUsable' = FALSE
              /\ activeRoute' = IF EvictDeadPrimary THEN "ix_jp" ELSE activeRoute
          ELSE
              /\ UNCHANGED <<primaryUsable, activeRoute>>
    /\ UNCHANGED <<primaryAlive, backupUsable>>

\* Steady-state heartbeat once primary has been declared unusable (prevents TLC deadlock).
BackupSteadyHeartbeat ==
    /\ ~primaryUsable
    /\ UNCHANGED vars

Next ==
    \/ TransientDrop
    \/ ReceivePong
    \/ PrimaryCrash
    \/ KeepaliveMissDead
    \/ BackupSteadyHeartbeat

Spec == Init /\ [][Next]_vars

\* Fair specification: keepalive probes continue firing against a dead primary.
FairSpec ==
    Spec /\ WF_vars(KeepaliveMissDead)

\* --- Safety Invariants ---

\* Anti-flap hysteresis: a single transient drop while primary is alive must never
\* cause a spurious switch away from primary IX.
NoSpuriousFlapOnSingleMiss ==
    primaryAlive => (activeRoute = "ix_hk")

\* Active route must always point to a peer considered usable by the detector.
ActiveRouteValid ==
    /\ activeRoute \in Peers
    /\ (activeRoute = "ix_hk") => primaryUsable
    /\ (activeRoute = "ix_jp") => backupUsable

\* --- Liveness Property (checked under FairSpec) ---

\* Whenever primary IX dies, the active route eventually switches to backup `ix_jp`.
EventualFailoverWhenPrimaryDead ==
    (~primaryAlive) ~> (activeRoute = "ix_jp")

=============================================================================
