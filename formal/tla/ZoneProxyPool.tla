--------------------------- MODULE ZoneProxyPool ---------------------------
(*
 * Formal model of EasyTier zone-proxy pool concurrency and lifecycle:
 *   - Pool-wide 3-permit racer semaphore (ZONE_PROXY_MAX_CONCURRENT_RACERS = 3)
 *   - Concurrent callers racing dials with RAII permit release on win, timeout,
 *     or cancellation
 *   - Failure cooldown -> degraded fast re-probe -> healthy recovery lifecycle
 *   - Strategy target parallelism clamped to 1..=8 (ZONE_PROXY_MAX_TARGET_PARALLEL)
 *   - Weak fairness (WF) liveness: every acquired permit is eventually returned
 *
 * Pinned HEAD revision: 7d972451
 * Modeled Rust source ranges:
 *   - easytier/src/tunnel/proxy_connector.rs:58
 *       (ZONE_PROXY_MAX_CONCURRENT_RACERS = 3)
 *   - easytier/src/tunnel/proxy_connector.rs:607-649
 *       (target_parallel strategy bounds 1..=8)
 *   - easytier/src/tunnel/proxy_connector.rs:887-915,1134-1225
 *       (ZoneProxyPool semaphore, failure cooldown, RAII cooldown guard)
 *   - easytier/src/tunnel/proxy_connector.rs:1425-1435,1540-1545
 *       (degraded fast re-probe and recovery)
 *   - easytier/src/tunnel/proxy_connector.rs:1619-1795
 *       (acquire_owned + racing dial loop)
 *
 * Historical / mutation controls:
 *   - ZoneProxyPool_pass.cfg            (RAII permit release + WF liveness -> MUST PASS)
 *   - ZoneProxyPool_neg_permit_leak.cfg (cancelled waiter drops without releasing permit ->
 *                                        MUST FAIL NoPermitLeak)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Callers,                 \* Set of concurrent caller IDs (e.g. {"c1","c2","c3","c4"})
    MaxPermits,              \* Pool-wide semaphore capacity (3)
    MaxTarget,               \* Maximum target parallel connections (8)
    ReleaseOnCancel          \* TRUE: RAII drop releases permit; FALSE: leaked on cancel

VARIABLES
    permits,                 \* Available permits in racer_semaphore (0..MaxPermits)
    callerState,             \* [Callers -> {"idle", "holding", "leaked"}]
    profileState,            \* "healthy" | "cooldown" | "degraded"
    targetParallel           \* Active strategy target parallelism (1..MaxTarget)

vars == <<permits, callerState, profileState, targetParallel>>

CallerStates == {"idle", "holding", "leaked"}
ProfileStates == {"healthy", "cooldown", "degraded"}
Strategies == {"url_test", "load_balance", "fallback"}

HoldingCallers == {c \in Callers : callerState[c] = "holding"}

Clamp(x, lo, hi) ==
    IF x < lo THEN lo
    ELSE IF x > hi THEN hi
    ELSE x

\* Mirrors target_parallel calculation in proxy_connector.rs:607-649
ComputeTarget(strategy, rawDesired) ==
    LET stratCap ==
            IF strategy = "url_test" THEN 4
            ELSE IF strategy = "fallback" THEN 2
            ELSE MaxTarget
    IN Clamp(Clamp(rawDesired, 1, stratCap), 1, MaxTarget)

TypeOK ==
    /\ permits \in 0..MaxPermits
    /\ callerState \in [Callers -> CallerStates]
    /\ profileState \in ProfileStates
    /\ targetParallel \in 1..MaxTarget

Init ==
    /\ permits = MaxPermits
    /\ callerState = [c \in Callers |-> "idle"]
    /\ profileState = "healthy"
    /\ targetParallel = 2

\* Caller acquires one permit from the pool-wide racer semaphore.
Acquire(c) ==
    /\ callerState[c] = "idle"
    /\ permits > 0
    /\ permits' = permits - 1
    /\ callerState' = [callerState EXCEPT ![c] = "holding"]
    /\ UNCHANGED <<profileState, targetParallel>>

\* Dial succeeds: RAII permit dropped (returned to semaphore), profile marked healthy.
CompleteWin(c) ==
    /\ callerState[c] = "holding"
    /\ permits' = permits + 1
    /\ callerState' = [callerState EXCEPT ![c] = "idle"]
    /\ profileState' = "healthy"
    /\ UNCHANGED targetParallel

\* Dial times out or fails: RAII permit returned, profile enters failure cooldown.
TimeoutOrFail(c) ==
    /\ callerState[c] = "holding"
    /\ permits' = permits + 1
    /\ callerState' = [callerState EXCEPT ![c] = "idle"]
    /\ profileState' = "cooldown"
    /\ UNCHANGED targetParallel

\* Caller is cancelled (e.g. another racer won or caller aborted).
Cancel(c) ==
    /\ callerState[c] = "holding"
    /\ IF ReleaseOnCancel THEN
           /\ permits' = permits + 1
           /\ callerState' = [callerState EXCEPT ![c] = "idle"]
       ELSE
           \* Bug: cancelled waiter forgets to release owned semaphore permit
           /\ permits' = permits
           /\ callerState' = [callerState EXCEPT ![c] = "leaked"]
    /\ profileState' = "cooldown"
    /\ UNCHANGED targetParallel

FinishHolding(c) ==
    CompleteWin(c) \/ TimeoutOrFail(c) \/ Cancel(c)

\* Failure cooldown window expires -> profile transitions to degraded fast re-probe.
CooldownExpire ==
    /\ profileState = "cooldown"
    /\ profileState' = "degraded"
    /\ UNCHANGED <<permits, callerState, targetParallel>>

\* Degraded fast re-probe succeeds -> profile returns to healthy.
ProbeRecover ==
    /\ profileState = "degraded"
    /\ profileState' = "healthy"
    /\ UNCHANGED <<permits, callerState, targetParallel>>

\* Recompute strategy target parallelism for any raw desired count (0..10).
RecomputeTarget ==
    /\ \E s \in Strategies, raw \in 0..10 :
        targetParallel' = ComputeTarget(s, raw)
    /\ UNCHANGED <<permits, callerState, profileState>>

Next ==
    \/ \E c \in Callers : Acquire(c) \/ FinishHolding(c)
    \/ CooldownExpire
    \/ ProbeRecover
    \/ RecomputeTarget

Spec == Init /\ [][Next]_vars

\* Fair specification: every caller holding a permit eventually completes, times out, or cancels.
FairSpec ==
    Spec /\ \A c \in Callers : WF_vars(FinishHolding(c))

\* --- Safety Invariants ---

\* Available permits and active holders never exceed the 3-permit pool cap.
SemaphoreBound ==
    /\ permits >= 0
    /\ permits <= MaxPermits
    /\ Cardinality(HoldingCallers) <= MaxPermits

\* Target parallelism is strictly bounded to 1..=8.
TargetBound ==
    /\ targetParallel >= 1
    /\ targetParallel <= MaxTarget

\* Conservation of permits: available + currently held always equals MaxPermits.
NoPermitLeak ==
    permits + Cardinality(HoldingCallers) = MaxPermits

\* --- Liveness Property (checked under FairSpec) ---

\* Every caller that acquires a permit eventually returns it and becomes idle.
EventualPermitReturn ==
    \A c \in Callers : (callerState[c] = "holding") ~> (callerState[c] = "idle")

=============================================================================
