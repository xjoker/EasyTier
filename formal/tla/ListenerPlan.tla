--------------------------- MODULE ListenerPlan ---------------------------
(*
 * Formal model of EasyTier listener planning and retry backoff:
 *   - IPv4/IPv6 shadow listener deduplication (no duplicate [::]:port entries)
 *   - Explicit must_succeed preservation (best-effort shadow never overrides or
 *     duplicates an explicit IPv6 listener)
 *   - Exponential retry backoff saturating at MaxBackoff and resetting on Ok(())
 *
 * Pinned HEAD revision: d2df88dd
 * Modeled Rust source ranges:
 *   - easytier-core/src/listener/plan.rs:44-86,154-297,359-375
 *       (ListenerPlan deduplication, IPv6 shadow generation, must_succeed)
 *   - easytier-core/src/listener/mod.rs:131-167,250-280
 *       (ListenerFactory::must_succeed, next_listen_retry_delay saturation & reset)
 *
 * Historical / mutation controls:
 *   - ListenerPlan_pass.cfg           (dedup + must_succeed + capped backoff -> MUST PASS)
 *   - ListenerPlan_neg_dup_shadow.cfg (shadow dedup disabled -> MUST FAIL NoDuplicateListeners)
 *   - ListenerPlan_neg_no_backoff.cfg (backoff cap disabled -> MUST FAIL BackoffBounded)
 *)
EXTENDS Naturals

CONSTANTS
    BaseBackoff,             \* Initial retry delay unit (1)
    MaxBackoff,              \* Saturated retry delay cap (8)
    DedupShadow,             \* TRUE: skip IPv6 shadow when explicit IPv6 already planned
    CapBackoff               \* TRUE: saturate exponential retry delay at MaxBackoff

VARIABLES
    phase,                   \* "plan" | "retry"
    explicitV4,              \* TRUE if 0.0.0.0:port explicitly configured
    explicitV6,              \* TRUE if [::]:port explicitly configured
    enableIpv6,              \* TRUE if IPv6 listener support is enabled
    schemeAllowsShadow,      \* TRUE for tcp/udp, FALSE for quic/faketcp
    plannedV6Count,          \* Number of [::]:port entries in ListenerPlan
    plannedV6MustSucceed,    \* must_succeed flag on planned [::]:port entry
    retryCount,              \* Consecutive listen failure count
    retryDelay               \* Current retry backoff delay (0 when healthy)

vars == <<phase, explicitV4, explicitV6, enableIpv6, schemeAllowsShadow,
          plannedV6Count, plannedV6MustSucceed, retryCount, retryDelay>>

TypeOK ==
    /\ phase \in {"plan", "retry"}
    /\ explicitV4 \in BOOLEAN
    /\ explicitV6 \in BOOLEAN
    /\ enableIpv6 \in BOOLEAN
    /\ schemeAllowsShadow \in BOOLEAN
    /\ plannedV6Count \in 0..2
    /\ plannedV6MustSucceed \in BOOLEAN
    /\ retryCount \in 0..6
    /\ retryDelay \in 0..64

Init ==
    /\ phase = "plan"
    /\ explicitV4 = FALSE
    /\ explicitV6 = FALSE
    /\ enableIpv6 = TRUE
    /\ schemeAllowsShadow = TRUE
    /\ plannedV6Count = 0
    /\ plannedV6MustSucceed = FALSE
    /\ retryCount = 0
    /\ retryDelay = 0

\* Build ListenerPlan for all combinations of explicit v4/v6, IPv6 flag, and scheme support.
BuildPlan ==
    /\ phase = "plan"
    /\ \E ev4 \in BOOLEAN, ev6 \in BOOLEAN, en6 \in BOOLEAN, allowS \in BOOLEAN :
        LET shadowWanted == ev4 /\ en6 /\ allowS
        IN
        /\ phase' = "retry"
        /\ explicitV4' = ev4
        /\ explicitV6' = ev6
        /\ enableIpv6' = en6
        /\ schemeAllowsShadow' = allowS
        /\ IF DedupShadow THEN
               IF ev6 THEN
                   /\ plannedV6Count' = 1
                   /\ plannedV6MustSucceed' = TRUE
               ELSE IF shadowWanted THEN
                   /\ plannedV6Count' = 1
                   /\ plannedV6MustSucceed' = FALSE
               ELSE
                   /\ plannedV6Count' = 0
                   /\ plannedV6MustSucceed' = FALSE
           ELSE
               \* Bug: appends IPv6 shadow even when explicit IPv6 listener is present
               /\ plannedV6Count' = (IF ev6 THEN 1 ELSE 0) + (IF shadowWanted THEN 1 ELSE 0)
               /\ plannedV6MustSucceed' = ev6
    /\ UNCHANGED <<retryCount, retryDelay>>

\* Listener bind/accept fails: double backoff delay, saturating at MaxBackoff.
ListenFail ==
    /\ phase = "retry"
    /\ retryCount < 6
    /\ LET rawDelay  == IF retryDelay = 0 THEN BaseBackoff ELSE retryDelay * 2
           nextDelay == IF CapBackoff /\ rawDelay > MaxBackoff
                        THEN MaxBackoff
                        ELSE rawDelay
       IN
       /\ retryCount' = retryCount + 1
       /\ retryDelay' = nextDelay
    /\ UNCHANGED <<phase, explicitV4, explicitV6, enableIpv6, schemeAllowsShadow,
                   plannedV6Count, plannedV6MustSucceed>>

\* Listener recovers (Ok(())): reset consecutive failures and retry delay to 0.
ListenOk ==
    /\ phase = "retry"
    /\ retryCount' = 0
    /\ retryDelay' = 0
    /\ UNCHANGED <<phase, explicitV4, explicitV6, enableIpv6, schemeAllowsShadow,
                   plannedV6Count, plannedV6MustSucceed>>

Next == BuildPlan \/ ListenFail \/ ListenOk

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* ListenerPlan never contains duplicate [::]:port entries.
NoDuplicateListeners ==
    plannedV6Count <= 1

\* An explicitly configured IPv6 listener is always present with must_succeed = TRUE.
ExplicitMustSucceedPreserved ==
    (phase = "retry" /\ explicitV6) => (plannedV6Count >= 1 /\ plannedV6MustSucceed)

\* Exponential retry backoff never exceeds MaxBackoff.
BackoffBounded ==
    retryDelay <= MaxBackoff

=============================================================================
