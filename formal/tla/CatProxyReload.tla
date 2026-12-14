--------------------------- MODULE CatProxyReload ---------------------------
(*
 * Formal model of EasyTier cat_proxy hot reload, DNS decision cache generation
 * fencing, and Priority exit-group failover semantics:
 *   - Atomic ArcSwap<CatProxySnapshot> swap serialized by reload_lock
 *   - Monotonic generation counter on IpDecisionCache to fence stale in-flight
 *     DNS queries completing after a config reload
 *   - Priority exit failover with fail-action: reject | default, never picking
 *     an unusable exit candidate
 *
 * Pinned HEAD revision: d2df88dd
 * Modeled Rust source ranges:
 *   - easytier-core/src/cat_proxy/mod.rs:131-285
 *       (CatProxyRuntime, ArcSwap<CatProxySnapshot>, reload_from_file, resolve_ipv4)
 *   - easytier-core/src/cat_proxy/decision.rs:29-220
 *       (IpDecisionCache current_generation / advance_generation_and_clear /
 *        record_if_generation / lookup_and_touch_for_generation)
 *   - easytier-core/src/cat_proxy/dns.rs:50-226
 *       (SplitDnsHandler in-flight DNS resolution with generation-fenced cache writes)
 *   - easytier-core/src/peers/peer_manager.rs:3061-3180
 *       (select_priority_exit_peer, select_usable_auto_exit_peer, fail_action: reject | default)
 *
 * Historical / mutation controls:
 *   - CatProxyReload_pass.cfg                 (generation fencing + no unusable fallback -> MUST PASS)
 *   - CatProxyReload_neg_stale_dns.cfg        (generation check disabled -> MUST FAIL NoStaleDnsOverride)
 *   - CatProxyReload_neg_unusable_fallback.cfg (.or_else(first) enabled -> MUST FAIL PriorityNeverPicksUnusable)
 *)
EXTENDS Naturals

CONSTANTS
    CheckCacheGeneration,    \* TRUE: fence stale DNS writes by cache generation
    AllowUnusableFallback,   \* FALSE: never fall back to unusable first candidate
    MaxGen                   \* Upper bound on reload generations (e.g. 2)

VARIABLES
    snapConfigGen,           \* Config generation inside ArcSwap<CatProxySnapshot>
    snapRulesGen,            \* Compiled rules generation inside ArcSwap<CatProxySnapshot>
    reloadLock,              \* Serializes hot-reload critical section
    cacheGen,                \* Monotonic IpDecisionCache generation
    cacheEntry,              \* 0 (empty) or generation number of cached IP decision
    dnsInFlight,             \* TRUE while an async DNS query is in flight
    dnsStartGen,             \* Cache generation captured when DNS query began
    failAction,              \* "reject" | "default"
    lastDecision,            \* "none" | "exit_1" | "exit_2" | "default_exit" | "reject"
    lastDecisionUsable       \* TRUE iff chosen exit peer was usable (or rejected)

vars == <<snapConfigGen, snapRulesGen, reloadLock, cacheGen, cacheEntry,
          dnsInFlight, dnsStartGen, failAction, lastDecision, lastDecisionUsable>>

Gens == 1..MaxGen
FailActions == {"reject", "default"}
Decisions == {"none", "exit_1", "exit_2", "default_exit", "reject"}

TypeOK ==
    /\ snapConfigGen \in Gens
    /\ snapRulesGen \in Gens
    /\ reloadLock \in BOOLEAN
    /\ cacheGen \in Gens
    /\ cacheEntry \in 0..MaxGen
    /\ dnsInFlight \in BOOLEAN
    /\ dnsStartGen \in Gens
    /\ failAction \in FailActions
    /\ lastDecision \in Decisions
    /\ lastDecisionUsable \in BOOLEAN

Init ==
    /\ snapConfigGen = 1
    /\ snapRulesGen = 1
    /\ reloadLock = FALSE
    /\ cacheGen = 1
    /\ cacheEntry = 0
    /\ dnsInFlight = FALSE
    /\ dnsStartGen = 1
    /\ failAction = "reject"
    /\ lastDecision = "none"
    /\ lastDecisionUsable = TRUE

\* Begin hot reload: acquire reload_lock while validating & compiling next snapshot.
StartReload ==
    /\ ~reloadLock
    /\ snapConfigGen < MaxGen
    /\ reloadLock' = TRUE
    /\ UNCHANGED <<snapConfigGen, snapRulesGen, cacheGen, cacheEntry,
                   dnsInFlight, dnsStartGen, failAction, lastDecision, lastDecisionUsable>>

\* Atomically swap ArcSwap<CatProxySnapshot>, bump IpDecisionCache generation,
\* clear cached entries, and release reload_lock.
CommitReload ==
    /\ reloadLock
    /\ snapConfigGen < MaxGen
    /\ LET nextGen == snapConfigGen + 1 IN
       /\ snapConfigGen' = nextGen
       /\ snapRulesGen' = nextGen
       /\ cacheGen' = nextGen
       /\ cacheEntry' = 0
       /\ reloadLock' = FALSE
    /\ UNCHANGED <<dnsInFlight, dnsStartGen, failAction, lastDecision, lastDecisionUsable>>

\* Start an async DNS resolution; capture current cache generation before upstream I/O.
StartDnsQuery ==
    /\ ~dnsInFlight
    /\ dnsInFlight' = TRUE
    /\ dnsStartGen' = cacheGen
    /\ UNCHANGED <<snapConfigGen, snapRulesGen, reloadLock, cacheGen, cacheEntry,
                   failAction, lastDecision, lastDecisionUsable>>

\* In-flight DNS resolution completes and attempts to record IP decision in cache.
FinishDnsQuery ==
    /\ dnsInFlight
    /\ dnsInFlight' = FALSE
    /\ IF ~CheckCacheGeneration \/ dnsStartGen = cacheGen
       THEN cacheEntry' = dnsStartGen
       ELSE cacheEntry' = cacheEntry
    /\ UNCHANGED <<snapConfigGen, snapRulesGen, reloadLock, cacheGen,
                   dnsStartGen, failAction, lastDecision, lastDecisionUsable>>

\* Evaluate Priority exit selection with fail-action: reject | default.
SelectPriorityExit ==
    /\ \E u1 \in BOOLEAN, u2 \in BOOLEAN, uDef \in BOOLEAN, fa \in FailActions :
        /\ failAction' = fa
        /\ IF u1 THEN
               /\ lastDecision' = "exit_1"
               /\ lastDecisionUsable' = TRUE
           ELSE IF u2 THEN
               /\ lastDecision' = "exit_2"
               /\ lastDecisionUsable' = TRUE
           ELSE IF AllowUnusableFallback THEN
               \* Reproduces .or_else(|| candidates.first()) bug on unusable priority list
               /\ lastDecision' = "exit_1"
               /\ lastDecisionUsable' = FALSE
           ELSE IF fa = "default" /\ uDef THEN
               /\ lastDecision' = "default_exit"
               /\ lastDecisionUsable' = TRUE
           ELSE
               /\ lastDecision' = "reject"
               /\ lastDecisionUsable' = TRUE
    /\ UNCHANGED <<snapConfigGen, snapRulesGen, reloadLock, cacheGen, cacheEntry,
                   dnsInFlight, dnsStartGen>>

Next ==
    \/ StartReload
    \/ CommitReload
    \/ StartDnsQuery
    \/ FinishDnsQuery
    \/ SelectPriorityExit

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* Config and compiled rules inside ArcSwap<CatProxySnapshot> are always from the same generation.
AtomicSnapshotMatch ==
    snapConfigGen = snapRulesGen

\* No in-flight DNS query from a pre-reload generation may populate the post-reload cache.
NoStaleDnsOverride ==
    (cacheEntry /= 0) => (cacheEntry = cacheGen)

\* Priority failover never routes traffic to an unusable exit peer.
PriorityNeverPicksUnusable ==
    (lastDecision \in {"exit_1", "exit_2", "default_exit"}) => lastDecisionUsable

=============================================================================
