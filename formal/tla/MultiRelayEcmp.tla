--------------------------- MODULE MultiRelayEcmp ---------------------------
(*
 * Formal model of EasyTier Per-Flow Multi-Relay ECMP (Latency-Band Weighted
 * Rendezvous / HRW Flow Striping):
 *   - Candidate filtering excludes any relay with allow_relay = FALSE or unusable = TRUE
 *   - Latency-band filtering keeps only healthy relays within
 *       rtt <= max(min_rtt * 1.5, min_rtt + 30ms)
 *     so nearby relays (46ms hk_1, 58ms hk_2) stripe together while a slow backup
 *     (271ms jp_1) is excluded whenever faster relays are healthy, and seamlessly
 *     becomes the fallback when all faster relays become unusable
 *   - Fail-closed: if no relay is eligible, flows resolve to "NONE"
 *
 * Pinned HEAD revision: ae20a0f7
 * Modeled Rust source:
 *   - easytier-core/src/peers/path/ecmp.rs:17-220
 *     (RelayEcmpCandidate, RelayEcmpPolicy, filter_latency_band, select_ecmp_relay_for_flow)
 *
 * Historical / mutation controls:
 *   - MultiRelayEcmp_pass.cfg           (FilterUnusable = TRUE, EnforceLatencyBand = TRUE
 *                                        -> MUST PASS)
 *   - MultiRelayEcmp_neg_unusable.cfg   (FilterUnusable = FALSE
 *                                        -> MUST FAIL NeverSelectsUnusable)
 *   - MultiRelayEcmp_neg_slow_band.cfg  (EnforceLatencyBand = FALSE
 *                                        -> MUST FAIL RespectsLatencyBand)
 *)
EXTENDS Naturals

CONSTANTS
    FilterUnusable,         \* TRUE: exclude unusable relays from candidate band
    EnforceLatencyBand      \* TRUE: enforce latency band ceiling max(min*1.5, min+30)

VARIABLES
    usable,                 \* [Relays -> BOOLEAN]: current relay health
    selected                \* [Flows -> Relays \cup {"NONE"}]: active relay per flow

vars == <<usable, selected>>

Relays == {"hk_1", "hk_2", "jp_1", "no_relay"}
Flows  == {"f1", "f2"}

\* Static relay attributes matching unit test topology:
\* hk_1 = 46ms, hk_2 = 58ms, jp_1 = 271ms, no_relay = 20ms (allow_relay = FALSE).
Rtt ==
    [r \in Relays |->
        IF r = "hk_1" THEN 46
        ELSE IF r = "hk_2" THEN 58
        ELSE IF r = "jp_1" THEN 271
        ELSE 20]

AllowRelay ==
    [r \in Relays |-> r # "no_relay"]

\* Policy defaults: latency_band_ratio = 1.5 (3/2), latency_band_slack_ms = 30.
BandRatioNum == 3
BandRatioDen == 2
BandSlackMs  == 30

\* Ground-truth eligible relays: allow_relay /\ usable.
EligibleRelays(u) ==
    {r \in Relays : AllowRelay[r] /\ u[r]}

\* Minimum RTT over a non-empty set S of relays.
MinRtt(S) ==
    CHOOSE m \in {Rtt[r] : r \in S} : \A r \in S : m <= Rtt[r]

\* Inclusive latency-band predicate: rtt <= max(minRtt * 1.5, minRtt + 30).
InLatencyBand(rtt, minRtt) ==
    \/ rtt * BandRatioDen <= minRtt * BandRatioNum
    \/ rtt <= minRtt + BandSlackMs

\* Candidate pool produced by filter_latency_band under the configured mutation flags.
CandidatePool(u) ==
    LET base == {r \in Relays : AllowRelay[r] /\ (IF FilterUnusable THEN u[r] ELSE TRUE)} IN
    IF base = {} THEN {}
    ELSE IF EnforceLatencyBand THEN
        LET m == MinRtt(base) IN
        {r \in base : InLatencyBand(Rtt[r], m)}
    ELSE
        base

\* Allowed flow assignment set given candidate pool C ("NONE" when empty).
AllowedChoice(C) ==
    IF C = {} THEN {"NONE"} ELSE C

TypeOK ==
    /\ usable \in [Relays -> BOOLEAN]
    /\ selected \in [Flows -> Relays \cup {"NONE"}]

Init ==
    /\ usable = [r \in Relays |-> TRUE]
    /\ LET pool == CandidatePool(usable) IN
       selected \in [Flows -> AllowedChoice(pool)]

\* A flow is routed (or re-evaluated) using the current candidate pool (models arbitrary HRW choice).
RouteFlow(f) ==
    /\ LET pool == CandidatePool(usable) IN
       \E choice \in AllowedChoice(pool) :
           selected' = [selected EXCEPT ![f] = choice]
    /\ UNCHANGED usable

\* A usable relay fails; flows whose current relay left the pool fail over to the new pool
\* (while flows on surviving in-band relays stay pinned — HRW consistency).
RelayFail(r) ==
    /\ usable[r]
    /\ LET uNext == [usable EXCEPT ![r] = FALSE]
           pool  == CandidatePool(uNext)
       IN
       /\ usable' = uNext
       /\ selected' \in [Flows -> AllowedChoice(pool)]
       /\ \A f \in Flows :
              (selected[f] \in pool) => (selected'[f] = selected[f])

\* A failed relay recovers; flows whose current relay fell out of the new tighter latency band
\* (e.g. jp_1 after hk_1 recovers) re-select from the new pool.
RelayRecover(r) ==
    /\ ~usable[r]
    /\ LET uNext == [usable EXCEPT ![r] = TRUE]
           pool  == CandidatePool(uNext)
       IN
       /\ usable' = uNext
       /\ selected' \in [Flows -> AllowedChoice(pool)]

Next ==
    \/ \E f \in Flows : RouteFlow(f)
    \/ \E r \in Relays : RelayFail(r)
    \/ \E r \in Relays : RelayRecover(r)

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* No flow may ever be routed through a relay marked unusable.
NeverSelectsUnusable ==
    \A f \in Flows :
        selected[f] # "NONE" => usable[selected[f]]

\* No flow may ever be routed through a peer with allow_relay = FALSE.
NeverSelectsNoRelay ==
    \A f \in Flows :
        selected[f] # "NONE" => AllowRelay[selected[f]]

\* Every healthy, relay-enabled selected peer must lie within the latency band
\* of the lowest-cost healthy eligible relay.
RespectsLatencyBand ==
    \A f \in Flows :
        (selected[f] # "NONE" /\ usable[selected[f]] /\ AllowRelay[selected[f]]) =>
            LET elig == EligibleRelays(usable) IN
            elig # {} /\ InLatencyBand(Rtt[selected[f]], MinRtt(elig))

=============================================================================
