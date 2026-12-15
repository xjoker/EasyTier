-------------------------- MODULE InProcessBridge --------------------------
(*
 * Formal model of EasyTier Route 1 in-process 2-network L3 bridge (`cn` <-> `overseas`):
 *   - IPv4 TTL decrement on every bridge hop; packets with ttl <= 1 are dropped
 *     to prevent routing loops across bridged networks
 *   - Directional stateful Bridge ACL:
 *       * `cn -> overseas` traffic is allowed and installs/refreshes a flow entry
 *       * `overseas -> cn` return `ack` traffic is allowed ONLY when a matching
 *         flow entry exists in the stateful flow table
 *       * unsolicited `overseas -> cn` `syn` (or `ack` without flow) is dropped
 *   - Bounded stateful flow table capacity (<= MaxFlows) with eviction on full
 *
 * Pinned HEAD revision: 029bfc0e
 * Modeled specification:
 *   - Route 1 in-process L3 bridge (`cn` <-> `overseas`) TTL decrement,
 *     directional stateful Bridge ACL, and bounded flow table design
 *
 * Historical / mutation controls:
 *   - InProcessBridge_pass.cfg            (TTL decrement + directional ACL + bounded table -> MUST PASS)
 *   - InProcessBridge_neg_no_ttl.cfg      (TTL decrement omitted -> MUST FAIL TtlBoundedNoLoop)
 *   - InProcessBridge_neg_reverse_acl.cfg (directional ACL bypassed -> MUST FAIL NoUnsolicitedReverseFlow)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Flows,                  \* Set of flow identifiers (e.g. {"f1", "f2", "f3"})
    MaxFlows,               \* Maximum entries in stateful flow table (e.g. 2)
    MaxTtl,                 \* Maximum initial IPv4 TTL in the abstract model (e.g. 3)
    EnforceTtlDecrement,    \* TRUE: drop ttl <= 1 and decrement ttl; FALSE: omit TTL check/decrement
    EnforceReverseAcl       \* TRUE: enforce directional stateful ACL; FALSE: bypass reverse ACL

VARIABLES
    flowTable,              \* Subset of Flows currently active in stateful bridge table
    pktActive,              \* TRUE while a packet is in transit across the bridge
    pktDir,                 \* "cn_to_os" | "os_to_cn"
    pktKind,                \* "syn" | "ack"
    pktFlow,                \* Flow ID of current packet
    pktTtl,                 \* Remaining IPv4 TTL of current packet
    pktHops,                \* Number of bridge hops taken by current packet
    lastForwardedDir,       \* "none" | "cn_to_os" | "os_to_cn"
    lastForwardedKind,      \* "none" | "syn" | "ack"
    lastForwardedHadFlow    \* TRUE iff matching flow existed in flowTable when forwarded

vars == <<flowTable, pktActive, pktDir, pktKind, pktFlow, pktTtl, pktHops,
          lastForwardedDir, lastForwardedKind, lastForwardedHadFlow>>

Directions == {"cn_to_os", "os_to_cn"}
PacketKinds == {"syn", "ack"}
LastDirs == {"none", "cn_to_os", "os_to_cn"}
LastKinds == {"none", "syn", "ack"}

TypeOK ==
    /\ flowTable \subseteq Flows
    /\ pktActive \in BOOLEAN
    /\ pktDir \in Directions
    /\ pktKind \in PacketKinds
    /\ pktFlow \in Flows
    /\ pktTtl \in 0..MaxTtl
    /\ pktHops \in 0..(MaxTtl + 1)
    /\ lastForwardedDir \in LastDirs
    /\ lastForwardedKind \in LastKinds
    /\ lastForwardedHadFlow \in BOOLEAN

Init ==
    /\ flowTable = {}
    /\ pktActive = FALSE
    /\ pktDir = "cn_to_os"
    /\ pktKind = "syn"
    /\ pktFlow = CHOOSE f \in Flows : TRUE
    /\ pktTtl = MaxTtl
    /\ pktHops = 0
    /\ lastForwardedDir = "none"
    /\ lastForwardedKind = "none"
    /\ lastForwardedHadFlow = FALSE

\* Inject a new L3 packet arriving at either side of the bridge.
InjectPacket ==
    /\ ~pktActive
    /\ \E d \in Directions, k \in PacketKinds, f \in Flows, ttl \in 1..MaxTtl :
        /\ pktActive' = TRUE
        /\ pktDir' = d
        /\ pktKind' = k
        /\ pktFlow' = f
        /\ pktTtl' = ttl
        /\ pktHops' = 0
    /\ UNCHANGED <<flowTable, lastForwardedDir, lastForwardedKind, lastForwardedHadFlow>>

\* Forward an allowed `cn -> overseas` packet across the bridge.
\* Inserts/refreshes flow in bounded flowTable (evicting an entry if at MaxFlows).
ForwardCnToOs ==
    /\ pktActive
    /\ pktDir = "cn_to_os"
    /\ pktHops <= MaxTtl
    /\ IF EnforceTtlDecrement /\ pktTtl <= 1 THEN
           \* TTL expired at bridge hop -> drop packet
           /\ pktActive' = FALSE
           /\ UNCHANGED <<flowTable, pktDir, pktKind, pktFlow, pktTtl, pktHops,
                          lastForwardedDir, lastForwardedKind, lastForwardedHadFlow>>
       ELSE
           /\ LET nextTtl == IF EnforceTtlDecrement THEN pktTtl - 1 ELSE pktTtl
                  hadFlow == pktFlow \in flowTable
              IN
              /\ pktTtl' = nextTtl
              /\ pktHops' = pktHops + 1
              /\ lastForwardedDir' = "cn_to_os"
              /\ lastForwardedKind' = pktKind
              /\ lastForwardedHadFlow' = hadFlow
              /\ IF pktFlow \in flowTable THEN
                     flowTable' = flowTable
                 ELSE IF Cardinality(flowTable) < MaxFlows THEN
                     flowTable' = flowTable \cup {pktFlow}
                 ELSE
                     \E evict \in flowTable :
                         flowTable' = (flowTable \ {evict}) \cup {pktFlow}
              /\ \* Packet either exits cleanly to destination or loops back from overseas
                 \/ /\ pktActive' = FALSE
                    /\ UNCHANGED <<pktDir, pktKind, pktFlow>>
                 \/ /\ pktActive' = TRUE
                    /\ pktDir' = "os_to_cn"
                    /\ pktKind' = "ack"
                    /\ pktFlow' = pktFlow

\* Process an `overseas -> cn` packet through the directional stateful Bridge ACL.
ForwardOsToCn ==
    /\ pktActive
    /\ pktDir = "os_to_cn"
    /\ pktHops <= MaxTtl
    /\ LET hadFlow == pktFlow \in flowTable
           aclAllowed == IF EnforceReverseAcl
                         THEN (pktKind = "ack" /\ hadFlow)
                         ELSE TRUE
       IN
       IF ~aclAllowed \/ (EnforceTtlDecrement /\ pktTtl <= 1) THEN
           \* Dropped by directional ACL or expired TTL
           /\ pktActive' = FALSE
           /\ UNCHANGED <<flowTable, pktDir, pktKind, pktFlow, pktTtl, pktHops,
                          lastForwardedDir, lastForwardedKind, lastForwardedHadFlow>>
       ELSE
           /\ LET nextTtl == IF EnforceTtlDecrement THEN pktTtl - 1 ELSE pktTtl IN
              /\ pktTtl' = nextTtl
              /\ pktHops' = pktHops + 1
              /\ lastForwardedDir' = "os_to_cn"
              /\ lastForwardedKind' = pktKind
              /\ lastForwardedHadFlow' = hadFlow
              /\ UNCHANGED flowTable
              /\ \* Packet either exits cleanly to cn destination or loops back into cn -> os
                 \/ /\ pktActive' = FALSE
                    /\ UNCHANGED <<pktDir, pktKind, pktFlow>>
                 \/ /\ pktActive' = TRUE
                    /\ pktDir' = "cn_to_os"
                    /\ pktKind' = "ack"
                    /\ pktFlow' = pktFlow

\* Idle flow entry expires from stateful flow table.
ExpireFlow ==
    /\ flowTable /= {}
    /\ \E f \in flowTable :
        flowTable' = flowTable \ {f}
    /\ UNCHANGED <<pktActive, pktDir, pktKind, pktFlow, pktTtl, pktHops,
                   lastForwardedDir, lastForwardedKind, lastForwardedHadFlow>>

Next ==
    \/ InjectPacket
    \/ ForwardCnToOs
    \/ ForwardOsToCn
    \/ ExpireFlow

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

\* Every bridged packet strictly drops before looping >= MaxTtl hops.
TtlBoundedNoLoop ==
    pktHops < MaxTtl

\* No unsolicited `overseas -> cn` packet (SYN or ACK without an active flow entry)
\* is ever forwarded across the bridge.
NoUnsolicitedReverseFlow ==
    (lastForwardedDir = "os_to_cn") =>
        (lastForwardedKind = "ack" /\ lastForwardedHadFlow)

\* Stateful flow table cardinality never exceeds MaxFlows.
FlowTableBounded ==
    Cardinality(flowTable) <= MaxFlows

=============================================================================
