# EasyTier TLA+ Formal Verification Suite

This directory holds revision-pinned TLA+ models for core concurrency, framing, routing, and security invariants across `easytier-core`, `easytier`, and `easytier-proxy`, together with **negative-control** configurations that reproduce historical or mutated bugs to prove every invariant is non-vacuous.

## Prerequisites

- Java 17+ (`java` on `PATH`)
- `tla2tools.jar` at `~/.cache/tla2tools/tla2tools.jar` (override via `TLA2TOOLS_JAR=/path/to/tla2tools.jar`)

## Running the Suite

```bash
bash formal/tla/run_tlc.sh
```

The runner executes every positive (`*_pass.cfg`) and negative-control (`*_neg_*.cfg`) configuration in an isolated temporary directory so TLC never pollutes the git working tree:

- **Positive configs** (`pass`) must exit `0` with all invariants and temporal properties satisfied.
- **Negative-control configs** (`fail:<ExactInvariantName>`) must exit non-zero **and** report the **exact** expected invariant violation (syntax/config errors, unexpected passes, or violations of a different invariant are rejected as test failures).
- The script exits `0` only when 100% of positive configs pass and 100% of negative controls fail on their exact expected invariant.

## Models & Controls (12 Models, 37 Configs)

| Model | Modeled Rust Sources | Positive Config | Negative Control(s) (Exact Expected Violation) |
|---|---|---|---|
| `SlotsHead.tla` | `easytier-core/src/connectivity/direct/mod.rs:97-169,1093-1097,1400-1449`, `manual/mod.rs:259-331` | `SlotsHead_pass.cfg` (lazy claim + RAII `Drop` + `closed`-aware `SlotBudget`) | `SlotsHead_neg_eager.cfg` (`fail:Conservation` — eager `then_some` over-refund); `SlotsHead_neg_noraii.cfg` (`fail:Conservation` — cancel leak); `SlotsHead_neg_resurrect.cfg` (`fail:Conservation` — `store(0)` without `closed` flag resurrects slots on late RAII drop) |
| `PublicationHead.tla` | `easytier-core/src/peers/conn/peer_map.rs:39-54,131,158-160,251-323,613-637,658-698`, `peer.rs:747-808` | `PublicationHead_pass.cfg` (`pending_first` + `peer_lifecycle_locks` serialization + per-`Peer` `evicted`/abort handles + error-path `PeerRemoved`) | `PublicationHead_neg_livefirst.cfg` (`fail:NoOrphanLiveConn` — `live_first` orphans live conn); `PublicationHead_neg_unserialized_evict.cfg` (`fail:EventsAgree` — unserialized eviction & announcement emits stale `PeerAdded` after eviction) |
| `HandshakePolicy.tla` | `easytier-core/src/config/security.rs:76-107`, `tunnel/pqc.rs:105-128`, `peers/conn/peer_conn.rs:615-690,1281-1290,1962-1975,2090-2095`, `peers/conn/peer_session.rs:195-245` | `HandshakePolicy_pass.cfg` (decoupled proxy classification, PQC escalation, legacy reject, initiator+responder checks, protected-session non-downgrade) | `HandshakePolicy_neg_downgrade.cfg` (`fail:NoClassicalOverUntrustedProxy` — dropped proxy PQC escalation); `HandshakePolicy_neg_missing_query.cfg` (`fail:NoClassicalOverUntrustedProxy` — dropped `?proxy=` query classification); `HandshakePolicy_neg_protected_downgrade.cfg` (`fail:NoProtectedSessionDowngrade` — dropped `#2982` protected-to-legacy downgrade check) |
| `CrossConnector.tla` | `easytier-core/src/peers/conn/peer_map.rs:59-122,164-372`, `connectivity/manual/mod.rs:247-257,333-355,1219-1272,1468-1544`, `direct/mod.rs:680-693,1400-1458` | `CrossConnector_pass.cfg` (shared pre-insert per-protocol `DirectClientProtocol`/`DirectClientSameProtocol` scoping across `{"tcp", "udp"}` with `Target = 1`) | `CrossConnector_neg_independent.cfg` (`fail:BoundedPerProtocol` — independent same-protocol Manual + Direct budgets overshoot `Target`); `CrossConnector_neg_cross_proto_kill.cfg` (`fail:NoCrossProtocolSelfKill` — aggregate cross-protocol check causes newly admitted `tcp` conn to self-kill when `udp` is already live) |
| `CatProxyReload.tla` | `easytier-core/src/cat_proxy/mod.rs:131-272`, `decision.rs:29-191`, `dns.rs:50-226`, `peers/peer_manager.rs:3009-3108` | `CatProxyReload_pass.cfg` (`ArcSwap<CatProxySnapshot>` + `reload_lock` + monotonic `IpDecisionCache` generation + `Priority` failover) | `CatProxyReload_neg_stale_dns.cfg` (`fail:NoStaleDnsOverride` — generation check disabled); `CatProxyReload_neg_unusable_fallback.cfg` (`fail:PriorityNeverPicksUnusable` — `.or_else(first)` fallback enabled) |
| `ZoneProxyPool.tla` | `easytier/src/tunnel/proxy_connector.rs:58,607-649,887-915,1134-1225,1425-1435,1619-1795` | `ZoneProxyPool_pass.cfg` (3-permit semaphore, RAII release, cooldown/degraded recovery, target `1..=8`, `WF` liveness `EventualPermitReturn`) | `ZoneProxyPool_neg_permit_leak.cfg` (`fail:NoPermitLeak` — cancelled waiter drops without releasing permit) |
| `Ss2022Replay.tla` | `easytier-proxy/src/protocol/ss2022.rs:42,128-200,231-315` | `Ss2022Replay_pass.cfg` (SIP022 EIH salt replay admission filter + monotonic AEAD nonce counter + chunk cap + half-close/EOF) | `Ss2022Replay_neg_replay.cfg` (`fail:NoReplayAccepted` — replay filter disabled); `Ss2022Replay_neg_nonce_reuse.cfg` (`fail:NoNonceReuse` — nonce wraparound) |
| `ObfsFraming.tla` | `easytier-proxy/src/transport/obfs.rs:21-24,194-356,474-640,850-895` | `ObfsFraming_pass.cfg` (`obfs-http` split `\r\n\r\n` + trailing byte preservation + 16 KiB header cap; `obfs-tls` <= 16,384 B record split + ordered flush) | `ObfsFraming_neg_http_cap.cfg` (`fail:HttpHeaderCap` — HTTP header cap disabled); `ObfsFraming_neg_tls_oversize.cfg` (`fail:TlsRecordCap` — TLS record splitting disabled) |
| `ListenerPlan.tla` | `easytier-core/src/listener/plan.rs:44-86,154-297,359-375`, `mod.rs:131-167,250-280` | `ListenerPlan_pass.cfg` (IPv4/IPv6 shadow deduplication + explicit `must_succeed` preservation + saturating exponential retry backoff with reset on `Ok(())`) | `ListenerPlan_neg_dup_shadow.cfg` (`fail:NoDuplicateListeners` — shadow dedup disabled); `ListenerPlan_neg_no_backoff.cfg` (`fail:BackoffBounded` — backoff cap disabled) |
| `InProcessBridge.tla` | Route 1 in-process L3 bridge (`cn` <-> `overseas`) spec (`029bfc0e`) | `InProcessBridge_pass.cfg` (IPv4 TTL decrement + drop at `ttl <= 1`, directional stateful Bridge ACL allowing `cn -> overseas` & stateful return `ack`, bounded flow table `<= MaxFlows`) | `InProcessBridge_neg_no_ttl.cfg` (`fail:TtlBoundedNoLoop` — TTL decrement omitted); `InProcessBridge_neg_reverse_acl.cfg` (`fail:NoUnsolicitedReverseFlow` — directional reverse ACL bypassed) |
| `FastFailover.tla` | Route 1 Dual-IX (`ix_hk`, `ix_jp`) fast dead-peer detection spec (`029bfc0e`) | `FastFailover_pass.cfg` (consecutive missed keepalives >= `MissThreshold` marks primary unusable & switches to healthy backup IX, anti-flap hysteresis on single transient miss, `WF` liveness `EventualFailoverWhenPrimaryDead`) | `FastFailover_neg_spurious_flap.cfg` (`fail:NoSpuriousFlapOnSingleMiss` — `MissThreshold = 1` flaps on single transient drop); `FastFailover_neg_no_switch.cfg` (`fail:ActiveRouteValid` — dead primary never evicted from active route) |
| `MultiRelayEcmp.tla` | `easytier-core/src/peers/path/ecmp.rs:17-220` | `MultiRelayEcmp_pass.cfg` (unusable & `allow_relay = false` exclusion + latency-band ceiling `max(min_rtt * 1.5, min_rtt + 30ms)` + zero-churn survivor pinning on relay failure + fail-closed `"NONE"`) | `MultiRelayEcmp_neg_unusable.cfg` (`fail:NeverSelectsUnusable` — unusable relay filtering disabled); `MultiRelayEcmp_neg_slow_band.cfg` (`fail:RespectsLatencyBand` — latency-band ceiling disabled, allowing slow 271ms relay while 46ms relay is healthy) |

## Maintenance Rules

1. **Pin source ranges:** Every `.tla` header records the pinned commit hash and exact `file:line` ranges. When those Rust ranges change, re-verify the model and update the pin.
2. **No vacuous invariants:** Never add an invariant that is trivially implied by an action guard. Every new property must have a negative-control `.cfg` whose `run_tlc.sh` entry asserts `fail:<ExactInvariantName>`.
3. **Public repository hygiene:** Never include private IPs, credentials, hostnames, or real domains in specs, configs, or logs.
