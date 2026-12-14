# EasyTier TLA+ Formal Verification Suite

This directory holds revision-pinned TLA+ models for core concurrency and security invariants in `easytier-core`, together with **negative-control** configurations that reproduce historical bugs to prove every invariant is non-vacuous.

## Prerequisites

- Java 17+ (`java` on `PATH`)
- `tla2tools.jar` at `~/.cache/tla2tools/tla2tools.jar` (override via `TLA2TOOLS_JAR=/path/to/tla2tools.jar`)

## Running the Suite

```bash
bash formal/tla/run_tlc.sh
```

The runner executes every positive (`*_pass.cfg`) and negative-control (`*_neg_*.cfg`) configuration in an isolated temporary directory so TLC never pollutes the git working tree:

- **Positive configs** must exit `0` with all invariants satisfied.
- **Negative-control configs** must exit non-zero **and** report an invariant violation (syntax/config errors are rejected as test failures).
- The script exits `0` only when 100% of positive configs pass and 100% of negative controls fail with their expected invariant violation.

## Models & Controls

| Model | Modeled Rust Sources | Positive Config (HEAD) | Negative Control(s) (Must Fail) |
|---|---|---|---|
| `SlotsHead.tla` | `easytier-core/src/connectivity/direct/mod.rs:98-128,1000-1004,1263-1284` | `SlotsHead_pass.cfg` (lazy `then(\|\| ...)` + RAII `Drop`) | `SlotsHead_neg_eager.cfg` (`3e7b3067` eager `then_some` over-refund); `SlotsHead_neg_noraii.cfg` (`08495224` cancel leak) |
| `PublicationHead.tla` | `easytier-core/src/peers/conn/peer_map.rs:39-54,88-131,452-476,497-539`, `peer.rs:706-720` | `PublicationHead_pass.cfg` (`pending_first` + generation/evict protection + event agreement) | `PublicationHead_neg_livefirst.cfg` (`3e7b3067` `live_first` orphans live conn) |
| `HandshakePolicy.tla` | `easytier-core/src/config/security.rs:76-107`, `tunnel/pqc.rs:105-128`, `peers/conn/peer_conn.rs:615-690,1383-1402,1595-1623` | `HandshakePolicy_pass.cfg` (full proxy classification, PQC escalation, legacy reject, initiator+responder checks) | `HandshakePolicy_neg_downgrade.cfg` (dropped proxy PQC escalation violates `NoClassicalOverUntrustedProxy`) |
| `CrossConnector.tla` | `easytier-core/src/connectivity/manual/mod.rs:209-220,1084-1113`, `direct/mod.rs:638-651,1263-1284` | `CrossConnector_pass.cfg` (shared per-peer reservation budget) | `CrossConnector_neg_independent.cfg` (independent budgets overshoot `Target`) |

## Maintenance Rules

1. **Pin source ranges:** Every `.tla` header records the pinned commit hash and exact `file:line` ranges. When those Rust ranges change, re-verify the model and update the pin.
2. **No vacuous invariants:** Never add an invariant that is trivially implied by an action guard. Every new property must have a negative-control `.cfg` that violates it under TLC.
3. **Public repository hygiene:** Never include private IPs, credentials, hostnames, or real domains in specs, configs, or logs.
