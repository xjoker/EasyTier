# Link monitor

EasyTier samples direct neighbors on the keepalive cadence. Ping and Pong provide
RTT, jitter, loss, and delivery counters for UDP and WireGuard. Linux TCP and
QUIC connections also supply transport statistics. Capacity comes from a
windowed maximum of recent samples with source-specific confidence that
decays with age.

In adaptive mode, an outgoing capacity probe requires recent outbound bulk
traffic on a sibling connection and an unknown or stale capacity on the
candidate connection. The sender requests a grant over that direct connection
before sending a train. One probe can run at a time per process. The sender
reserves its bytes against a process-wide token bucket and a per-link capacity
budget. For an unmeasured link, the budget uses `assumed_capacity_mbps`.
An older peer can continue exchanging keepalives and ignore the probe request.

The two costs include the time to transfer 16 KiB for latency traffic or 4 MiB
for bulk traffic, plus RTT and penalties for jitter, loss, and congestion.
`route_class` selects the cost used for routing. OSPF receives the log-bucketed
cost after a sustained change and the minimum interval plus jitter.

## Configuration

The optional `[link_monitor]` section is process-wide. An instance with an
explicit section applies it when the instance starts. Each setting accepts
an `ET_LINK_MONITOR_<UPPERCASE_KEY>` environment override.

| Keys | Defaults |
| --- | --- |
| `mode`, `route_class` | `adaptive`, `latency`. Use `passive_only` to disable active probes. |
| `latency_reference_bytes`, `bulk_reference_bytes`, `assumed_capacity_mbps` | 16384, 4194304, 100 |
| `capacity_max_age_secs`, `bulk_flow_threshold_mbps` | 1800, 8 |
| `probe_budget_bytes`, `probe_rate_bytes_per_sec`, `probe_capacity_fraction` | 131072, 65536, 0.01 |
| `probe_backoff_base_secs`, `probe_backoff_max_secs`, `probe_initial_jitter_secs`, `responder_rate_bytes_per_sec` | 300, 86400, 60, 65536 |
| `min_advertise_interval_secs`, `advertise_jitter_ratio`, `advertise_persist_samples`, `advertise_bucket_ratio`, `advertise_min_delta_ms` | 30, 0.2, 3, 0.15, 5 |
| `switch_min_improvement_ratio`, `switch_min_improvement_ms`, `switch_sustain_samples` | 0.15, 5, 3 |
| `history_max_neighbors`, `history_fine_interval_secs`, `history_fine_retention_secs`, `history_coarse_interval_secs`, `history_coarse_retention_secs` | 256, 10, 3600, 300, 86400 |
| `events_capacity`, `log_file`, `log_max_bytes` | 1024, disabled, 8388608 |

If you set `log_file`, EasyTier appends measurements and events in JSONL and
rotates the file to `<file>.1` at `log_max_bytes`.

## Management commands

```sh
easytier-cli link-stats
easytier-cli link-stats --peer 1234 --since 30m --json
easytier-cli link-events
```

`link-stats` shows the latest measurement by default. Use `--since` to retrieve
retained samples or `--json` to include both transfer-time costs and the
advertised cost. `link-events` shows retained probe, cost, and path-switch
events. It accepts the same filters. Both commands use the management RPC
address and instance selectors.
