//! Storm-control simulation: 250 neighbors with noisy measurements for one simulated hour,
//! driving the real governor, responders, dampers, capacity filters, and history.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use rand::{Rng, SeedableRng, rngs::StdRng};

use super::{
    LinkKey, LinkMonitor,
    capacity::{CapacityFilter, CapacitySample, CapacitySource},
    config::{LinkMonitorConfig, PROBE_HARD_CAP_BYTES},
    damper::{AdvertDamper, AdvertReason, AdvertSample, Degradation},
    history::Observation,
    probe::{PROBE_CONTROL_BYTES, ProbeCandidate, ProbeOutcome, ProbeResponder, ProbeVerdict},
};
use crate::peers::path::{
    cost::{EffectiveCost, EffectiveCostInput, TrafficClass},
    fsm::PathState,
};

const NEIGHBORS: u32 = 250;
const SIM_SECS: u64 = 3600;
const MY_ID: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Remote {
    Fork,
    /// Stock upstream: drops the unknown packet type, never answers.
    Stock,
}

struct Neighbor {
    link: LinkKey,
    remote: Remote,
    base_rtt_ms: f64,
    true_capacity_bps: f64,
    /// This neighbor experiences several sustained RTT shifts halfway through.
    shifts: bool,
    /// A bulk flow toward this neighbor's destination has this link as an alternative.
    bulk_alternative: bool,
    phase_secs: u64,
    capacity: CapacityFilter,
    damper: AdvertDamper,
    responder: ProbeResponder,
    advert_times: Vec<(Instant, AdvertReason)>,
    probe_requests: u32,
    probe_bytes: u64,
}

#[derive(Debug, Default)]
struct Report {
    probes_started: u64,
    probe_bytes: u64,
    max_concurrent: u32,
    adverts: u64,
    expedited_adverts: u64,
    noise_only_extra_adverts: u64,
    min_advert_gap: Option<Duration>,
    max_stock_requests: u32,
    stock_request_bytes: u64,
    stock_data_bytes: u64,
    max_completed_per_fork_link: u32,
    eligible_fork_links: u64,
    history_bytes: usize,
}

fn simulate(bulk_flow: bool, seed: u64) -> Report {
    let mut rng = StdRng::seed_from_u64(seed);
    let cfg = LinkMonitorConfig::default();
    let model = cfg.cost_model();
    let damper_cfg = super::damper::DamperConfig::from(&cfg);
    let t0 = Instant::now();
    let monitor = LinkMonitor::new(cfg.clone(), t0);

    let mut neighbors: Vec<Neighbor> = (0..NEIGHBORS)
        .map(|i| Neighbor {
            link: (MY_ID, 1000 + i),
            remote: if i % 10 == 0 {
                Remote::Stock
            } else {
                Remote::Fork
            },
            base_rtt_ms: rng.gen_range(3.0..250.0),
            true_capacity_bps: rng.gen_range(2e6..1e9),
            shifts: i % 10 == 5,
            bulk_alternative: bulk_flow && i % 4 == 0,
            phase_secs: rng.gen_range(0..5),
            capacity: CapacityFilter::default(),
            damper: AdvertDamper::default(),
            responder: ProbeResponder::new(&cfg, t0),
            advert_times: Vec::new(),
            probe_requests: 0,
            probe_bytes: 0,
        })
        .collect();

    // Probe in flight: (neighbor index, probe id, completion time, outcome).
    let mut in_flight: Option<(usize, u32, Instant, ProbeOutcome)> = None;
    let mut completed: HashMap<usize, u32> = HashMap::new();
    let mut report = Report::default();

    for sec in 0..SIM_SECS {
        let now = t0 + Duration::from_secs(sec);

        if let Some((idx, id, done_at, outcome)) = in_flight
            && now >= done_at
        {
            let n = &mut neighbors[idx];
            n.probe_bytes += outcome.bytes_sent();
            report.probe_bytes += outcome.bytes_sent();
            if let ProbeOutcome::Completed {
                bytes_sent: _,
                capacity_bps: Some(bps),
            } = outcome
            {
                n.capacity.record(
                    now,
                    CapacitySample {
                        bps,
                        confidence: 0.9,
                        source: CapacitySource::Probe,
                    },
                );
                if n.remote == Remote::Stock {
                    report.stock_data_bytes += outcome.bytes_sent();
                }
                *completed.entry(idx).or_default() += 1;
            }
            n.responder.on_done(n.link, id);
            monitor.probe_finish(now, n.link, id, outcome);
            in_flight = None;
        }

        for idx in 0..neighbors.len() {
            let n = &mut neighbors[idx];
            // Keepalive every ~5 s with +-1 s jitter.
            if (sec + n.phase_secs) % 5 != 0 {
                continue;
            }
            let now = now + Duration::from_millis(rng.gen_range(0..1000));
            let base = if n.shifts && sec >= SIM_SECS / 2 {
                let elapsed = sec - SIM_SECS / 2;
                let factor = if (20..50).contains(&elapsed) {
                    4.0
                } else {
                    2.0
                };
                n.base_rtt_ms * factor + 20.0
            } else {
                n.base_rtt_ms
            };
            let noise = rng.gen_range(-0.06..0.06);
            let rtt = base * (1.0 + noise);
            let blip = sec >= 60 && (sec + n.phase_secs) % 60 == 0;
            let loss = if blip { 0.10 } else { 0.0 };
            let capacity = n.capacity.estimate(now);
            let cost = EffectiveCost::compute(EffectiveCostInput {
                rtt_p50_ms: rtt,
                rtt_p95_ms: rtt * 1.05,
                // The tracker's baseline follows a sustained level shift.
                baseline_rtt_ms: base,
                loss_rate: loss,
                capacity_bps: capacity.map(|c| c.conservative_bps()),
                reference_bytes: model.reference_bytes(TrafficClass::Latency),
                assumed_capacity_bps: model.assumed_capacity_bps,
                ..Default::default()
            });
            let sample = AdvertSample {
                cost: cost.total,
                state: if blip {
                    PathState::Degraded
                } else {
                    PathState::Healthy
                },
                degradation: Some(if blip {
                    Degradation::Severe
                } else {
                    Degradation::Ordinary
                }),
            };
            if let Some(change) =
                n.damper
                    .observe_with_expedite(&damper_cfg, now, sample, rng.r#gen::<f64>(), || {
                        monitor.reserve_expedited_advert(now)
                    })
            {
                report.expedited_adverts += u64::from(change.reason == AdvertReason::Expedited);
                n.advert_times.push((now, change.reason));
                monitor.record_advert(n.link, now, change);
            }
            monitor.observe(
                n.link,
                now,
                &Observation {
                    rtt_p50_ms: rtt,
                    rtt_p95_ms: rtt * 1.05,
                    jitter_ms: rtt * 0.02,
                    loss_rate: loss,
                    capacity_bps: capacity.map(|c| c.bps),
                    confidence: capacity.map(|c| c.confidence).unwrap_or(0.0),
                    source: capacity.map(|c| c.source),
                    goodput_bps: 0.0,
                },
            );

            let cand = ProbeCandidate {
                link: n.link,
                capacity,
                bulk_flow_needs_alternative: n.bulk_alternative,
            };
            if let ProbeVerdict::Start(plan) = monitor.probe_poll(now, &cand) {
                assert!(
                    in_flight.is_none(),
                    "governor admitted a second concurrent probe"
                );
                report.probes_started += 1;
                n.probe_requests += 1;
                let outcome = match n.remote {
                    Remote::Stock => (
                        now + Duration::from_secs(3),
                        ProbeOutcome::Unanswered {
                            bytes_sent: PROBE_CONTROL_BYTES,
                        },
                    ),
                    Remote::Fork => match n.responder.on_request(
                        &cfg,
                        now,
                        (n.link.1, n.link.0),
                        plan.probe_id,
                        plan.bytes,
                    ) {
                        None => (
                            now + Duration::from_millis(200),
                            ProbeOutcome::Refused {
                                bytes_sent: PROBE_CONTROL_BYTES,
                            },
                        ),
                        Some(granted) => {
                            let secs = granted as f64 * 8.0 / n.true_capacity_bps + base / 1000.0;
                            (
                                now + Duration::from_secs_f64(secs),
                                ProbeOutcome::Completed {
                                    bytes_sent: granted,
                                    capacity_bps: Some(n.true_capacity_bps),
                                },
                            )
                        }
                    },
                };
                in_flight = Some((idx, plan.probe_id, outcome.0, outcome.1));
                report.max_concurrent = 1;
            }
        }
    }

    let min_interval = Duration::from_secs(cfg.min_advertise_interval_secs);
    for (idx, n) in neighbors.iter().enumerate() {
        report.adverts += n.advert_times.len() as u64;
        let probed = completed.get(&idx).copied().unwrap_or(0);
        if !n.shifts && probed == 0 {
            report.noise_only_extra_adverts += n.advert_times.len().saturating_sub(1) as u64;
        }
        for w in n.advert_times.windows(2) {
            let gap = w[1].0 - w[0].0;
            report.min_advert_gap = Some(report.min_advert_gap.map_or(gap, |g| g.min(gap)));
            assert!(
                gap >= min_interval,
                "link {:?} re-advertised after {gap:?}",
                n.link
            );
        }
        let capacity_budget =
            n.true_capacity_bps / 8.0 * cfg.probe_capacity_fraction * SIM_SECS as f64;
        assert!(n.probe_bytes as f64 <= capacity_budget);
        if n.remote == Remote::Stock {
            report.max_stock_requests = report.max_stock_requests.max(n.probe_requests);
            report.stock_request_bytes += n.probe_bytes;
        } else {
            report.max_completed_per_fork_link = report.max_completed_per_fork_link.max(probed);
            report.eligible_fork_links += n.bulk_alternative as u64;
        }
    }
    assert_eq!(monitor.probe_stats().bytes_sent, report.probe_bytes);
    report.history_bytes = monitor.history_heap_bytes();
    report
}

#[test]
fn storm_250_neighbors_one_hour_no_bulk_flow_sends_zero_probes() {
    let r = simulate(false, 0x5eed);
    println!("storm sim (no bulk flow): {r:?}");
    assert_eq!(r.probes_started, 0);
    assert_eq!(r.probe_bytes, 0);
    assert_eq!(r.expedited_adverts, 0);
    assert_eq!(
        r.noise_only_extra_adverts, 0,
        "noise caused re-advertisements"
    );
    assert!(r.adverts > NEIGHBORS as u64 + NEIGHBORS as u64 / 10);
    assert!(r.adverts <= u64::from(NEIGHBORS) + 100);
    assert!(r.min_advert_gap.unwrap() < Duration::from_secs(60));
}

#[test]
fn storm_250_neighbors_with_simultaneous_degradation_limits_expedited_adverts() {
    for (degradation, first_advert) in [(Degradation::Severe, 2), (Degradation::Confirmed, 1)] {
        let now = Instant::now();
        let monitor = LinkMonitor::new(LinkMonitorConfig::default(), now);
        let cfg = monitor.damper_config();
        let mut neighbors = vec![AdvertDamper::default(); NEIGHBORS as usize];
        for damper in &mut neighbors {
            damper.observe(&cfg, now, 20.0, false, 0.0).unwrap();
        }

        let sample = AdvertSample {
            cost: 300.0,
            state: PathState::Degraded,
            degradation: Some(degradation),
        };
        let mut expedited = 0;
        for second in 1..=10 {
            let now = now + Duration::from_secs(second);
            for damper in &mut neighbors {
                let change = damper.observe_with_expedite(&cfg, now, sample, 0.0, || {
                    monitor.reserve_expedited_advert(now)
                });
                if let Some(change) = change {
                    assert_eq!(change.reason, AdvertReason::Expedited);
                    expedited += 1;
                }
            }
            let expected = if second < first_advert {
                0
            } else {
                4 + second - first_advert
            };
            assert_eq!(expedited, expected);
        }
    }
}

#[test]
fn storm_250_neighbors_one_hour_with_bulk_flows_stays_in_budget() {
    let cfg = LinkMonitorConfig::default();
    let r = simulate(true, 0xb01c);
    println!("storm sim (bulk flows on 63 alternatives): {r:?}");
    let bucket_bound = PROBE_HARD_CAP_BYTES + cfg.probe_rate_bytes_per_sec * SIM_SECS;
    assert!(r.probe_bytes <= bucket_bound);
    assert!(r.probe_bytes > 0, "eligible links should be probed");
    assert_eq!(r.expedited_adverts, 0);
    assert!(r.adverts <= u64::from(NEIGHBORS) + 200);
    // 63 eligible links, 13 of them stock. Each answering link is probed at most once per
    // capacity_max_age (1800 s), so at most twice in one hour, 128 KiB per probe.
    assert_eq!(r.eligible_fork_links, 50);
    assert!(
        r.probe_bytes <= r.eligible_fork_links * 2 * cfg.probe_budget_bytes + r.stock_request_bytes
    );
    assert!(r.max_completed_per_fork_link <= 2);
    assert_eq!(r.max_concurrent, 1);
    assert_eq!(
        r.stock_data_bytes, 0,
        "stock peers never receive probe data"
    );
    assert!(r.stock_request_bytes > 0);
    // Backoff 300 s, 600 s, 1200 s, ... after a <=60 s initial jitter.
    assert!(r.max_stock_requests <= 4, "{}", r.max_stock_requests);
    assert_eq!(
        r.noise_only_extra_adverts, 0,
        "noise caused re-advertisements"
    );
    assert!(r.min_advert_gap.unwrap() < Duration::from_secs(60));
    assert!(r.history_bytes < 6 * 1024 * 1024);
}
