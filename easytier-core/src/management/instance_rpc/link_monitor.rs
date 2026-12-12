use std::time::Instant;

use easytier_proto::{
    api::instance::{
        LinkMonitorEvent, LinkMonitorEventsResponse, LinkMonitorNeighbor, LinkMonitorRequest,
        LinkMonitorRpc, LinkMonitorSample, LinkMonitorStatsResponse,
    },
    rpc_types::{controller::BaseController, error::Result},
};

use crate::peers::path::{
    PathQualityRegistry,
    link_monitor::{LinkEvent, LinkEventKind, LinkFilter, LinkMonitor, history::SampleView},
};

use super::{ReadOnlyInstanceResolver, ResolvedInstanceManagementRpc};

impl From<SampleView> for LinkMonitorSample {
    fn from(sample: SampleView) -> Self {
        Self {
            unix_secs: sample.ts,
            rtt_p50_ms: sample.rtt_p50_ms,
            rtt_p95_ms: sample.rtt_p95_ms,
            jitter_ms: sample.jitter_ms,
            loss_rate: sample.loss_rate,
            capacity_bps: sample.capacity_bps,
            capacity_confidence: sample.capacity_confidence,
            capacity_source: sample.capacity_source.map(str::to_owned),
            goodput_bps: sample.goodput_bps,
            probe_bytes: sample.probe_bytes,
            adverts: sample.adverts,
            switches: sample.switches,
        }
    }
}

impl From<LinkEvent> for LinkMonitorEvent {
    fn from(event: LinkEvent) -> Self {
        let mut row = Self {
            ts_ms: event.ts_ms,
            peer_id: event.peer_id,
            ..Default::default()
        };
        match event.kind {
            LinkEventKind::PathSwitch { from, to, reason } => {
                row.event = "path_switch".to_owned();
                row.from_path = Some(from);
                row.to_path = Some(to);
                row.reason = reason;
            }
            LinkEventKind::CostAdvertised { from, to, reason } => {
                row.event = "cost_advertised".to_owned();
                row.from_cost = from;
                row.to_cost = Some(to);
                row.reason = reason.to_owned();
            }
            LinkEventKind::Probe {
                outcome,
                bytes,
                capacity_bps,
            } => {
                row.event = "probe".to_owned();
                row.reason = outcome.to_owned();
                row.probe_bytes = Some(bytes);
                row.capacity_bps = capacity_bps;
            }
        }
        row
    }
}

impl<R: ReadOnlyInstanceResolver> ResolvedInstanceManagementRpc<R> {
    fn link_monitor_filter(&self, request: &LinkMonitorRequest) -> Result<LinkFilter> {
        let instance = self.instance(request.instance.as_ref())?;
        Ok(LinkFilter {
            my_peer_id: Some(instance.peer_manager().my_peer_id()),
            peer_id: request.peer_id,
            since_unix: request.since_secs.map_or(0, |secs| {
                LinkMonitor::global()
                    .unix_secs(Instant::now())
                    .saturating_sub(secs)
            }),
        })
    }
}

#[async_trait::async_trait]
impl<R: ReadOnlyInstanceResolver> LinkMonitorRpc for ResolvedInstanceManagementRpc<R> {
    type Controller = BaseController;

    async fn link_stats(
        &self,
        _: BaseController,
        request: LinkMonitorRequest,
    ) -> Result<LinkMonitorStatsResponse> {
        const PAGE_SIZE: usize = 8;
        let filter = self.link_monitor_filter(&request)?;
        let mut rows = LinkMonitor::global().link_stats_page(
            &filter,
            request.after_peer_id,
            request.since_secs.is_some(),
            PAGE_SIZE + 1,
        );
        let next_after_peer_id = if rows.len() > PAGE_SIZE {
            rows.pop();
            rows.last().map(|row| row.peer_id)
        } else {
            None
        };
        let registry = PathQualityRegistry::global();
        Ok(LinkMonitorStatsResponse {
            neighbors: rows
                .into_iter()
                .map(|row| {
                    let costs = registry
                        .evaluate_link(row.my_peer_id, row.peer_id)
                        .filter(|eval| eval.has_signal())
                        .map(|eval| eval.class_costs);
                    LinkMonitorNeighbor {
                        peer_id: row.peer_id,
                        last_update_unix: row.last_update_unix,
                        latest: row.latest.map(Into::into),
                        probe_bytes: row.totals.probe_bytes,
                        adverts: row.totals.adverts,
                        switches: row.totals.switches,
                        samples: row.samples.into_iter().map(Into::into).collect(),
                        advertised_cost: registry.advertised_link_cost(row.my_peer_id, row.peer_id),
                        latency_cost_ms: costs.map(|costs| costs.latency),
                        bulk_cost_ms: costs.map(|costs| costs.bulk),
                    }
                })
                .collect(),
            next_after_peer_id,
        })
    }

    async fn link_events(
        &self,
        _: BaseController,
        request: LinkMonitorRequest,
    ) -> Result<LinkMonitorEventsResponse> {
        let filter = self.link_monitor_filter(&request)?;
        Ok(LinkMonitorEventsResponse {
            events: LinkMonitor::global()
                .events(&filter)
                .into_iter()
                .map(Into::into)
                .collect(),
        })
    }
}
