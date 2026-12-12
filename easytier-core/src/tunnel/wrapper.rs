use std::{
    any::Any,
    pin::Pin,
    sync::{Arc, Mutex},
};

use crate::proto::common::TunnelInfo;

use super::{TransportStatsProbe, Tunnel, ZCPacketSink, ZCPacketStream};

pub struct TunnelWrapper<R, W> {
    reader: Arc<Mutex<Option<R>>>,
    writer: Arc<Mutex<Option<W>>>,
    info: Option<TunnelInfo>,
    stats_probe: Option<TransportStatsProbe>,
    _associate_data: Option<Box<dyn Any + Send + 'static>>,
}

impl<R, W> TunnelWrapper<R, W> {
    pub fn new(reader: R, writer: W, info: Option<TunnelInfo>) -> Self {
        Self::new_with_associate_data(reader, writer, info, None)
    }

    pub fn new_with_associate_data(
        reader: R,
        writer: W,
        info: Option<TunnelInfo>,
        associate_data: Option<Box<dyn Any + Send + 'static>>,
    ) -> Self {
        Self {
            reader: Arc::new(Mutex::new(Some(reader))),
            writer: Arc::new(Mutex::new(Some(writer))),
            info,
            stats_probe: None,
            _associate_data: associate_data,
        }
    }

    pub fn with_transport_stats_probe(mut self, probe: TransportStatsProbe) -> Self {
        self.stats_probe = Some(probe);
        self
    }
}

impl<R, W> Tunnel for TunnelWrapper<R, W>
where
    R: ZCPacketStream + Send + 'static,
    W: ZCPacketSink + Send + 'static,
{
    fn split(&self) -> (Pin<Box<dyn ZCPacketStream>>, Pin<Box<dyn ZCPacketSink>>) {
        let reader = self.reader.lock().unwrap().take().unwrap();
        let writer = self.writer.lock().unwrap().take().unwrap();
        (Box::pin(reader), Box::pin(writer))
    }

    fn info(&self) -> Option<TunnelInfo> {
        self.info.clone()
    }

    fn transport_stats_probe(&self) -> Option<TransportStatsProbe> {
        self.stats_probe.clone()
    }
}
