use std::sync::{Arc, Weak};

use tokio::sync::Mutex;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    common::{
        dns_discovery::{Discovered, Discoverer},
        global_ctx::ArcGlobalCtx,
    },
    instance::factory::NativeCoreInstance,
};

use super::NativeInstanceRuntimeHost;

pub(super) struct DiscoveryRuntime {
    discoverer: Arc<Discoverer>,
    instance: Weak<NativeCoreInstance>,
    task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl NativeInstanceRuntimeHost {
    pub(in crate::instance) fn configure_discovery(
        &self,
        instance: &Arc<NativeCoreInstance>,
    ) -> anyhow::Result<()> {
        if let Some(config) = self.global_ctx.config.get_discovery() {
            let discoverer = Discoverer::new(config, self.global_ctx.get_network_name())?;
            let runtime = DiscoveryRuntime {
                discoverer: Arc::new(discoverer),
                instance: Arc::downgrade(instance),
                task: Mutex::new(None),
            };
            assert!(self.discovery.set(runtime).is_ok());
        }
        Ok(())
    }
}

impl DiscoveryRuntime {
    pub(super) async fn start(&self, context: ArcGlobalCtx, cancel: CancellationToken) {
        Self::apply(&self.instance, &context, self.discoverer.cached().await);
        let discoverer = self.discoverer.clone();
        let instance = self.instance.clone();
        let task = tokio::spawn(async move {
            loop {
                let result = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    result = discoverer.refresh() => result,
                };
                Self::apply(&instance, &context, result);
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(discoverer.poll_interval()) => {}
                }
            }
        });
        self.task.lock().await.replace(AbortOnDropHandle::new(task));
    }

    pub(super) async fn stop(&self) {
        if let Some(task) = self.task.lock().await.take() {
            let _ = task.await;
        }
    }

    fn apply(
        instance: &Weak<NativeCoreInstance>,
        context: &ArcGlobalCtx,
        result: anyhow::Result<Discovered>,
    ) {
        let records = match result {
            Ok(records) => records,
            Err(error) => {
                tracing::warn!(%error, "DNS discovery cache update failed");
                return;
            }
        };
        if let Some(instance) = instance.upgrade() {
            context
                .discovered_proxies
                .store(records.proxies.map(Arc::new));
            if instance
                .replace_discovered_connectors(records.seeds)
                .is_err()
            {
                tracing::warn!("could not apply discovered seed connectors");
            }
        }
    }
}
