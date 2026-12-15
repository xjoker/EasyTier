use easytier::core;

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
use mimalloc::MiMalloc;

#[cfg(all(feature = "mimalloc", not(feature = "jemalloc")))]
#[global_allocator]
static GLOBAL_MIMALLOC: MiMalloc = MiMalloc;

#[cfg(feature = "jemalloc")]
#[global_allocator]
static ALLOC: jemallocator::Jemalloc = jemallocator::Jemalloc;

#[allow(non_upper_case_globals)]
#[unsafe(export_name = "malloc_conf")]
pub static malloc_conf: &[u8] = concat!(
    cfg_select! {
        feature = "jemalloc-prof" => { "prof:true,prof_active:true,lg_prof_sample:19," }
        _ => { "" }
    },
    "dirty_decay_ms:1000,muzzy_decay_ms:1000,",
    cfg_select! {
        all(feature = "jemalloc", target_os = "linux", target_pointer_width = "64") => {
            "retain:true,background_thread:true"
        }
        _ => { "retain:false" }
    },
    "\0",
)
.as_bytes();

rust_i18n::i18n!("locales", fallback = "en");

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    #[cfg(unix)]
    easytier_core::cat_proxy::set_sighup_installer(spawn_cat_proxy_sighup_handler);

    // Wire a shared in-process zero-TUN bridge across all NetworkInstances in this process.
    let _bridge = easytier_core::bridge::init_global_bridge();

    core::main().await
}

#[cfg(unix)]
fn spawn_cat_proxy_sighup_handler() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(mut sighup) => {
            tokio::spawn(async move {
                while sighup.recv().await.is_some() {
                    let results = match tokio::task::spawn_blocking(
                        easytier_core::cat_proxy::reload_all_active,
                    )
                    .await
                    {
                        Ok(results) => results,
                        Err(err) => {
                            tracing::error!(
                                error = %err,
                                "cat_proxy hot reload blocking task failed (SIGHUP)"
                            );
                            continue;
                        }
                    };
                    if results.is_empty() {
                        tracing::info!(
                            "SIGHUP received, but no active cat_proxy runtime is registered"
                        );
                        continue;
                    }
                    for (source_file, outcome) in results {
                        match outcome {
                            Ok(summary) => {
                                tracing::info!(
                                    source_file = %summary.source_file,
                                    rules = summary.rule_count,
                                    exit_groups = summary.exit_group_count,
                                    cleared_cache_entries = summary.cleared_cache_entries,
                                    "cat_proxy hot reload succeeded (SIGHUP)"
                                );
                            }
                            Err(err) => {
                                tracing::error!(
                                    source_file = %source_file,
                                    error = %err,
                                    "cat_proxy hot reload failed (SIGHUP); keeping existing rules active"
                                );
                            }
                        }
                    }
                }
            });
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to install SIGHUP handler for cat_proxy hot reload"
            );
        }
    }
}
