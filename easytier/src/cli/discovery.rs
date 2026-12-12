use std::{path::PathBuf, time::Duration};

use anyhow::{Context as _, bail, ensure};
use clap::Subcommand;
use easytier::common::dns_discovery::{
    DiscKey, Kind, Payload, PublishParams, ResolverSpec, Trust, default_resolvers, encode_key,
    generate_signing_key, key_id, load_signing_key, lookup, now_unix, parse_pubkey, publish,
};
use serde::Deserialize;

#[derive(Debug, Subcommand)]
pub(crate) enum DiscCommand {
    /// Create discovery keys and print the public key and signer ID.
    Keygen {
        /// Generate a standby signing key for an existing discovery key.
        #[arg(long)]
        standby: bool,
        /// Shared key file used by clients.
        #[arg(long, default_value = "discovery.key")]
        key: PathBuf,
        /// Signing key file. Defaults to discovery-signing.key or discovery-standby.key.
        #[arg(long)]
        sk: Option<PathBuf>,
    },
    /// Print a DNS zone-file line with one or more TXT character strings.
    Publish {
        #[arg(long)]
        sk: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        kind: Kind,
        #[arg(long, value_parser = humantime::parse_duration)]
        exp: Duration,
        #[arg(long)]
        zone: String,
        #[arg(long)]
        network: String,
        /// TOML with seq, entries and an optional revoke list of signer IDs.
        input: PathBuf,
    },
    /// Check live DNS records and print verified names, kinds and sequences.
    Verify {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        network: String,
        #[arg(long)]
        key: PathBuf,
        /// Pinned public keys, current first, then any standby keys.
        #[arg(long, required = true, value_delimiter = ',')]
        pubkey: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        via: Vec<ResolverSpec>,
        /// Check one kind. By default, check all kinds.
        #[arg(long)]
        kind: Option<Kind>,
    },
}

#[derive(Deserialize)]
struct PublishInput {
    seq: u64,
    #[serde(default)]
    revoke: Vec<String>,
    entries: toml::Value,
}

impl DiscCommand {
    pub(crate) async fn run(self) -> anyhow::Result<()> {
        match self {
            Self::Keygen { standby, key, sk } => {
                let signing = sk.unwrap_or_else(|| {
                    PathBuf::from(if standby {
                        "discovery-standby.key"
                    } else {
                        "discovery-signing.key"
                    })
                });
                ensure!(
                    signing != key,
                    "shared key and signing key require separate files"
                );
                ensure!(!signing.try_exists()?, "signing key file already exists");
                if standby {
                    DiscKey::load(&key)?;
                } else {
                    DiscKey::generate_file(&key)?;
                }
                let public = generate_signing_key(&signing)?;
                println!(
                    "pubkey={} id={}",
                    encode_key(public.as_bytes()),
                    key_id(&public)
                );
            }
            Self::Publish {
                sk,
                key,
                kind,
                exp,
                zone,
                network,
                input,
            } => {
                let source = std::fs::read_to_string(&input)
                    .with_context(|| format!("read discovery input {}", input.display()))?;
                let input: PublishInput = toml::from_str(&source)
                    .map_err(|_| anyhow::anyhow!("invalid discovery input TOML"))?;
                let payload = match kind {
                    Kind::Seeds => input.entries.try_into().map(Payload::Seeds),
                    Kind::Proxies => input.entries.try_into().map(Payload::Proxies),
                }
                .map_err(|_| anyhow::anyhow!("invalid discovery entries for {}", kind.as_str()))?;
                let record = publish(PublishParams {
                    disc_key: &DiscKey::load(&key)?,
                    signing: &load_signing_key(&sk)?,
                    network: &network,
                    zone: &zone,
                    seq: input.seq,
                    iat: now_unix(),
                    ttl_secs: exp.as_secs(),
                    revoke: input.revoke,
                    payload,
                })?;
                println!("{}", record.zone_line(exp.as_secs().min(300)));
            }
            Self::Verify {
                zone,
                network,
                key,
                pubkey,
                via,
                kind,
            } => {
                let trust = Trust::new(
                    DiscKey::load(&key)?,
                    network,
                    pubkey
                        .iter()
                        .map(|key| parse_pubkey(key))
                        .collect::<anyhow::Result<_>>()?,
                    0,
                )?;
                let resolvers = if via.is_empty() {
                    default_resolvers()
                } else {
                    via
                };
                let kinds = kind.as_slice();
                let kinds = if kinds.is_empty() {
                    Kind::ALL.as_slice()
                } else {
                    kinds
                };
                let results = futures::future::join_all(kinds.iter().map(|&kind| {
                    let trust = &trust;
                    let zone = &zone;
                    let resolvers = &resolvers;
                    async move {
                        let names = trust.qnames(kind, std::slice::from_ref(zone))?;
                        lookup(trust, kind, &names, resolvers)
                            .await
                            .with_context(|| format!("verify {} discovery record", kind.as_str()))
                    }
                }))
                .await;
                let mut found = false;
                for result in results {
                    if let Some(record) = result? {
                        println!(
                            "{} kind={} seq={}",
                            record.qname(),
                            record.kind().as_str(),
                            record.seq()
                        );
                        found = true;
                    }
                }
                if !found {
                    bail!("no DNS discovery TXT records found");
                }
            }
        }
        Ok(())
    }
}
