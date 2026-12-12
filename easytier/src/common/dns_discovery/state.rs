use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::LazyLock,
};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use super::{Kind, Trust, Verified, now_unix, verify_record};

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Cache {
    networks: BTreeMap<String, NetworkState>,
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct NetworkState {
    pub revoked: BTreeSet<String>,
    records: BTreeMap<Kind, BTreeMap<String, AcceptedRecord>>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct AcceptedRecord {
    pub seq: u64,
    pub iat: u64,
    pub hash: [u8; 32],
    pub txt: Vec<u8>,
}

impl NetworkState {
    pub fn get(&self, qname: &str, kind: Kind) -> Option<&AcceptedRecord> {
        self.records.get(&kind)?.get(qname)
    }

    pub fn accept(&mut self, record: Verified) -> bool {
        if self
            .get(&record.qname, record.kind())
            .is_some_and(|prev| record.seq() <= prev.seq)
        {
            return false;
        }
        self.revoked.extend(record.body.revoke);
        self.records
            .entry(record.body.payload.kind())
            .or_default()
            .insert(
                record.qname,
                AcceptedRecord {
                    seq: record.body.seq,
                    iat: record.body.iat,
                    hash: record.hash,
                    txt: record.txt,
                },
            );
        true
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) fn temp_file(path: &Path) -> anyhow::Result<NamedTempFile> {
    NamedTempFile::new_in(parent(path))
        .with_context(|| format!("create temporary file for {}", path.display()))
}

impl Cache {
    pub fn network(&self, net_tag: &str) -> &NetworkState {
        static EMPTY: LazyLock<NetworkState> = LazyLock::new(NetworkState::default);
        self.networks.get(net_tag).unwrap_or(&EMPTY)
    }

    fn load(path: &Path) -> anyhow::Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|_| anyhow::anyhow!("invalid discovery cache {}", path.display())),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => {
                Err(error).with_context(|| format!("read discovery cache {}", path.display()))
            }
        }
    }

    pub async fn load_async(path: PathBuf) -> anyhow::Result<Self> {
        tokio::task::spawn_blocking(move || Self::load(&path)).await?
    }

    fn save(&self, path: &Path) -> anyhow::Result<()> {
        let mut tmp = temp_file(path)?;
        serde_json::to_writer(&mut tmp, self)?;
        tmp.flush()?;
        tmp.as_file().sync_all()?;
        tmp.persist(path)?;
        #[cfg(unix)]
        fs::File::open(parent(path))?.sync_all()?;
        Ok(())
    }

    pub async fn update(
        path: PathBuf,
        trust: Trust,
        records: Vec<Verified>,
    ) -> anyhow::Result<Self> {
        tokio::task::spawn_blocking(move || {
            if records.is_empty() {
                return Self::load(&path);
            }
            fs::create_dir_all(parent(&path))?;
            let mut lock_path = path.as_os_str().to_owned();
            lock_path.push(".lock");
            let lock = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_path)?;
            lock.lock()?;
            let mut cache = Self::load(&path)?;
            let network = cache.networks.entry(trust.net_tag.clone()).or_default();
            let now = now_unix();

            // Recheck under the file lock, since other instances may have updated the cache.
            let mut by_scope = BTreeMap::<_, Vec<_>>::new();
            for candidate in records {
                if let Ok(verified) = verify_record(
                    &trust,
                    network,
                    &candidate.qname,
                    candidate.kind(),
                    &candidate.txt,
                    now,
                    false,
                ) {
                    by_scope
                        .entry((verified.kind(), verified.qname.clone()))
                        .or_default()
                        .push(verified);
                }
            }
            let mut scopes: Vec<_> = by_scope.into_values().collect();
            for records in &mut scopes {
                records
                    .sort_unstable_by_key(|record| std::cmp::Reverse((record.seq(), record.hash)));
            }
            // Apply winning standby revocations before accepting records for other names.
            scopes.sort_by_key(|records| records[0].body.revoke.is_empty());
            let mut advanced = false;
            for records in scopes {
                if let Some(record) = records.into_iter().find_map(|candidate| {
                    verify_record(
                        &trust,
                        network,
                        &candidate.qname,
                        candidate.kind(),
                        &candidate.txt,
                        now,
                        false,
                    )
                    .ok()
                }) {
                    advanced |= network.accept(record);
                }
            }
            if advanced {
                cache.save(&path)?;
            }
            Ok(cache)
        })
        .await?
    }
}
