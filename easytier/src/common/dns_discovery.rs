//! Signed, encrypted discovery records carried in a single DNS TXT RDATA.
//!
//! Base64 wraps a 24-byte nonce and XChaCha20-Poly1305 ciphertext. The encrypted
//! plaintext contains the suite byte, the first four bytes of SHA-256 of the
//! signing public key, the Ed25519 signature, and the UTF-8 JSON body. The JSON
//! encodes the eight-byte network tag and revoked signer IDs as lowercase hex.

mod resolver;
mod state;
#[cfg(test)]
mod tests;

use std::{
    collections::BTreeSet,
    io::{Read, Write},
    path::{Path, PathBuf},
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, anyhow, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload as AeadPayload},
};
use easytier_core::{
    config::toml::{DiscoveryConfig, ProxyProfileConfig, ZoneProxyConfig},
    connectivity::manual::validate_manual_url,
};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use rand::{Rng as _, RngCore as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;

pub use resolver::{ResolverSpec, default_resolvers, lookup};
use state::{Cache, NetworkState};

const SIGN_DOMAIN: &[u8] = b"et-disc/v1/sig";
const AEAD_DOMAIN: &[u8] = b"et-disc/v1";
const AEAD_INFO: &[u8] = b"et-disc/v1/aead";
const NET_TAG_DOMAIN: &[u8] = b"et-disc/v1/net\0";
const SUITE: u8 = 1;
const NONCE_LEN: usize = 24;
const INNER_HEADER_LEN: usize = 1 + 4 + 64;
const MAX_TXT_LEN: usize = 1100;
const TXT_CHUNK_LEN: usize = 255;
const MIN_SANE_UNIX: u64 = 1_704_067_200;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

pub fn clock_expired(now: u64, last_iat: u64, exp: u64) -> bool {
    now >= MIN_SANE_UNIX && now.max(last_iat) >= exp
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Seeds,
    Proxies,
}

impl Kind {
    pub const ALL: [Self; 2] = [Self::Seeds, Self::Proxies];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Seeds => "seeds",
            Self::Proxies => "proxies",
        }
    }
}

impl FromStr for Kind {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> anyhow::Result<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == value)
            .ok_or_else(|| anyhow!("expected seeds or proxies"))
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEntries {
    #[serde(default)]
    pub profiles: Vec<ProxyProfileConfig>,
    #[serde(default)]
    pub zones: Vec<ZoneProxyConfig>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "entries", rename_all = "lowercase")]
pub enum Payload {
    Seeds(Vec<Url>),
    Proxies(ProxyEntries),
}

impl Payload {
    pub fn kind(&self) -> Kind {
        match self {
            Self::Seeds(_) => Kind::Seeds,
            Self::Proxies(_) => Kind::Proxies,
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::Seeds(urls) => urls.iter().all(|url| validate_manual_url(url).is_ok()),
            Self::Proxies(entries) => {
                let mut names = BTreeSet::new();
                entries.profiles.iter().all(|profile| {
                    !profile.name.is_empty()
                        && profile.name.trim() == profile.name
                        && !profile.hops.is_empty()
                        && names.insert(&profile.name)
                })
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Body {
    net_tag: String,
    seq: u64,
    iat: u64,
    exp: u64,
    #[serde(default)]
    revoke: Vec<String>,
    #[serde(flatten)]
    payload: Payload,
}

#[derive(Clone)]
pub struct DiscKey([u8; 32]);

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(encoded, "{byte:02x}").unwrap();
    }
    encoded
}

impl DiscKey {
    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&self.0).unwrap();
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    fn net_tag(&self, network: &str) -> String {
        hex(&self.mac(&[NET_TAG_DOMAIN, network.as_bytes()])[..8])
    }

    fn label(&self, network: &str, kind: Kind) -> String {
        hex(&self.mac(&[network.as_bytes(), kind.as_str().as_bytes()])[..8])
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(None, &self.0)
            .expand(AEAD_INFO, &mut key)
            .expect("valid HKDF output length");
        XChaCha20Poly1305::new((&key).into())
    }

    pub fn qname(&self, network: &str, kind: Kind, zone: &str) -> anyhow::Result<String> {
        let zone = zone.trim_end_matches('.');
        ensure!(
            !zone.is_empty()
                && zone.split('.').all(|label| {
                    !label.is_empty()
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                }),
            "expected a DNS discovery zone in ASCII"
        );
        let name = format!("{}.{zone}", self.label(network, kind));
        let name = canonical_qname(&name);
        hickory_proto::rr::Name::from_ascii(format!("{name}."))
            .context("invalid discovery zone")?;
        Ok(name)
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        #[derive(Deserialize)]
        struct KeyFile {
            disc_key: String,
        }
        let key: KeyFile = read_key_file(path)?;
        Ok(Self(decode_key(&key.disc_key)?))
    }

    pub fn generate_file(path: &Path) -> anyhow::Result<()> {
        #[derive(Serialize)]
        struct KeyFile {
            disc_key: String,
        }
        let mut bytes = [0; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        write_key_file(
            path,
            &KeyFile {
                disc_key: encode_key(&bytes),
            },
        )
    }
}

fn canonical_qname(qname: &str) -> String {
    qname.trim_end_matches('.').to_ascii_lowercase()
}

pub fn encode_key(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_key(encoded: &str) -> anyhow::Result<[u8; 32]> {
    let encoded = encoded
        .trim()
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    URL_SAFE_NO_PAD
        .decode(encoded)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| anyhow!("expected a base64-encoded 32-byte discovery key"))
}

pub fn parse_pubkey(encoded: &str) -> anyhow::Result<VerifyingKey> {
    let key =
        VerifyingKey::from_bytes(&decode_key(encoded)?).context("invalid Ed25519 public key")?;
    ensure!(!key.is_weak(), "weak Ed25519 public key");
    Ok(key)
}

fn signer_id(key: &VerifyingKey) -> [u8; 4] {
    Sha256::digest(key.as_bytes())[..4].try_into().unwrap()
}

pub fn key_id(key: &VerifyingKey) -> String {
    hex(&signer_id(key))
}

pub fn load_signing_key(path: &Path) -> anyhow::Result<SigningKey> {
    #[derive(Deserialize)]
    struct KeyFile {
        signing_key: String,
    }
    let key: KeyFile = read_key_file(path)?;
    Ok(SigningKey::from_bytes(&decode_key(&key.signing_key)?))
}

pub fn generate_signing_key(path: &Path) -> anyhow::Result<VerifyingKey> {
    #[derive(Serialize)]
    struct KeyFile {
        signing_key: String,
    }
    let mut seed = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    write_key_file(
        path,
        &KeyFile {
            signing_key: encode_key(&seed),
        },
    )?;
    Ok(key.verifying_key())
}

fn read_key_file<T: serde::de::DeserializeOwned>(path: &Path) -> anyhow::Result<T> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("open discovery key file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = file.metadata()?.permissions().mode();
        ensure!(
            mode & 0o077 == 0,
            "discovery key file {} has mode {:o}; run chmod 600 on it",
            path.display(),
            mode & 0o777
        );
    }
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    toml::from_str(&content).map_err(|_| anyhow!("invalid discovery key file {}", path.display()))
}

fn write_key_file(path: &Path, key: &impl Serialize) -> anyhow::Result<()> {
    let mut file = state::temp_file(path)?;
    file.write_all(toml::to_string(key)?.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("create discovery key file {}", path.display()))?;
    Ok(())
}

fn bound_message(domain: &[u8], qname: &str, suffix: &[u8]) -> Vec<u8> {
    [domain, qname.as_bytes(), suffix].concat()
}

fn seal(disc_key: &DiscKey, signing: &SigningKey, qname: &str, body: &Body) -> Vec<u8> {
    let qname = canonical_qname(qname);
    let encoded = serde_json::to_vec(body).expect("discovery body serializes");
    let sig = signing.sign(&bound_message(SIGN_DOMAIN, &qname, &encoded));
    let inner = [
        &[SUITE][..],
        &signer_id(&signing.verifying_key()),
        &sig.to_bytes(),
        &encoded,
    ]
    .concat();

    let mut nonce = [0; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = disc_key
        .cipher()
        .encrypt(
            XNonce::from_slice(&nonce),
            AeadPayload {
                msg: &inner,
                aad: &bound_message(AEAD_DOMAIN, &qname, &[]),
            },
        )
        .expect("discovery body fits XChaCha20-Poly1305");
    [nonce.as_slice(), &ciphertext].concat()
}

pub struct PublishParams<'a> {
    pub disc_key: &'a DiscKey,
    pub signing: &'a SigningKey,
    pub network: &'a str,
    pub zone: &'a str,
    pub seq: u64,
    pub iat: u64,
    pub ttl_secs: u64,
    pub revoke: Vec<String>,
    pub payload: Payload,
}

pub struct PublishedRecord {
    pub qname: String,
    pub txt_strings: Vec<String>,
}

impl PublishedRecord {
    pub fn zone_line(&self, ttl: u64) -> String {
        format!(
            "{}. {ttl} IN TXT \"{}\"",
            self.qname,
            self.txt_strings.join("\" \"")
        )
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 8
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub fn publish(params: PublishParams<'_>) -> anyhow::Result<PublishedRecord> {
    let qname = params
        .disc_key
        .qname(params.network, params.payload.kind(), params.zone)?;
    ensure!(
        params.ttl_secs > 0,
        "expiry duration must be at least a second"
    );
    ensure!(params.payload.valid(), "invalid discovery entries");
    let own_id = key_id(&params.signing.verifying_key());
    ensure!(
        params.revoke.iter().all(|id| valid_id(id) && *id != own_id),
        "revocations must be eight lowercase hex characters and cannot name the signer"
    );
    let body = Body {
        net_tag: params.disc_key.net_tag(params.network),
        seq: params.seq,
        iat: params.iat,
        exp: params
            .iat
            .checked_add(params.ttl_secs)
            .context("expiry out of range")?,
        revoke: params.revoke,
        payload: params.payload,
    };
    let encoded = STANDARD.encode(seal(params.disc_key, params.signing, &qname, &body));
    ensure!(
        encoded.len() <= MAX_TXT_LEN,
        "discovery record is {} base64 characters, over the {MAX_TXT_LEN} character limit",
        encoded.len()
    );
    let txt_strings = encoded
        .as_bytes()
        .chunks(TXT_CHUNK_LEN)
        .map(|chunk| str::from_utf8(chunk).unwrap().to_owned())
        .collect();
    Ok(PublishedRecord { qname, txt_strings })
}

#[derive(Clone)]
pub struct Trust {
    disc_key: DiscKey,
    pubkeys: Vec<VerifyingKey>,
    network: String,
    net_tag: String,
    min_seq: u64,
}

impl Trust {
    pub fn new(
        disc_key: DiscKey,
        network: String,
        pubkeys: Vec<VerifyingKey>,
        min_seq: u64,
    ) -> anyhow::Result<Self> {
        ensure!(
            !pubkeys.is_empty(),
            "at least one discovery public key is required"
        );
        let ids: BTreeSet<_> = pubkeys.iter().map(signer_id).collect();
        ensure!(
            ids.len() == pubkeys.len(),
            "discovery public keys must have distinct signer IDs"
        );
        let net_tag = disc_key.net_tag(&network);
        Ok(Self {
            disc_key,
            pubkeys,
            network,
            net_tag,
            min_seq,
        })
    }

    pub fn qnames(&self, kind: Kind, zones: &[String]) -> anyhow::Result<Vec<String>> {
        zones
            .iter()
            .map(|zone| self.disc_key.qname(&self.network, kind, zone))
            .collect()
    }
}

#[derive(Clone)]
pub struct Verified {
    body: Body,
    qname: String,
    txt: Vec<u8>,
    hash: [u8; 32],
}

impl Verified {
    pub fn qname(&self) -> &str {
        &self.qname
    }

    pub fn seq(&self) -> u64 {
        self.body.seq
    }

    pub fn kind(&self) -> Kind {
        self.body.payload.kind()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
enum Reject {
    #[error("malformed discovery record")]
    Malformed,
    #[error("discovery record decryption failed")]
    Decrypt,
    #[error("invalid signature, unknown signer, or revoked signer")]
    BadSignature,
    #[error("discovery record belongs to another network or kind")]
    WrongScope,
    #[error("only a standby signer can revoke another key")]
    InvalidRevocation,
    #[error("discovery record expired")]
    Expired,
    #[error("discovery sequence rollback")]
    Rollback,
    #[error("different discovery record at the accepted sequence")]
    Equivocation,
}

fn verify_record(
    trust: &Trust,
    state: &NetworkState,
    qname: &str,
    kind: Kind,
    txt: &[u8],
    now: u64,
    allow_expired: bool,
) -> Result<Verified, Reject> {
    if txt.len() > MAX_TXT_LEN {
        return Err(Reject::Malformed);
    }
    let raw = STANDARD.decode(txt).map_err(|_| Reject::Malformed)?;
    if raw.len() < NONCE_LEN + 16 + INNER_HEADER_LEN {
        return Err(Reject::Malformed);
    }
    let qname = canonical_qname(qname);
    let (nonce, ciphertext) = raw.split_at(NONCE_LEN);
    let inner = trust
        .disc_key
        .cipher()
        .decrypt(
            XNonce::from_slice(nonce),
            AeadPayload {
                msg: ciphertext,
                aad: &bound_message(AEAD_DOMAIN, &qname, &[]),
            },
        )
        .map_err(|_| Reject::Decrypt)?;
    if inner.len() < INNER_HEADER_LEN || inner[0] != SUITE {
        return Err(Reject::Malformed);
    }
    let (signer_index, signer) = trust
        .pubkeys
        .iter()
        .enumerate()
        .find(|(_, key)| signer_id(key) == inner[1..5] && !state.revoked.contains(&key_id(key)))
        .ok_or(Reject::BadSignature)?;
    let signature = Signature::from_bytes(inner[5..INNER_HEADER_LEN].try_into().unwrap());
    let bytes = &inner[INNER_HEADER_LEN..];
    signer
        .verify_strict(&bound_message(SIGN_DOMAIN, &qname, bytes), &signature)
        .map_err(|_| Reject::BadSignature)?;
    let body: Body = serde_json::from_slice(bytes).map_err(|_| Reject::Malformed)?;
    if body.net_tag != trust.net_tag || body.payload.kind() != kind {
        return Err(Reject::WrongScope);
    }
    if body.iat >= body.exp || !body.payload.valid() {
        return Err(Reject::Malformed);
    }
    if !body.revoke.is_empty() {
        let own_id = key_id(signer);
        if signer_index == 0 || body.revoke.iter().any(|id| !valid_id(id) || *id == own_id) {
            return Err(Reject::InvalidRevocation);
        }
    }

    let previous = state.get(&qname, kind);
    let hash: [u8; 32] = Sha256::digest(&raw).into();
    if body.seq < trust.min_seq || previous.is_some_and(|record| body.seq < record.seq) {
        return Err(Reject::Rollback);
    }
    if previous.is_some_and(|record| body.seq == record.seq && record.hash != hash) {
        return Err(Reject::Equivocation);
    }
    let last_iat = previous.map_or(0, |record| record.iat);
    if !allow_expired && clock_expired(now, last_iat, body.exp) {
        return Err(Reject::Expired);
    }
    Ok(Verified {
        body,
        qname,
        txt: txt.to_vec(),
        hash,
    })
}

pub(crate) struct ActiveProxies {
    pub entries: ProxyEntries,
    iat: u64,
    exp: u64,
}

impl ActiveProxies {
    pub fn current(&self, now: u64) -> Option<&ProxyEntries> {
        (!clock_expired(now, self.iat, self.exp)).then_some(&self.entries)
    }
}

#[derive(Default)]
pub(crate) struct Discovered {
    pub seeds: Vec<Url>,
    pub proxies: Option<ActiveProxies>,
}

pub(crate) struct Discoverer {
    trust: Trust,
    names: Vec<(Kind, Vec<String>)>,
    resolvers: Vec<ResolverSpec>,
    cache_file: PathBuf,
    poll_interval_secs: u64,
}

impl Discoverer {
    pub fn new(config: DiscoveryConfig, network: String) -> anyhow::Result<Self> {
        let trust = Trust::new(
            DiscKey::load(&config.key_file)?,
            network,
            config
                .pubkeys
                .iter()
                .map(|key| parse_pubkey(key))
                .collect::<anyhow::Result<_>>()?,
            config.min_seq,
        )?;
        ensure!(
            !config.zones.is_empty(),
            "[discovery] requires at least one zone"
        );
        ensure!(
            config.poll_interval_secs > 0,
            "[discovery] poll_interval_secs must be positive"
        );
        let resolvers = if config.resolvers.is_empty() {
            default_resolvers()
        } else {
            config
                .resolvers
                .iter()
                .map(|resolver| resolver.parse())
                .collect::<anyhow::Result<_>>()?
        };
        let names = Kind::ALL
            .into_iter()
            .map(|kind| Ok((kind, trust.qnames(kind, &config.zones)?)))
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            trust,
            names,
            resolvers,
            cache_file: config.cache_file,
            poll_interval_secs: config.poll_interval_secs,
        })
    }

    pub fn poll_interval(&self) -> Duration {
        let interval = Duration::from_secs(self.poll_interval_secs);
        let jitter = interval / 5;
        rand::thread_rng().gen_range(interval - jitter..=interval.saturating_add(jitter))
    }

    pub async fn cached(&self) -> anyhow::Result<Discovered> {
        let cache = Cache::load_async(self.cache_file.clone()).await?;
        Ok(self.active(cache.network(&self.trust.net_tag), now_unix()))
    }

    pub async fn refresh(&self) -> anyhow::Result<Discovered> {
        let cache = Cache::load_async(self.cache_file.clone()).await?;
        let network = cache.network(&self.trust.net_tag);
        let responses = futures::future::join_all(self.names.iter().map(|(kind, names)| {
            resolver::lookup_candidates(&self.trust, network, *kind, names, &self.resolvers)
        }))
        .await;
        let mut records = Vec::new();
        for (kind, result) in self.names.iter().map(|(kind, _)| kind).zip(responses) {
            match result {
                Ok(candidates) => records.extend(candidates),
                Err(resolver::LookupError::Rejected(error)) => {
                    tracing::warn!(kind = kind.as_str(), %error, "DNS discovery record rejected");
                }
                Err(error) => {
                    tracing::debug!(kind = kind.as_str(), %error, "DNS discovery lookup failed");
                }
            }
        }
        let trust = self.trust.clone();
        let cache = Cache::update(self.cache_file.clone(), trust, records).await?;
        Ok(self.active(cache.network(&self.trust.net_tag), now_unix()))
    }

    fn active(&self, network: &NetworkState, now: u64) -> Discovered {
        let mut active = Discovered::default();
        for (kind, names) in &self.names {
            let best = names
                .iter()
                .filter_map(|name| {
                    let previous = network.get(name, *kind)?;
                    verify_record(
                        &self.trust,
                        network,
                        name,
                        *kind,
                        &previous.txt,
                        now,
                        *kind == Kind::Seeds,
                    )
                    .ok()
                })
                .max_by_key(|record| {
                    (
                        !clock_expired(now, record.body.iat, record.body.exp),
                        record.seq(),
                    )
                });
            if let Some(record) = best {
                match record.body.payload {
                    Payload::Seeds(seeds) => active.seeds = seeds,
                    Payload::Proxies(entries) => {
                        active.proxies = Some(ActiveProxies {
                            entries,
                            iat: record.body.iat,
                            exp: record.body.exp,
                        })
                    }
                }
            }
        }
        active
    }
}
