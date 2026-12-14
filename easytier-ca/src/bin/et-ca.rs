use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use easytier_ca::{
    NodeCertificate, NodeRole, PolicyBundle, RevocationTombstone, RootRotationRecord,
    SignedNodeCertificate, SignedPolicyBundle, SignedRevocationTombstone, SignedRootRotationRecord,
    TrustStore, generate_keypair, parse_pubkey_str, read_public_key_file, read_secret_key_file,
    write_public_key_file, write_secret_key_file,
};
use rand::RngCore as _;

#[derive(Debug, Parser)]
#[command(
    name = "et-ca",
    version,
    about = "EasyTier zero-trust offline Ed25519 CA and policy bundle tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize an offline CA directory with root, standby, and revocation-ops keypairs
    Init {
        /// Output directory for key files and trust-store.json
        #[arg(long)]
        out_dir: PathBuf,
        /// Overwrite existing key files if present
        #[arg(long, default_value_t = false)]
        force: bool,
    },

    /// Issue and sign a NodeCertificate using the offline root CA key
    IssueCert {
        /// Path to the root CA secret key file (root.key)
        #[arg(long)]
        ca_key: PathBuf,
        /// Unique node identifier
        #[arg(long)]
        node_id: String,
        /// Node's 32-byte static public key (hex, base64, or path to .pub file)
        #[arg(long)]
        static_pubkey: String,
        /// Target EasyTier network identifier
        #[arg(long)]
        network_id: String,
        /// Explicit certificate serial number (random non-zero u64 if omitted)
        #[arg(long)]
        serial: Option<u64>,
        /// Virtual IP(s) assigned to the node (repeatable)
        #[arg(long = "vip")]
        vips: Vec<String>,
        /// Authorization group(s) assigned to the node (repeatable)
        #[arg(long = "group")]
        groups: Vec<String>,
        /// Allowed proxy CIDR(s) for subnet routing (repeatable)
        #[arg(long = "proxy-cidr")]
        proxy_cidrs: Vec<String>,
        /// Node zone label
        #[arg(long, default_value = "default")]
        zone: String,
        /// Node role: admin, exit, relay, or client
        #[arg(long, default_value = "client")]
        role: NodeRole,
        /// Certificate epoch
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        /// Certificate validity start (Unix seconds; defaults to now)
        #[arg(long)]
        not_before: Option<u64>,
        /// Certificate validity duration in hours
        #[arg(long)]
        ttl_hours: u64,
        /// Output path for the signed certificate JSON
        #[arg(long)]
        out: PathBuf,
    },

    /// Sign a RevocationTombstone using either revoke-ops.key or root.key
    Revoke {
        /// Path to revoke-ops.key or root.key
        #[arg(long)]
        key: PathBuf,
        /// Target EasyTier network identifier
        #[arg(long)]
        network_id: String,
        /// Certificate serial number to revoke
        #[arg(long)]
        serial: u64,
        /// Optional certificate JSON path to auto-compute cert_fingerprint
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Optional explicit cert_fingerprint (hex SHA-256)
        #[arg(long)]
        cert_fingerprint: Option<String>,
        /// Epoch associated with this revocation
        #[arg(long)]
        epoch: u64,
        /// Monotonic revocation sequence number
        #[arg(long)]
        seq: u64,
        /// Revocation issuance timestamp (Unix seconds; defaults to now)
        #[arg(long)]
        issued_at: Option<u64>,
        /// Human-readable revocation reason
        #[arg(long)]
        reason: String,
        /// Output path for the signed revocation tombstone JSON
        #[arg(long)]
        out: PathBuf,
    },

    /// Sign an immutable PolicyBundle using the offline root CA key
    SignBundle {
        /// Path to the root CA secret key file (root.key)
        #[arg(long)]
        ca_key: PathBuf,
        /// Target EasyTier network identifier
        #[arg(long)]
        network_id: String,
        /// Strictly monotonic policy bundle sequence number
        #[arg(long)]
        seq: u64,
        /// Current network epoch
        #[arg(long)]
        epoch: u64,
        /// Minimum acceptable certificate epoch (mass revocation floor)
        #[arg(long)]
        min_epoch: u64,
        /// Bundle validity duration in hours from now
        #[arg(long)]
        ttl_hours: u64,
        /// Optional override for current Unix timestamp
        #[arg(long)]
        now: Option<u64>,
        /// Optional path to an ACLs TOML file
        #[arg(long)]
        acls: Option<PathBuf>,
        /// Optional path to a routes TOML file
        #[arg(long)]
        routes: Option<PathBuf>,
        /// Optional DNS seed entries (repeatable)
        #[arg(long = "dns-seed")]
        dns_seeds: Vec<String>,
        /// Path(s) to signed revocation tombstone JSON file(s) (repeatable; each may be a single object or array)
        #[arg(long = "revocations")]
        revocations: Vec<PathBuf>,
        /// Output path for the signed policy bundle JSON
        #[arg(long)]
        out: PathBuf,
    },

    /// Sign an emergency RootRotationRecord using the offline standby recovery root key
    RotateRoot {
        /// Path to the standby recovery root secret key file (standby.key)
        #[arg(long)]
        standby_key: PathBuf,
        /// New active root public key (hex, base64, or path to .pub file)
        #[arg(long)]
        new_root_pub: String,
        /// New revocation-ops public key(s) (hex, base64, or path to .pub file; repeatable)
        #[arg(long = "new-revoke-ops-pub")]
        new_revoke_ops_pubs: Vec<String>,
        /// Optional replacement standby root public key (hex, base64, or path to .pub file)
        #[arg(long)]
        new_standby_pub: Option<String>,
        /// Target network identifier (empty string applies to any network)
        #[arg(long, default_value = "")]
        network_id: String,
        /// Strictly monotonic root rotation sequence number
        #[arg(long)]
        seq: u64,
        /// Rotation issuance timestamp (Unix seconds; defaults to now)
        #[arg(long)]
        issued_at: Option<u64>,
        /// Reason for emergency root rotation
        #[arg(long, default_value = "emergency root rotation")]
        reason: String,
        /// Output path for the signed root rotation record JSON
        #[arg(long)]
        out: PathBuf,
    },

    /// Verify a signed NodeCertificate against a TrustStore
    VerifyCert {
        /// Path to trust-store.json
        #[arg(long)]
        trust: PathBuf,
        /// Path to signed certificate JSON
        #[arg(long)]
        cert: PathBuf,
        /// Expected network_id (defaults to the certificate's network_id if omitted)
        #[arg(long)]
        network_id: Option<String>,
        /// Expected remote static public key (hex, base64, or path to .pub file)
        #[arg(long)]
        static_pubkey: Option<String>,
        /// Optional override for current Unix timestamp
        #[arg(long)]
        now: Option<u64>,
    },

    /// Verify a signed PolicyBundle against a TrustStore
    VerifyBundle {
        /// Path to trust-store.json
        #[arg(long)]
        trust: PathBuf,
        /// Path to signed policy bundle JSON
        #[arg(long)]
        bundle: PathBuf,
        /// Expected network_id (defaults to the bundle's network_id if omitted)
        #[arg(long)]
        network_id: Option<String>,
        /// Optional override for current Unix timestamp
        #[arg(long)]
        now: Option<u64>,
    },
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs()
}

fn resolve_pubkey_arg(arg: &str) -> Result<[u8; 32], String> {
    let path = Path::new(arg);
    if path.is_file() {
        read_public_key_file(path).map_err(|e| format!("failed to read pubkey file {arg}: {e}"))
    } else {
        parse_pubkey_str(arg).map_err(|e| format!("invalid pubkey '{arg}': {e}"))
    }
}

fn write_json_pretty<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON: {e}"))?;
    fs::write(path, format!("{json}\n"))
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let data = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&data)
        .map_err(|e| format!("failed to parse JSON from {}: {e}", path.display()))
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Init { out_dir, force } => {
            fs::create_dir_all(&out_dir)
                .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

            let files = [
                "root.key",
                "root.pub",
                "standby.key",
                "standby.pub",
                "revoke-ops.key",
                "revoke-ops.pub",
                "trust-store.json",
            ];
            if !force {
                for name in &files {
                    let p = out_dir.join(name);
                    if p.exists() {
                        return Err(format!(
                            "refusing to overwrite existing file {} (pass --force to overwrite)",
                            p.display()
                        ));
                    }
                }
            }

            let (root_sk, root_pk) = generate_keypair();
            let (standby_sk, standby_pk) = generate_keypair();
            let (revoke_sk, revoke_pk) = generate_keypair();

            write_secret_key_file(&out_dir.join("root.key"), &root_sk)
                .map_err(|e| e.to_string())?;
            write_public_key_file(&out_dir.join("root.pub"), &root_pk)
                .map_err(|e| e.to_string())?;
            write_secret_key_file(&out_dir.join("standby.key"), &standby_sk)
                .map_err(|e| e.to_string())?;
            write_public_key_file(&out_dir.join("standby.pub"), &standby_pk)
                .map_err(|e| e.to_string())?;
            write_secret_key_file(&out_dir.join("revoke-ops.key"), &revoke_sk)
                .map_err(|e| e.to_string())?;
            write_public_key_file(&out_dir.join("revoke-ops.pub"), &revoke_pk)
                .map_err(|e| e.to_string())?;

            let mut trust = TrustStore::new(root_pk);
            trust.standby_root_pubkey = Some(standby_pk);
            trust.revocation_ops_pubkeys = vec![revoke_pk];
            write_json_pretty(&out_dir.join("trust-store.json"), &trust)?;

            println!("Initialized EasyTier CA in {}", out_dir.display());
            println!("  root.pub:       {}", hex::encode(root_pk));
            println!("  standby.pub:    {}", hex::encode(standby_pk));
            println!("  revoke-ops.pub: {}", hex::encode(revoke_pk));
            Ok(())
        }

        Commands::IssueCert {
            ca_key,
            node_id,
            static_pubkey,
            network_id,
            serial,
            vips,
            groups,
            proxy_cidrs,
            zone,
            role,
            epoch,
            not_before,
            ttl_hours,
            out,
        } => {
            let signing_key = read_secret_key_file(&ca_key)
                .map_err(|e| format!("failed to read CA key {}: {e}", ca_key.display()))?;
            let static_pk = resolve_pubkey_arg(&static_pubkey)?;
            let nb = not_before.unwrap_or_else(now_unix);
            let na = nb.saturating_add(ttl_hours.saturating_mul(3600));
            let serial = serial.unwrap_or_else(|| {
                let mut s = rand::rngs::OsRng.next_u64();
                if s == 0 {
                    s = 1;
                }
                s
            });

            let cert = NodeCertificate {
                serial,
                node_id,
                static_pubkey: static_pk,
                network_id,
                virtual_ips: vips,
                groups,
                allowed_proxy_cidrs: proxy_cidrs,
                node_zone: zone,
                role,
                epoch,
                not_before: nb,
                not_after: na,
            };
            let fingerprint = cert.fingerprint().map_err(|e| e.to_string())?;
            let signed = SignedNodeCertificate::sign(cert, &signing_key)
                .map_err(|e| e.to_string())?;
            write_json_pretty(&out, &signed)?;

            println!(
                "Issued certificate serial={} fingerprint={} -> {}",
                signed.cert.serial,
                fingerprint,
                out.display()
            );
            Ok(())
        }

        Commands::Revoke {
            key,
            network_id,
            serial,
            cert,
            cert_fingerprint,
            epoch,
            seq,
            issued_at,
            reason,
            out,
        } => {
            let signing_key = read_secret_key_file(&key)
                .map_err(|e| format!("failed to read signing key {}: {e}", key.display()))?;
            let fp = if let Some(fp) = cert_fingerprint {
                fp
            } else if let Some(cert_path) = cert {
                let signed_cert: SignedNodeCertificate = read_json(&cert_path)?;
                signed_cert
                    .cert
                    .fingerprint()
                    .map_err(|e| e.to_string())?
            } else {
                String::new()
            };

            let tombstone = RevocationTombstone {
                network_id,
                serial,
                cert_fingerprint: fp,
                epoch,
                seq,
                issued_at: issued_at.unwrap_or_else(now_unix),
                reason,
            };
            let signed = SignedRevocationTombstone::sign(tombstone, &signing_key)
                .map_err(|e| e.to_string())?;
            write_json_pretty(&out, &signed)?;

            println!(
                "Signed revocation tombstone serial={} seq={} -> {}",
                signed.tombstone.serial,
                signed.tombstone.seq,
                out.display()
            );
            Ok(())
        }

        Commands::SignBundle {
            ca_key,
            network_id,
            seq,
            epoch,
            min_epoch,
            ttl_hours,
            now,
            acls,
            routes,
            dns_seeds,
            revocations,
            out,
        } => {
            let signing_key = read_secret_key_file(&ca_key)
                .map_err(|e| format!("failed to read CA key {}: {e}", ca_key.display()))?;
            let now_ts = now.unwrap_or_else(now_unix);
            let not_after = now_ts.saturating_add(ttl_hours.saturating_mul(3600));

            let acls_toml = match acls {
                Some(p) => Some(
                    fs::read_to_string(&p)
                        .map_err(|e| format!("failed to read ACLs {}: {e}", p.display()))?,
                ),
                None => None,
            };
            let routes_toml = match routes {
                Some(p) => Some(
                    fs::read_to_string(&p)
                        .map_err(|e| format!("failed to read routes {}: {e}", p.display()))?,
                ),
                None => None,
            };

            let mut parsed_revocations = Vec::new();
            for rev_path in revocations {
                let raw = fs::read_to_string(&rev_path).map_err(|e| {
                    format!("failed to read revocations {}: {e}", rev_path.display())
                })?;
                if raw.trim_start().starts_with('[') {
                    let list: Vec<SignedRevocationTombstone> = serde_json::from_str(&raw)
                        .map_err(|e| {
                            format!(
                                "failed to parse revocation list {}: {e}",
                                rev_path.display()
                            )
                        })?;
                    parsed_revocations.extend(list);
                } else {
                    let item: SignedRevocationTombstone =
                        serde_json::from_str(&raw).map_err(|e| {
                            format!(
                                "failed to parse revocation {}: {e}",
                                rev_path.display()
                            )
                        })?;
                    parsed_revocations.push(item);
                }
            }

            let bundle = PolicyBundle {
                network_id,
                seq,
                epoch,
                min_epoch,
                not_after,
                revocations: parsed_revocations,
                acls_toml,
                routes_toml,
                dns_seeds,
            };
            let signed = SignedPolicyBundle::sign(bundle, &signing_key)
                .map_err(|e| e.to_string())?;
            write_json_pretty(&out, &signed)?;

            println!(
                "Signed policy bundle seq={} epoch={} min_epoch={} revocations={} -> {}",
                signed.bundle.seq,
                signed.bundle.epoch,
                signed.bundle.min_epoch,
                signed.bundle.revocations.len(),
                out.display()
            );
            Ok(())
        }

        Commands::RotateRoot {
            standby_key,
            new_root_pub,
            new_revoke_ops_pubs,
            new_standby_pub,
            network_id,
            seq,
            issued_at,
            reason,
            out,
        } => {
            let signing_key = read_secret_key_file(&standby_key).map_err(|e| {
                format!("failed to read standby key {}: {e}", standby_key.display())
            })?;
            let new_root = resolve_pubkey_arg(&new_root_pub)?;
            let mut new_ops = Vec::with_capacity(new_revoke_ops_pubs.len());
            for item in &new_revoke_ops_pubs {
                new_ops.push(resolve_pubkey_arg(item)?);
            }
            let new_standby = match new_standby_pub {
                Some(ref s) => Some(resolve_pubkey_arg(s)?),
                None => None,
            };

            let record = RootRotationRecord {
                network_id,
                seq,
                new_root_pubkey: new_root,
                new_revocation_ops_pubkeys: new_ops,
                new_standby_root_pubkey: new_standby,
                issued_at: issued_at.unwrap_or_else(now_unix),
                reason,
            };
            let signed = SignedRootRotationRecord::sign(record, &signing_key)
                .map_err(|e| e.to_string())?;
            write_json_pretty(&out, &signed)?;

            println!(
                "Signed root rotation record seq={} new_root={} -> {}",
                signed.record.seq,
                hex::encode(signed.record.new_root_pubkey),
                out.display()
            );
            Ok(())
        }

        Commands::VerifyCert {
            trust,
            cert,
            network_id,
            static_pubkey,
            now,
        } => {
            let trust_store: TrustStore = read_json(&trust)?;
            let signed_cert: SignedNodeCertificate = read_json(&cert)?;
            let expected_net = network_id.unwrap_or_else(|| signed_cert.cert.network_id.clone());
            let expected_pk = match static_pubkey {
                Some(ref s) => resolve_pubkey_arg(s)?,
                None => signed_cert.cert.static_pubkey,
            };
            let now_ts = now.unwrap_or_else(now_unix);

            signed_cert
                .verify(&trust_store, &expected_net, &expected_pk, now_ts)
                .map_err(|e| format!("certificate verification failed: {e}"))?;

            println!(
                "OK: certificate serial={} node_id={} network_id={} role={} epoch={}",
                signed_cert.cert.serial,
                signed_cert.cert.node_id,
                signed_cert.cert.network_id,
                signed_cert.cert.role,
                signed_cert.cert.epoch
            );
            Ok(())
        }

        Commands::VerifyBundle {
            trust,
            bundle,
            network_id,
            now,
        } => {
            let trust_store: TrustStore = read_json(&trust)?;
            let signed_bundle: SignedPolicyBundle = read_json(&bundle)?;
            let expected_net = network_id.unwrap_or_else(|| signed_bundle.bundle.network_id.clone());
            let now_ts = now.unwrap_or_else(now_unix);

            signed_bundle
                .verify(&trust_store, &expected_net, now_ts)
                .map_err(|e| format!("policy bundle verification failed: {e}"))?;

            println!(
                "OK: policy bundle seq={} network_id={} epoch={} min_epoch={} revocations={}",
                signed_bundle.bundle.seq,
                signed_bundle.bundle.network_id,
                signed_bundle.bundle.epoch,
                signed_bundle.bundle.min_epoch,
                signed_bundle.bundle.revocations.len()
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
