use super::*;

const NETWORK: &str = "example-network";
const ZONE: &str = "example.test";
pub(super) const NOW: u64 = 1_800_000_000;

pub(super) fn keys() -> (DiscKey, SigningKey, SigningKey) {
    (
        DiscKey([42; 32]),
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
    )
}

fn seeds() -> Payload {
    Payload::Seeds(vec![
        "tcp://seed1.example.test:11010".parse().unwrap(),
        "udp://seed2.example.test:11010".parse().unwrap(),
    ])
}

pub(super) fn params<'a>(key: &'a DiscKey, signing: &'a SigningKey) -> PublishParams<'a> {
    PublishParams {
        disc_key: key,
        signing,
        network: NETWORK,
        zone: ZONE,
        seq: 4,
        iat: NOW,
        ttl_secs: 60,
        revoke: Vec::new(),
        payload: seeds(),
    }
}

pub(super) fn trust(key: &DiscKey, signers: &[&SigningKey]) -> Trust {
    Trust::new(
        key.clone(),
        NETWORK.to_owned(),
        signers
            .iter()
            .map(|signer| signer.verifying_key())
            .collect(),
        0,
    )
    .unwrap()
}

fn check(
    trust: &Trust,
    network: &NetworkState,
    record: &PublishedRecord,
    kind: Kind,
    now: u64,
) -> Result<Verified, Reject> {
    verify_record(
        trust,
        network,
        &record.qname,
        kind,
        record.txt_strings.concat().as_bytes(),
        now,
        false,
    )
}

#[test]
fn publish_verify_round_trip_uses_the_wire_format() {
    let (key, signer, _) = keys();
    let record = publish(params(&key, &signer)).unwrap();
    assert_eq!(record.qname, "7de5c0e8cb1ae557.example.test");
    assert!(record.txt_strings.len() > 1);
    assert!(record.txt_strings.iter().all(|chunk| chunk.len() <= 255));
    let variant = format!("{}.", record.qname.to_ascii_uppercase());
    let verified = verify_record(
        &trust(&key, &[&signer]),
        &NetworkState::default(),
        &variant,
        Kind::Seeds,
        record.txt_strings.concat().as_bytes(),
        NOW,
        false,
    )
    .unwrap();
    assert_eq!(verified.seq(), 4);
    assert!(verified.body.payload == seeds());

    let raw = STANDARD.decode(record.txt_strings.concat()).unwrap();
    let mut derived = [0; 32];
    Hkdf::<Sha256>::new(None, &[42; 32])
        .expand(b"et-disc/v1/aead", &mut derived)
        .unwrap();
    let (nonce, ciphertext) = raw.split_at(24);
    let expected_aad = b"et-disc/v17de5c0e8cb1ae557.example.test";
    let inner = XChaCha20Poly1305::new((&derived).into())
        .decrypt(
            XNonce::from_slice(nonce),
            AeadPayload {
                msg: ciphertext,
                aad: expected_aad,
            },
        )
        .unwrap();
    assert_eq!(inner[0], 1);
    assert_eq!(
        &inner[1..5],
        &Sha256::digest(signer.verifying_key().as_bytes())[..4]
    );
    let signature = Signature::from_bytes(inner[5..69].try_into().unwrap());
    let signed = [
        b"et-disc/v1/sig7de5c0e8cb1ae557.example.test".as_slice(),
        &inner[69..],
    ]
    .concat();
    signer
        .verifying_key()
        .verify_strict(&signed, &signature)
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&inner[69..]).unwrap();
    let mut tag = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&[42; 32]).unwrap();
    tag.update(b"et-disc/v1/net\0example-network");
    assert_eq!(json["net_tag"], hex(&tag.finalize().into_bytes()[..8]));
    let mut label = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&[42; 32]).unwrap();
    label.update(b"example-networkseeds");
    assert_eq!(
        record.qname,
        format!("{}.example.test", hex(&label.finalize().into_bytes()[..8]))
    );
    assert!(!raw.windows(7).any(|w| w == b"et-disc"));
    assert_eq!(json["kind"], "seeds");
    assert_eq!(json["entries"].as_array().unwrap().len(), 2);
}

#[test]
fn every_modified_blob_byte_fails_aead() {
    let (key, signer, _) = keys();
    let trust = trust(&key, &[&signer]);
    let record = publish(params(&key, &signer)).unwrap();
    let mut raw = STANDARD.decode(record.txt_strings.concat()).unwrap();
    for index in 0..raw.len() {
        raw[index] ^= 1;
        let changed = STANDARD.encode(&raw);
        assert_eq!(
            verify_record(
                &trust,
                &NetworkState::default(),
                &record.qname,
                Kind::Seeds,
                changed.as_bytes(),
                NOW,
                false
            )
            .err(),
            Some(Reject::Decrypt),
            "byte {index}",
        );
        raw[index] ^= 1;
    }
}

#[test]
fn shared_key_cannot_substitute_for_signature() {
    let (key, signer, untrusted) = keys();
    let record = publish(params(&key, &untrusted)).unwrap();
    assert_eq!(
        check(
            &trust(&key, &[&signer]),
            &NetworkState::default(),
            &record,
            Kind::Seeds,
            NOW
        )
        .err(),
        Some(Reject::BadSignature),
    );
}

#[test]
fn rejects_qname_kind_network_and_key_swaps() {
    let (key, signer, _) = keys();
    let trust = trust(&key, &[&signer]);
    let state = NetworkState::default();
    let mut record = publish(params(&key, &signer)).unwrap();
    assert_eq!(
        check(&trust, &state, &record, Kind::Proxies, NOW).err(),
        Some(Reject::WrongScope)
    );
    let other_network = Trust::new(
        key.clone(),
        "other-network".to_owned(),
        trust.pubkeys.clone(),
        0,
    )
    .unwrap();
    assert_eq!(
        check(&other_network, &state, &record, Kind::Seeds, NOW).err(),
        Some(Reject::WrongScope)
    );
    let wrong_key = Trust::new(
        DiscKey([43; 32]),
        NETWORK.to_owned(),
        trust.pubkeys.clone(),
        0,
    )
    .unwrap();
    assert_eq!(
        check(&wrong_key, &state, &record, Kind::Seeds, NOW).err(),
        Some(Reject::Decrypt)
    );
    record.qname = key.qname(NETWORK, Kind::Seeds, "other.test").unwrap();
    assert_eq!(
        check(&trust, &state, &record, Kind::Seeds, NOW).err(),
        Some(Reject::Decrypt)
    );
}

#[test]
fn sequence_is_scoped_by_qname_and_equal_requires_identical_hash() {
    let (key, signer, _) = keys();
    let mut trust = trust(&key, &[&signer]);
    trust.min_seq = 3;
    let mut state = NetworkState::default();
    let record = publish(params(&key, &signer)).unwrap();
    assert!(state.accept(check(&trust, &state, &record, Kind::Seeds, NOW).unwrap()));
    assert!(!state.accept(check(&trust, &state, &record, Kind::Seeds, NOW).unwrap()));

    let conflict = publish(PublishParams {
        payload: Payload::Seeds(Vec::new()),
        ..params(&key, &signer)
    })
    .unwrap();
    assert_eq!(
        check(&trust, &state, &conflict, Kind::Seeds, NOW).err(),
        Some(Reject::Equivocation)
    );
    let rollback = publish(PublishParams {
        seq: 3,
        ..params(&key, &signer)
    })
    .unwrap();
    assert_eq!(
        check(&trust, &state, &rollback, Kind::Seeds, NOW).err(),
        Some(Reject::Rollback)
    );
    let independent = publish(PublishParams {
        seq: 3,
        zone: "other.test",
        ..params(&key, &signer)
    })
    .unwrap();
    assert!(check(&trust, &state, &independent, Kind::Seeds, NOW).is_ok());
    let below_floor = publish(PublishParams {
        seq: 2,
        zone: "other.test",
        ..params(&key, &signer)
    })
    .unwrap();
    assert_eq!(
        check(&trust, &state, &below_floor, Kind::Seeds, NOW).err(),
        Some(Reject::Rollback)
    );
}

#[test]
fn expiry_uses_previous_issue_time_and_unsynced_clock_still_checks_sequence() {
    let (key, signer, _) = keys();
    let trust = trust(&key, &[&signer]);
    let mut state = NetworkState::default();
    let record = publish(params(&key, &signer)).unwrap();
    assert_eq!(
        check(&trust, &state, &record, Kind::Seeds, NOW + 60).err(),
        Some(Reject::Expired)
    );
    assert!(state.accept(check(&trust, &state, &record, Kind::Seeds, 1234).unwrap()));
    let older_time = publish(PublishParams {
        seq: 5,
        iat: NOW - 60,
        ..params(&key, &signer)
    })
    .unwrap();
    assert_eq!(
        check(&trust, &state, &older_time, Kind::Seeds, NOW - 60).err(),
        Some(Reject::Expired)
    );
    let rollback = publish(PublishParams {
        seq: 3,
        ..params(&key, &signer)
    })
    .unwrap();
    assert_eq!(
        check(&trust, &state, &rollback, Kind::Seeds, 1234).err(),
        Some(Reject::Rollback)
    );
}

#[test]
fn standby_revokes_current_across_names_and_kinds() {
    let (key, primary, standby) = keys();
    let trust = trust(&key, &[&primary, &standby]);
    let mut state = NetworkState::default();
    let primary_revoke = publish(PublishParams {
        revoke: vec![key_id(&standby.verifying_key())],
        ..params(&key, &primary)
    })
    .unwrap();
    assert_eq!(
        check(&trust, &state, &primary_revoke, Kind::Seeds, NOW).err(),
        Some(Reject::InvalidRevocation)
    );

    let primary_record = publish(params(&key, &primary)).unwrap();
    assert!(state.accept(check(&trust, &state, &primary_record, Kind::Seeds, NOW).unwrap()));
    let revoke = publish(PublishParams {
        revoke: vec![key_id(&primary.verifying_key())],
        zone: "other.test",
        payload: Payload::Proxies(ProxyEntries {
            profiles: Vec::new(),
            zones: Vec::new(),
        }),
        ..params(&key, &standby)
    })
    .unwrap();
    assert!(state.accept(check(&trust, &state, &revoke, Kind::Proxies, NOW).unwrap()));
    let reloaded: NetworkState =
        serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
    assert_eq!(
        check(&trust, &reloaded, &primary_record, Kind::Seeds, NOW).err(),
        Some(Reject::BadSignature)
    );
    let new_primary_record = publish(PublishParams {
        seq: 999,
        ..params(&key, &primary)
    })
    .unwrap();
    assert_eq!(
        check(&trust, &reloaded, &new_primary_record, Kind::Seeds, NOW).err(),
        Some(Reject::BadSignature)
    );
    let standby_record = publish(PublishParams {
        seq: 5,
        ..params(&key, &standby)
    })
    .unwrap();
    assert!(check(&trust, &reloaded, &standby_record, Kind::Seeds, NOW).is_ok());
}

#[test]
fn oversize_is_rejected_at_publish() {
    let (key, signer, _) = keys();
    let payload = Payload::Seeds(vec!["tcp://seed1.example.test:11010".parse().unwrap(); 50]);
    let result = publish(PublishParams {
        payload,
        ..params(&key, &signer)
    });
    assert!(
        result
            .err()
            .unwrap()
            .to_string()
            .contains("1100 character limit")
    );
}

#[test]
fn oversize_txt_is_rejected_before_decoding() {
    let (key, signer, _) = keys();
    let record = publish(params(&key, &signer)).unwrap();
    let padded = format!("{}{}", record.txt_strings.concat(), "A".repeat(MAX_TXT_LEN));
    assert_eq!(
        verify_record(
            &trust(&key, &[&signer]),
            &NetworkState::default(),
            &record.qname,
            Kind::Seeds,
            padded.as_bytes(),
            NOW,
            false
        )
        .err(),
        Some(Reject::Malformed)
    );
}

#[cfg(unix)]
#[test]
fn key_file_readable_by_others_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("discovery.key");
    DiscKey::generate_file(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(DiscKey::load(&path).is_ok());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = DiscKey::load(&path).err().unwrap().to_string();
    assert!(error.contains("chmod 600"), "{error}");
}

#[tokio::test]
async fn replay_cache_persists_only_on_advance_and_keeps_bodies_encrypted() {
    let (key, signer, _) = keys();
    let trust = trust(&key, &[&signer]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cache");
    let iat = now_unix();
    let record = publish(PublishParams {
        iat,
        ..params(&key, &signer)
    })
    .unwrap();
    let candidate = check(&trust, &NetworkState::default(), &record, Kind::Seeds, iat).unwrap();
    Cache::update(path.clone(), trust.clone(), vec![candidate.clone()])
        .await
        .unwrap();
    let before = std::fs::metadata(&path).unwrap();
    Cache::update(path.clone(), trust.clone(), vec![candidate])
        .await
        .unwrap();
    let after = std::fs::metadata(&path).unwrap();
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(before.ino(), after.ino());
        assert_eq!(after.mode() & 0o777, 0o600);
    }
    assert!(!std::fs::read_to_string(&path).unwrap().contains("seed1"));
    let cache = Cache::load_async(path.clone()).await.unwrap();
    let state = cache.network(&trust.net_tag);
    let older = publish(PublishParams {
        seq: 3,
        iat,
        ..params(&key, &signer)
    })
    .unwrap();
    assert_eq!(
        check(&trust, state, &older, Kind::Seeds, iat).err(),
        Some(Reject::Rollback)
    );
    std::fs::write(&path, "corrupt").unwrap();
    assert!(Cache::load_async(path).await.is_err());
}

#[tokio::test]
async fn startup_cache_soft_expires_seeds_and_hard_expires_proxies() {
    let (key, signer, _) = keys();
    let trust = trust(&key, &[&signer]);
    let names = [Kind::Seeds, Kind::Proxies]
        .into_iter()
        .map(|kind| (kind, trust.qnames(kind, &[ZONE.to_owned()]).unwrap()))
        .collect();
    let directory = tempfile::tempdir().unwrap();
    let cache_file = directory.path().join("cache");
    let iat = now_unix();
    let records = [
        (
            Kind::Seeds,
            publish(PublishParams {
                iat,
                ..params(&key, &signer)
            })
            .unwrap(),
        ),
        (
            Kind::Proxies,
            publish(PublishParams {
                iat,
                payload: Payload::Proxies(ProxyEntries {
                    profiles: Vec::new(),
                    zones: Vec::new(),
                }),
                ..params(&key, &signer)
            })
            .unwrap(),
        ),
    ]
    .map(|(kind, record)| check(&trust, &NetworkState::default(), &record, kind, iat).unwrap());
    let cache = Cache::update(cache_file.clone(), trust.clone(), records.to_vec())
        .await
        .unwrap();
    let discoverer = Discoverer {
        trust,
        names,
        resolvers: Vec::new(),
        cache_file,
        poll_interval_secs: 1200,
    };
    let state = cache.network(&discoverer.trust.net_tag);
    let fresh = discoverer.active(state, iat);
    let proxies = fresh.proxies.unwrap();
    assert!(proxies.current(iat).is_some());
    assert!(proxies.current(iat + 60).is_none());
    assert!(proxies.current(1).is_some());
    let expired = discoverer.active(state, iat + 60);
    assert_eq!(expired.seeds.len(), 2);
    assert!(expired.proxies.is_none());
    assert!((960..=1440).contains(&discoverer.poll_interval().as_secs()));
}

#[tokio::test]
async fn native_start_applies_cached_seeds_and_preserves_static_peers() {
    use easytier_core::config::toml::{ConfigLoader as _, TomlConfig};

    let (key, signer, _) = keys();
    let trust = trust(&key, &[&signer]);
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("discovery.key");
    let cache_file = directory.path().join("cache");
    std::fs::write(
        &key_file,
        format!("disc_key = \"{}\"\n", encode_key(&key.0)),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let config = TomlConfig::new_from_str(&format!(
        r#"
listeners = []

[network_identity]
network_name = "{NETWORK}"
network_secret = "test-network-secret"

[[peer]]
uri = "tcp://127.0.0.1:11010"

[discovery]
zones = ["{ZONE}"]
pubkeys = ["{pubkey}"]
key_file = "{key_file}"
cache_file = "{cache_file}"
resolvers = ["tcp://192.0.2.1"]

[flags]
no_tun = true
disable_upnp = true
disable_p2p = true
"#,
        pubkey = encode_key(signer.verifying_key().as_bytes()),
        key_file = key_file.display(),
        cache_file = cache_file.display(),
    ))
    .unwrap();
    assert_eq!(config.get_discovery().unwrap().poll_interval_secs, 1200);
    config.set_stun_servers(Some(Vec::new()));
    config.set_stun_servers_v6(Some(Vec::new()));
    config.set_tcp_stun_servers(Some(Vec::new()));

    let static_peer: Url = "tcp://127.0.0.1:11010".parse().unwrap();
    let dynamic_peer: Url = "tcp://127.0.0.1:11011".parse().unwrap();
    let iat = now_unix();
    let published = publish(PublishParams {
        iat,
        payload: Payload::Seeds(vec![static_peer.clone(), dynamic_peer.clone()]),
        ..params(&key, &signer)
    })
    .unwrap();
    let candidate = check(
        &trust,
        &NetworkState::default(),
        &published,
        Kind::Seeds,
        iat,
    )
    .unwrap();
    Cache::update(cache_file, trust, vec![candidate])
        .await
        .unwrap();

    let instance = crate::instance::factory::create_native_instance(config).unwrap();
    instance.start().await.unwrap();
    let urls = || {
        instance
            .list_connectors()
            .into_iter()
            .map(|connector| connector.url)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(urls(), BTreeSet::from([static_peer.clone(), dynamic_peer]));
    instance.replace_discovered_connectors(Vec::new()).unwrap();
    assert!(urls().contains(&static_peer));
    instance.stop().await;
}
