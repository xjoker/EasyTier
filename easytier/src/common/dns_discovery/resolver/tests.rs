use super::*;
use crate::common::dns_discovery::{
    PublishParams, publish,
    tests::{NOW, keys, params, trust},
};
use hickory_proto::rr::{Record, rdata::TXT};

fn answer(query: &Message) -> Message {
    let mut reply = Message::new();
    reply
        .set_id(query.id())
        .set_message_type(MessageType::Response)
        .add_queries(query.queries().iter().cloned());
    reply
}

#[test]
fn reads_all_txt_records_and_chunks_from_dns_wire() {
    let query = build_query("seed.example.test", false).unwrap();
    let mut reply = answer(&query);
    let name = query.queries()[0].name();
    let first = "a".repeat(255);
    for data in [
        vec![first.clone(), "b".to_owned()],
        vec!["second".to_owned()],
    ] {
        reply.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::TXT(TXT::new(data)),
        ));
    }
    let records = parse_response(&query, &reply.to_vec().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        records,
        vec![format!("{first}b").into_bytes(), b"second".to_vec()]
    );
    reply.set_id(query.id().wrapping_add(1));
    assert!(parse_response(&query, &reply.to_vec().unwrap()).is_err());
}

#[test]
fn denies_loopback_magicdns_and_doh_hostnames() {
    for spec in [
        "tcp://127.0.0.1",
        "udp://[::ffff:127.0.0.1]:53",
        "https://[::1]/dns-query",
        "tcp://100.100.100.101",
        "100.100.100.100",
        "https://cloudflare-dns.com/dns-query",
    ] {
        assert!(spec.parse::<ResolverSpec>().is_err(), "{spec}");
    }
    assert_eq!(
        default_resolvers()
            .iter()
            .filter(|spec| matches!(spec, ResolverSpec::Doh(_)))
            .count(),
        3
    );
}

#[tokio::test(start_paused = true)]
async fn selection_window_begins_with_first_verified_record() {
    let (key, signer, _) = keys();
    let trust = trust(&key, &[&signer]);
    let record = publish(params(&key, &signer)).unwrap();
    let state = NetworkState::default();
    let start = Instant::now();
    let other = |seq| {
        publish(PublishParams {
            seq,
            ..params(&key, &signer)
        })
        .unwrap()
        .txt_strings
        .concat()
        .into_bytes()
    };
    let name = &record.qname;
    let answers = [
        (500, b"invalid".to_vec()),
        (1000, other(4)),
        (2900, other(5)),
        (3500, other(6)),
    ];
    let queries = answers
        .into_iter()
        .map(|(millis, data)| async move {
            tokio::time::sleep(Duration::from_millis(millis)).await;
            (name, Ok(Ok(vec![data])))
        })
        .collect();
    let selected = select_candidates(queries, |name, txt| {
        verify_record(&trust, &state, name, Kind::Seeds, txt, NOW, false)
    })
    .await
    .unwrap();
    assert_eq!(selected.iter().map(Verified::seq).max(), Some(5));
    assert_eq!(start.elapsed(), Duration::from_secs(3));
}

#[tokio::test]
async fn decrypt_failure_is_distinct_from_no_record() {
    let (key, signer, _) = keys();
    let record = publish(params(&key, &signer)).unwrap();
    let trust = trust(&super::super::DiscKey([7; 32]), &[&signer]);
    let state = NetworkState::default();
    let name = &record.qname;
    let queries = [Vec::new(), vec![record.txt_strings.concat().into_bytes()]]
        .into_iter()
        .map(|data| async move { (name, Ok(Ok(data))) })
        .collect();
    let selected = select_candidates(queries, |name, txt| {
        verify_record(&trust, &state, name, Kind::Seeds, txt, NOW, false)
    })
    .await;
    assert!(matches!(
        selected,
        Err(LookupError::Rejected(Reject::Decrypt))
    ));
}
