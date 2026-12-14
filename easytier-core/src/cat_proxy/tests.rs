use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use cidr::Ipv4Cidr;
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata},
    serialize::binary::{BinDecodable as _, BinEncodable as _},
};

use crate::{
    cat_proxy::{
        CatProxyIpv4Action, CatProxyRuntime,
        config::{CatProxyConfig, FailAction, RouteMode},
        decision::IpDecisionCache,
        dns::{DnsUpstream, SplitDnsHandler},
        explain_target,
        platform_route::{
            Dynamic32RouteManager, DynamicRoutePlatform, NFT_TABLE_NAME, NftChnrouteConfig,
            dns_cache_flush_commands, nft_chnroute_apply_commands, nft_chnroute_cleanup_commands,
            render_nft_chnroute_ruleset,
        },
        rules::{CompiledRuleEngine, DnsEvalOutcome, PolicyTarget, RuleEngineHandle},
    },
    config::toml::TomlConfig,
};

fn build_dns_query(domain: &str, qtype: RecordType) -> Vec<u8> {
    let mut msg = Message::new();
    msg.set_id(0x1234);
    msg.set_message_type(MessageType::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(Name::from_ascii(domain).unwrap(), qtype));
    msg.to_bytes().unwrap()
}

fn build_dns_response(
    req_wire: &[u8],
    answers: Vec<(String, RecordType, RData, u32)>,
) -> Vec<u8> {
    let req = Message::from_bytes(req_wire).unwrap();
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::NoError);
    for q in req.queries() {
        resp.add_query(q.clone());
    }
    for (name, _rtype, rdata, ttl) in answers {
        resp.add_answer(Record::from_rdata(
            Name::from_ascii(&name).unwrap(),
            ttl,
            rdata,
        ));
    }
    resp.to_bytes().unwrap()
}

struct MockDnsUpstream {
    domestic_addr: SocketAddr,
    overseas_addr: SocketAddr,
    domestic_calls: AtomicUsize,
    overseas_calls: AtomicUsize,
}

#[async_trait]
impl DnsUpstream for MockDnsUpstream {
    async fn exchange(&self, server: SocketAddr, query_wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        let req = Message::from_bytes(query_wire)?;
        let q = req.queries().first().unwrap();
        let name = q.name().to_utf8();
        let qtype = q.query_type();

        if server == self.domestic_addr {
            self.domestic_calls.fetch_add(1, Ordering::SeqCst);
            let answers = match (name.trim_end_matches('.'), qtype) {
                ("cn.example.com", RecordType::A) => vec![(
                    name,
                    RecordType::A,
                    RData::A(rdata::A(Ipv4Addr::new(198, 51, 100, 10))),
                    120,
                )],
                ("cn.example.com", RecordType::AAAA) => vec![(
                    name,
                    RecordType::AAAA,
                    RData::AAAA(rdata::AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
                    120,
                )],
                ("cn-by-ip.example.net", RecordType::A) => vec![(
                    name,
                    RecordType::A,
                    RData::A(rdata::A(Ipv4Addr::new(198, 51, 100, 20))),
                    120,
                )],
                ("overseas-by-ip.example.net", RecordType::A) => vec![(
                    name,
                    RecordType::A,
                    // Polluted domestic IP (not in CN CIDR)
                    RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 99))),
                    60,
                )],
                _ => vec![],
            };
            Ok(build_dns_response(query_wire, answers))
        } else if server == self.overseas_addr {
            self.overseas_calls.fetch_add(1, Ordering::SeqCst);
            let answers = match (name.trim_end_matches('.'), qtype) {
                ("ai.example.org", RecordType::A) => vec![(
                    name,
                    RecordType::A,
                    RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 10))),
                    90,
                )],
                ("overseas-by-ip.example.net", RecordType::A) => vec![(
                    name,
                    RecordType::A,
                    // Clean overseas IP
                    RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 55))),
                    90,
                )],
                _ => vec![(
                    name,
                    RecordType::A,
                    RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 1))),
                    60,
                )],
            };
            Ok(build_dns_response(query_wire, answers))
        } else {
            anyhow::bail!("unexpected upstream server {server}")
        }
    }
}

#[test]
fn yaml_config_and_directory_rule_files_load_strictly_with_line_numbers() {
    let tmp = std::env::temp_dir().join(format!(
        "easytier-cat-proxy-test-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(tmp.join("rules")).unwrap();
    std::fs::create_dir_all(tmp.join("geo")).unwrap();

    std::fs::write(
        tmp.join("rules/ai.yaml"),
        "payload:\n  - DOMAIN-SUFFIX,ai.example.org,ai\n  - DOMAIN,exact.example.org,ai\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("rules/media.list"),
        "# media rules\nDOMAIN-KEYWORD,stream,media\nIP-CIDR,203.0.113.0/24,media,no-resolve\n",
    )
    .unwrap();
    std::fs::write(tmp.join("geo/cn-ip.txt"), "198.51.100.0/24\n").unwrap();
    std::fs::write(tmp.join("geo/cn-site.txt"), "cn.example.com\n").unwrap();

    let main_yaml = r#"
enabled: true
route-mode: nft_chnroute
default-exit: ["10.126.126.10"]
exits:
  ai:
    nodes: ["10.126.126.11"]
    fail-action: reject
  media: { nodes: ["10.126.126.12"], fail-action: default }
dns:
  listen: ["127.0.0.1:5353"]
  domestic: ["223.5.5.5:53"]
  overseas: ["10.126.126.10:53"]
geoip-cn-file: geo/cn-ip.txt
geosite-cn-file: geo/cn-site.txt
rule-files:
  - rules/ai.yaml
  - rules/media.list
rules:
  - DOMAIN,ads.example.com,REJECT
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,default
"#;
    let main_path = tmp.join("cat-proxy.yaml");
    std::fs::write(&main_path, main_yaml).unwrap();

    let cfg = CatProxyConfig::load_from_file(&main_path).unwrap();
    assert!(cfg.enabled);
    assert_eq!(cfg.route_mode, RouteMode::NftChnroute);
    assert_eq!(cfg.default_exit, vec![Ipv4Addr::new(10, 126, 126, 10)]);
    assert_eq!(cfg.exits["ai"].fail_action, FailAction::Reject);
    assert_eq!(cfg.exits["media"].fail_action, FailAction::Default);

    let engine = CompiledRuleEngine::compile(&cfg).unwrap();

    // First-match-wins: rule-files come before inline rules.
    let m1 = match engine.eval_domain("sub.ai.example.org") {
        DnsEvalOutcome::Matched(m) => m,
        other => panic!("expected match, got {other:?}"),
    };
    assert_eq!(m1.target, PolicyTarget::ExitGroup("ai".into()));
    assert!(m1.source.file.ends_with("ai.yaml"));
    assert_eq!(m1.source.line, 2);

    // Label boundary check: `badai.example.org` must NOT match `DOMAIN-SUFFIX,ai.example.org`.
    assert!(matches!(
        engine.eval_domain("badai.example.org"),
        DnsEvalOutcome::NeedIpResolve { .. }
    ));

    // `IP-CIDR,203.0.113.0/24,media,no-resolve` MUST be skipped during DNS eval,
    // allowing `GEOSITE,cn,DIRECT` below it to match without triggering IP resolution!
    let m_cn = match engine.eval_domain("www.cn.example.com") {
        DnsEvalOutcome::Matched(m) => m,
        other => panic!("expected GEOSITE,cn match, got {other:?}"),
    };
    assert_eq!(m_cn.target, PolicyTarget::Direct);
    assert_eq!(m_cn.skipped_no_resolve.len(), 1);
    assert!(m_cn.skipped_no_resolve[0].file.ends_with("media.list"));
    assert_eq!(m_cn.skipped_no_resolve[0].line, 3);

    // During bare-IP L3 eval, the `no-resolve` IP-CIDR rule IS active!
    let m_ip = engine
        .eval_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)))
        .unwrap();
    assert_eq!(m_ip.target, PolicyTarget::ExitGroup("media".into()));
    assert!(m_ip.no_resolve);

    // `explain_target` reports exact rule, file, line, upstream, and no-resolve status.
    let explained = explain_target(&cfg, &engine, "www.cn.example.com");
    assert_eq!(explained.target, "DIRECT");
    assert_eq!(explained.matched_rule.as_deref(), Some("GEOSITE,cn,DIRECT"));
    assert_eq!(explained.skipped_no_resolve.len(), 1);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn strict_errors_report_exact_file_and_line_for_unknown_keys_and_rules() {
    let bad_yaml = "enabled: true\nunsupported-key: 123\n";
    let err = CatProxyConfig::parse_str("bad.yaml", Path::new("."), bad_yaml).unwrap_err();
    assert_eq!(err.file, "bad.yaml");
    assert_eq!(err.line, 2);
    assert!(err.message.contains("unsupported-key"));

    let bad_rule_yaml = r#"
enabled: true
default-exit: ["10.126.126.10"]
rules:
  - DOMAIN,ok.example.com,default
  - PROCESS-NAME,curl,DIRECT
"#;
    let cfg = CatProxyConfig::parse_str("rules.yaml", Path::new("."), bad_rule_yaml).unwrap();
    let rule_err = CompiledRuleEngine::compile(&cfg).unwrap_err();
    assert_eq!(rule_err.file, "rules.yaml");
    assert_eq!(rule_err.line, 6);
    assert!(rule_err.message.contains("PROCESS-NAME"));
}

#[test]
fn arcswap_hot_swap_replaces_rules_lock_free() {
    let yaml_v1 = r#"
enabled: true
default-exit: ["10.126.126.10"]
exits:
  ai: { nodes: ["10.126.126.11"], fail-action: reject }
rules:
  - DOMAIN-SUFFIX,example.org,default
  - MATCH,DIRECT
"#;
    let yaml_v2 = r#"
enabled: true
default-exit: ["10.126.126.10"]
exits:
  ai: { nodes: ["10.126.126.11"], fail-action: reject }
rules:
  - DOMAIN-SUFFIX,example.org,ai
  - MATCH,DIRECT
"#;

    let cfg1 = CatProxyConfig::parse_str("v1.yaml", Path::new("."), yaml_v1).unwrap();
    let cfg2 = CatProxyConfig::parse_str("v2.yaml", Path::new("."), yaml_v2).unwrap();
    let handle = RuleEngineHandle::new(CompiledRuleEngine::compile(&cfg1).unwrap());

    assert!(matches!(
        handle.load().eval_domain("api.example.org"),
        DnsEvalOutcome::Matched(m) if m.target == PolicyTarget::ExitGroup("default".into())
    ));

    handle.swap(CompiledRuleEngine::compile(&cfg2).unwrap());

    assert!(matches!(
        handle.load().eval_domain("api.example.org"),
        DnsEvalOutcome::Matched(m) if m.target == PolicyTarget::ExitGroup("ai".into())
    ));
}

#[tokio::test]
async fn split_dns_blocks_aaaa_https_svcb_preserves_domestic_dual_stack_and_writes_cache_before_reply()
{
    let tmp = std::env::temp_dir().join(format!(
        "easytier-cat-proxy-dns-test-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("cn-ip.txt"), "198.51.100.0/24\n").unwrap();
    std::fs::write(tmp.join("cn-site.txt"), "cn.example.com\n").unwrap();

    let domestic_addr: SocketAddr = "127.0.0.1:5301".parse().unwrap();
    let overseas_addr: SocketAddr = "127.0.0.1:5302".parse().unwrap();

    let yaml = format!(
        r#"
enabled: true
default-exit: ["10.126.126.10"]
exits:
  ai: {{ nodes: ["10.126.126.11"], fail-action: reject }}
dns:
  listen: ["127.0.0.1:0"]
  domestic: ["{domestic_addr}"]
  overseas: ["{overseas_addr}"]
geoip-cn-file: cn-ip.txt
geosite-cn-file: cn-site.txt
rules:
  - DOMAIN,blocked.example.com,REJECT
  - DOMAIN-SUFFIX,ai.example.org,ai
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,default
"#
    );
    let cfg = CatProxyConfig::parse_str("dns.yaml", &tmp, &yaml).unwrap();
    let engine = CompiledRuleEngine::compile(&cfg).unwrap();
    let cache = Arc::new(IpDecisionCache::default());
    let upstream = Arc::new(MockDnsUpstream {
        domestic_addr,
        overseas_addr,
        domestic_calls: AtomicUsize::new(0),
        overseas_calls: AtomicUsize::new(0),
    });
    let hook_ips = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let hook_ips_clone = hook_ips.clone();

    let handler = SplitDnsHandler::new(
        RuleEngineHandle::new(engine),
        cache.clone(),
        cfg.dns.domestic.clone(),
        cfg.dns.overseas.clone(),
        upstream.clone(),
        Some(Arc::new(move |ip| hook_ips_clone.lock().push(ip))),
    );

    // 1. Proxy group: AAAA, HTTPS (65), SVCB (64) MUST return empty NOERROR (NODATA) without calling any upstream!
    for qtype in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
        let resp_wire = handler
            .handle_query_wire(&build_dns_query("ai.example.org", qtype))
            .await
            .unwrap();
        let resp = Message::from_bytes(&resp_wire).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert!(resp.answers().is_empty(), "expected NODATA for {qtype:?}");
    }
    assert_eq!(upstream.domestic_calls.load(Ordering::SeqCst), 0);
    assert_eq!(upstream.overseas_calls.load(Ordering::SeqCst), 0);

    // 2. Proxy group A query: resolves via overseas DNS and populates IpDecisionCache BEFORE returning.
    let resp_wire = handler
        .handle_query_wire(&build_dns_query("ai.example.org", RecordType::A))
        .await
        .unwrap();
    let resp = Message::from_bytes(&resp_wire).unwrap();
    assert_eq!(resp.answers().len(), 1);
    let resolved_ip = Ipv4Addr::new(203, 0, 113, 10);
    assert_eq!(
        cache.peek(resolved_ip, Instant::now()).unwrap().target,
        PolicyTarget::ExitGroup("ai".into())
    );
    assert_eq!(*hook_ips.lock(), vec![resolved_ip]);
    assert_eq!(upstream.overseas_calls.load(Ordering::SeqCst), 1);

    // 3. Priority rule: dedicated group `ai` must NOT be downgraded by `default` or `DIRECT`.
    let now = Instant::now();
    assert!(!cache.record(
        resolved_ip,
        PolicyTarget::ExitGroup("default".into()),
        Some("other.example.org"),
        Duration::from_secs(60),
        now,
    ));
    assert!(!cache.record(
        resolved_ip,
        PolicyTarget::Direct,
        Some("direct.example.org"),
        Duration::from_secs(60),
        now,
    ));
    assert_eq!(
        cache.peek(resolved_ip, now).unwrap().target,
        PolicyTarget::ExitGroup("ai".into())
    );

    // 4. Domestic domain preserves dual-stack AAAA and does NOT write to IpDecisionCache.
    let cn_aaaa_wire = handler
        .handle_query_wire(&build_dns_query("cn.example.com", RecordType::AAAA))
        .await
        .unwrap();
    let cn_aaaa = Message::from_bytes(&cn_aaaa_wire).unwrap();
    assert_eq!(cn_aaaa.response_code(), ResponseCode::NoError);
    assert_eq!(cn_aaaa.answers().len(), 1);

    // 5. REJECT returns NXDOMAIN.
    let rej_wire = handler
        .handle_query_wire(&build_dns_query("blocked.example.com", RecordType::A))
        .await
        .unwrap();
    let rej = Message::from_bytes(&rej_wire).unwrap();
    assert_eq!(rej.response_code(), ResponseCode::NXDomain);

    // 6. Anti-pollution lazy resolve: `overseas-by-ip.example.net` hits GEOIP,CN barrier,
    //    domestic returns non-CN polluted IP 203.0.113.99 -> discarded! Re-queried overseas -> 203.0.113.55.
    let clean_wire = handler
        .handle_query_wire(&build_dns_query("overseas-by-ip.example.net", RecordType::A))
        .await
        .unwrap();
    let clean = Message::from_bytes(&clean_wire).unwrap();
    assert_eq!(clean.answers().len(), 1);
    assert_eq!(
        clean.answers()[0].data(),
        &RData::A(rdata::A(Ipv4Addr::new(203, 0, 113, 55)))
    );
    assert_eq!(
        cache
            .peek(Ipv4Addr::new(203, 0, 113, 55), Instant::now())
            .unwrap()
            .target,
        PolicyTarget::ExitGroup("default".into())
    );
    // Polluted IP must NOT be cached!
    assert!(cache.peek(Ipv4Addr::new(203, 0, 113, 99), Instant::now()).is_none());

    // 7. End-to-end TCP RFC 1035 2-byte framed DNS stream test (sandbox-safe via tokio::io::duplex).
    #[cfg(not(target_family = "wasm"))]
    {
        use crate::cat_proxy::dns::serve_tcp_stream;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut client_stream, server_stream) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(serve_tcp_stream(server_stream, handler));

        let q = build_dns_query("blocked.example.com", RecordType::A);
        let q_len = (q.len() as u16).to_be_bytes();
        client_stream.write_all(&q_len).await.unwrap();
        client_stream.write_all(&q).await.unwrap();

        let mut r_len_buf = [0u8; 2];
        client_stream.read_exact(&mut r_len_buf).await.unwrap();
        let mut r_buf = vec![0u8; u16::from_be_bytes(r_len_buf) as usize];
        client_stream.read_exact(&mut r_buf).await.unwrap();
        let tcp_resp = Message::from_bytes(&r_buf).unwrap();
        assert_eq!(tcp_resp.response_code(), ResponseCode::NXDomain);

        drop(client_stream);
        server_task.await.unwrap();
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn nft_chnroute_ruleset_and_dynamic_32_commands_are_complete_and_clean() {
    let cfg = NftChnrouteConfig::default();
    let cn_cidrs: Vec<Ipv4Cidr> = vec![
        "198.51.100.0/24".parse().unwrap(),
        "203.0.113.0/24".parse().unwrap(),
    ];
    let ruleset = render_nft_chnroute_ruleset(&cfg, &cn_cidrs);

    assert!(ruleset.contains(&format!("table inet {NFT_TABLE_NAME}")));
    assert!(ruleset.contains("set cn_v4"));
    assert!(ruleset.contains("flags interval"));
    assert!(ruleset.contains("198.51.100.0/24"));
    assert!(ruleset.contains("ct state new ct mark set 0x51a2"));
    assert!(ruleset.contains("ct mark 0x51a2 return"));
    assert!(ruleset.contains("meta mark 0x51a0 return"));
    assert!(ruleset.contains("meta mark set 0x51a1"));
    assert!(ruleset.contains("oifname \"easytier0\" masquerade"));
    assert!(ruleset.contains("tcp flags syn tcp option maxseg size set rt mtu"));

    let apply_cmds = nft_chnroute_apply_commands(&cfg);
    assert!(apply_cmds.iter().any(|c| c.args.contains(&"100".to_owned())));

    let cleanup_cmds = nft_chnroute_cleanup_commands(&cfg);
    assert!(cleanup_cmds.iter().any(|c| c.program == "nft" && c.args.contains(&NFT_TABLE_NAME.to_owned())));
    assert!(cleanup_cmds.iter().any(|c| c.program == "ip" && c.args.contains(&"flush".to_owned())));

    // macOS dynamic_32 route manager & DNS cache flush
    let mgr = Dynamic32RouteManager::new(DynamicRoutePlatform::MacOs, "utun7");
    let startup = mgr.plan_startup_commands(&["203.0.113.0/24".parse().unwrap()]);
    assert!(startup.iter().any(|c| c.program == "dscacheutil"));
    assert!(startup.iter().any(|c| c.args.contains(&"203.0.113.0/24".to_owned())));

    let add_cmd = mgr.plan_install_host(Ipv4Addr::new(203, 0, 113, 5)).unwrap();
    assert!(add_cmd.args.contains(&"203.0.113.5/32".to_owned()));
    // Duplicate install is a no-op
    assert!(mgr.plan_install_host(Ipv4Addr::new(203, 0, 113, 5)).is_none());

    let cleanup = mgr.plan_cleanup_all();
    assert_eq!(cleanup.len(), 2);

    let win_flush = dns_cache_flush_commands(DynamicRoutePlatform::Windows);
    assert_eq!(win_flush[0].program, "ipconfig");
}

#[test]
fn enabled_false_and_absent_toml_config_have_zero_impact() {
    let default_toml = TomlConfig::default();
    assert!(default_toml.cat_proxy_config().is_none());

    let parsed = TomlConfig::new_from_str("cat_proxy_config = \"cat-proxy.yaml\"\n").unwrap();
    assert_eq!(parsed.cat_proxy_config().as_deref(), Some("cat-proxy.yaml"));

    let disabled_yaml = "enabled: false\ndefault-exit: [\"10.126.126.10\"]\n";
    let cfg = CatProxyConfig::parse_str("disabled.yaml", Path::new("."), disabled_yaml).unwrap();
    assert!(!cfg.enabled);

    // Runtime resolve_ipv4 with no rules defaults cleanly to Direct.
    let rt = CatProxyRuntime::from_config(cfg).unwrap();
    assert_eq!(
        rt.resolve_ipv4(Ipv4Addr::new(203, 0, 113, 1)),
        CatProxyIpv4Action::Direct
    );
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn cat_proxy_service_lifecycle_dynamic_32_dns_and_zero_residue_cleanup() {
    use parking_lot::Mutex;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_util::sync::CancellationToken;

    use crate::cat_proxy::{
        CatProxyService,
        dns::serve_tcp_stream,
        platform_route::{CommandExecutor, CommandSpec},
    };

    #[derive(Default)]
    struct RecordingExecutor {
        commands: Mutex<Vec<CommandSpec>>,
    }

    impl CommandExecutor for RecordingExecutor {
        fn run(&self, spec: &CommandSpec) -> anyhow::Result<()> {
            self.commands.lock().push(spec.clone());
            Ok(())
        }

        fn run_with_stdin(&self, spec: &CommandSpec, _stdin_data: &str) -> anyhow::Result<()> {
            self.commands.lock().push(spec.clone());
            Ok(())
        }
    }

    let domestic_addr: SocketAddr = "198.51.100.53:53".parse().unwrap();
    let overseas_addr: SocketAddr = "10.126.126.10:53".parse().unwrap();
    let upstream = Arc::new(MockDnsUpstream {
        domestic_addr,
        overseas_addr,
        domestic_calls: AtomicUsize::new(0),
        overseas_calls: AtomicUsize::new(0),
    });
    let executor = Arc::new(RecordingExecutor::default());

    let yaml = format!(
        r#"
enabled: true
route-mode: dynamic_32
default-exit: ["10.126.126.10"]
exits:
  ai:
    nodes: ["10.126.126.11"]
    fail-action: reject
dns:
  domestic: ["{domestic_addr}"]
  overseas: ["{overseas_addr}"]
rules:
  - DOMAIN-SUFFIX,cn.example.com,DIRECT
  - DOMAIN-SUFFIX,ai.example.org,ai
  - IP-CIDR,203.0.113.128/25,ai,no-resolve
  - MATCH,default
"#
    );
    let cfg = CatProxyConfig::parse_str("svc.yaml", Path::new("."), &yaml).unwrap();
    let runtime = Arc::new(CatProxyRuntime::from_config(cfg).unwrap());
    let service = CatProxyService::new_with_backends(
        runtime.clone(),
        "easytier0".to_owned(),
        0x51a0,
        false,
        upstream.clone(),
        executor.clone(),
    );

    let cancel = CancellationToken::new();
    service.start(cancel.child_token()).await.unwrap();
    let handler = service.dns_handler().expect("dns_handler must be active");

    // Static CIDR pre-installed on start.
    assert!(
        executor
            .commands
            .lock()
            .iter()
            .any(|c| c.args.iter().any(|a| a.contains("203.0.113.128/25")))
    );

    // 1. Wire query for ai.example.org -> overseas DNS + IpDecisionCache + dynamic /32 route.
    let q_ai = build_dns_query("ai.example.org.", RecordType::A);
    let resp_ai = handler.handle_query_wire(&q_ai).await.unwrap();
    let resp_msg = Message::from_bytes(&resp_ai).unwrap();
    assert_eq!(resp_msg.response_code(), ResponseCode::NoError);
    assert_eq!(resp_msg.answers().len(), 1);
    assert_eq!(upstream.overseas_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        runtime.resolve_ipv4(Ipv4Addr::new(203, 0, 113, 10)),
        CatProxyIpv4Action::ExitNodes {
            group: "ai".to_owned(),
            nodes: vec![Ipv4Addr::new(10, 126, 126, 11)],
            fail_action: FailAction::Reject,
            mode: crate::cat_proxy::config::ExitSelectionMode::Auto,
        }
    );
    assert!(
        executor
            .commands
            .lock()
            .iter()
            .any(|c| c.args.iter().any(|a| a.contains("203.0.113.10")))
    );

    // 2. TCP-framed query for cn.example.com AAAA -> domestic DNS, AAAA preserved, no new route.
    let cmds_before_cn = executor.commands.lock().len();
    let (mut client_stream, server_stream) = tokio::io::duplex(4096);
    let srv_task = tokio::spawn(serve_tcp_stream(server_stream, handler));
    let q_cn = build_dns_query("cn.example.com.", RecordType::AAAA);
    client_stream
        .write_all(&(q_cn.len() as u16).to_be_bytes())
        .await
        .unwrap();
    client_stream.write_all(&q_cn).await.unwrap();
    let mut len_buf = [0u8; 2];
    client_stream.read_exact(&mut len_buf).await.unwrap();
    let mut resp_buf = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    client_stream.read_exact(&mut resp_buf).await.unwrap();
    drop(client_stream);
    srv_task.await.unwrap();

    let cn_msg = Message::from_bytes(&resp_buf).unwrap();
    assert_eq!(cn_msg.response_code(), ResponseCode::NoError);
    assert_eq!(cn_msg.answers().len(), 1);
    assert_eq!(upstream.domestic_calls.load(Ordering::SeqCst), 1);
    assert_eq!(executor.commands.lock().len(), cmds_before_cn);

    // 3. Stop cleans up dynamic /32 host route AND static CIDR route, and clears DNS handler.
    let cmds_before_stop = executor.commands.lock().len();
    service.stop().await;
    assert!(service.dns_handler().is_none());
    let cleanup_cmds = executor.commands.lock()[cmds_before_stop..].to_vec();
    assert!(
        cleanup_cmds
            .iter()
            .any(|c| c.args.iter().any(|a| a.contains("203.0.113.10")))
    );
    assert!(
        cleanup_cmds
            .iter()
            .any(|c| c.args.iter().any(|a| a.contains("203.0.113.128/25")))
    );
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn cat_proxy_service_lifecycle_nft_chnroute_and_linux_dynamic_32_commands() {
    use parking_lot::Mutex;
    use tokio_util::sync::CancellationToken;

    use crate::cat_proxy::{
        CatProxyService,
        platform_route::{CommandExecutor, CommandSpec},
    };

    #[derive(Default)]
    struct RecordingExecutor {
        commands: Mutex<Vec<CommandSpec>>,
        stdins: Mutex<Vec<String>>,
    }

    impl CommandExecutor for RecordingExecutor {
        fn run(&self, spec: &CommandSpec) -> anyhow::Result<()> {
            self.commands.lock().push(spec.clone());
            Ok(())
        }

        fn run_with_stdin(&self, spec: &CommandSpec, stdin_data: &str) -> anyhow::Result<()> {
            self.commands.lock().push(spec.clone());
            self.stdins.lock().push(stdin_data.to_owned());
            Ok(())
        }
    }

    // Verify Linux dynamic_32 commands use `ip route replace` / `ip route del`.
    let linux_mgr = Dynamic32RouteManager::new(DynamicRoutePlatform::Linux, "easytier0");
    let linux_startup = linux_mgr.plan_startup_commands(&["203.0.113.0/24".parse().unwrap()]);
    assert_eq!(linux_startup.len(), 1);
    assert_eq!(linux_startup[0].program, "ip");
    assert_eq!(
        linux_startup[0].args,
        vec!["route", "replace", "203.0.113.0/24", "dev", "easytier0"]
    );
    let linux_host = linux_mgr
        .plan_install_host(Ipv4Addr::new(203, 0, 113, 9))
        .unwrap();
    assert_eq!(
        linux_host.args,
        vec!["route", "replace", "203.0.113.9/32", "dev", "easytier0"]
    );
    let linux_cleanup = linux_mgr.plan_cleanup_all();
    assert_eq!(linux_cleanup.len(), 2);
    assert!(linux_cleanup.iter().all(|c| c.program == "ip" && c.args[1] == "del"));

    // Verify nft_chnroute start + stop emits ruleset, ip rule/route apply, and full cleanup.
    let yaml = r#"
enabled: true
route-mode: nft_chnroute
default-exit: ["10.126.126.10"]
rules:
  - MATCH,default
"#;
    let cfg = CatProxyConfig::parse_str("nft.yaml", Path::new("."), yaml).unwrap();
    let runtime = Arc::new(CatProxyRuntime::from_config(cfg).unwrap());
    let executor = Arc::new(RecordingExecutor::default());
    let upstream = Arc::new(MockDnsUpstream {
        domestic_addr: "198.51.100.53:53".parse().unwrap(),
        overseas_addr: "10.126.126.10:53".parse().unwrap(),
        domestic_calls: AtomicUsize::new(0),
        overseas_calls: AtomicUsize::new(0),
    });
    let service = CatProxyService::new_with_backends(
        runtime,
        "easytier0".to_owned(),
        0x51a0,
        false,
        upstream,
        executor.clone(),
    );

    service.start(CancellationToken::new()).await.unwrap();
    assert_eq!(executor.stdins.lock().len(), 1);
    assert!(executor.stdins.lock()[0].contains(&format!("table inet {NFT_TABLE_NAME}")));
    assert!(
        executor
            .commands
            .lock()
            .iter()
            .any(|c| c.program == "ip" && c.args.contains(&"100".to_owned()))
    );

    let before_stop = executor.commands.lock().len();
    service.stop().await;
    let stop_cmds = executor.commands.lock()[before_stop..].to_vec();
    assert!(
        stop_cmds
            .iter()
            .any(|c| c.program == "nft" && c.args.contains(&NFT_TABLE_NAME.to_owned()))
    );
    assert!(
        stop_cmds
            .iter()
            .any(|c| c.program == "ip" && c.args.contains(&"flush".to_owned()))
    );
}

#[test]
fn exit_selection_mode_parsing_and_explain() {
    use crate::cat_proxy::config::ExitSelectionMode;

    let yaml = r#"
enabled: true
default-exit:
  - 10.144.0.10
exits:
  ai:
    mode: priority
    nodes:
      - 10.144.0.20
      - 10.144.0.21
    fail-action: default
  streaming:
    mode: auto
    nodes:
      - 10.144.0.30
    fail-action: reject
  legacy:
    nodes:
      - 10.144.0.40
rules:
  - DOMAIN-SUFFIX,ai.example.com,ai
  - DOMAIN-SUFFIX,stream.example.com,streaming
  - DOMAIN-SUFFIX,legacy.example.com,legacy
  - IP-CIDR,198.51.100.0/24,ai,no-resolve
  - MATCH,default
"#;
    let cfg = CatProxyConfig::parse_str("modes.yaml", Path::new("."), yaml).unwrap();
    assert_eq!(cfg.exits["ai"].mode, ExitSelectionMode::Priority);
    assert_eq!(cfg.exits["ai"].fail_action, FailAction::Default);
    assert_eq!(cfg.exits["streaming"].mode, ExitSelectionMode::Auto);
    assert_eq!(cfg.exits["legacy"].mode, ExitSelectionMode::Auto);

    let rt = CatProxyRuntime::from_config(cfg.clone()).unwrap();
    assert_eq!(
        rt.resolve_ipv4(Ipv4Addr::new(198, 51, 100, 7)),
        CatProxyIpv4Action::ExitNodes {
            group: "ai".to_owned(),
            nodes: vec![Ipv4Addr::new(10, 144, 0, 20), Ipv4Addr::new(10, 144, 0, 21)],
            fail_action: FailAction::Default,
            mode: ExitSelectionMode::Priority,
        }
    );

    let engine = CompiledRuleEngine::compile(&cfg).unwrap();
    let explained_ai = explain_target(&cfg, &engine, "api.ai.example.com");
    assert_eq!(explained_ai.exit_mode, Some(ExitSelectionMode::Priority));
    assert_eq!(explained_ai.fail_action, Some(FailAction::Default));

    let explained_default = explain_target(&cfg, &engine, "other.example.org");
    assert_eq!(explained_default.exit_mode, Some(ExitSelectionMode::Auto));

    let bad_mode_yaml = r#"
enabled: true
exits:
  ai:
    mode: random
    nodes:
      - 10.144.0.20
"#;
    let err = CatProxyConfig::parse_str("bad_mode.yaml", Path::new("."), bad_mode_yaml).unwrap_err();
    assert!(
        err.to_string().contains("unsupported exit mode"),
        "unexpected error: {err}"
    );
}

#[test]
fn priority_exit_selection_strict_ordered_failover() {
    use crate::peers::peer_manager::{ExitCandidate, PeerOutboundPacketRouter};

    // 1. Primary healthy -> picked strictly first even if secondary has much lower latency/cost.
    let candidates = vec![
        ExitCandidate {
            peer_id: 10,
            cost: 250,
            path_len: 2,
            unusable: false,
        },
        ExitCandidate {
            peer_id: 20,
            cost: 15,
            path_len: 1,
            unusable: false,
        },
        ExitCandidate {
            peer_id: 30,
            cost: 10,
            path_len: 1,
            unusable: false,
        },
    ];
    assert_eq!(
        PeerOutboundPacketRouter::select_priority_exit_peer(&candidates),
        Some(10)
    );

    // 2. Primary unusable -> skips primary, picks first healthy node in list order (20, not 30).
    let primary_unusable = vec![
        ExitCandidate {
            peer_id: 10,
            cost: 10,
            path_len: 1,
            unusable: true,
        },
        ExitCandidate {
            peer_id: 20,
            cost: 200,
            path_len: 2,
            unusable: false,
        },
        ExitCandidate {
            peer_id: 30,
            cost: 15,
            path_len: 1,
            unusable: false,
        },
    ];
    assert_eq!(
        PeerOutboundPacketRouter::select_priority_exit_peer(&primary_unusable),
        Some(20)
    );

    // 3. All online nodes degraded (unusable) -> None (allowing `fail-action: default | reject` to trigger).
    let all_degraded = vec![
        ExitCandidate {
            peer_id: 10,
            cost: 500,
            path_len: 3,
            unusable: true,
        },
        ExitCandidate {
            peer_id: 20,
            cost: 100,
            path_len: 1,
            unusable: true,
        },
    ];
    assert_eq!(
        PeerOutboundPacketRouter::select_priority_exit_peer(&all_degraded),
        None
    );

    // 4. All nodes offline -> None (allowing `fail-action: default | reject` to trigger).
    assert_eq!(
        PeerOutboundPacketRouter::select_priority_exit_peer(&[]),
        None
    );
}

#[test]
fn hot_reload_from_file_atomic_swap_and_invalid_yaml_rollback() {
    use crate::cat_proxy::{
        config::ExitSelectionMode, register_active_runtime, reload_all_active,
        unregister_active_runtime,
    };

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.yaml");

    let yaml_v1 = r#"
enabled: true
default-exit:
  - 10.144.0.10
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
    fail-action: reject
rules:
  - DOMAIN-SUFFIX,service.example.com,ai
  - IP-CIDR,203.0.113.0/24,ai,no-resolve
  - MATCH,default
"#;
    std::fs::write(&cfg_path, yaml_v1).unwrap();

    let cfg = CatProxyConfig::load_from_file(&cfg_path).unwrap();
    let rt = Arc::new(CatProxyRuntime::from_config(cfg).unwrap());

    // Populate IpDecisionCache with a stale decision for 203.0.113.55 -> ai.
    let target_ip = Ipv4Addr::new(203, 0, 113, 55);
    rt.cache().record(
        target_ip,
        PolicyTarget::ExitGroup("ai".to_owned()),
        Some("service.example.com"),
        Duration::from_secs(300),
        Instant::now(),
    );
    assert_eq!(rt.cache().len(), 1);
    assert_eq!(
        rt.resolve_ipv4(target_ip),
        CatProxyIpv4Action::ExitNodes {
            group: "ai".to_owned(),
            nodes: vec![Ipv4Addr::new(10, 144, 0, 20)],
            fail_action: FailAction::Reject,
            mode: ExitSelectionMode::Auto,
        }
    );

    // Write valid v2 config: switches `ai` to `mode: priority` with failover node,
    // changes 203.0.113.0/24 to DIRECT, and adds a new `media` group.
    let yaml_v2 = r#"
enabled: true
default-exit:
  - 10.144.0.11
exits:
  ai:
    mode: priority
    nodes:
      - 10.144.0.21
      - 10.144.0.22
    fail-action: default
  media:
    mode: priority
    nodes:
      - 10.144.0.30
rules:
  - DOMAIN-SUFFIX,service.example.com,media
  - IP-CIDR,203.0.113.0/24,DIRECT,no-resolve
  - IP-CIDR,198.51.100.0/24,ai,no-resolve
  - MATCH,default
"#;
    std::fs::write(&cfg_path, yaml_v2).unwrap();

    register_active_runtime(&rt);
    let active_results = reload_all_active();
    let matching = active_results
        .into_iter()
        .find(|(src, _)| src == &cfg_path.display().to_string())
        .expect("registered runtime should be reloaded");
    let summary = matching.1.expect("v2 reload should succeed");
    assert_eq!(summary.rule_count, 4);
    assert_eq!(summary.exit_group_count, 2);
    assert_eq!(summary.cleared_cache_entries, 1);

    // Stale cache was cleared, so 203.0.113.55 now resolves to DIRECT under v2 rules.
    assert!(rt.cache().is_empty());
    assert_eq!(rt.resolve_ipv4(target_ip), CatProxyIpv4Action::Direct);
    assert_eq!(
        rt.resolve_ipv4(Ipv4Addr::new(198, 51, 100, 9)),
        CatProxyIpv4Action::ExitNodes {
            group: "ai".to_owned(),
            nodes: vec![Ipv4Addr::new(10, 144, 0, 21), Ipv4Addr::new(10, 144, 0, 22)],
            fail_action: FailAction::Default,
            mode: ExitSelectionMode::Priority,
        }
    );
    assert_eq!(rt.default_exit_nodes(), vec![Ipv4Addr::new(10, 144, 0, 11)]);
    // RuleEngineHandle (used by SplitDnsHandler) also reflects v2 immediately.
    match rt.rules().load().eval_domain("api.service.example.com") {
        DnsEvalOutcome::Matched(m) => {
            assert_eq!(m.target, PolicyTarget::ExitGroup("media".to_owned()));
        }
        other => panic!("expected media match after reload, got {other:?}"),
    }

    // Re-populate cache, then write invalid YAML (unknown exit group & bad syntax) and attempt reload.
    rt.cache().record(
        Ipv4Addr::new(198, 51, 100, 42),
        PolicyTarget::ExitGroup("media".to_owned()),
        Some("service.example.com"),
        Duration::from_secs(300),
        Instant::now(),
    );
    let bad_yaml = r#"
enabled: true
exits:
  ai:
    mode: invalid_mode
    nodes:
      - 10.144.0.99
rules:
  - DOMAIN-SUFFIX,service.example.com,nonexistent_group
"#;
    std::fs::write(&cfg_path, bad_yaml).unwrap();

    let err = rt.reload_from_file().unwrap_err();
    assert!(
        err.to_string().contains("unsupported exit mode"),
        "expected parse error, got: {err}"
    );

    // Live v2 snapshot, RuleEngineHandle, and IpDecisionCache must be completely untouched!
    assert_eq!(rt.cache().len(), 1);
    assert_eq!(rt.resolve_ipv4(target_ip), CatProxyIpv4Action::Direct);
    assert_eq!(
        rt.resolve_ipv4(Ipv4Addr::new(198, 51, 100, 9)),
        CatProxyIpv4Action::ExitNodes {
            group: "ai".to_owned(),
            nodes: vec![Ipv4Addr::new(10, 144, 0, 21), Ipv4Addr::new(10, 144, 0, 22)],
            fail_action: FailAction::Default,
            mode: ExitSelectionMode::Priority,
        }
    );
    assert_eq!(rt.default_exit_nodes(), vec![Ipv4Addr::new(10, 144, 0, 11)]);

    unregister_active_runtime(&rt);
}

#[test]
fn exit_group_duplicate_mode_key_is_rejected() {
    let yaml = r#"
enabled: true
exits:
  ai:
    mode: auto
    mode: priority
    nodes:
      - 10.144.0.20
"#;
    let err = CatProxyConfig::parse_str("dup_mode.yaml", Path::new("."), yaml).unwrap_err();
    assert!(
        err.to_string().contains("duplicate key `mode`"),
        "expected duplicate mode error, got: {err}"
    );
}

#[test]
fn stale_generation_insert_cannot_override_reloaded_reject_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.yaml");

    let yaml_v1 = r#"
enabled: true
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
rules:
  - DOMAIN-SUFFIX,service.example.com,ai
  - IP-CIDR,203.0.113.0/24,ai,no-resolve
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v1).unwrap();

    let cfg = CatProxyConfig::load_from_file(&cfg_path).unwrap();
    let rt = CatProxyRuntime::from_config(cfg).unwrap();

    // Capture generation 1 (ai) before reload.
    let gen1 = rt.snapshot().generation;
    assert_eq!(gen1, 1);
    assert_eq!(rt.cache().current_generation(), 1);

    // Reload to v2 where 203.0.113.0/24 is REJECT, advancing generation to 2.
    let yaml_v2 = r#"
enabled: true
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
rules:
  - DOMAIN-SUFFIX,service.example.com,REJECT
  - IP-CIDR,203.0.113.0/24,REJECT,no-resolve
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v2).unwrap();
    rt.reload_from_file().unwrap();

    assert_eq!(rt.snapshot().generation, 2);
    assert_eq!(rt.cache().current_generation(), 2);

    // Attempt stale insert captured under generation 1 (`ai`) -> MUST be silently dropped.
    let target_ip = Ipv4Addr::new(203, 0, 113, 55);
    let inserted = rt.cache().record_if_generation(
        target_ip,
        PolicyTarget::ExitGroup("ai".to_owned()),
        Some("service.example.com"),
        Duration::from_secs(300),
        Instant::now(),
        gen1,
    );
    assert!(!inserted, "stale generation 1 insert must be dropped");
    assert!(rt.cache().is_empty());

    // resolve_ipv4 MUST still return Reject from reloaded v2 rules.
    assert_eq!(rt.resolve_ipv4(target_ip), CatProxyIpv4Action::Reject);
}

#[tokio::test]
async fn inflight_dns_response_from_old_generation_does_not_override_reloaded_reject() {
    struct GatedDnsUpstream {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        reply_ip: Ipv4Addr,
    }

    #[async_trait]
    impl DnsUpstream for GatedDnsUpstream {
        async fn exchange(
            &self,
            _server: SocketAddr,
            query_wire: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(build_dns_response(
                query_wire,
                vec![(
                    "service.example.com".to_owned(),
                    RecordType::A,
                    RData::A(hickory_proto::rr::rdata::A(self.reply_ip)),
                    120,
                )],
            ))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.yaml");

    let yaml_v1 = r#"
enabled: true
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
dns:
  domestic:
    - 127.0.0.1:5301
  overseas:
    - 127.0.0.1:5302
rules:
  - DOMAIN-SUFFIX,service.example.com,ai
  - IP-CIDR,203.0.113.0/24,ai,no-resolve
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v1).unwrap();

    let cfg = CatProxyConfig::load_from_file(&cfg_path).unwrap();
    let rt = Arc::new(CatProxyRuntime::from_config(cfg).unwrap());
    let target_ip = Ipv4Addr::new(203, 0, 113, 55);

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let upstream = Arc::new(GatedDnsUpstream {
        entered: entered.clone(),
        release: release.clone(),
        reply_ip: target_ip,
    });
    let hook_ips = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let hook_ips_clone = hook_ips.clone();

    let handler = SplitDnsHandler::new(
        rt.rules().clone(),
        rt.cache().clone(),
        rt.snapshot().config.dns.domestic.clone(),
        rt.snapshot().config.dns.overseas.clone(),
        upstream,
        Some(Arc::new(move |ip| hook_ips_clone.lock().push(ip))),
    )
    .with_snapshot(rt.snapshot_handle());

    // Start DNS query under generation 1 (`ai`); it pauses inside upstream DNS.
    let handler_clone = handler.clone();
    let query_task = tokio::spawn(async move {
        handler_clone
            .handle_query_wire(&build_dns_query("service.example.com", RecordType::A))
            .await
    });

    entered.notified().await;

    // While query is in-flight, hot-reload to v2 where the rule is REJECT (generation 2).
    let yaml_v2 = r#"
enabled: true
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
dns:
  domestic:
    - 127.0.0.1:5301
  overseas:
    - 127.0.0.1:5302
rules:
  - DOMAIN-SUFFIX,service.example.com,REJECT
  - IP-CIDR,203.0.113.0/24,REJECT,no-resolve
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v2).unwrap();
    rt.reload_from_file().unwrap();
    assert_eq!(rt.snapshot().generation, 2);

    // Release stale upstream DNS response from generation 1.
    release.notify_one();
    query_task.await.unwrap().unwrap();

    // Stale pre-reload decision must NOT enter cache or invoke route hook; resolve_ipv4 stays Reject.
    assert!(rt.cache().is_empty());
    assert!(hook_ips.lock().is_empty());
    assert_eq!(rt.resolve_ipv4(target_ip), CatProxyIpv4Action::Reject);
}

#[tokio::test]
async fn hot_reload_updates_dns_upstreams_and_reports_restart_required_fields() {
    struct RecordingUpstream {
        seen_servers: Arc<parking_lot::Mutex<Vec<SocketAddr>>>,
    }

    #[async_trait]
    impl DnsUpstream for RecordingUpstream {
        async fn exchange(
            &self,
            server: SocketAddr,
            query_wire: &[u8],
        ) -> anyhow::Result<Vec<u8>> {
            self.seen_servers.lock().push(server);
            Ok(build_dns_response(
                query_wire,
                vec![(
                    "service.example.com".to_owned(),
                    RecordType::A,
                    RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(203, 0, 113, 88))),
                    60,
                )],
            ))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.yaml");

    let yaml_v1 = r#"
enabled: true
apply-routes: false
route-mode: auto
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
dns:
  listen:
    - 127.0.0.1:5353
  domestic:
    - 127.0.0.1:5301
  overseas:
    - 127.0.0.1:5302
rules:
  - DOMAIN-SUFFIX,service.example.com,ai
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v1).unwrap();

    let rt = Arc::new(CatProxyRuntime::from_config(CatProxyConfig::load_from_file(&cfg_path).unwrap()).unwrap());
    let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let handler = SplitDnsHandler::new(
        rt.rules().clone(),
        rt.cache().clone(),
        rt.snapshot().config.dns.domestic.clone(),
        rt.snapshot().config.dns.overseas.clone(),
        Arc::new(RecordingUpstream {
            seen_servers: seen.clone(),
        }),
        None,
    )
    .with_snapshot(rt.snapshot_handle());

    // Query under v1 -> uses 127.0.0.1:5302.
    handler
        .handle_query_wire(&build_dns_query("service.example.com", RecordType::A))
        .await
        .unwrap();
    assert_eq!(
        *seen.lock(),
        vec!["127.0.0.1:5302".parse::<SocketAddr>().unwrap()]
    );

    // Reload v2 changing only hot-reloadable dns.overseas -> no restart-required fields,
    // and next DNS query immediately uses 127.0.0.1:5309!
    let yaml_v2 = r#"
enabled: true
apply-routes: false
route-mode: auto
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
dns:
  listen:
    - 127.0.0.1:5353
  domestic:
    - 127.0.0.1:5301
  overseas:
    - 127.0.0.1:5309
rules:
  - DOMAIN-SUFFIX,service.example.com,ai
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v2).unwrap();
    let summary_v2 = rt.reload_from_file().unwrap();
    assert!(summary_v2.restart_required_fields.is_empty());

    handler
        .handle_query_wire(&build_dns_query("service.example.com", RecordType::A))
        .await
        .unwrap();
    assert_eq!(
        *seen.lock(),
        vec![
            "127.0.0.1:5302".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:5309".parse::<SocketAddr>().unwrap(),
        ]
    );

    // Reload v3 changing restart-only fields -> explicitly reported in ReloadSummary.
    let yaml_v3 = r#"
enabled: false
apply-routes: true
route-mode: dynamic_32
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
dns:
  listen:
    - 127.0.0.1:5354
  domestic:
    - 127.0.0.1:5301
  overseas:
    - 127.0.0.1:5309
rules:
  - DOMAIN-SUFFIX,service.example.com,ai
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v3).unwrap();
    let summary_v3 = rt.reload_from_file().unwrap();
    assert_eq!(
        summary_v3.restart_required_fields,
        vec!["enabled", "apply-routes", "route-mode", "dns.listen"]
    );
}

#[test]
fn decision_cache_lookup_for_generation_rejects_mismatched_generation() {
    let cache = IpDecisionCache::default();
    let now = Instant::now();
    let ip = Ipv4Addr::new(93, 184, 216, 34);
    let gen1 = cache.current_generation();
    assert!(cache.record_if_generation(
        ip,
        PolicyTarget::ExitGroup("ai".to_owned()),
        Some("example.com"),
        Duration::from_secs(60),
        now,
        gen1,
    ));

    // Exact generation matches.
    assert_eq!(
        cache.lookup_and_touch_for_generation(ip, gen1, now),
        Some(PolicyTarget::ExitGroup("ai".to_owned()))
    );
    // Stale or future expected_gen returns None without leaking cross-generation entries.
    assert_eq!(cache.lookup_and_touch_for_generation(ip, gen1 + 1, now), None);

    // After advancing generation and inserting a new entry, an old snapshot's expected_gen
    // MUST NOT observe the newer generation's cache entry.
    let (gen2, _) = cache.advance_generation_and_clear();
    assert!(cache.record_if_generation(
        ip,
        PolicyTarget::ExitGroup("new_group".to_owned()),
        Some("example.com"),
        Duration::from_secs(60),
        now,
        gen2,
    ));
    assert_eq!(cache.lookup_and_touch_for_generation(ip, gen1, now), None);
    assert_eq!(
        cache.lookup_and_touch_for_generation(ip, gen2, now),
        Some(PolicyTarget::ExitGroup("new_group".to_owned()))
    );
}

#[test]
fn hot_reload_reports_static_cidr_routes_restart_required_when_apply_routes_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.yaml");

    let yaml_v1 = r#"
enabled: true
apply-routes: true
route-mode: dynamic_32
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
dns:
  listen:
    - 127.0.0.1:5353
  domestic:
    - 127.0.0.1:5301
  overseas:
    - 127.0.0.1:5302
rules:
  - IP-CIDR,198.51.100.0/24,ai,no-resolve
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v1).unwrap();
    let cfg = CatProxyConfig::load_from_file(&cfg_path).unwrap();
    let rt = CatProxyRuntime::from_config(cfg).unwrap();

    // Unchanged static CIDRs -> no restart-required fields.
    let summary_same = rt.reload_from_file().unwrap();
    assert!(
        summary_same.restart_required_fields.is_empty(),
        "unchanged static CIDRs should not require restart: {:?}",
        summary_same.restart_required_fields
    );

    // Changing static IPv4 CIDR rules while apply-routes is true -> reports static-cidr-routes.
    let yaml_v2 = r#"
enabled: true
apply-routes: true
route-mode: dynamic_32
exits:
  ai:
    mode: auto
    nodes:
      - 10.144.0.20
dns:
  listen:
    - 127.0.0.1:5353
  domestic:
    - 127.0.0.1:5301
  overseas:
    - 127.0.0.1:5302
rules:
  - IP-CIDR,198.51.100.0/24,ai,no-resolve
  - IP-CIDR,203.0.113.0/24,ai,no-resolve
  - MATCH,DIRECT
"#;
    std::fs::write(&cfg_path, yaml_v2).unwrap();
    let summary_changed = rt.reload_from_file().unwrap();
    assert_eq!(
        summary_changed.restart_required_fields,
        vec!["static-cidr-routes"]
    );

    // When apply-routes is false at both startup and reload, static CIDR changes do not require restart.
    let cfg_no_routes_path = dir.path().join("config_no_routes.yaml");
    std::fs::write(
        &cfg_no_routes_path,
        yaml_v1.replace("apply-routes: true", "apply-routes: false"),
    )
    .unwrap();
    let rt_no_routes =
        CatProxyRuntime::from_config(CatProxyConfig::load_from_file(&cfg_no_routes_path).unwrap())
            .unwrap();
    std::fs::write(
        &cfg_no_routes_path,
        yaml_v2.replace("apply-routes: true", "apply-routes: false"),
    )
    .unwrap();
    let summary_no_routes = rt_no_routes.reload_from_file().unwrap();
    assert!(summary_no_routes.restart_required_fields.is_empty());
}
