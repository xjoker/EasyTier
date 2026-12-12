mod configuration;
mod forward;
mod records;

#[cfg(feature = "proxy-packet")]
mod packet;

pub use configuration::{
    DEFAULT_MAGIC_DNS_FAKE_IP, MAGIC_DNS_FAKE_IP_ENV, MAGIC_DNS_FORWARDS_ENV,
    MagicDnsFusionConfig, Zone, configured_zones, dns_domain, normalized_dns,
    parse_magic_dns_fake_ip, parse_origin, parse_zone_forwards, resolve_magic_dns_fake_ip,
    resolve_zone_forwards, zone_forwards_from_env,
};
pub use forward::{
    DEFAULT_FORWARD_TIMEOUT, DnsUpstreamTransport, SplitHorizonForwarder,
    SplitHorizonLocalResolver, SplitHorizonMatch, ZoneForwardRule, build_error_response,
    servfail_for_raw_query,
};
#[cfg(not(target_family = "wasm"))]
pub use forward::StdUdpDnsTransport;
#[cfg(feature = "proxy-packet")]
pub use forward::SplitHorizonMagicDnsResolver;
pub use records::{
    MagicDnsRecordSnapshot, MagicDnsRecordStore, MagicDnsRoute, MagicDnsRouteAdvertisement,
    MagicDnsRoutePublisher, MagicDnsRouteSnapshot, MagicDnsRouteSource,
    run_magic_dns_route_publisher,
};

#[cfg(feature = "proxy-packet")]
pub use packet::{
    MagicDnsQuery, MagicDnsQueryResolver, MagicDnsQueryResult, MagicDnsResolverRegistration,
};
#[cfg(feature = "proxy-packet")]
pub(crate) use packet::{MagicDnsResolverState, magic_dns_packet_filter};
