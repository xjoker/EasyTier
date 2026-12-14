use easytier_proto::{
    api::{
        config::{
            ConfigRpc, GetConfigRequest, GetConfigResponse, PatchConfigRequest, PatchConfigResponse,
        },
        manage::NetworkConfig,
    },
    rpc_types::{self, controller::BaseController},
};

use crate::{
    config::{api::network_config_from_toml, toml::ConfigLoader as _},
    management::apply_config_patch,
};

use super::{ReadOnlyInstanceResolver, ResolvedInstanceManagementRpc};

pub const REDACTED_SECRET_PLACEHOLDER: &str = "***REDACTED***";
pub const ALLOW_UNREDACTED_CONFIG_ENV: &str = "ET_RPC_ALLOW_UNREDACTED_CONFIG";

fn allow_unredacted_config_from_env() -> bool {
    std::env::var(ALLOW_UNREDACTED_CONFIG_ENV)
        .map(|val| matches!(val.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn redact_url_password(raw: &str) -> String {
    let Ok(mut url) = url::Url::parse(raw) else {
        return raw.to_owned();
    };
    if matches!(
        url.scheme(),
        "ss" | "ss2022" | "vless" | "socks5" | "socks5h"
    ) {
        if !url.username().is_empty() || url.password().is_some() {
            let _ = url.set_username(REDACTED_SECRET_PLACEHOLDER);
            let _ = url.set_password(None);
        }
    } else if url.password().is_some() {
        let _ = url.set_password(Some(REDACTED_SECRET_PLACEHOLDER));
    }
    url.to_string()
}

fn redact_network_config(config: &mut NetworkConfig) {
    if let Some(secret) = config.network_secret.as_mut()
        && !secret.is_empty()
    {
        *secret = REDACTED_SECRET_PLACEHOLDER.to_owned();
    }
    if let Some(vpn_portal) = config.vpn_portal_config.as_mut()
        && let Some(private_key) = vpn_portal.wireguard_private_key.as_mut()
        && !private_key.is_empty()
    {
        *private_key = REDACTED_SECRET_PLACEHOLDER.to_owned();
    }
    for peer_url in &mut config.peer_urls {
        *peer_url = redact_url_password(peer_url);
    }
    for peer in &mut config.peers {
        peer.uri = redact_url_password(&peer.uri);
    }
    for listener_url in &mut config.listener_urls {
        *listener_url = redact_url_password(listener_url);
    }
}

fn is_secret_toml_key(key: &str) -> bool {
    matches!(
        key,
        "network_secret"
            | "private_key"
            | "local_private_key"
            | "wireguard_private_key"
            | "password"
            | "psk"
            | "uuid"
    )
}

fn redact_toml_value(value: &mut toml::Value) {
    match value {
        toml::Value::Table(table) => {
            for (key, val) in table.iter_mut() {
                if is_secret_toml_key(key) {
                    if let toml::Value::String(s) = val
                        && !s.is_empty()
                    {
                        *s = REDACTED_SECRET_PLACEHOLDER.to_owned();
                    }
                    continue;
                }
                if matches!(key.as_str(), "uri" | "socks5_proxy") {
                    if let toml::Value::String(s) = val {
                        *s = redact_url_password(s);
                    }
                    continue;
                }
                if matches!(key.as_str(), "listeners" | "mapped_listeners") {
                    if let toml::Value::Array(items) = val {
                        for item in items {
                            if let toml::Value::String(s) = item {
                                *s = redact_url_password(s);
                            }
                        }
                    }
                    continue;
                }
                if key.as_str() == "uris" {
                    if let toml::Value::Array(items) = val {
                        for item in items {
                            if let toml::Value::String(s) = item {
                                *s = REDACTED_SECRET_PLACEHOLDER.to_owned();
                            }
                        }
                    }
                    continue;
                }
                redact_toml_value(val);
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                redact_toml_value(item);
            }
        }
        _ => {}
    }
}

fn redact_toml_string(raw_toml: &str) -> String {
    let Ok(mut value) = toml::from_str::<toml::Value>(raw_toml) else {
        return raw_toml.to_owned();
    };
    redact_toml_value(&mut value);
    toml::to_string_pretty(&value).unwrap_or_else(|_| raw_toml.to_owned())
}

fn build_get_config_response(
    config: &crate::config::toml::TomlConfig,
    redact: bool,
) -> GetConfigResponse {
    let mut api_config = network_config_from_toml(config);
    let mut toml_config = config.dump();
    if redact {
        redact_network_config(&mut api_config);
        toml_config = redact_toml_string(&toml_config);
    }
    GetConfigResponse {
        config: Some(api_config),
        toml_config,
    }
}

#[async_trait::async_trait]
impl<R> ConfigRpc for ResolvedInstanceManagementRpc<R>
where
    R: ReadOnlyInstanceResolver,
{
    type Controller = BaseController;

    async fn patch_config(
        &self,
        _: BaseController,
        request: PatchConfigRequest,
    ) -> rpc_types::error::Result<PatchConfigResponse> {
        let instance = self.instance(request.instance.as_ref())?;
        if let Some(patch) = request.patch {
            apply_config_patch(&instance, patch, self.config_patch_persistence.as_deref()).await?;
        }
        Ok(PatchConfigResponse::default())
    }

    async fn get_config(
        &self,
        _: BaseController,
        request: GetConfigRequest,
    ) -> rpc_types::error::Result<GetConfigResponse> {
        let config = self
            .instance(request.instance.as_ref())?
            .toml_config()
            .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))?;
        Ok(build_get_config_response(
            &config,
            !allow_unredacted_config_from_env(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::toml::TomlConfig;

    #[test]
    fn get_config_redacts_secrets_by_default() {
        let raw = r#"
[network_identity]
network_name = "demo-net"
network_secret = "super-secret-passphrase"

[vpn_portal_config]
enabled = true
wireguard_listen = "0.0.0.0:22022"
wireguard_private_key = "wg-private-key-material"

[[proxy_profile]]
name = "egress"

[[proxy_profile.hops]]
server = "127.0.0.1:1080"
protocol = "shadowsocks"
cipher = "aes-256-gcm"
password = "ss-secret-password"

[[proxy_profile.hops]]
server = "127.0.0.1:8388"
protocol = "ss2022"
cipher = "2022-blake3-aes-256-gcm"
psk = "c3VwZXItc2VjcmV0LTMyLWJ5dGUtcHNrLWtleS0xMjM0"

[[proxy_profile.hops]]
server = "127.0.0.1:443"
protocol = "vless"
uuid = "550e8400-e29b-41d4-a716-446655440000"
"#;
        let toml_cfg = TomlConfig::new_from_str(raw).unwrap();
        let redacted = build_get_config_response(&toml_cfg, true);

        let api_cfg = redacted.config.as_ref().unwrap();
        assert_eq!(
            api_cfg.network_secret.as_deref(),
            Some(REDACTED_SECRET_PLACEHOLDER)
        );
        assert_eq!(
            api_cfg
                .vpn_portal_config
                .as_ref()
                .and_then(|p| p.wireguard_private_key.as_deref()),
            Some(REDACTED_SECRET_PLACEHOLDER)
        );

        assert!(!redacted.toml_config.contains("super-secret-passphrase"));
        assert!(!redacted.toml_config.contains("wg-private-key-material"));
        assert!(!redacted.toml_config.contains("ss-secret-password"));
        assert!(
            !redacted
                .toml_config
                .contains("c3VwZXItc2VjcmV0LTMyLWJ5dGUtcHNrLWtleS0xMjM0")
        );
        assert!(
            !redacted
                .toml_config
                .contains("550e8400-e29b-41d4-a716-446655440000")
        );
        assert!(redacted.toml_config.contains(REDACTED_SECRET_PLACEHOLDER));

        // When explicitly opted out, original secrets are preserved.
        let unredacted = build_get_config_response(&toml_cfg, false);
        assert_eq!(
            unredacted.config.as_ref().unwrap().network_secret.as_deref(),
            Some("super-secret-passphrase")
        );
        assert!(unredacted.toml_config.contains("super-secret-passphrase"));
    }

    #[test]
    fn get_config_redacts_zone_proxy_uris_plain_and_sip002_base64() {
        let plain_uri = "ss://aes-128-gcm:synthetic-plain-secret@198.51.100.10:8388";
        let sip002_b64 = "YWVzLTI1Ni1nY206c3ludGhldGljLWI2NC1zZWNyZXQ=";
        let sip002_uri = format!("ss://{sip002_b64}@198.51.100.11:8388#test-node");
        let raw = format!(
            r#"
[[zone_proxy]]
target_zone = "hk"
uris = [
    "{plain_uri}",
    "{sip002_uri}",
]
"#
        );
        let toml_cfg = TomlConfig::new_from_str(&raw).unwrap();
        let redacted = build_get_config_response(&toml_cfg, true);

        assert!(!redacted.toml_config.contains("synthetic-plain-secret"));
        assert!(!redacted.toml_config.contains(sip002_b64));
        assert!(!redacted.toml_config.contains("198.51.100.10"));
        assert!(!redacted.toml_config.contains("198.51.100.11"));
        assert_eq!(
            redacted
                .toml_config
                .matches(REDACTED_SECRET_PLACEHOLDER)
                .count(),
            2
        );

        let unredacted = build_get_config_response(&toml_cfg, false);
        assert!(unredacted.toml_config.contains("synthetic-plain-secret"));
        assert!(unredacted.toml_config.contains(sip002_b64));
    }

    #[test]
    fn get_config_redacts_sip002_peer_uri_in_toml_and_protobuf_peers() {
        let sip002_b64 = "YWVzLTI1Ni1nY206dGVzdC1wYXNz";
        let ss2022_psk = "c3VwZXItc2VjcmV0LTMyLWJ5dGUtcHNrLWtleS0xMjM0";
        let vless_uuid = "550e8400-e29b-41d4-a716-446655440000";
        let raw = format!(
            r#"
[[peer]]
uri = "ss://{sip002_b64}@example.com:8388"

[[peer]]
uri = "ss2022://{ss2022_psk}@example.com:8389"

[[peer]]
uri = "vless://{vless_uuid}@example.com:443"
"#
        );
        let toml_cfg = TomlConfig::new_from_str(&raw).unwrap();
        let redacted = build_get_config_response(&toml_cfg, true);

        assert!(!redacted.toml_config.contains(sip002_b64));
        assert!(!redacted.toml_config.contains(ss2022_psk));
        assert!(!redacted.toml_config.contains(vless_uuid));
        assert!(
            redacted
                .toml_config
                .contains(&format!("ss://{REDACTED_SECRET_PLACEHOLDER}@example.com:8388"))
        );

        let api_cfg = redacted.config.as_ref().unwrap();
        assert_eq!(api_cfg.peers.len(), 3);
        assert_eq!(
            api_cfg.peers[0].uri,
            format!("ss://{REDACTED_SECRET_PLACEHOLDER}@example.com:8388")
        );
        assert_eq!(
            api_cfg.peers[1].uri,
            format!("ss2022://{REDACTED_SECRET_PLACEHOLDER}@example.com:8389")
        );
        assert_eq!(
            api_cfg.peers[2].uri,
            format!("vless://{REDACTED_SECRET_PLACEHOLDER}@example.com:443")
        );
        for peer_url in &api_cfg.peer_urls {
            assert!(!peer_url.contains(sip002_b64));
            assert!(!peer_url.contains(ss2022_psk));
            assert!(!peer_url.contains(vless_uuid));
        }

        let unredacted = build_get_config_response(&toml_cfg, false);
        assert!(unredacted.toml_config.contains(sip002_b64));
        assert!(
            unredacted
                .config
                .as_ref()
                .unwrap()
                .peers
                .iter()
                .any(|p| p.uri.contains(sip002_b64))
        );
    }
}
