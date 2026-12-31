//! Client exports. Keep the CDN endpoint distinct from the origin listener.
//! Never serialize the server config into a share link.
use crate::{
    config::{Appearance, Config, DEFAULT_MUX_STREAMS, EncryptionConfig},
    public_key,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv6Addr};

fn xhttp_extra() -> Value {
    // Setting any XMUX field clears the upstream rotation defaults. Keep
    // rotation explicit so old connections drain without taking new requests.
    // A 15 s ping also covers front proxies with a 30 s idle timeout.
    json!({"xmux": {
        "maxConnections": 1,
        "hKeepAlivePeriod": 15,
        "hMaxRequestTimes": "600-900",
        "hMaxReusableSecs": "1800-3000"
    }})
}

fn escape(value: &str) -> String {
    const COMPONENT: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(value, COMPONENT).to_string()
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

// Xray treats '+' as the separator in "domain+resolver". Only accept a
// plain DoH endpoint: it will be copied into both the URI and the JSON.
pub(crate) fn valid_ech_dns(value: &str) -> bool {
    if value.len() > 512
        || !value.starts_with("https://")
        || value.contains(['+', '@', '#', '?', '\\'])
    {
        return false;
    }
    let Ok(uri) = value.parse::<hyper::Uri>() else {
        return false;
    };
    let Some(authority) = uri.authority() else {
        return false;
    };
    let host = authority.host();
    let port = &authority.as_str()[host.len()..];
    if !port.is_empty() && !matches!(authority.port_u16(), Some(1..)) {
        return false;
    }
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<IpAddr>().is_ok() || valid_domain(host)
}

fn encryption(config: &Config) -> Result<String> {
    let parsed = EncryptionConfig::parse(&config.decryption)?;
    let appearance = match parsed.appearance {
        Appearance::Native => "native",
        Appearance::XorPub => "xorpub",
        Appearance::Random => "random",
    };
    let mut encryption = format!(
        "mlkem768x25519plus.{appearance}.{}",
        if parsed.lifetime == 0 { "1rtt" } else { "0rtt" }
    );
    for key in &parsed.keys {
        encryption.push('.');
        encryption.push_str(&URL_SAFE_NO_PAD.encode(public_key(key)?));
    }
    Ok(encryption)
}

pub struct Client<'a> {
    config: &'a Config,
    address: &'a str,
    port: u16,
    server_name: &'a str,
    encryption: String,
}

impl<'a> Client<'a> {
    pub fn new(
        config: &'a Config,
        host: &'a str,
        server_name: Option<&'a str>,
        edge_port: Option<u16>,
    ) -> Result<Self> {
        ensure!(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c)),
            "invalid subscription host"
        );
        let address = host
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(host);
        if host.contains(['[', ']', ':']) {
            address.parse::<Ipv6Addr>().context("invalid IPv6 host")?;
        }
        let port = if config.xhttp.is_some() {
            ensure!(
                valid_domain(server_name.unwrap_or(address)),
                "XHTTP needs a DNS name for SNI and Host (use --server-name DOMAIN with an IP address)"
            );
            ensure!(
                valid_domain(address) || address.parse::<IpAddr>().is_ok(),
                "invalid CDN address"
            );
            ensure!(edge_port != Some(0), "invalid edge port");
            edge_port.unwrap_or(443)
        } else {
            ensure!(
                server_name.is_none() && edge_port.is_none(),
                "client --server-name and --edge-port require XHTTP"
            );
            config.listen.port()
        };
        Ok(Self {
            config,
            address,
            port,
            server_name: server_name.unwrap_or(address),
            encryption: encryption(config)?,
        })
    }

    // v2rayN supplies its own chain tag and dialerProxy.
    pub fn outbound(&self) -> Result<Value> {
        let config = self.config;
        let mut outbound = json!({
            "protocol": "vless",
            "settings": {
                "address": self.address,
                "port": self.port,
                "id": config.users[0],
                "encryption": self.encryption
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        });
        if let Some(http) = &config.xhttp {
            // XHTTP multiplexes requests via HTTP/2. Do not also pool inner
            // TCP streams in a VLESS Mux carrier.
            outbound["streamSettings"] = json!({
                "network": "xhttp", "security": "tls",
                "tlsSettings": {
                    "serverName": self.server_name, "fingerprint": config.fingerprint.name(),
                    "alpn": ["h2"]
                },
                "xhttpSettings": {
                    "mode": "packet-up", "path": http.path, "host": self.server_name,
                    "extra": xhttp_extra()
                }
            });
            if let Some(resolver) = http.ech_resolver() {
                outbound["streamSettings"]["tlsSettings"]["echConfigList"] = json!(resolver);
            }
            return Ok(outbound);
        }

        let streams = config.limits.max_mux_streams.min(DEFAULT_MUX_STREAMS);
        outbound["settings"]["multiplex"] = json!({"maxInnerConns": streams});
        // 26.11.9 rounds positive concurrency <= 128 up to 128.
        if streams == DEFAULT_MUX_STREAMS {
            outbound["mux"] = json!({"enabled": true, "concurrency": streams});
        }
        if config.vision {
            outbound["settings"]["flow"] = json!("xtls-rprx-vision");
        }
        if let Some(reality) = &config.reality {
            let mut settings = json!({
                "serverName": reality.server_name,
                "fingerprint": config.fingerprint.name(),
                "publicKey": reality.public_key()?,
                "shortId": reality.short_id,
                "spiderX": reality.spider_x
            });
            if let Some(key) = reality.mldsa65_public_key()? {
                settings["mldsa65Verify"] = json!(URL_SAFE_NO_PAD.encode(key));
            }
            outbound["streamSettings"]["security"] = json!("reality");
            outbound["streamSettings"]["realitySettings"] = settings;
        }
        Ok(outbound)
    }

    pub fn v2rayn_link(&self) -> Result<String> {
        let remarks = if self.config.xhttp.is_some() {
            format!(
                "VLESS-ENC XHTTP · {} · {}",
                self.server_name,
                &self.config.users[0].simple().to_string()[..8]
            )
        } else {
            format!("VLESS-ENC Mux · {}", self.port)
        };
        let profile = json!({
            "ConfigVersion": 4,
            "ConfigType": 13, // EConfigType.Outbound
            "CoreType": 2, // ECoreType.Xray
            "Remarks": remarks,
            "CustomOutboundObj": self.outbound()?,
        });
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&profile)?);
        Ok(format!("v2rayn://outbound/{encoded}"))
    }

    pub fn subscription(&self) -> Result<String> {
        let config = self.config;
        let host = if self.address.contains(':') {
            format!("[{}]", self.address)
        } else {
            self.address.to_owned()
        };
        let uuid = config.users[0];
        let prefix = format!(
            "vless://{uuid}@{host}:{}?encryption={}",
            self.port, self.encryption
        );
        let fp = config.fingerprint.name();
        if let Some(http) = &config.xhttp {
            let name = self.server_name;
            let ech = http
                .ech_resolver()
                .map(|resolver| format!("&ech={}", escape(resolver)))
                .unwrap_or_default();
            return Ok(format!(
                "{prefix}&security=tls&sni={name}&fp={fp}&alpn=h2{ech}&type=xhttp&mode=packet-up&host={name}&path={}&extra={}#VLESS-XHTTP-{}",
                escape(&http.path),
                escape(&xhttp_extra().to_string()),
                &uuid.simple().to_string()[..8]
            ));
        }
        let security = if let Some(reality) = &config.reality {
            let verify = reality
                .mldsa65_public_key()?
                .map(|key| format!("&pqv={}", URL_SAFE_NO_PAD.encode(key)))
                .unwrap_or_default();
            format!(
                "reality&sni={}&fp={fp}&pbk={}&sid={}&spx=%2F{}{verify}",
                reality.server_name,
                reality.public_key()?,
                reality.short_id,
                &reality.spider_x[1..]
            )
        } else {
            "none".to_owned()
        };
        let flow = if config.vision {
            "&flow=xtls-rprx-vision"
        } else {
            ""
        };
        Ok(format!(
            "{prefix}&security={security}&type=tcp{flow}#VLESS-Rust-{}",
            self.port
        ))
    }
}
