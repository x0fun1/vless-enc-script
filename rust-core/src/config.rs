use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs, io::Read, net::SocketAddr, path::Path};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_RESUMES: usize = 1024;
pub const DEFAULT_MUX_STREAMS: usize = 128;
pub const DEFAULT_ECH_DNS: &str = "https://doh.pub/dns-query";

fn read_limited(reader: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read configuration")?;
    ensure!(
        bytes.len() as u64 <= MAX_CONFIG_BYTES,
        "configuration exceeds 1 MiB"
    );
    Ok(bytes)
}

pub fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    read_limited(fs::File::open(path).context("open configuration")?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appearance {
    Native,
    XorPub,
    Random,
}

pub struct EncryptionConfig {
    pub appearance: Appearance,
    pub lifetime: u16,
    pub keys: Vec<Zeroizing<Vec<u8>>>,
}

impl EncryptionConfig {
    pub fn parse(value: &str) -> Result<Self> {
        let fields: Vec<_> = value.split('.').collect();
        ensure!(
            fields.len() >= 4 && fields[0] == "mlkem768x25519plus",
            "only VLESS Encryption mlkem768x25519plus is supported"
        );
        let appearance = match fields[1] {
            "native" => Appearance::Native,
            "xorpub" => Appearance::XorPub,
            "random" => Appearance::Random,
            _ => bail!("unsupported encryption appearance"),
        };
        let lifetime = fields[2]
            .strip_suffix('s')
            .context("decryption lifetime must end in s")?
            .parse::<u16>()
            .context("decryption lifetime must be 0..65535 seconds; ranges are not supported")?;
        let mut keys = Vec::new();
        for field in &fields[3..] {
            let key = Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(field)
                    .context("invalid private key encoding")?,
            );
            ensure!(
                key.len() != 32,
                "X25519-only authentication is no longer supported; convert with configure --auth mlkem768 --rekey and update client links before upgrading"
            );
            ensure!(
                key.len() == 64,
                "authentication keys must be ML-KEM-768 seeds (64 bytes); custom padding is not supported"
            );
            keys.push(key);
        }
        ensure!(
            keys.len() <= 8,
            "at most eight authentication relays are supported"
        );
        Ok(Self {
            appearance,
            lifetime,
            keys,
        })
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_connections: usize,
    pub max_handshakes: usize,
    pub max_sessions: usize,
    pub max_resumes_per_session: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strict_resume_limit: bool,
    pub max_mux_streams: usize,
    pub mux_keepalive_secs: u64,
    pub mux_queue_timeout_secs: u64,
    pub handshake_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    pub half_close_timeout_secs: u64,
    pub keepalive_idle_secs: u64,
    pub keepalive_interval_secs: u64,
    pub keepalive_retries: u32,
    pub allow_private_destinations: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_handshakes: 32,
            max_sessions: 1024,
            max_resumes_per_session: DEFAULT_RESUMES,
            strict_resume_limit: false,
            max_mux_streams: DEFAULT_MUX_STREAMS,
            mux_keepalive_secs: 15,
            mux_queue_timeout_secs: 2,
            handshake_timeout_secs: 15,
            connect_timeout_secs: 10,
            idle_timeout_secs: 900,
            half_close_timeout_secs: 30,
            keepalive_idle_secs: 60,
            keepalive_interval_secs: 15,
            keepalive_retries: 4,
            allow_private_destinations: false,
        }
    }
}

// These are client presets. The Xray client selects the matching uTLS and
// HTTP/2 profiles for its own version. No HTTP headers are forged at origin.
#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Fingerprint {
    #[default]
    Chrome,
    Firefox,
    Safari,
}

impl Fingerprint {
    pub fn name(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
        }
    }

    fn is_default(&self) -> bool {
        *self == Self::Chrome
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Xhttp {
    pub path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_ech: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_dns: Option<String>,
}

impl Xhttp {
    pub fn ech_resolver(&self) -> Option<&str> {
        if self.no_ech {
            return None;
        }
        Some(self.ech_dns.as_deref().unwrap_or(DEFAULT_ECH_DNS))
    }

    fn validate(&self) -> Result<()> {
        let valid_path = self.path.strip_prefix('/').is_some_and(|tail| {
            tail.is_empty()
                || tail
                    .strip_suffix('/')
                    .unwrap_or(tail)
                    .split('/')
                    .all(|part| {
                        !matches!(part, "" | "." | "..")
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                    })
        });
        ensure!(
            self.path.len() <= 256 && valid_path,
            "invalid XHTTP path (use / and URL-safe path segments, max 256 bytes)"
        );
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub users: Vec<Uuid>,
    pub decryption: Zeroizing<String>,
    #[serde(default)]
    pub vision: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<crate::reality::RealityConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp: Option<Xhttp>,
    #[serde(default, skip_serializing_if = "Fingerprint::is_default")]
    pub fingerprint: Fingerprint,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub log_connections: bool,
}

impl Config {
    pub fn set_client_options(
        &mut self,
        fingerprint: Option<Fingerprint>,
        ech: Option<bool>,
        ech_dns: Option<String>,
    ) -> Result<()> {
        if let Some(fp) = fingerprint {
            ensure!(
                self.xhttp.is_some() || self.reality.is_some(),
                "--fingerprint requires --xhttp or --reality"
            );
            self.fingerprint = fp;
        }
        if ech.is_some() || ech_dns.is_some() {
            let http = self.xhttp.as_mut().context("ECH options require XHTTP")?;
            ensure!(
                ech != Some(false) || ech_dns.is_none(),
                "--ech-dns conflicts with --no-ech"
            );
            http.no_ech = ech == Some(false);
            if ech_dns.is_some() {
                http.ech_dns = ech_dns;
            }
        }
        self.validate_client_options()
    }

    fn validate_client_options(&self) -> Result<()> {
        if let Some(resolver) = self.xhttp.as_ref().and_then(|http| http.ech_dns.as_deref()) {
            ensure!(
                crate::client::valid_ech_dns(resolver),
                "invalid ECH resolver: use https://host/dns-query without credentials, query or fragment"
            );
        }
        ensure!(
            self.fingerprint.is_default() || self.reality.is_some() || self.xhttp.is_some(),
            "browser fingerprints require XHTTP or REALITY"
        );
        ensure!(
            self.fingerprint != Fingerprint::Safari
                || self.xhttp.as_ref().is_none_or(|http| http.no_ech),
            "Xray 26.12.31 Safari lacks the ECH extension. Use chrome/firefox for ECH, or explicitly choose --no-ech for Safari (visible SNI)"
        );
        Ok(())
    }

    // Explicit rekeying may read retired authentication keys. Validate the
    // resulting configuration before committing it or using it as a node.
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = read_file(path)?;
        serde_json::from_slice(&bytes)
            .context("parse configuration (use the Rust configuration schema)")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let config = Self::read(path)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.listen.port() != 0, "listen port cannot be zero");
        ensure!(
            !self.users.is_empty() && self.users.len() <= 4096,
            "users must contain 1..4096 UUIDs"
        );
        ensure!(
            self.users.iter().collect::<HashSet<_>>().len() == self.users.len(),
            "duplicate user UUID"
        );
        let l = &self.limits;
        ensure!(
            (1..=65536).contains(&l.max_connections),
            "invalid max_connections"
        );
        ensure!(
            l.max_handshakes > 0 && l.max_handshakes <= l.max_connections,
            "invalid max_handshakes"
        );
        ensure!(
            l.max_sessions <= 65536 && (1..=4096).contains(&l.max_resumes_per_session),
            "invalid session cache limits"
        );
        ensure!(
            (1..=256).contains(&l.max_mux_streams),
            "invalid max_mux_streams"
        );
        ensure!(l.mux_keepalive_secs <= 86400, "invalid mux_keepalive_secs");
        for n in [
            l.mux_queue_timeout_secs,
            l.handshake_timeout_secs,
            l.connect_timeout_secs,
            l.idle_timeout_secs,
            l.half_close_timeout_secs,
            l.keepalive_idle_secs,
            l.keepalive_interval_secs,
        ] {
            ensure!(
                (1..=86400).contains(&n),
                "timeouts must be 1..86400 seconds"
            );
        }
        ensure!(
            (1..=255).contains(&l.keepalive_retries),
            "invalid keepalive_retries"
        );
        EncryptionConfig::parse(&self.decryption)?;
        if let Some(http) = &self.xhttp {
            ensure!(
                self.reality.is_none() && !self.vision,
                "XHTTP packet-up cannot be combined with REALITY or Vision"
            );
            http.validate()?;
        }
        self.validate_client_options()?;
        if let Some(reality) = &self.reality {
            reality.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn configuration_limit_bounds_bytes_consumed(length in 0usize..2_097_154) {
            use std::cell::Cell;
            struct CountingReader<'a> {
                remaining: usize,
                consumed: &'a Cell<usize>,
            }
            impl Read for CountingReader<'_> {
                fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
                    let n = output.len().min(self.remaining);
                    output[..n].fill(b' ');
                    self.remaining -= n;
                    self.consumed.set(self.consumed.get() + n);
                    Ok(n)
                }
            }
            let consumed = Cell::new(0);
            let result = read_limited(CountingReader {
                remaining: length,
                consumed: &consumed,
            });
            prop_assert_eq!(result.is_ok(), length <= MAX_CONFIG_BYTES as usize);
            prop_assert_eq!(consumed.get(), length.min(MAX_CONFIG_BYTES as usize + 1));
        }

        #[test]
        fn authentication_relays_accept_only_one_to_eight_mlkem_seeds(lengths in prop::collection::vec(prop::sample::select(vec![0usize, 31, 32, 63, 64, 65]), 0..11)) {
            let mut value = "mlkem768x25519plus.native.600s".to_owned();
            for length in &lengths {
                value.push('.');
                value.push_str(&URL_SAFE_NO_PAD.encode(vec![42; *length]));
            }
            let expected = (1..=8).contains(&lengths.len()) && lengths.iter().all(|length| *length == 64);
            prop_assert_eq!(EncryptionConfig::parse(&value).is_ok(), expected);
        }
    }

    #[test]
    fn legacy_limits_roundtrip_without_new_fields() {
        let limits: Limits = serde_json::from_str(r#"{"max_resumes_per_session":1024}"#).unwrap();
        assert_eq!(limits.max_mux_streams, 128);
        assert!(!limits.strict_resume_limit);
        let value = serde_json::to_value(limits).unwrap();
        assert_eq!(value["max_resumes_per_session"], 1024);
        assert!(value.get("strict_resume_limit").is_none());
    }

    #[test]
    fn configuration_read_stops_at_limit_even_for_unbounded_input() {
        assert!(read_limited(std::io::repeat(b' ')).is_err());
        let bytes = vec![b' '; MAX_CONFIG_BYTES as usize];
        assert_eq!(read_limited(bytes.as_slice()).unwrap().len(), bytes.len());
    }
}
