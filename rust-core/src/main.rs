#![forbid(unsafe_code)]
mod blake3_reference;
mod client;
mod config;
mod crypto;
mod destination;
mod expiring;
mod forward;
mod handshake;
mod mux;
mod reality;
mod record;
mod vision;
mod xhttp;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use client::Client;
use config::{Config, EncryptionConfig, Fingerprint, Limits};
use ml_kem::{
    MlKem768,
    kem::{KeyExport, KeyInit},
};
use rand::{Rng, RngCore, rngs::OsRng};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const REFERENCE: &str = "Xray-core v26.12.31";

fn public_key(private: &[u8]) -> Result<Vec<u8>> {
    Ok(
        ml_kem::DecapsulationKey::<MlKem768>::new_from_slice(private)?
            .encapsulation_key()
            .to_bytes()
            .to_vec(),
    )
}

fn keypair(appearance: &str) -> Result<(String, String)> {
    ensure!(
        ["native", "xorpub", "random"].contains(&appearance),
        "invalid appearance"
    );
    let mut private = Zeroizing::new(vec![0; 64]);
    OsRng.fill_bytes(&mut private);
    let public = public_key(&private)?;
    Ok((
        format!(
            "mlkem768x25519plus.{appearance}.600s.{}",
            URL_SAFE_NO_PAD.encode(&private)
        ),
        format!(
            "mlkem768x25519plus.{appearance}.0rtt.{}",
            URL_SAFE_NO_PAD.encode(public)
        ),
    ))
}

fn write_new_config(path: &Path, config: &Config) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .context("create configuration (destination must not exist)")?;
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(config)?);
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn replace_config(path: &Path, config: &impl serde::Serialize) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect configuration")?;
    ensure!(
        metadata.file_type().is_file(),
        "configuration must be a regular file"
    );
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .context("create replacement configuration")?;
    let result = (|| -> Result<()> {
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(config)?);
        ensure!(
            bytes.len() < config::MAX_CONFIG_BYTES as usize,
            "replacement configuration exceeds 1 MiB"
        );
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let replacement = file.metadata()?;
            if replacement.uid() != metadata.uid() || replacement.gid() != metadata.gid() {
                std::os::unix::fs::chown(&temporary, Some(metadata.uid()), Some(metadata.gid()))
                    .context("preserve configuration ownership")?;
            }
            // Preserve service group read access, never world access or
            // executable/group-writable bits on a file containing keys.
            file.set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o640))?;
            file.sync_all()?;
        }
        drop(file);
        fs::rename(&temporary, path).context("commit replacement configuration")?;
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

// Only the installer migrates the old default. Ordinary reads, including
// check and link, must never rewrite the file or override a configured limit.
fn migrate_mux_default(path: &Path) -> Result<()> {
    let bytes = config::read_file(path)?;
    let config: Config = serde_json::from_slice(&bytes)?;
    config.validate()?;
    // Preserve omitted fields and custom settings instead of materializing
    // every default when the input is a minimal configuration.
    let mut document: serde_json::Value = serde_json::from_slice(&bytes)?;
    if let Some(previous) = document.pointer("/limits/max_mux_streams")
        && previous.as_u64() != Some(32)
    {
        return Ok(());
    }
    document["limits"]["max_mux_streams"] = config::DEFAULT_MUX_STREAMS.into();
    replace_config(path, &document)?;
    println!(
        "Migrated Mux stream limit to {}",
        config::DEFAULT_MUX_STREAMS
    );
    Ok(())
}

fn import_xray_config(
    input: &Path,
    output: &Path,
    listen_host: std::net::IpAddr,
    port: Option<u16>,
) -> Result<()> {
    let source = config::read_file(input).context("read existing Xray configuration")?;
    let value: serde_json::Value = serde_json::from_slice(&source)?;
    ensure!(value.is_object(), "Xray configuration must be an object");
    let root = value.as_object().context("invalid Xray configuration")?;
    ensure!(
        root.keys()
            .all(|k| ["log", "inbounds", "outbounds"].contains(&k.as_str())),
        "routing, DNS, policy, and other root settings need manual migration"
    );

    let inbounds = root
        .get("inbounds")
        .and_then(serde_json::Value::as_array)
        .context("missing Xray inbounds")?;
    ensure!(
        inbounds.len() == 1,
        "migration requires exactly one Xray inbound"
    );
    let inbound = inbounds[0].as_object().context("invalid Xray inbound")?;
    ensure!(
        inbound.keys().all(|k| [
            "listen",
            "port",
            "protocol",
            "settings",
            "streamSettings",
            "tag"
        ]
        .contains(&k.as_str())),
        "Xray inbound has unsupported extensions"
    );
    ensure!(
        inbound.get("protocol").and_then(serde_json::Value::as_str) == Some("vless"),
        "only a VLESS inbound can be migrated"
    );
    let original_port = inbound
        .get("port")
        .and_then(serde_json::Value::as_u64)
        .context("invalid Xray inbound port")?;
    ensure!(
        (1..=65535).contains(&original_port),
        "invalid Xray inbound port"
    );

    let stream = inbound
        .get("streamSettings")
        .and_then(serde_json::Value::as_object)
        .context("missing Xray stream settings")?;
    ensure!(
        stream
            .keys()
            .all(|k| ["security", "method", "network"].contains(&k.as_str())),
        "custom Xray transport settings cannot be migrated"
    );
    ensure!(
        stream
            .get("security")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("none")
            == "none",
        "Xray REALITY/TLS cannot be migrated to the plain Rust core"
    );
    ensure!(
        matches!(
            stream
                .get("method")
                .or_else(|| stream.get("network"))
                .and_then(serde_json::Value::as_str),
            None | Some("raw") | Some("tcp")
        ),
        "only raw TCP transport can be migrated"
    );

    let settings = inbound
        .get("settings")
        .and_then(serde_json::Value::as_object)
        .context("missing Xray VLESS settings")?;
    ensure!(
        settings
            .keys()
            .all(|k| ["users", "clients", "decryption", "flow"].contains(&k.as_str())),
        "Xray VLESS settings have unsupported extensions"
    );
    let default_flow = settings
        .get("flow")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    ensure!(
        default_flow.is_empty() || default_flow == "xtls-rprx-vision",
        "unsupported VLESS flow for Rust migration"
    );
    let users = settings
        .get("clients")
        .or_else(|| settings.get("users"))
        .and_then(serde_json::Value::as_array)
        .context("missing Xray VLESS users")?;
    ensure!(
        !users.is_empty() && users.len() <= 4096,
        "Xray user count must be 1..4096"
    );
    let mut migrated_users = Vec::with_capacity(users.len());
    let mut imported_flow: Option<&str> = None;
    for user in users {
        let user = user.as_object().context("invalid Xray VLESS user")?;
        ensure!(
            user.keys()
                .all(|k| ["id", "flow", "email", "level"].contains(&k.as_str())),
            "Xray VLESS user has unsupported extensions"
        );
        let user_flow = user
            .get("flow")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(default_flow);
        ensure!(
            user_flow.is_empty() || user_flow == "xtls-rprx-vision",
            "unsupported VLESS user flow for Rust migration"
        );
        if let Some(previous) = imported_flow {
            ensure!(
                previous == user_flow,
                "mixed per-user VLESS flows cannot be represented by this Rust node"
            );
        } else {
            imported_flow = Some(user_flow);
        }
        ensure!(
            user.get("level")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                == 0,
            "nonzero Xray user levels require routing migration"
        );
        migrated_users.push(
            user.get("id")
                .and_then(serde_json::Value::as_str)
                .context("missing Xray user UUID")?
                .parse::<Uuid>()
                .context("invalid Xray user UUID")?,
        );
    }

    let outbounds = root
        .get("outbounds")
        .and_then(serde_json::Value::as_array)
        .context("missing Xray outbounds")?;
    ensure!(
        outbounds.len() == 1,
        "migration requires a single direct freedom outbound"
    );
    let outbound = outbounds[0].as_object().context("invalid Xray outbound")?;
    ensure!(
        outbound
            .keys()
            .all(|k| ["protocol", "settings", "streamSettings", "tag"].contains(&k.as_str())),
        "Xray outbound has unsupported extensions"
    );
    ensure!(
        outbound.get("protocol").and_then(serde_json::Value::as_str) == Some("freedom"),
        "only a direct freedom outbound can be migrated"
    );
    let outbound_settings = outbound.get("settings");
    ensure!(
        outbound_settings.is_none()
            || outbound_settings
                .and_then(serde_json::Value::as_object)
                .is_some_and(|settings| settings.is_empty()),
        "custom freedom settings cannot be migrated"
    );
    let outbound_stream = outbound
        .get("streamSettings")
        .cloned()
        .unwrap_or(serde_json::json!({}));
    ensure!(
        outbound_stream == serde_json::json!({})
            || outbound_stream == serde_json::json!({"sockopt":{"domainStrategy":"UseIPv4v6"}}),
        "custom freedom socket settings cannot be migrated"
    );

    let original_decryption = settings
        .get("decryption")
        .and_then(serde_json::Value::as_str)
        .context("missing Xray VLESS decryption key")?;
    EncryptionConfig::parse(original_decryption)
        .context("Xray VLESS decryption is not supported by the Rust core")?;
    let config = Config {
        listen: SocketAddr::new(listen_host, port.unwrap_or(original_port as u16)),
        users: migrated_users,
        decryption: Zeroizing::new(original_decryption.to_owned()),
        vision: imported_flow.unwrap_or(default_flow) == "xtls-rprx-vision",
        reality: None,
        xhttp: None,
        fingerprint: Fingerprint::default(),
        limits: Limits::default(),
        log_connections: false,
    };
    config.validate()?;
    write_new_config(output, &config)
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! { r = tokio::signal::ctrl_c() => r?, _ = terminate.recv() => {} }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

// The accept loop owns a single shared node. Each connection needs one
// reference regardless of the number of counters and optional transports.
struct Node {
    config: Config,
    encryption: handshake::Server,
    reality: Option<reality::Server>,
    handshakes: Semaphore,
    outbounds: Arc<Semaphore>,
    errors: AtomicU64,
    resumes: AtomicU64,
    retries: AtomicU64,
}

enum Inbound {
    Tcp(TcpStream),
    Xhttp(tokio::io::DuplexStream),
}

impl Node {
    async fn negotiate(
        &self,
        inbound: Inbound,
        id: u64,
    ) -> Result<Option<(record::Reader, record::Writer, bool)>> {
        let result = match (inbound, &self.reality) {
            (Inbound::Xhttp(socket), None) => {
                self.encryption.handshake(socket, tokio::io::split).await
            }
            (Inbound::Xhttp(_), Some(_)) => bail!("unexpected XHTTP on REALITY"),
            (Inbound::Tcp(socket), None) => {
                self.encryption
                    .handshake(socket, TcpStream::into_split)
                    .await
            }
            (Inbound::Tcp(socket), Some(reality)) => {
                let Some(socket) = reality
                    .accept(socket, self.config.log_connections)
                    .await
                    .context("transport/internet/reality: processed invalid connection")?
                else {
                    return Ok(None);
                };
                if self.config.log_connections {
                    eprintln!(
                        "connection={id} reality_tls_group={:?}",
                        socket
                            .get_ref()
                            .1
                            .negotiated_key_exchange_group()
                            .map(|g| g.name())
                    );
                }
                self.encryption.handshake(socket, tokio::io::split).await
            }
        };
        Ok(Some(result.context(
            "proxy/vless/encryption: failed to process request handshake",
        )?))
    }

    async fn handle(&self, inbound: Inbound, peer: SocketAddr, id: u64, started: Instant) {
        let config = &self.config;
        let limits = &config.limits;
        let mut destination = None;
        let result: Result<()> = async {
            let request = timeout(Duration::from_secs(limits.handshake_timeout_secs), async {
                let _permit = self.handshakes.acquire().await?;
                // Release TLS and key-exchange state at the end of negotiation.
                // A queued or long-lived connection does not carry its full future.
                let Some((mut reader, mut writer, resumed)) = Box::pin(self.negotiate(inbound, id)).await? else {
                    return Ok(None);
                };
                let req = forward::request(&mut reader, config)
                    .await
                    .context("proxy/vless/encoding: failed to decode request")
                    .context("proxy/vless/inbound: invalid request")?;
                let vision_state = if config.vision {
                    let vision = vision::SharedState::new();
                    reader.enable_vision(req.user_id, vision.clone())?;
                    writer.enable_vision(req.user_id, vision.clone())?;
                    Some(vision)
                } else {
                    None
                };
                Ok::<_, anyhow::Error>(Some((reader, writer, resumed, req, vision_state)))
            }).await.context("proxy/vless/inbound: handshake timeout")??;
            let Some((reader, writer, resumed, req, vision_state)) = request else { return Ok(()); };
            if resumed { self.resumes.fetch_add(1, Ordering::Relaxed); }
            if config.log_connections {
                eprintln!("connection={id} peer={peer} handshake={} cipher={:?} request_ready_us={}", if resumed { "0rtt" } else { "1rtt" }, reader.algorithm(), started.elapsed().as_micros());
            }
            let log_connection = config.log_connections.then_some(id);
            let result = if req.command == 3 {
                mux::serve(reader, writer, limits, self.outbounds.clone(), log_connection)
                    .await
                    .context("common/mux: failed to handle mux client connection")
            } else {
                let target = req.target.context("missing destination")?;
                if config.log_connections { destination = Some(target.to_string()); }
                let _outbound = self.outbounds.try_acquire()
                    .context("proxy/vless/inbound: outbound connection limit")?;
                if req.command == 1 {
                    forward::tcp(reader, writer, target, limits, log_connection).await
                } else {
                    forward::udp(reader, writer, target, limits).await
                }
            };
            if config.log_connections && let Some(vision) = vision_state {
                eprintln!("connection={id} vision_direct_transitions={} vision_direct_uplink={} vision_direct_downlink={}", vision.direct_transitions(), vision.direct_uplink(), vision.direct_downlink());
            }
            result
        }.await;
        if let Err(error) = result {
            if handshake::is_retry_required(&error) {
                self.retries.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "connection={id} peer={peer} event=0rtt_retry reason=proxy/vless/encryption: {error:#}"
                );
            } else {
                self.errors.fetch_add(1, Ordering::Relaxed);
                let duration_ms = started.elapsed().as_millis();
                if config.log_connections {
                    eprintln!(
                        "connection={id} peer={peer} destination={} duration_ms={duration_ms} error={}",
                        destination.as_deref().unwrap_or("mux"),
                        xray_error_chain(&error)
                    );
                } else {
                    eprintln!(
                        "connection={id} peer={peer} duration_ms={duration_ms} error={}",
                        xray_error_chain(&error)
                    );
                }
            }
        }
    }
}

async fn serve(mut config: Config) -> Result<()> {
    let reality = config
        .reality
        .take()
        .map(|c| {
            reality::Server::new(
                c,
                config.limits.max_sessions,
                config.listen,
                config.limits.allow_private_destinations,
            )
        })
        .transpose()?;
    let encryption = handshake::Server::new(
        EncryptionConfig::parse(&config.decryption)?,
        config.limits.clone(),
    )?;
    let listener_socket = socket2::Socket::new(
        socket2::Domain::for_address(config.listen),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if config.listen.is_ipv6() {
        listener_socket.set_only_v6(false)?;
    }
    #[cfg(unix)]
    listener_socket.set_reuse_address(true)?;
    listener_socket.set_nonblocking(true)?;
    listener_socket.bind(&config.listen.into())?;
    listener_socket.listen(256)?;
    let listener = TcpListener::from_std(listener_socket.into())?;
    eprintln!(
        "vless-rust {} reference={} listen={} keepalive={}s/{}s idle={}s",
        env!("CARGO_PKG_VERSION"),
        REFERENCE,
        config.listen,
        config.limits.keepalive_idle_secs,
        config.limits.keepalive_interval_secs,
        config.limits.idle_timeout_secs
    );
    // A tunnel uses separate origin sockets for streaming GET and pooled
    // POST. Counting both against the session cap can lock out all uploads.
    let socket_limit = if config.xhttp.is_some() {
        config.limits.max_connections * 2 + 32
    } else {
        config.limits.max_connections
    };
    let clients = Arc::new(Semaphore::new(socket_limit));
    let node = Arc::new(Node {
        handshakes: Semaphore::new(config.limits.max_handshakes),
        outbounds: Arc::new(Semaphore::new(config.limits.max_connections)),
        config,
        encryption,
        reality,
        errors: AtomicU64::new(0),
        resumes: AtomicU64::new(0),
        retries: AtomicU64::new(0),
    });
    let http = node
        .config
        .xhttp
        .as_ref()
        .map(|settings| Arc::new(xhttp::Server::new(node.clone(), &settings.path)));
    let mut tasks = JoinSet::new();
    let mut maintenance = tokio::time::interval(Duration::from_secs(30));
    let mut http_gc = tokio::time::interval(Duration::from_secs(1));
    maintenance.tick().await;
    let mut total = 0u64;
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            r = &mut shutdown => { r?; break; },
            _ = http_gc.tick(), if http.is_some() => {
                if let Some(http) = &http { http.prune(); }
            },
            _ = maintenance.tick() => {
                node.encryption.prune();
                eprintln!("stats active={} accepted={total} errors={} resumed={} retry={}",
                    socket_limit - clients.available_permits(),
                    node.errors.load(Ordering::Relaxed), node.resumes.load(Ordering::Relaxed),
                    node.retries.load(Ordering::Relaxed));
            },
            r = tasks.join_next(), if !tasks.is_empty() => { if let Some(Err(error)) = r { eprintln!("connection task failed: {error}"); } },
            result = listener.accept() => {
                let (socket, peer) = match result {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(client_permit) = clients.clone().try_acquire_owned() else { drop(socket); continue; };
                let node = node.clone();
                let http = http.clone();
                total += 1;
                let id = total;
                let started = Instant::now();
                tasks.spawn(async move {
                    let _client = client_permit;
                    if let Err(error) = forward::configure_tcp(&socket, &node.config.limits) {
                        node.errors.fetch_add(1, Ordering::Relaxed);
                        eprintln!("connection={id} transport/internet/tcp: failed to configure inbound connection: {error:#}");
                        return;
                    }
                    if let Some(http) = http {
                        http.serve(socket, peer, id).await;
                    } else {
                        node.handle(Inbound::Tcp(socket), peer, id, started).await;
                    }
                });
            }
        }
    }
    drop(listener);
    eprintln!("shutdown: draining active connections for 30 seconds");
    if timeout(Duration::from_secs(30), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    Ok(())
}

fn xray_error_chain(error: &anyhow::Error) -> String {
    let chain = error
        .chain()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" > ");
    format!("connection ends > {chain}")
}

fn origin_port(ip: std::net::IpAddr) -> Result<u16> {
    for _ in 0..100 {
        let port = OsRng.gen_range(10000..=60000);
        if std::net::TcpListener::bind((ip, port)).is_ok() {
            return Ok(port);
        }
    }
    bail!("could not find an available XHTTP origin port on {ip}")
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("help");
    if ["help", "--help", "-h"].contains(&command) {
        println!(
            "vless-rust {} (reference {REFERENCE})

Commands
  init --config FILE --host HOST [--listen-host IP] [--port PORT] [--uuid UUID] [--auth mlkem768] [--mode native|xorpub|random] [--vision] [--reality [--server-name DOMAIN] [--target HOST:PORT] [--mldsa65]] [--fingerprint BROWSER]
  init --config FILE --xhttp [--host DOMAIN] [--port ORIGIN_PORT] [--path PATH] [--fingerprint BROWSER]
  configure --config FILE --host HOST [--listen-host IP] [--port PORT] [--uuid UUID] [--rekey] [--vision|--no-vision] [--mldsa65|--no-mldsa65] [--auth mlkem768] [--mode native|xorpub|random] [--fingerprint BROWSER]
  link|v2rayn-link|xray-outbound --config FILE --host HOST [--server-name DOMAIN] [--edge-port PORT] [--fingerprint BROWSER]
  listen --config FILE
  keygen [--auth mlkem768] [--mode native|xorpub|random]
  check --config FILE
  run --config FILE
  version
  capabilities

XHTTP packet-up defaults to a random loopback HTTP port behind a tunnel.
Set the client address, TLS SNI and HTTP Host to the published domain, port 443.
Browser presets for XHTTP and REALITY are chrome (default), firefox and safari.
XHTTP defaults to ECH. Use --ech, --ech-dns HTTPS_URL or --no-ech for init,
configure and client exports. The default DoH endpoint is {}.
Safari on Xray 26.12.31 requires --no-ech (visible SNI).
All nodes use ML-KEM-768 authentication with the ML-KEM-768 + X25519 hybrid exchange.
Experimental REALITY + XTLS Vision over direct TCP supports optional ML-DSA-65 proof.
Default REALITY SNI/target: www.nvidia.com / www.nvidia.com:443.
Target-derived shaping is limited and not full fingerprint replication.
Configuration contains private keys. Keep them private.",
            env!("CARGO_PKG_VERSION"),
            config::DEFAULT_ECH_DNS
        );
        return Ok(());
    }
    if command == "version" {
        ensure!(args.len() == 1, "unexpected version arguments");
        println!(
            "vless-rust {} reference {REFERENCE}",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    if command == "capabilities" {
        ensure!(args.len() == 1, "unexpected capabilities arguments");
        println!(
            "vless-encryption xtls-vision reality-experimental reality-mldsa65 xhttp-packet-up"
        );
        return Ok(());
    }
    let mut path = None;
    let mut input = None;
    let mut host = None;
    let mut port = None;
    let mut listen_host = None;
    let mut uuid = None;
    let mut mode = None;
    let mut rekey = false;
    let mut use_reality = false;
    let mut use_xhttp = false;
    let mut xhttp_path = None;
    let mut edge_port = None;
    let mut fingerprint = None;
    let mut ech = None;
    let mut ech_dns = None;
    let mut vision_setting = None;
    let mut mldsa65_setting = None;
    let mut mldsa65 = false;
    let mut server_name = None;
    let mut target = None;
    let mut i = 1;
    while i < args.len() {
        let option = args[i].as_str();
        if command == "configure" && option == "--rekey" {
            rekey = true;
            i += 1;
            continue;
        }
        if command == "init" && option == "--reality" {
            use_reality = true;
            i += 1;
            continue;
        }
        if command == "init" && option == "--xhttp" {
            use_xhttp = true;
            i += 1;
            continue;
        }
        if matches!(
            command,
            "init" | "configure" | "link" | "v2rayn-link" | "xray-outbound"
        ) && matches!(option, "--ech" | "--no-ech")
        {
            ensure!(ech.is_none(), "choose only one of --ech and --no-ech");
            ech = Some(option == "--ech");
            i += 1;
            continue;
        }
        if matches!(
            (command, option),
            ("init", "--vision") | ("configure", "--vision")
        ) {
            vision_setting = Some(true);
            i += 1;
            continue;
        }
        if command == "init" && option == "--mldsa65" {
            mldsa65 = true;
            i += 1;
            continue;
        }
        if command == "configure" && matches!(option, "--mldsa65" | "--no-mldsa65") {
            mldsa65_setting = Some(option == "--mldsa65");
            i += 1;
            continue;
        }
        if command == "configure" && option == "--no-vision" {
            vision_setting = Some(false);
            i += 1;
            continue;
        }
        let value = args.get(i + 1).context("missing option value")?;
        match (command, option) {
            (
                "run" | "check" | "init" | "configure" | "link" | "v2rayn-link" | "xray-outbound"
                | "migrate-mux" | "listen",
                "--config" | "-config",
            ) => path = Some(value),
            ("init" | "configure" | "link" | "v2rayn-link" | "xray-outbound", "--host") => {
                host = Some(value)
            }
            ("init" | "configure", "--listen-host") => {
                listen_host = Some(
                    value
                        .parse::<std::net::IpAddr>()
                        .context("invalid listen IP")?,
                )
            }
            ("init" | "configure", "--port") => {
                port = Some(value.parse::<u16>().context("invalid port")?)
            }
            ("init" | "configure", "--uuid") => {
                uuid = Some(value.parse::<Uuid>().context("invalid UUID")?)
            }
            ("import-xray", "--input") => input = Some(value),
            ("import-xray", "--output") => path = Some(value),
            ("import-xray", "--listen-host") => {
                listen_host = Some(
                    value
                        .parse::<std::net::IpAddr>()
                        .context("invalid listen IP")?,
                )
            }
            ("import-xray", "--port") => port = Some(value.parse::<u16>().context("invalid port")?),
            ("init" | "link" | "v2rayn-link" | "xray-outbound", "--server-name") => {
                server_name = Some(value.clone())
            }
            ("link" | "v2rayn-link" | "xray-outbound", "--edge-port") => {
                edge_port = Some(value.parse::<u16>().context("invalid edge port")?);
            }
            ("init", "--path") => xhttp_path = Some(value.clone()),
            ("init" | "configure" | "link" | "v2rayn-link" | "xray-outbound", "--ech-dns") => {
                ensure!(ech_dns.is_none(), "duplicate --ech-dns");
                ech_dns = Some(value.clone());
            }
            ("init" | "configure" | "link" | "v2rayn-link" | "xray-outbound", "--fingerprint") => {
                fingerprint = Some(match value.as_str() {
                    "chrome" => Fingerprint::Chrome,
                    "firefox" => Fingerprint::Firefox,
                    "safari" => Fingerprint::Safari,
                    _ => bail!("--fingerprint must be chrome, firefox or safari"),
                });
            }
            ("init", "--target") => target = Some(value.clone()),
            ("keygen" | "init" | "configure", "--auth") => {
                ensure!(
                    value == "mlkem768",
                    "only ML-KEM-768 authentication (--auth mlkem768) is supported"
                );
            }
            ("keygen" | "init" | "configure", "--mode") => mode = Some(value.as_str()),
            _ => bail!("unknown command or option: {command} {option}"),
        }
        i += 2;
    }
    match command {
        "migrate-mux" => migrate_mux_default(Path::new(path.context("--config required")?))?,
        "keygen" => {
            let (decryption, encryption) = keypair(mode.unwrap_or("native"))?;
            println!(
                "{}",
                serde_json::json!({"decryption": decryption, "encryption": encryption})
            );
        }
        "init" => {
            let path = Path::new(path.context("--config required")?);
            let host = host
                .map(String::as_str)
                .or(use_xhttp.then_some("change-me.invalid"))
                .context("--host required")?;
            ensure!(use_xhttp || xhttp_path.is_none(), "--path requires --xhttp");
            ensure!(
                !use_xhttp || !use_reality,
                "--xhttp conflicts with --reality"
            );
            let ip = listen_host.unwrap_or(if use_xhttp { "127.0.0.1" } else { "::" }.parse()?);
            let port = match port {
                Some(p) => p,
                None if use_xhttp => origin_port(ip)?,
                None => 443,
            };
            let (decryption, _) = keypair(mode.unwrap_or("native"))?;
            let uuid = uuid.unwrap_or_else(Uuid::new_v4);
            ensure!(!mldsa65 || use_reality, "--mldsa65 requires --reality");
            let mut config = Config {
                listen: SocketAddr::new(ip, port),
                users: vec![uuid],
                decryption: Zeroizing::new(decryption),
                vision: vision_setting.unwrap_or(false),
                xhttp: use_xhttp.then(|| config::Xhttp {
                    path: xhttp_path.unwrap_or_else(|| format!("/{}", Uuid::new_v4().simple())),
                    no_ech: false,
                    ech_dns: None,
                }),
                fingerprint: Fingerprint::default(),
                reality: if use_reality {
                    let name = server_name
                        .take()
                        .unwrap_or_else(|| "www.nvidia.com".to_owned());
                    Some(reality::RealityConfig::generate_with_mldsa65(
                        name,
                        target.unwrap_or_else(|| "www.nvidia.com:443".to_owned()),
                        mldsa65,
                    )?)
                } else {
                    ensure!(
                        (use_xhttp || server_name.is_none()) && target.is_none() && !mldsa65,
                        "--target/--mldsa65 require --reality, --server-name requires --reality or --xhttp"
                    );
                    None
                },
                limits: Limits::default(),
                log_connections: false,
            };
            config.set_client_options(fingerprint, ech, ech_dns)?;
            config.validate()?;
            let link = Client::new(&config, host, server_name.as_deref(), None)?.subscription()?;
            write_new_config(path, &config)?;
            println!("{link}");
        }
        "link" | "xray-outbound" | "v2rayn-link" => {
            let mut config = Config::load(Path::new(path.context("--config required")?))?;
            config.set_client_options(fingerprint, ech, ech_dns)?;
            let client = Client::new(
                &config,
                host.context("--host required")?,
                server_name.as_deref(),
                edge_port,
            )?;
            match command {
                "v2rayn-link" => println!("{}", client.v2rayn_link()?),
                "link" => println!("{}", client.subscription()?),
                _ => println!("{}", serde_json::to_string_pretty(&client.outbound()?)?),
            }
        }
        "listen" => {
            let config = Config::load(Path::new(path.context("--config required")?))?;
            println!("{}", config.listen);
        }
        "configure" => {
            let path = Path::new(path.context("--config required")?);
            let mut config = if rekey {
                Config::read(path)?
            } else {
                Config::load(path)?
            };
            let old_mode = config
                .decryption
                .split('.')
                .nth(1)
                .context("missing encryption appearance")?;
            let new_mode = mode.unwrap_or(old_mode);
            ensure!(
                rekey || new_mode == old_mode,
                "changing mode requires --rekey"
            );
            if rekey {
                config.decryption = Zeroizing::new(keypair(new_mode)?.0);
            }
            config.listen = SocketAddr::new(
                listen_host.unwrap_or(config.listen.ip()),
                port.unwrap_or(config.listen.port()),
            );
            if let Some(enabled) = vision_setting {
                config.vision = enabled;
            }
            config.set_client_options(fingerprint, ech, ech_dns)?;
            if let Some(enabled) = mldsa65_setting {
                let reality = config
                    .reality
                    .as_mut()
                    .context("--mldsa65/--no-mldsa65 requires a REALITY configuration")?;
                if enabled {
                    reality.enable_mldsa65()?;
                } else {
                    reality.disable_mldsa65();
                }
            }
            if let Some(uuid) = uuid {
                *config.users.first_mut().context("missing user UUID")? = uuid;
            }
            config.validate()?;
            let link = Client::new(&config, host.context("--host required")?, None, None)?
                .subscription()?;
            replace_config(path, &config)?;
            println!("{link}");
        }
        "import-xray" => {
            import_xray_config(
                Path::new(input.context("--input required")?),
                Path::new(path.context("--output required")?),
                listen_host.unwrap_or("::".parse()?),
                port,
            )?;
            println!("Xray configuration imported");
        }
        "run" | "check" => {
            let path = Path::new(path.context("--config required")?);
            let config = Config::load(path)?;
            if command == "check" {
                if let Some(reality) = config.reality.clone() {
                    reality::Server::new(
                        reality,
                        config.limits.max_sessions,
                        config.listen,
                        config.limits.allow_private_destinations,
                    )?;
                }
                handshake::Server::new(
                    EncryptionConfig::parse(&config.decryption)?,
                    config.limits,
                )?;
                println!("configuration valid");
            } else {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
                    .min(4);
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(workers)
                    .enable_all()
                    .build()?
                    .block_on(serve(config))?;
            }
        }
        _ => bail!("unknown command {command}"),
    }
    Ok(())
}
